"""
route_parser.py
Parse Cisco IOS / Packet Tracer `show ip route` output into structured records.

Used by the baseline builder (Step 3) and the detection engine (Step 5).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Optional

PROTOCOL_NAMES = {
    "C": "connected", "L": "local", "S": "static", "R": "rip",
    "O": "ospf", "D": "eigrp", "B": "bgp", "i": "isis", "E": "egp",
}
IP = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
RIP_INFINITY = 16

# R    10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:12, GigabitEthernet0/1
LEARNED_RE = re.compile(
    rf"^(?P<code>[A-Za-z])(?P<star>\*)?(?:\s+(?P<sub>IA|E1|E2|N1|N2|EX|L1|L2|ia|su))?"
    rf"\s+(?P<prefix>{IP})(?:/(?P<len>\d{{1,2}}))?"
    rf"\s+\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<nh>{IP})"
    rf"(?:,\s*(?P<age>[0-9:hdwm]+))?(?:,\s*(?P<intf>\S+))?"
)
# C    10.0.1.0/24 is directly connected, GigabitEthernet0/0
CONNECTED_RE = re.compile(
    rf"^(?P<code>[A-Za-z])(?P<star>\*)?\s+(?P<prefix>{IP})(?:/(?P<len>\d{{1,2}}))?"
    rf"\s+is directly connected,\s*(?P<intf>\S+)"
)
# R    10.0.3.0/24 is possibly down, routing via 172.16.12.2, GigabitEthernet0/1
POSSIBLY_DOWN_RE = re.compile(
    rf"^(?P<code>[A-Za-z])(?P<star>\*)?\s+(?P<prefix>{IP})(?:/(?P<len>\d{{1,2}}))?"
    rf"\s+is possibly down,\s*routing via\s+(?P<nh>{IP})(?:,\s*(?P<intf>\S+))?"
)
# equal-cost continuation line
CONTINUATION_RE = re.compile(
    rf"^\s+\[(?P<ad>\d+)/(?P<metric>\d+)\]\s+via\s+(?P<nh>{IP})"
    rf"(?:,\s*(?P<age>[0-9:hdwm]+))?(?:,\s*(?P<intf>\S+))?"
)
SUBNETTED_RE = re.compile(rf"^\s+(?P<net>{IP})/(?P<len>\d{{1,2}}) is subnetted")
VARIABLY_RE = re.compile(rf"^\s+(?P<net>{IP})/\d{{1,2}} is variably subnetted")
GLR_RE = re.compile(rf"Gateway of last resort is (?P<gw>{IP}) to network")


@dataclass
class Route:
    prefix: str
    code: str
    protocol: str
    admin_distance: Optional[int]
    metric: Optional[int]
    next_hop: Optional[str]
    interface: Optional[str]
    candidate_default: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RoutingTable:
    routes: list = field(default_factory=list)
    gateway_of_last_resort: Optional[str] = None

    def by_protocol(self, protocol: str) -> list:
        return [r for r in self.routes if r.protocol == protocol]


def _classful_len(addr: str) -> int:
    first = int(addr.split(".")[0])
    return 8 if first < 128 else 16 if first < 192 else 24


def _normalise(addr: str, length, inherited):
    plen = int(length) if length is not None else (inherited if inherited is not None else _classful_len(addr))
    return str(ipaddress.ip_network(f"{addr}/{plen}", strict=False))


def parse_show_ip_route(text: str) -> RoutingTable:
    """Parse the full text of `show ip route` into a RoutingTable."""
    table = RoutingTable()
    inherited = None
    last = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        glr = GLR_RE.search(line)
        if glr:
            table.gateway_of_last_resort = glr.group("gw")
            continue
        m = SUBNETTED_RE.match(line)
        if m:
            inherited = int(m.group("len"))
            continue
        if VARIABLY_RE.match(line):
            inherited = None
            continue
        m = LEARNED_RE.match(line)
        if m:
            code = m.group("code")
            last = Route(
                prefix=_normalise(m.group("prefix"), m.group("len"), inherited),
                code=code + (" " + m.group("sub") if m.group("sub") else ""),
                protocol=PROTOCOL_NAMES.get(code, "unknown"),
                admin_distance=int(m.group("ad")), metric=int(m.group("metric")),
                next_hop=m.group("nh"), interface=m.group("intf"),
                candidate_default=bool(m.group("star")),
            )
            table.routes.append(last)
            continue
        m = POSSIBLY_DOWN_RE.match(line)
        if m:
            code = m.group("code")
            last = Route(
                prefix=_normalise(m.group("prefix"), m.group("len"), inherited),
                code=code, protocol=PROTOCOL_NAMES.get(code, "unknown"),
                admin_distance=120 if code == "R" else None, metric=RIP_INFINITY,
                next_hop=m.group("nh"), interface=m.group("intf"),
                candidate_default=bool(m.group("star")),
            )
            table.routes.append(last)
            continue
        m = CONNECTED_RE.match(line)
        if m:
            code = m.group("code")
            last = Route(
                prefix=_normalise(m.group("prefix"), m.group("len"), inherited),
                code=code, protocol=PROTOCOL_NAMES.get(code, "unknown"),
                admin_distance=None, metric=None, next_hop=None,
                interface=m.group("intf"), candidate_default=bool(m.group("star")),
            )
            table.routes.append(last)
            continue
        m = CONTINUATION_RE.match(line)
        if m and last is not None:
            table.routes.append(Route(
                prefix=last.prefix, code=last.code, protocol=last.protocol,
                admin_distance=int(m.group("ad")), metric=int(m.group("metric")),
                next_hop=m.group("nh"), interface=m.group("intf"),
                candidate_default=last.candidate_default,
            ))
    return table
