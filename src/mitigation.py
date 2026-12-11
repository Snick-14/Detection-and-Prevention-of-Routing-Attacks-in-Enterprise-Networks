"""
mitigation.py  -  Automated Mitigation Engine.

Generates Cisco IOS hardening commands from the golden baseline, in two profiles.

PROFILE "packet-tracer" (default - every command runs in Cisco Packet Tracer)
  Layer 1  passive-interface on LAN ports
  Layer 2  LAN-port ACL dropping all inbound RIP (UDP 520)
  Layer 3  router-link ACL accepting RIP only from the trusted neighbour IP

PROFILE "ios" (real routers / GNS3 / EVE-NG)
  Layer 1  RIPv2 MD5 authentication (key chain) on every RIP interface
  Layer 2  passive-interface on LAN ports
  Layer 3  distribute-lists accepting only the baseline prefixes
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Optional

PROFILES = ("packet-tracer", "ios")
DEFAULT_PROFILE = "packet-tracer"

KEY_CHAIN, KEY_ID = "RIP-KEYS", 1
ALLOW_ACL, DENY_ACL = 10, 99
LAN_RIP_ACL, LINK_RIP_ACL = 150, 110
RIP_PORT = 520
KEY_PLACEHOLDER = "<SHARED-KEY>"
KEY_RE = re.compile(r"^[A-Za-z0-9]{8,64}$")
NO_CONFIG_TYPES = {"ROUTE_DIVERSION", "METRIC_DRIFT"}


class BaselineError(ValueError):
    pass


def validate_key(key):
    if not key or not KEY_RE.match(key):
        raise ValueError("Key must be 8-64 letters/digits (no spaces or '?')")
    return key


def _check_profile(profile):
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile '{profile}'; choose from {', '.join(PROFILES)}")


def router_interfaces(baseline, router):
    if router not in baseline["routers"]:
        raise BaselineError(f"Router '{router}' is not in the baseline")
    base = baseline["routers"][router]
    transit = sorted({n["interface"] for n in base["trusted_neighbors"] if n["interface"]})
    conn = base.get("connected_interfaces")
    if conn is None:
        raise BaselineError("Baseline has no interface data - rerun: python src/build_baseline.py")
    lan = sorted(set(conn.values()) - set(transit))
    return transit, lan


def _peers(baseline, router):
    peers = {}
    for n in baseline["routers"][router]["trusted_neighbors"]:
        peers.setdefault(n["interface"], []).append(n["ip"])
    return peers


def _key_chain(key):
    return [f"key chain {KEY_CHAIN}", f" key {KEY_ID}", f"  key-string {key}", " exit", "exit"]


def _auth(intf):
    return [f"interface {intf}", " ip rip authentication mode md5",
            f" ip rip authentication key-chain {KEY_CHAIN}", "exit"]


def _allow_acl(baseline):
    return [f"no access-list {ALLOW_ACL}"] + [
        f"access-list {ALLOW_ACL} permit {ipaddress.ip_network(p).network_address} 0.0.0.0"
        for p in baseline["allowed_prefixes"]]


def _deny_acl():
    return [f"no access-list {DENY_ACL}", f"access-list {DENY_ACL} deny any"]


def _lan_rip_acl():
    return [f"no access-list {LAN_RIP_ACL}",
            f"access-list {LAN_RIP_ACL} deny udp any any eq {RIP_PORT}",
            f"access-list {LAN_RIP_ACL} permit ip any any"]


def _link_rip_acl(acl, trusted_ips):
    lines = [f"no access-list {acl}"]
    lines += [f"access-list {acl} permit udp host {ip} any eq {RIP_PORT}" for ip in trusted_ips]
    lines += [f"access-list {acl} deny udp any any eq {RIP_PORT}", f"access-list {acl} permit ip any any"]
    return lines


def _apply_acl(intf, acl):
    return [f"interface {intf}", f" ip access-group {acl} in", "exit"]


def hardening_config(router, baseline, key=None, filtering=True, profile=DEFAULT_PROFILE):
    _check_profile(profile)
    transit, lan = router_interfaces(baseline, router)
    peers = _peers(baseline, router)
    out = [f"! RouteGuard hardening for {router}  (profile: {profile})",
           f"! generated {datetime.now():%Y-%m-%d %H:%M}  |  router links: {', '.join(transit) or '-'}"
           f"  |  LAN ports: {', '.join(lan) or '-'}",
           "enable", "configure terminal"]

    if profile == "packet-tracer":
        out += ["!", "! ---- cleanup: unused ACLs from the ios profile ----",
                f"no access-list {ALLOW_ACL}", f"no access-list {DENY_ACL}"]
        out += ["!", "! ---- Layer 1: stop advertising routes onto LAN ports ----", "router rip"]
        out += [f" passive-interface {intf}" for intf in lan] + ["exit"]
        if lan:
            out += ["!", f"! ---- Layer 2: drop every RIP update (UDP {RIP_PORT}) on LAN ports ----", *_lan_rip_acl()]
            for intf in lan:
                out += _apply_acl(intf, LAN_RIP_ACL)
        if filtering and transit:
            out += ["!", "! ---- Layer 3: accept RIP on router links only from the trusted neighbour ----"]
            for i, intf in enumerate(transit):
                acl = LINK_RIP_ACL + i
                out += [f"! {intf}: trusted neighbour {', '.join(peers.get(intf, []))}",
                        *_link_rip_acl(acl, peers.get(intf, [])), *_apply_acl(intf, acl)]
    else:
        validate_key(key or "")
        out += ["!", "! ---- Layer 1: RIPv2 MD5 authentication ----", *_key_chain(key)]
        for intf in transit:
            out += [f"! link to {', '.join(peers.get(intf, ['?']))}", *_auth(intf)]
        for intf in lan:
            out += ["! LAN port - rejects unauthenticated updates", *_auth(intf)]
        out += ["!", "! ---- Layer 2: stop advertising routes onto LAN ports ----", "router rip"]
        out += [f" passive-interface {intf}" for intf in lan] + ["exit"]
        if filtering:
            out += ["!", "! ---- Layer 3: inbound route filtering ----", *_allow_acl(baseline)]
            if lan:
                out += _deny_acl()
            out += ["router rip"]
            out += [f" distribute-list {ALLOW_ACL} in {intf}" for intf in transit]
            out += [f" distribute-list {DENY_ACL} in {intf}" for intf in lan]
            out += ["exit"]

    out += ["end", "write memory"]
    return "\n".join(out) + "\n"


def remediation_for(finding, baseline, profile=DEFAULT_PROFILE):
    _check_profile(profile)
    if finding.attack_type in NO_CONFIG_TYPES:
        return []
    intf = (finding.observed or {}).get("interface") or (finding.expected or {}).get("interface")
    if not intf:
        return []
    try:
        transit, _lan = router_interfaces(baseline, finding.router)
    except BaselineError:
        return []
    on_lan = intf not in transit

    if profile == "packet-tracer":
        cmds = ["configure terminal"]
        if on_lan:
            cmds += ["router rip", f" passive-interface {intf}", "exit", *_lan_rip_acl(), *_apply_acl(intf, LAN_RIP_ACL)]
        else:
            acl = LINK_RIP_ACL + transit.index(intf)
            cmds += [*_link_rip_acl(acl, _peers(baseline, finding.router).get(intf, [])), *_apply_acl(intf, acl)]
        return cmds + ["end"]

    cmds = ["configure terminal", *_key_chain(KEY_PLACEHOLDER), *_auth(intf)]
    if on_lan:
        cmds += [*_deny_acl(), "router rip", f" passive-interface {intf}", f" distribute-list {DENY_ACL} in {intf}", "exit"]
    else:
        cmds.insert(0, "! router link: configure the same key chain on the neighbour too")
        if finding.attack_type in ("SPOOFED_ROUTE", "BLACKHOLE"):
            cmds += [*_allow_acl(baseline), "router rip", f" distribute-list {ALLOW_ACL} in {intf}", "exit"]
    return cmds + ["end"]
