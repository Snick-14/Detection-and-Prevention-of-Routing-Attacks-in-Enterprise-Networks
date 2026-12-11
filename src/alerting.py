"""
alerting.py  -  SIEM alerting.

Turns detector Findings into:
  * CEF (ArcSight Common Event Format) lines  -> logs/alerts.cef
  * JSON incident tickets                     -> logs/incidents.jsonl
                                                 logs/incidents/INC-....json
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from detector import Finding

VENDOR, PRODUCT, VERSION = "SRM-IST", "RouteGuard", "1.0"

SIGNATURES = {
    "BLACKHOLE": ("1001", "Routing blackhole attack"),
    "ROUTE_POISONING": ("1002", "Route poisoning attack"),
    "SPOOFED_ROUTE": ("1003", "Spoofed route advertisement"),
    "ROUTE_DIVERSION": ("1004", "Unexpected route diversion"),
    "METRIC_DRIFT": ("1005", "Routing metric drift"),
}
RECOMMENDATIONS = {
    "BLACKHOLE": ["Verify the advertising neighbour; isolate it if it is not a known router",
                  "Enable RIPv2 MD5 authentication on all routing interfaces",
                  "Apply an inbound distribute-list allowing only baseline prefixes"],
    "ROUTE_POISONING": ["Check physical/interface status on the path to the prefix",
                        "Enable RIPv2 MD5 authentication so unauthenticated updates are dropped",
                        "Make LAN-facing interfaces passive"],
    "SPOOFED_ROUTE": ["Make the interface the route was learned on passive",
                      "Filter inbound updates with a prefix-list (deny 0.0.0.0/0 and unknown prefixes)",
                      "Enable RIPv2 MD5 authentication"],
    "ROUTE_DIVERSION": ["Confirm whether a topology change or link failure explains the new path"],
    "METRIC_DRIFT": ["Confirm whether a link failure explains the higher metric"],
}


def _esc_header(value):
    return str(value).replace("\\", "\\\\").replace("|", "\\|")


def _esc_ext(value):
    s = "" if value is None else str(value)
    s = s.replace("\\", "\\\\").replace("=", "\\=")
    return re.sub(r"\r?\n", r"\\n", s)


def to_cef(f: Finding, ticket_id: Optional[str] = None) -> str:
    sig_id, name = SIGNATURES.get(f.attack_type, ("1999", f.attack_type))
    ts = datetime.fromisoformat(f.detected_at)
    ext = {
        "rt": int(ts.timestamp() * 1000), "dvchost": f.router,
        "src": f.observed.get("next_hop"), "deviceInboundInterface": f.observed.get("interface"),
        "cs1Label": "prefix", "cs1": f.prefix,
        "cs2Label": "indicators", "cs2": ",".join(f.indicators),
        "cs3Label": "attackType", "cs3": f.attack_type,
        "cn1Label": "observedMetric", "cn1": f.observed.get("metric"),
        "cn2Label": "baselineMetric", "cn2": (f.expected or {}).get("metric"),
        "externalId": ticket_id, "msg": f.description,
    }
    for label, field_ in (("cs1Label", "cs1"), ("cs2Label", "cs2"), ("cs3Label", "cs3"),
                          ("cn1Label", "cn1"), ("cn2Label", "cn2")):
        if ext.get(field_) is None:
            ext.pop(label)
    extension = " ".join(f"{k}={_esc_ext(v)}" for k, v in ext.items() if v is not None)
    header = "|".join(_esc_header(x) for x in ("CEF:0", VENDOR, PRODUCT, VERSION, sig_id, name, f.score))
    return f"{header}|{extension}"


class AlertSink:
    """Writes every finding to the CEF log and as a JSON incident ticket."""

    def __init__(self, log_dir):
        self.log_dir = Path(log_dir)
        self.ticket_dir = self.log_dir / "incidents"
        self.ticket_dir.mkdir(parents=True, exist_ok=True)
        self.cef_path = self.log_dir / "alerts.cef"
        self.jsonl_path = self.log_dir / "incidents.jsonl"
        self._seq = self._next_sequence()

    def _next_sequence(self):
        today = datetime.now(timezone.utc).strftime("%Y%m%d")
        existing = [p.stem for p in self.ticket_dir.glob(f"INC-{today}-*.json")]
        nums = [int(s.rsplit("-", 1)[1]) for s in existing if s.rsplit("-", 1)[1].isdigit()]
        return max(nums, default=0) + 1

    def _new_ticket_id(self):
        today = datetime.now(timezone.utc).strftime("%Y%m%d")
        tid = f"INC-{today}-{self._seq:04d}"
        self._seq += 1
        return tid

    def emit(self, f: Finding, latency_ms=None, remediation=None) -> dict:
        tid = self._new_ticket_id()
        ticket = {
            "ticket_id": tid, "status": "OPEN", "created_at": f.detected_at,
            "severity": f.severity, "score": f.score, "attack_type": f.attack_type,
            "signature_id": SIGNATURES.get(f.attack_type, ("1999",))[0],
            "router": f.router, "prefix": f.prefix, "indicators": f.indicators,
            "description": f.description, "observed": f.observed, "expected": f.expected,
            "detection_latency_ms": None if latency_ms is None else round(latency_ms, 3),
            "recommended_actions": RECOMMENDATIONS.get(f.attack_type, []),
            "remediation_commands": remediation or [],
        }
        cef = to_cef(f, tid)
        with self.cef_path.open("a", encoding="utf-8") as fh:
            fh.write(cef + "\n")
        with self.jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(ticket) + "\n")
        (self.ticket_dir / f"{tid}.json").write_text(json.dumps(ticket, indent=2), encoding="utf-8")
        ticket["cef"] = cef
        return ticket
