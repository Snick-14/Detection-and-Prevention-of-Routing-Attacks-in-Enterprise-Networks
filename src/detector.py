"""
detector.py  -  Anomaly Detection Engine.

Compares a router's current routing table against the Golden Baseline and
reports classified, explainable anomalies:

  BLACKHOLE        known prefix now has a LOWER metric than baseline
  ROUTE_POISONING  metric >= 16, a baseline route withdrawn, or route flapping
  SPOOFED_ROUTE    unknown prefix / default route, or route from an untrusted neighbour
  ROUTE_DIVERSION  known prefix moved to a different (trusted) next hop
  METRIC_DRIFT     metric increased but still reachable
"""
from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from route_parser import RIP_INFINITY, RoutingTable

SEVERITY_SCORE = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3}
FLAP_THRESHOLD = 3
FLAP_WINDOW_SECONDS = 30


@dataclass
class Finding:
    router: str
    prefix: str
    attack_type: str
    severity: str
    indicators: list
    description: str
    observed: dict
    expected: Optional[dict]
    detected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="milliseconds"))

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self.severity]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["score"] = self.score
        return d


class FlapTracker:
    """Counts metric / next-hop changes per (router, prefix) in a sliding window."""

    def __init__(self, threshold=FLAP_THRESHOLD, window=FLAP_WINDOW_SECONDS):
        self.threshold = threshold
        self.window = window
        self._last = {}
        self._changes = defaultdict(deque)
        self._alerted = set()

    def observe(self, router, prefix, state, ts):
        key = (router, prefix)
        changes = self._changes[key]
        if key in self._last and self._last[key] != state:
            changes.append(ts)
        self._last[key] = state
        while changes and ts - changes[0] > self.window:
            changes.popleft()
        if len(changes) >= self.threshold:
            if key not in self._alerted:
                self._alerted.add(key)
                return len(changes)
        else:
            self._alerted.discard(key)
        return None


class Detector:
    def __init__(self, baseline: dict, flap_tracker=None):
        self.baseline = baseline
        self.allowed_prefixes = set(baseline["allowed_prefixes"])
        self.default_allowed = baseline.get("default_route_allowed", False)
        self.flaps = flap_tracker or FlapTracker()
        self.last_latency_ms = 0.0

    @classmethod
    def from_file(cls, path):
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def known_routers(self):
        return sorted(self.baseline["routers"])

    def analyze(self, router: str, table: RoutingTable, ts=None):
        start = time.perf_counter()
        ts = time.time() if ts is None else ts
        if router not in self.baseline["routers"]:
            raise KeyError(f"Router '{router}' is not in the baseline ({', '.join(self.known_routers())})")
        base = self.baseline["routers"][router]
        trusted = {n["ip"] for n in base["trusted_neighbors"]}
        base_routes = base["rip_routes"]

        findings = []
        rip = [r for r in table.routes if r.protocol == "rip"]
        seen_prefixes = {r.prefix for r in table.routes}

        for r in rip:
            observed = {"next_hop": r.next_hop, "metric": r.metric, "interface": r.interface}
            expected_paths = base_routes.get(r.prefix)
            expected = expected_paths[0] if expected_paths else None
            untrusted = r.next_hop not in trusted
            indicators = ["UNTRUSTED_NEIGHBOR"] if untrusted else []
            src = f"from {r.next_hop} on {r.interface}"

            if r.prefix not in self.allowed_prefixes:
                is_default = r.prefix == "0.0.0.0/0"
                indicators.insert(0, "DEFAULT_ROUTE_INJECTION" if is_default else "UNAUTHORIZED_PREFIX")
                findings.append(Finding(
                    router, r.prefix, "SPOOFED_ROUTE",
                    "CRITICAL" if is_default or untrusted else "HIGH", indicators,
                    (f"Rogue default route {src}: all external traffic would be redirected"
                     if is_default else f"Unauthorized prefix {r.prefix} advertised {src}"),
                    observed, None))
            elif r.metric is not None and r.metric >= RIP_INFINITY:
                findings.append(Finding(
                    router, r.prefix, "ROUTE_POISONING", "HIGH",
                    ["METRIC_INFINITY"] + indicators,
                    f"{r.prefix} marked unreachable (metric {r.metric}) {src}", observed, expected))
            elif expected and r.metric is not None and r.metric < min(p["metric"] for p in expected_paths):
                findings.append(Finding(
                    router, r.prefix, "BLACKHOLE", "CRITICAL" if untrusted else "HIGH",
                    ["METRIC_DECREASE"] + indicators,
                    (f"{r.prefix} metric dropped {expected['metric']} -> {r.metric} {src}: "
                     f"traffic is being attracted away from the legitimate path"), observed, expected))
            elif untrusted:
                findings.append(Finding(
                    router, r.prefix, "SPOOFED_ROUTE", "HIGH", indicators,
                    f"{r.prefix} learned {src}, which is not a trusted RIP neighbour", observed, expected))
            elif expected and r.next_hop not in {p["next_hop"] for p in expected_paths}:
                findings.append(Finding(
                    router, r.prefix, "ROUTE_DIVERSION", "MEDIUM", ["NEXT_HOP_CHANGE"],
                    f"{r.prefix} moved from next hop {expected['next_hop']} to {r.next_hop}", observed, expected))
            elif expected and r.metric is not None and r.metric > max(p["metric"] for p in expected_paths):
                findings.append(Finding(
                    router, r.prefix, "METRIC_DRIFT", "LOW", ["METRIC_INCREASE"],
                    f"{r.prefix} metric rose {expected['metric']} -> {r.metric}", observed, expected))

            flap_count = self.flaps.observe(router, r.prefix, (r.next_hop, r.metric), ts)
            if flap_count:
                findings.append(Finding(
                    router, r.prefix, "ROUTE_POISONING", "MEDIUM", ["ROUTE_FLAP"],
                    (f"{r.prefix} changed {flap_count} times in {self.flaps.window:.0f}s "
                     f"(threshold {self.flaps.threshold}): route is flapping"), observed, expected))

        for prefix, paths in base_routes.items():
            if prefix not in seen_prefixes:
                findings.append(Finding(
                    router, prefix, "ROUTE_POISONING", "HIGH", ["ROUTE_MISSING"],
                    f"Baseline route {prefix} has been withdrawn (poisoned, or a link is down)",
                    {"next_hop": None, "metric": None, "interface": None}, paths[0]))
                flap_count = self.flaps.observe(router, prefix, (None, None), ts)
                if flap_count:
                    findings.append(Finding(
                        router, prefix, "ROUTE_POISONING", "MEDIUM", ["ROUTE_FLAP"],
                        f"{prefix} changed {flap_count} times in {self.flaps.window:.0f}s: route is flapping",
                        {"next_hop": None, "metric": None, "interface": None}, paths[0]))

        if (table.gateway_of_last_resort and not self.default_allowed
                and not any(f.prefix == "0.0.0.0/0" for f in findings)):
            findings.append(Finding(
                router, "0.0.0.0/0", "SPOOFED_ROUTE", "CRITICAL", ["DEFAULT_ROUTE_INJECTION"],
                f"Gateway of last resort set to {table.gateway_of_last_resort}; baseline has none",
                {"next_hop": table.gateway_of_last_resort, "metric": None, "interface": None}, None))

        findings.sort(key=lambda f: -f.score)
        self.last_latency_ms = (time.perf_counter() - start) * 1000
        return findings
