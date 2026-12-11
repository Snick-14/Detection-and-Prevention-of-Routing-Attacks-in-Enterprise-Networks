"""
build_baseline.py  -  Build the Golden Baseline from healthy `show ip route` captures.

Reads one capture per router from data/baseline/*.txt and writes
data/baseline/golden_baseline.json — the trusted reference the detector
compares every live routing table against.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from route_parser import parse_show_ip_route  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = PROJECT_ROOT / "data" / "baseline"
DEFAULT_OUTPUT = DEFAULT_INPUT / "golden_baseline.json"


def build_router_entry(hostname: str, text: str) -> dict:
    table = parse_show_ip_route(text)
    connected = sorted({r.prefix for r in table.routes if r.protocol == "connected"})
    connected_interfaces = {r.prefix: r.interface for r in table.routes if r.protocol == "connected"}
    learned: dict = {}
    neighbours: dict = {}
    for r in table.by_protocol("rip"):
        learned.setdefault(r.prefix, []).append(
            {"next_hop": r.next_hop, "metric": r.metric, "interface": r.interface})
        neighbours[r.next_hop] = r.interface
    return {
        "hostname": hostname,
        "connected_prefixes": connected,
        "connected_interfaces": dict(sorted(connected_interfaces.items())),
        "rip_routes": dict(sorted(learned.items())),
        "trusted_neighbors": [{"ip": ip, "interface": i} for ip, i in sorted(neighbours.items())],
        "gateway_of_last_resort": table.gateway_of_last_resort,
        "default_route_present": any(r.prefix == "0.0.0.0/0" for r in table.routes),
        "source_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


def make_baseline(captures: dict) -> dict:
    routers = {h: build_router_entry(h, t) for h, t in sorted(captures.items())}
    allowed = sorted({p for r in routers.values() for p in r["connected_prefixes"]}
                     | {p for r in routers.values() for p in r["rip_routes"]})
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "protocol": "ripv2",
        "allowed_prefixes": allowed,
        "default_route_allowed": False,
        "routers": routers,
    }


def validate(routers: dict) -> list:
    problems = []
    all_prefixes = set()
    for r in routers.values():
        all_prefixes.update(r["connected_prefixes"])
    for name, r in routers.items():
        if not r["rip_routes"]:
            problems.append(f"{name}: no RIP routes found - is RIP running and converged?")
        known = set(r["connected_prefixes"]) | set(r["rip_routes"])
        missing = sorted(all_prefixes - known)
        if missing:
            problems.append(f"{name}: cannot reach {', '.join(missing)}")
        if r["default_route_present"]:
            problems.append(f"{name}: has a default route - baseline must not contain 0.0.0.0/0")
        for prefix, paths in r["rip_routes"].items():
            for p in paths:
                if p["metric"] >= 16:
                    problems.append(f"{name}: {prefix} has metric {p['metric']} (unreachable)")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the golden routing baseline.")
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    ap.add_argument("--force", action="store_true", help="write even if validation fails")
    args = ap.parse_args()

    captures = sorted(args.input.glob("*.txt"))
    if not captures:
        print(f"No .txt captures found in {args.input}")
        return 1

    baseline = make_baseline({p.stem: p.read_text(encoding="utf-8-sig") for p in captures})
    for hostname, r in baseline["routers"].items():
        n = sum(len(v) for v in r["rip_routes"].values())
        print(f"  parsed {hostname:<12} connected={len(r['connected_prefixes'])}  rip={n}")

    problems = validate(baseline["routers"])
    if problems:
        print("\nBaseline validation FAILED:")
        for p in problems:
            print(f"  - {p}")
        if not args.force:
            print("\nFix the network (or recapture) and run again. Use --force to write anyway.")
            return 2
    else:
        print("\nBaseline validation passed: every router reaches every prefix, no anomalies.")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
