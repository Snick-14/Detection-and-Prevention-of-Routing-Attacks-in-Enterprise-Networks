"""
detect.py  -  Run the detection engine against routing-table captures.

The router is taken from the file name (part before the first "_"):
    data/attacks/R1-HQ_blackhole.txt -> R1-HQ

Usage (from the project root):
    python src/detect.py data/baseline/R1-HQ.txt
    python src/detect.py data/attacks/*.txt --json
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import Detector  # noqa: E402
from route_parser import parse_show_ip_route  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = PROJECT_ROOT / "data" / "baseline" / "golden_baseline.json"


def router_from_filename(path: Path) -> str:
    return path.stem.split("_")[0]


def expand(patterns):
    paths = []
    for p in patterns:
        matches = sorted(glob.glob(p))
        paths.extend(Path(m) for m in (matches or [p]))
    return paths


def main() -> int:
    ap = argparse.ArgumentParser(description="Detect routing anomalies against the golden baseline.")
    ap.add_argument("captures", nargs="+")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--router", help="override the router name taken from the file name")
    ap.add_argument("--interval", type=float, default=10.0)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if not args.baseline.exists():
        print(f"Baseline not found: {args.baseline}  (run src/build_baseline.py first)")
        return 2
    detector = Detector.from_file(args.baseline)

    all_findings = []
    for i, path in enumerate(expand(args.captures)):
        if not path.exists():
            print(f"Capture not found: {path}")
            return 2
        router = args.router or router_from_filename(path)
        table = parse_show_ip_route(path.read_text(encoding="utf-8-sig"))
        try:
            findings = detector.analyze(router, table, ts=i * args.interval)
        except KeyError as e:
            print(e.args[0])
            return 2
        all_findings.extend(findings)
        if not args.json:
            status = "CLEAN" if not findings else f"{len(findings)} ANOMALY(IES)"
            print(f"\n[{router}] {path.name}: {status}   (analysed in {detector.last_latency_ms:.2f} ms)")
            for f in findings:
                print(f"  {f.severity:<8} {f.attack_type:<16} {f.prefix:<16} {f.description}")
                print(f"           indicators: {', '.join(f.indicators)}")

    if args.json:
        print(json.dumps([f.to_dict() for f in all_findings], indent=2))
    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
