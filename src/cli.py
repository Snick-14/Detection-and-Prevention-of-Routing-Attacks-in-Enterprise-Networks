"""
cli.py  -  RouteGuard SOC console.

Modes (run from the project root):
    python src/cli.py --demo                 # scripted demo of all three attacks
    python src/cli.py --demo --step          # pause for Enter between scenarios
    python src/cli.py --scan data/attacks/*.txt
    python src/cli.py --watch data/live      # monitor a folder for new captures

Every finding is written to logs/alerts.cef, logs/incidents.jsonl and
logs/incidents/INC-*.json, and shown on the dashboard.
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import dashboard as ui  # noqa: E402
from alerting import AlertSink  # noqa: E402
from detector import Detector  # noqa: E402
from route_parser import parse_show_ip_route  # noqa: E402

try:
    from mitigation import remediation_for  # noqa: E402
except ImportError:
    def remediation_for(finding, baseline):
        return []

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = PROJECT_ROOT / "data" / "baseline" / "golden_baseline.json"
DEFAULT_LOGS = PROJECT_ROOT / "logs"


class Console:
    def __init__(self, baseline_path, log_dir, show_cef):
        self.baseline = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        self.sink = AlertSink(log_dir)
        self.show_cef = show_cef
        self.stats = {"captures": 0, "latencies": [],
                      "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}}

    def new_detector(self):
        return Detector(self.baseline)

    def process(self, detector, router, source, text, ts):
        findings = detector.analyze(router, parse_show_ip_route(text), ts=ts)
        self.stats["captures"] += 1
        self.stats["latencies"].append(detector.last_latency_ms)
        ui.router_status(router, source, len(findings), detector.last_latency_ms)
        for f in findings:
            cmds = remediation_for(f, self.baseline)
            ticket = self.sink.emit(f, detector.last_latency_ms, cmds)
            self.stats["by_severity"][f.severity] += 1
            ui.alert(ticket, self.show_cef)
            ui.remediation(f.router, cmds)

    def finish(self):
        ui.summary(self.stats, [str(self.sink.cef_path), str(self.sink.jsonl_path)])


def router_from_filename(path):
    return path.stem.split("_")[0]


def run_demo(con, step, delay):
    from scenarios import DEMO
    for title, explanation, captures in DEMO:
        ui.section(title)
        ui.info(explanation)
        if step:
            input("            press Enter to run... ")
        detector = con.new_detector()
        clock = 0.0
        for router, label, text, gap in captures:
            clock += gap
            con.process(detector, router, label, text, ts=clock)
            time.sleep(delay)
        if title.startswith("ATTACK"):
            ui.info("This attack is cleared and the network is back to normal. "
                    "Moving on to the next attack...")
            time.sleep(delay)


def run_scan(con, patterns):
    ui.section("CAPTURE SCAN")
    detector = con.new_detector()
    paths = [Path(m) for p in patterns for m in (sorted(glob.glob(p)) or [p])]
    for path in paths:
        if not path.exists():
            ui.info(f"not found: {path}")
            continue
        router = router_from_filename(path)
        if router not in con.baseline["routers"]:
            ui.info(f"skipping {path.name}: '{router}' is not a baseline router")
            continue
        con.process(detector, router, path.name, path.read_text(encoding="utf-8-sig"), ts=time.time())


def run_watch(con, folder, interval):
    folder.mkdir(parents=True, exist_ok=True)
    ui.section(f"LIVE MONITOR  -  watching {folder}")
    ui.info("Save a router's `show ip route` output as <ROUTER>.txt in that folder. Ctrl+C to stop.")
    detector = con.new_detector()
    seen = {}
    try:
        while True:
            for path in sorted(folder.glob("*.txt")):
                mtime = path.stat().st_mtime
                if seen.get(path) == mtime:
                    continue
                seen[path] = mtime
                router = router_from_filename(path)
                if router not in con.baseline["routers"]:
                    continue
                try:
                    text = path.read_text(encoding="utf-8-sig")
                except OSError:
                    seen.pop(path, None)
                    continue
                if not parse_show_ip_route(text).routes:
                    seen.pop(path, None)
                    continue
                con.process(detector, router, path.name, text, ts=time.time())
            time.sleep(interval)
    except KeyboardInterrupt:
        print()


def main() -> int:
    ap = argparse.ArgumentParser(description="RouteGuard SOC console")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--scan", nargs="+", metavar="FILE")
    mode.add_argument("--watch", type=Path, metavar="DIR")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--logs", type=Path, default=DEFAULT_LOGS)
    ap.add_argument("--step", action="store_true")
    ap.add_argument("--fast", action="store_true")
    ap.add_argument("--no-cef", action="store_true")
    ap.add_argument("--interval", type=float, default=1.0)
    args = ap.parse_args()

    if not args.baseline.exists():
        print(f"Baseline not found: {args.baseline}  (run python src/build_baseline.py first)")
        return 2

    con = Console(args.baseline, args.logs, show_cef=not args.no_cef)
    ui.banner(sorted(con.baseline["routers"]), con.baseline.get("created_at", "?"))

    if args.demo:
        run_demo(con, args.step, 0.0 if args.fast else 0.6)
    elif args.scan:
        run_scan(con, args.scan)
    else:
        run_watch(con, args.watch, args.interval)

    con.finish()
    return 0


if __name__ == "__main__":
    sys.exit(main())
