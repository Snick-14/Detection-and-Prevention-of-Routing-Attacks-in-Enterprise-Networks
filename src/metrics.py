"""
metrics.py  -  Validation & Performance Metrics.

Builds a labelled evaluation set from the golden baseline (plus any real
Packet Tracer captures in data/attacks and data/baseline) and measures the
detection engine: detection rate, false-positive rate, per-class precision
and recall, and detection latency.

Usage (from the project root):
    python src/metrics.py
    python src/metrics.py --reps 500

Outputs:  reports/metrics_summary.md, reports/samples.csv, reports/metrics.json
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import platform
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from detector import Detector  # noqa: E402
from mitigation import NO_CONFIG_TYPES, BaselineError, remediation_for, router_interfaces  # noqa: E402
from route_parser import parse_show_ip_route  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = PROJECT_ROOT / "data" / "baseline" / "golden_baseline.json"
DEFAULT_OUT = PROJECT_ROOT / "reports"

CLASSES = ["CLEAN", "BLACKHOLE", "ROUTE_POISONING", "SPOOFED_ROUTE", "ROUTE_FLAP"]
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
FILENAME_LABELS = [("blackhole", "BLACKHOLE"), ("poison", "ROUTE_POISONING"),
                   ("withdraw", "ROUTE_POISONING"), ("spoof", "SPOOFED_ROUTE"),
                   ("default", "SPOOFED_ROUTE"), ("flap", "ROUTE_FLAP")]
UNKNOWN_PREFIX = "192.168.99.0/24"


@dataclass
class Sample:
    sample_id: str
    router: str
    label: str
    variant: str
    source: str
    captures: list
    flap_negative: bool = False


@dataclass
class Result:
    sample: Sample
    detected_types: list
    primary: str
    correct: bool
    flap_flagged: bool
    latencies_ms: list = field(default_factory=list)
    remediation_ok: object = None


def render(connected, rip, gateway=None, age="00:00:05"):
    lines = [f"Gateway of last resort is {gateway} to network 0.0.0.0" if gateway
             else "Gateway of last resort is not set", ""]
    for prefix, intf in connected.items():
        lines.append(f"C       {prefix} is directly connected, {intf}")
    for prefix, metric, nh, intf, star in rip:
        code = "R*" if star else "R"
        if metric is None:
            lines.append(f"{code:<8}{prefix} is possibly down, routing via {nh}, {intf}")
        else:
            lines.append(f"{code:<8}{prefix} [120/{metric}] via {nh}, {age}, {intf}")
    return "\n".join(lines) + "\n"


def synthetic_samples(baseline):
    samples = []

    def add(router, label, variant, captures, flap_negative=False):
        samples.append(Sample(f"S{len(samples) + 1:03d}", router, label, variant, "synthetic", captures, flap_negative))

    for router in sorted(baseline["routers"]):
        b = baseline["routers"][router]
        conn = b.get("connected_interfaces")
        if conn is None:
            raise BaselineError("Baseline has no interface data - rerun: python src/build_baseline.py")
        rip = [(p, path["metric"], path["next_hop"], path["interface"], False)
               for p, paths in b["rip_routes"].items() for path in paths]
        transit, lan = router_interfaces(baseline, router)
        lan_intf = lan[0] if lan else None
        rogue = None
        if lan_intf:
            lan_prefix = next(p for p, i in conn.items() if i == lan_intf)
            rogue = str(ipaddress.ip_network(lan_prefix).broadcast_address - 1)
        healthy = render(conn, rip)

        add(router, "CLEAN", "healthy table", [(healthy, 0)])
        add(router, "CLEAN", "timer values changed", [(render(conn, rip, age="00:00:27"), 0)])
        add(router, "CLEAN", "route order reversed", [(render(conn, list(reversed(rip))), 0)])

        for i, (prefix, metric, nh, intf, _) in enumerate(rip):
            def with_route(new, i=i):
                rows = list(rip)
                if new is None:
                    rows.pop(i)
                else:
                    rows[i] = new
                return render(conn, rows)
            poisoned = with_route((prefix, None, nh, intf, False))
            if rogue and metric >= 2:
                add(router, "BLACKHOLE", f"{prefix} metric {metric}->1 via rogue {rogue}",
                    [(with_route((prefix, 1, rogue, lan_intf, False)), 0)])
            if rogue:
                add(router, "SPOOFED_ROUTE", f"{prefix} same metric via rogue {rogue}",
                    [(with_route((prefix, metric, rogue, lan_intf, False)), 0)])
            add(router, "ROUTE_POISONING", f"{prefix} metric 16 (possibly down)", [(poisoned, 0)])
            add(router, "ROUTE_POISONING", f"{prefix} withdrawn", [(with_route(None), 0)])
            add(router, "ROUTE_FLAP", f"{prefix} 3 changes in 15 s",
                [(healthy, 0), (poisoned, 5), (healthy, 10), (poisoned, 15)])
            add(router, "ROUTE_FLAP", f"{prefix} 3 changes in 60 s (slow - control)",
                [(healthy, 0), (poisoned, 20), (healthy, 40), (poisoned, 60)], flap_negative=True)

        if rogue:
            add(router, "SPOOFED_ROUTE", f"rogue default route via {rogue}",
                [(render(conn, rip + [("0.0.0.0/0", 1, rogue, lan_intf, True)], gateway=rogue), 0)])
            add(router, "SPOOFED_ROUTE", f"unknown prefix {UNKNOWN_PREFIX} via rogue",
                [(render(conn, rip + [(UNKNOWN_PREFIX, 1, rogue, lan_intf, False)]), 0)])
        if rip:
            _, _, tnh, tintf, _ = rip[0]
            add(router, "SPOOFED_ROUTE", f"unknown prefix {UNKNOWN_PREFIX} via trusted {tnh}",
                [(render(conn, rip + [(UNKNOWN_PREFIX, 2, tnh, tintf, False)]), 0)])
    return samples


def captured_samples(baseline, root):
    samples, skipped = [], []
    groups = [(root / "data" / "baseline", None), (root / "data" / "live", None), (root / "data" / "attacks", "name")]
    for folder, mode in groups:
        for path in sorted(folder.glob("*.txt")) if folder.exists() else []:
            router = path.stem.split("_")[0]
            if router not in baseline["routers"]:
                skipped.append(f"{path.name}: '{router}' is not a baseline router")
                continue
            if mode is None:
                label = "CLEAN"
            else:
                name = path.stem.lower()
                label = next((lab for key, lab in FILENAME_LABELS if key in name), None)
                if label is None or label == "ROUTE_FLAP":
                    skipped.append(f"{path.name}: cannot infer label from the file name")
                    continue
            text = path.read_text(encoding="utf-8-sig")
            if not parse_show_ip_route(text).routes:
                skipped.append(f"{path.name}: no routes found")
                continue
            samples.append(Sample(f"C{len(samples) + 1:03d}", router, label, f"{folder.name}/{path.name}",
                                  "captured", [(text, 0)]))
    return samples, skipped


def evaluate(sample, baseline, reps):
    findings = []
    detector = Detector(baseline)
    for text, ts in sample.captures:
        findings += detector.analyze(sample.router, parse_show_ip_route(text), ts=ts)
    types = sorted({f.attack_type for f in findings})
    flap = any("ROUTE_FLAP" in f.indicators for f in findings)
    found = set(types) | ({"ROUTE_FLAP"} if flap else set())
    if sample.flap_negative:
        correct = not flap
    elif sample.label == "CLEAN":
        correct = not findings
    else:
        correct = sample.label in found
    if flap and sample.label == "ROUTE_FLAP":
        primary = "ROUTE_FLAP"
    elif findings:
        primary = max(findings, key=lambda f: (SEVERITY_RANK[f.severity], f.attack_type)).attack_type
    else:
        primary = "CLEAN"
    remediation_ok = None
    actionable = [f for f in findings if f.attack_type not in NO_CONFIG_TYPES]
    if actionable:
        remediation_ok = all(any("ip access-group" in c for c in remediation_for(f, baseline)) for f in actionable)
    lat = []
    for _ in range(reps):
        det = Detector(baseline)
        t0 = time.perf_counter()
        for text, ts in sample.captures:
            det.analyze(sample.router, parse_show_ip_route(text), ts=ts)
        lat.append((time.perf_counter() - t0) * 1000 / len(sample.captures))
    return Result(sample, types, primary, correct, flap, lat, remediation_ok)


def percentile(values, pct):
    s = sorted(values)
    k = (len(s) - 1) * pct / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def summarise(results):
    main = [r for r in results if not r.sample.flap_negative]
    controls = [r for r in results if r.sample.flap_negative]
    per_class = {}
    for c in CLASSES:
        rows = [r for r in main if r.sample.label == c]
        predicted = [r for r in main if r.primary == c]
        tp = sum(1 for r in predicted if r.sample.label == c)
        per_class[c] = {
            "samples": len(rows), "correct": sum(r.correct for r in rows),
            "recall": (sum(r.correct for r in rows) / len(rows)) if rows else None,
            "precision": (tp / len(predicted)) if predicted else None,
        }
    benign = [r for r in main if r.sample.label == "CLEAN"]
    attacks = [r for r in main if r.sample.label != "CLEAN"]
    confusion = {a: {p: 0 for p in CLASSES} for a in CLASSES}
    for r in main:
        confusion[r.sample.label][r.primary if r.primary in CLASSES else "CLEAN"] += 1
    lat = [x for r in results for x in r.latencies_ms]
    remed = [r for r in main if r.remediation_ok is not None]
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "cpu_count": os.cpu_count()},
        "dataset": {src: {c: sum(1 for r in main if r.sample.source == src and r.sample.label == c) for c in CLASSES}
                    for src in ("synthetic", "captured")},
        "per_class": per_class,
        "overall": {
            "samples": len(main),
            "accuracy": sum(r.correct for r in main) / len(main) if main else None,
            "attack_detection_rate": (sum(r.correct for r in attacks) / len(attacks)) if attacks else None,
            "false_positive_rate": (sum(1 for r in benign if not r.correct) / len(benign)) if benign else None,
            "benign_samples": len(benign), "attack_samples": len(attacks),
        },
        "flap_control": {"samples": len(controls), "false_alarms": sum(1 for r in controls if r.flap_flagged)},
        "confusion_matrix": confusion,
        "latency_ms": {
            "measurements": len(lat), "mean": statistics.fmean(lat) if lat else None,
            "median": statistics.median(lat) if lat else None,
            "p95": percentile(lat, 95) if lat else None, "p99": percentile(lat, 99) if lat else None,
            "max": max(lat) if lat else None, "target": 100.0,
        },
        "mitigation_coverage": {"incidents": len(remed), "with_generated_fix": sum(1 for r in remed if r.remediation_ok)},
        "misclassified": [{"id": r.sample.sample_id, "router": r.sample.router, "label": r.sample.label,
                           "variant": r.sample.variant, "detected": r.detected_types}
                          for r in results if not r.correct],
    }


def _pct(x):
    return "-" if x is None else f"{x * 100:.1f}%"


def markdown(m, skipped):
    o, lat, ds = m["overall"], m["latency_ms"], m["dataset"]
    out = ["# RouteGuard - Evaluation Results", "",
           f"Generated {m['generated_at']} | Python {m['environment']['python']} | "
           f"{m['environment']['platform']} | {m['environment']['cpu_count']} CPUs", "",
           "## Summary", "", "| Metric | Result | Target |", "|---|---|---|",
           f"| Attack detection rate | {_pct(o['attack_detection_rate'])} ({o['attack_samples']} samples) | 100% |",
           f"| False-positive rate | {_pct(o['false_positive_rate'])} ({o['benign_samples']} benign) | 0% |",
           f"| Overall accuracy | {_pct(o['accuracy'])} ({o['samples']} samples) | - |",
           f"| Detection latency, mean / p95 / max | {lat['mean']:.3f} / {lat['p95']:.3f} / {lat['max']:.3f} ms | < {lat['target']:.0f} ms |",
           f"| Flap false alarms on slow change | {m['flap_control']['false_alarms']} / {m['flap_control']['samples']} | 0 |",
           f"| Incidents with an auto-generated fix | {m['mitigation_coverage']['with_generated_fix']} / {m['mitigation_coverage']['incidents']} | all |",
           "", "## Per-class performance", "", "| Class | Samples | Correct | Recall | Precision |", "|---|---|---|---|---|"]
    for c, v in m["per_class"].items():
        out.append(f"| {c} | {v['samples']} | {v['correct']} | {_pct(v['recall'])} | {_pct(v['precision'])} |")
    out += ["", "## Dataset", "", "| Class | Synthetic | Captured (Packet Tracer) |", "|---|---|---|"]
    out += [f"| {c} | {ds['synthetic'][c]} | {ds['captured'][c]} |" for c in CLASSES]
    if skipped:
        out += ["", "## Capture files not evaluated", ""] + [f"- {s}" for s in skipped]
    return "\n".join(out) + "\n"


def write_csv(results, path):
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_id", "source", "router", "true_label", "variant", "detected_types",
                    "top_prediction", "correct", "flap_flagged", "mean_latency_ms"])
        for r in results:
            s = r.sample
            label = "FLAP_CONTROL" if s.flap_negative else s.label
            w.writerow([s.sample_id, s.source, s.router, label, s.variant, ";".join(r.detected_types),
                        r.primary, r.correct, r.flap_flagged,
                        f"{statistics.fmean(r.latencies_ms):.4f}" if r.latencies_ms else ""])


def run(baseline, root, reps):
    captured, skipped = captured_samples(baseline, root)
    samples = synthetic_samples(baseline) + captured
    results = [evaluate(s, baseline, reps) for s in samples]
    return results, summarise(results), skipped


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate the detection engine and write report tables.")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--reps", type=int, default=200)
    args = ap.parse_args()

    if not args.baseline.exists():
        print(f"Baseline not found: {args.baseline}  (run python src/build_baseline.py first)")
        return 2
    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    try:
        results, m, skipped = run(baseline, PROJECT_ROOT, max(1, args.reps))
    except BaselineError as e:
        print(e)
        return 2

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "metrics.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    (args.out / "metrics_summary.md").write_text(markdown(m, skipped), encoding="utf-8")
    write_csv(results, args.out / "samples.csv")

    o, lat, ds = m["overall"], m["latency_ms"], m["dataset"]
    print(f"Samples evaluated : {o['samples']}  (synthetic {sum(ds['synthetic'].values())}, "
          f"captured {sum(ds['captured'].values())}) + {m['flap_control']['samples']} flap controls")
    for c, v in m["per_class"].items():
        if v["samples"]:
            print(f"  {c:<16} {v['correct']:>3}/{v['samples']:<3} recall {_pct(v['recall']):>6}   precision {_pct(v['precision']):>6}")
    print(f"Detection rate    : {_pct(o['attack_detection_rate'])}")
    print(f"False positives   : {_pct(o['false_positive_rate'])}")
    print(f"Flap false alarms : {m['flap_control']['false_alarms']}/{m['flap_control']['samples']}")
    print(f"Latency           : mean {lat['mean']:.3f} ms  p95 {lat['p95']:.3f} ms  max {lat['max']:.3f} ms")
    print(f"Mitigation        : {m['mitigation_coverage']['with_generated_fix']}/{m['mitigation_coverage']['incidents']} incidents have a generated fix")
    print(f"\nWrote {args.out / 'metrics_summary.md'}, samples.csv, metrics.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
