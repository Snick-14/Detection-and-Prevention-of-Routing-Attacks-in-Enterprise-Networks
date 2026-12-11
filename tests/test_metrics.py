"""Tests for the evaluation harness."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_baseline import make_baseline  # noqa: E402
from metrics import markdown, run, synthetic_samples  # noqa: E402
from route_parser import parse_show_ip_route  # noqa: E402
from test_detector import R1_BLACKHOLE, R1_OK, R2_OK, R3_OK  # noqa: E402


def baseline():
    return make_baseline({"R1-HQ": R1_OK, "R2-BR": R2_OK, "R3-DC": R3_OK})


class MetricsTests(unittest.TestCase):
    def test_rendered_healthy_table_matches_baseline(self):
        b = baseline()
        healthy = [s for s in synthetic_samples(b) if s.variant == "healthy table"]
        self.assertEqual(len(healthy), 3)
        for s in healthy:
            t = parse_show_ip_route(s.captures[0][0])
            self.assertEqual(len(t.by_protocol("rip")),
                             sum(len(v) for v in b["routers"][s.router]["rip_routes"].values()))

    def test_every_class_is_generated(self):
        labels = {s.label for s in synthetic_samples(baseline())}
        self.assertEqual(labels, {"CLEAN", "BLACKHOLE", "ROUTE_POISONING", "SPOOFED_ROUTE", "ROUTE_FLAP"})

    def test_engine_scores_perfectly_on_lab_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            _, m, _ = run(baseline(), Path(d), reps=2)
        self.assertEqual(m["overall"]["attack_detection_rate"], 1.0)
        self.assertEqual(m["overall"]["false_positive_rate"], 0.0)
        self.assertEqual(m["flap_control"]["false_alarms"], 0)
        self.assertEqual(m["misclassified"], [])
        self.assertLess(m["latency_ms"]["max"], 100)
        mc = m["mitigation_coverage"]
        self.assertEqual(mc["with_generated_fix"], mc["incidents"])

    def test_captured_files_are_labelled_from_names(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "data" / "baseline").mkdir(parents=True)
            (root / "data" / "attacks").mkdir(parents=True)
            (root / "data" / "baseline" / "R1-HQ.txt").write_text(R1_OK)
            (root / "data" / "attacks" / "R1-HQ_blackhole.txt").write_text(R1_BLACKHOLE)
            (root / "data" / "attacks" / "R1-HQ_mystery.txt").write_text(R1_OK)
            results, m, skipped = run(baseline(), root, reps=1)
        captured = [r for r in results if r.sample.source == "captured"]
        self.assertEqual(sorted(r.sample.label for r in captured), ["BLACKHOLE", "CLEAN"])
        self.assertTrue(all(r.correct for r in captured))
        self.assertTrue(any("mystery" in s for s in skipped))
        self.assertIn("## Per-class performance", markdown(m, skipped))


if __name__ == "__main__":
    unittest.main()
