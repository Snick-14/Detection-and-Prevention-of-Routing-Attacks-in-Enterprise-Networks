"""Unit tests for the parser and detection engine.

Run from the project root:
    python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from build_baseline import make_baseline, validate  # noqa: E402
from detector import Detector, FlapTracker  # noqa: E402
from route_parser import parse_show_ip_route  # noqa: E402

R1_OK = """
Gateway of last resort is not set

     10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
C       10.0.1.0/24 is directly connected, GigabitEthernet0/0
L       10.0.1.1/32 is directly connected, GigabitEthernet0/0
R       10.0.2.0/24 [120/1] via 172.16.12.2, 00:00:05, GigabitEthernet0/1
R       10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:05, GigabitEthernet0/1
     172.16.0.0/16 is variably subnetted, 3 subnets, 2 masks
C       172.16.12.0/30 is directly connected, GigabitEthernet0/1
L       172.16.12.1/32 is directly connected, GigabitEthernet0/1
R       172.16.23.0/30 [120/1] via 172.16.12.2, 00:00:05, GigabitEthernet0/1
"""
R2_OK = """
Gateway of last resort is not set

     10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
R       10.0.1.0/24 [120/1] via 172.16.12.1, 00:00:09, GigabitEthernet0/1
C       10.0.2.0/24 is directly connected, GigabitEthernet0/0
L       10.0.2.1/32 is directly connected, GigabitEthernet0/0
R       10.0.3.0/24 [120/1] via 172.16.23.2, 00:00:04, GigabitEthernet0/2
     172.16.0.0/16 is variably subnetted, 4 subnets, 2 masks
C       172.16.12.0/30 is directly connected, GigabitEthernet0/1
L       172.16.12.2/32 is directly connected, GigabitEthernet0/1
C       172.16.23.0/30 is directly connected, GigabitEthernet0/2
L       172.16.23.1/32 is directly connected, GigabitEthernet0/2
"""
R3_OK = """
Gateway of last resort is not set

     10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
R       10.0.1.0/24 [120/2] via 172.16.23.1, 00:00:03, GigabitEthernet0/1
R       10.0.2.0/24 [120/1] via 172.16.23.1, 00:00:03, GigabitEthernet0/1
C       10.0.3.0/24 is directly connected, GigabitEthernet0/0
L       10.0.3.1/32 is directly connected, GigabitEthernet0/0
     172.16.0.0/16 is variably subnetted, 3 subnets, 2 masks
R       172.16.12.0/30 [120/1] via 172.16.23.1, 00:00:03, GigabitEthernet0/1
C       172.16.23.0/30 is directly connected, GigabitEthernet0/1
L       172.16.23.2/32 is directly connected, GigabitEthernet0/1
"""

R1_BLACKHOLE = R1_OK.replace(
    "R       10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:05, GigabitEthernet0/1",
    "R       10.0.3.0/24 [120/1] via 10.0.1.254, 00:00:02, GigabitEthernet0/0")
R1_POISONED = R1_OK.replace(
    "R       10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:05, GigabitEthernet0/1",
    "R       10.0.3.0/24 is possibly down, routing via 172.16.12.2, GigabitEthernet0/1")
R1_WITHDRAWN = R1_OK.replace(
    "R       10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:05, GigabitEthernet0/1\n", "")
R1_DEFAULT_SPOOF = R1_OK.replace(
    "Gateway of last resort is not set",
    "Gateway of last resort is 10.0.1.254 to network 0.0.0.0",
) + "R*   0.0.0.0/0 [120/1] via 10.0.1.254, 00:00:03, GigabitEthernet0/0\n"
R2_DIVERTED = R2_OK.replace(
    "R       10.0.3.0/24 [120/1] via 172.16.23.2, 00:00:04, GigabitEthernet0/2",
    "R       10.0.3.0/24 [120/3] via 172.16.12.1, 00:00:04, GigabitEthernet0/1")


def make_detector(**flap_kwargs):
    baseline = make_baseline({"R1-HQ": R1_OK, "R2-BR": R2_OK, "R3-DC": R3_OK})
    return Detector(baseline, FlapTracker(**flap_kwargs) if flap_kwargs else None)


def analyze(det, router, text, ts=0.0):
    return det.analyze(router, parse_show_ip_route(text), ts=ts)


class ParserTests(unittest.TestCase):
    def test_parses_rip_and_connected(self):
        t = parse_show_ip_route(R1_OK)
        self.assertEqual(len(t.by_protocol("rip")), 3)
        self.assertEqual(len(t.by_protocol("connected")), 2)
        r = next(r for r in t.routes if r.prefix == "10.0.3.0/24")
        self.assertEqual((r.metric, r.next_hop, r.interface), (2, "172.16.12.2", "GigabitEthernet0/1"))

    def test_possibly_down_is_metric_16(self):
        r = next(r for r in parse_show_ip_route(R1_POISONED).routes if r.prefix == "10.0.3.0/24")
        self.assertEqual(r.metric, 16)

    def test_default_route_and_gateway(self):
        t = parse_show_ip_route(R1_DEFAULT_SPOOF)
        self.assertEqual(t.gateway_of_last_resort, "10.0.1.254")
        d = next(r for r in t.routes if r.prefix == "0.0.0.0/0")
        self.assertTrue(d.candidate_default)

    def test_ignores_prompt_and_legend(self):
        text = "R1-HQ>show ip route\nCodes: L - local, C - connected, R - RIP\n" + R1_OK + "R1-HQ>\n"
        self.assertEqual(len(parse_show_ip_route(text).by_protocol("rip")), 3)


class BaselineTests(unittest.TestCase):
    def test_lab_baseline_is_valid(self):
        b = make_baseline({"R1-HQ": R1_OK, "R2-BR": R2_OK, "R3-DC": R3_OK})
        self.assertEqual(validate(b["routers"]), [])
        self.assertEqual(len(b["allowed_prefixes"]), 5)
        self.assertEqual(b["routers"]["R1-HQ"]["trusted_neighbors"][0]["ip"], "172.16.12.2")


class DetectionTests(unittest.TestCase):
    def test_no_false_positives_on_healthy_tables(self):
        det = make_detector()
        for router, text in (("R1-HQ", R1_OK), ("R2-BR", R2_OK), ("R3-DC", R3_OK)):
            self.assertEqual(analyze(det, router, text), [], router)

    def test_blackhole(self):
        f = analyze(make_detector(), "R1-HQ", R1_BLACKHOLE)
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0].attack_type, f[0].severity, f[0].prefix), ("BLACKHOLE", "CRITICAL", "10.0.3.0/24"))
        self.assertIn("METRIC_DECREASE", f[0].indicators)
        self.assertIn("UNTRUSTED_NEIGHBOR", f[0].indicators)

    def test_route_poisoning_metric_infinity(self):
        f = analyze(make_detector(), "R1-HQ", R1_POISONED)
        self.assertEqual([(x.attack_type, x.indicators[0]) for x in f], [("ROUTE_POISONING", "METRIC_INFINITY")])

    def test_route_withdrawn(self):
        f = analyze(make_detector(), "R1-HQ", R1_WITHDRAWN)
        self.assertEqual([(x.attack_type, x.indicators[0]) for x in f], [("ROUTE_POISONING", "ROUTE_MISSING")])

    def test_spoofed_default_route(self):
        f = analyze(make_detector(), "R1-HQ", R1_DEFAULT_SPOOF)
        self.assertEqual(len(f), 1, [x.description for x in f])
        self.assertEqual((f[0].attack_type, f[0].severity, f[0].prefix), ("SPOOFED_ROUTE", "CRITICAL", "0.0.0.0/0"))
        self.assertIn("DEFAULT_ROUTE_INJECTION", f[0].indicators)

    def test_diversion_via_trusted_neighbor(self):
        f = analyze(make_detector(), "R2-BR", R2_DIVERTED)
        self.assertEqual([x.attack_type for x in f], ["ROUTE_DIVERSION"])

    def test_route_flapping(self):
        det = make_detector(threshold=3, window=30)
        flap = []
        for i, text in enumerate([R1_OK, R1_POISONED, R1_OK, R1_POISONED]):
            flap += [x for x in analyze(det, "R1-HQ", text, ts=i * 5) if "ROUTE_FLAP" in x.indicators]
        self.assertEqual(len(flap), 1)
        self.assertEqual(flap[0].prefix, "10.0.3.0/24")

    def test_slow_changes_are_not_flapping(self):
        det = make_detector(threshold=3, window=30)
        flap = []
        for i, text in enumerate([R1_OK, R1_POISONED, R1_OK, R1_POISONED]):
            flap += [x for x in analyze(det, "R1-HQ", text, ts=i * 20) if "ROUTE_FLAP" in x.indicators]
        self.assertEqual(flap, [])

    def test_detection_latency_under_100ms(self):
        det = make_detector()
        analyze(det, "R1-HQ", R1_BLACKHOLE)
        self.assertLess(det.last_latency_ms, 100)

    def test_unknown_router_rejected(self):
        with self.assertRaises(KeyError):
            analyze(make_detector(), "R9-XX", R1_OK)


if __name__ == "__main__":
    unittest.main()
