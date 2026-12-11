"""Unit tests for CEF formatting and incident ticketing."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from alerting import AlertSink, to_cef  # noqa: E402
from detector import Finding  # noqa: E402


def finding(**over):
    base = dict(
        router="R1-HQ", prefix="10.0.3.0/24", attack_type="BLACKHOLE", severity="CRITICAL",
        indicators=["METRIC_DECREASE", "UNTRUSTED_NEIGHBOR"],
        description="10.0.3.0/24 metric dropped 2 -> 1 from 10.0.1.254",
        observed={"next_hop": "10.0.1.254", "metric": 1, "interface": "GigabitEthernet0/0"},
        expected={"next_hop": "172.16.12.2", "metric": 2, "interface": "GigabitEthernet0/1"})
    base.update(over)
    return Finding(**base)


class CefTests(unittest.TestCase):
    def test_header_fields(self):
        parts = to_cef(finding()).split("|", 7)
        self.assertEqual(parts[:7], ["CEF:0", "SRM-IST", "RouteGuard", "1.0", "1001", "Routing blackhole attack", "10"])

    def test_extension_fields(self):
        ext = to_cef(finding(), "INC-1").split("|", 7)[7]
        for token in ("dvchost=R1-HQ", "src=10.0.1.254", "cs1=10.0.3.0/24", "cs3=BLACKHOLE", "cn1=1", "cn2=2", "externalId=INC-1"):
            self.assertIn(token, ext)

    def test_escaping(self):
        cef = to_cef(finding(description="a=b \\ c\nd"))
        self.assertIn(r"msg=a\=b \\ c\nd", cef)
        self.assertNotIn("\n", cef)

    def test_no_label_without_value(self):
        cef = to_cef(finding(attack_type="SPOOFED_ROUTE", prefix="0.0.0.0/0", expected=None))
        self.assertNotIn("cn2Label", cef)
        self.assertIn("|1003|", cef)

    def test_severity_scores(self):
        for sev, score in (("CRITICAL", "10"), ("HIGH", "8"), ("MEDIUM", "5"), ("LOW", "3")):
            self.assertEqual(to_cef(finding(severity=sev)).split("|")[6], score)


class SinkTests(unittest.TestCase):
    def test_emit_writes_all_three_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            sink = AlertSink(d)
            t1 = sink.emit(finding(), latency_ms=0.5, remediation=["router rip"])
            t2 = sink.emit(finding(attack_type="ROUTE_POISONING", severity="HIGH"))
            self.assertNotEqual(t1["ticket_id"], t2["ticket_id"])
            self.assertEqual(len(Path(d, "alerts.cef").read_text().splitlines()), 2)
            lines = Path(d, "incidents.jsonl").read_text().splitlines()
            self.assertEqual(json.loads(lines[0])["remediation_commands"], ["router rip"])
            saved = json.loads(Path(d, "incidents", f"{t1['ticket_id']}.json").read_text())
            self.assertEqual((saved["status"], saved["severity"]), ("OPEN", "CRITICAL"))
            self.assertTrue(saved["recommended_actions"])

    def test_ticket_numbers_continue_across_runs(self):
        with tempfile.TemporaryDirectory() as d:
            first = AlertSink(d).emit(finding())["ticket_id"]
            second = AlertSink(d).emit(finding())["ticket_id"]
            self.assertEqual(int(second[-4:]), int(first[-4:]) + 1)


if __name__ == "__main__":
    unittest.main()
