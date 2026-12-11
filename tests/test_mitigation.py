"""Unit tests for the mitigation engine (both profiles)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_baseline import make_baseline  # noqa: E402
from detector import Detector  # noqa: E402
from mitigation import (BaselineError, hardening_config, remediation_for,  # noqa: E402
                        router_interfaces, validate_key)
from route_parser import parse_show_ip_route  # noqa: E402
from test_detector import (R1_BLACKHOLE, R1_DEFAULT_SPOOF, R1_OK, R1_POISONED,  # noqa: E402
                           R2_DIVERTED, R2_OK, R3_OK)

KEY = "TestKey2026abc"
PT_UNSUPPORTED = ("ip rip authentication", "distribute-list", "key chain", "key-string")


def baseline():
    return make_baseline({"R1-HQ": R1_OK, "R2-BR": R2_OK, "R3-DC": R3_OK})


def lines(cfg):
    return [l.rstrip() for l in cfg.splitlines()]


class InterfaceTests(unittest.TestCase):
    def test_transit_and_lan_split(self):
        b = baseline()
        self.assertEqual(router_interfaces(b, "R1-HQ"), (["GigabitEthernet0/1"], ["GigabitEthernet0/0"]))
        self.assertEqual(router_interfaces(b, "R2-BR"),
                         (["GigabitEthernet0/1", "GigabitEthernet0/2"], ["GigabitEthernet0/0"]))

    def test_old_baseline_without_interfaces(self):
        b = baseline()
        del b["routers"]["R1-HQ"]["connected_interfaces"]
        with self.assertRaises(BaselineError):
            router_interfaces(b, "R1-HQ")


class IosProfileTests(unittest.TestCase):
    def test_every_rip_interface_authenticated(self):
        b = baseline()
        for router in b["routers"]:
            transit, lan = router_interfaces(b, router)
            cfg = lines(hardening_config(router, b, KEY, profile="ios"))
            for intf in transit + lan:
                i = cfg.index(f"interface {intf}")
                self.assertEqual(cfg[i + 1], " ip rip authentication mode md5", router)
            self.assertIn(f"  key-string {KEY}", cfg)

    def test_allow_acl_has_baseline_prefixes_only(self):
        cfg = lines(hardening_config("R2-BR", baseline(), KEY, profile="ios"))
        acl = [l for l in cfg if l.startswith("access-list 10 ")]
        self.assertEqual(len(acl), 5)
        self.assertIn("access-list 10 permit 10.0.3.0 0.0.0.0", acl)

    def test_bad_keys_rejected(self):
        for bad in ("short", "has space123", "what?abc123", ""):
            with self.assertRaises(ValueError):
                validate_key(bad)


class PacketTracerProfileTests(unittest.TestCase):
    def cfg(self, router, **kw):
        return lines(hardening_config(router, baseline(), **kw))

    def test_is_default_and_needs_no_key(self):
        self.assertIn("(profile: packet-tracer)", self.cfg("R1-HQ")[0])

    def test_no_unsupported_commands(self):
        for router in ("R1-HQ", "R2-BR", "R3-DC"):
            text = "\n".join(self.cfg(router))
            for bad in PT_UNSUPPORTED:
                self.assertNotIn(bad, text.replace("! ", "#"), f"{router}: {bad}")

    def test_lan_port_blocks_all_rip(self):
        cfg = self.cfg("R1-HQ")
        self.assertIn(" passive-interface GigabitEthernet0/0", cfg)
        self.assertIn("access-list 150 deny udp any any eq 520", cfg)
        i = cfg.index("interface GigabitEthernet0/0")
        self.assertEqual(cfg[i + 1], " ip access-group 150 in")

    def test_router_link_allows_only_trusted_neighbor(self):
        cfg = self.cfg("R2-BR")
        self.assertIn("access-list 110 permit udp host 172.16.12.1 any eq 520", cfg)
        self.assertIn("access-list 111 permit udp host 172.16.23.2 any eq 520", cfg)

    def test_user_traffic_still_permitted(self):
        for router in ("R1-HQ", "R2-BR", "R3-DC"):
            for l in self.cfg(router):
                if l.startswith("access-list 1") and " deny " in l:
                    self.assertIn("eq 520", l, f"{router} denies more than RIP: {l}")

    def test_remediation_blackhole_from_lan(self):
        b = baseline()
        (f,) = Detector(b).analyze("R1-HQ", parse_show_ip_route(R1_BLACKHOLE), ts=0)
        cmds = remediation_for(f, b)
        self.assertIn("access-list 150 deny udp any any eq 520", cmds)
        self.assertIn(" ip access-group 150 in", cmds)

    def test_remediation_poisoning_on_link(self):
        b = baseline()
        (f,) = Detector(b).analyze("R1-HQ", parse_show_ip_route(R1_POISONED), ts=0)
        self.assertIn("access-list 110 permit udp host 172.16.12.2 any eq 520", remediation_for(f, b))

    def test_diversion_needs_investigation_not_config(self):
        b = baseline()
        (f,) = Detector(b).analyze("R2-BR", parse_show_ip_route(R2_DIVERTED), ts=0)
        self.assertEqual(remediation_for(f, b), [])

    def test_unknown_profile_rejected(self):
        with self.assertRaises(ValueError):
            hardening_config("R1-HQ", baseline(), profile="junos")


if __name__ == "__main__":
    unittest.main()
