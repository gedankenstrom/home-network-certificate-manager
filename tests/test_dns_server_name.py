import importlib.util
from pathlib import Path
import sys
import unittest

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "backend"), str(root / "bin")]
spec = importlib.util.spec_from_file_location("configure", root / "bin/configure.py")
configure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(configure)


class DnsServerNameTests(unittest.TestCase):
    def test_first_zone_is_used(self):
        self.assertEqual(configure.suggested_dns_server_name("home.arpa,example.org"), "ns.home.arpa")

    def test_invalid_zone_rejected(self):
        with self.assertRaises(ValueError):
            configure.suggested_dns_server_name("*.home.arpa")

    def test_default_follows_changed_zone(self):
        self.assertEqual(configure.dns_server_name_default(
            "home.arpa", "hnc.test.home.arpa", "ns.hnc.test.home.arpa"), "ns.home.arpa")

    def test_custom_name_is_preserved(self):
        self.assertEqual(configure.dns_server_name_default(
            "home.arpa", "old.internal", "resolver.old.internal"), "resolver.old.internal")
