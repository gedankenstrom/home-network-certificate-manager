import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from domain_policy import allowed_domain, configured_zones, parse_zones, valid_name


class DomainPolicyTests(unittest.TestCase):
    def test_multiple_zones_and_apex(self):
        zones = parse_zones("Example.home.arpa, example.org.,example.home.arpa")
        self.assertEqual(zones, ("example.home.arpa", "example.org"))
        for domain in ("app.example.home.arpa", "example.org", "a.b.example.org"):
            self.assertTrue(allowed_domain(domain, zones))
        for domain in ("notexample.org", "example.org.evil.test", "*.example.org",
                       "127.0.0.1", "../example.org", "a..example.org", "a" * 64 + ".example.org"):
            self.assertFalse(allowed_domain(domain, zones))

    def test_invalid_configuration_fails_closed(self):
        for value in ("", "example.org,", "*.example.org", "arpa", "127.0.0.1"):
            with self.assertRaises(ValueError):
                parse_zones(value)

    def test_legacy_and_precedence(self):
        with patch.dict(os.environ, {"MANAGED_DOMAIN_SUFFIX": "old.internal"}, clear=True):
            self.assertEqual(configured_zones(), ("old.internal",))
        with patch.dict(os.environ, {"MANAGED_DOMAIN_SUFFIX": "old.internal",
                                     "MANAGED_DOMAIN_SUFFIXES": "new.internal,example.org"}, clear=True):
            self.assertEqual(configured_zones(), ("new.internal", "example.org"))
        with patch.dict(os.environ, {"MANAGED_DOMAIN_SUFFIXES": ""}, clear=True):
            with self.assertRaises(ValueError):
                configured_zones()


if __name__ == "__main__":
    unittest.main()
