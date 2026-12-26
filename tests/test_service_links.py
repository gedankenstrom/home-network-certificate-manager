from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from service_links import public_links, valid_public_url


class ServiceLinkTests(unittest.TestCase):
    def test_valid_urls(self):
        for url in ("https://cert-manager.home.arpa", "http://192.168.1.10:5380/", "http://[::1]:81/"):
            self.assertTrue(valid_public_url(url))

    def test_reject_unsafe_urls(self):
        for url in ("", "javascript:alert(1)", "https://user:pass@example.org",
                    "https://example.org/?token=x", "https://example.org/#x",
                    "http://example.org:99999", "https://example.org/\n", "https://example.org/$value"):
            self.assertFalse(valid_public_url(url))

    def test_only_configured_links(self):
        self.assertEqual(public_links({"NPM_PUBLIC_URL": "https://npm.home.arpa"}),
                         [{"name": "Nginx Proxy Manager", "url": "https://npm.home.arpa"}])
