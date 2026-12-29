import copy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "npm_bindings", Path(__file__).resolve().parents[1] / "bin/pki-npm-bindings.py")
npm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(npm)


class NpmBindingTests(unittest.TestCase):
    def setUp(self):
        self.domains = ["one.example.test", "two.example.test"]
        self.proxies = [{"id": i, "domain_names": [d], "certificate_id": i + 10}
                        for i, d in enumerate(self.domains, 1)]
        self.certs = [{"id": i + 10, "domain_names": [d]}
                      for i, d in enumerate(self.domains, 1)]
        self.others = [[], [], []]

    def bindings(self):
        return npm.bindings(self.domains, self.proxies, self.certs, self.others)

    def test_exclusive_assignment_and_drift(self):
        original = self.bindings()
        self.assertEqual(original[self.domains[0]], {"proxy_id": 1, "certificate_id": 11})
        self.proxies[0]["id"] = 42
        with self.assertRaises(ValueError):
            npm.check(original, self.bindings())

    def test_shared_certificate_in_any_host_type_rejected(self):
        for group in range(3):
            with self.subTest(group=group):
                self.others = [[], [], []]
                self.others[group].append({"id": 88, "certificate_id": 11})
                with self.assertRaises(ValueError):
                    self.bindings()

    def test_ambiguous_or_multi_domain_assignments_rejected(self):
        original = copy.deepcopy(self.proxies)
        self.proxies.append(dict(self.proxies[0], id=99))
        with self.assertRaises(ValueError):
            self.bindings()
        self.proxies = original
        self.certs[0]["domain_names"].append("other.example.test")
        with self.assertRaises(ValueError):
            self.bindings()

    def test_invalid_ids_and_responses_rejected(self):
        self.proxies[0]["certificate_id"] = True
        with self.assertRaises(ValueError):
            self.bindings()
        with self.assertRaises(ValueError):
            npm.bindings(self.domains, self.proxies, self.certs, [None])

    def test_unplanned_managed_certificates_block_migration(self):
        data = {"proxy-hosts": self.proxies, "certificates": self.certs,
                "redirection-hosts": [], "dead-hosts": [], "streams": []}
        get = lambda path: data[path.split("/")[-1]]
        in_scope = lambda name: name.endswith(".example.test")
        npm.read_bindings(self.domains, get, in_scope)
        self.certs.append({"id": 99, "domain_names": ["other.public.test"]})
        npm.read_bindings(self.domains, get, in_scope)
        self.certs.append({"id": 100, "domain_names": ["*.missing.example.test"]})
        with self.assertRaisesRegex(ValueError, "ohne Erneuerungsplan"):
            npm.read_bindings(self.domains, get, in_scope)
