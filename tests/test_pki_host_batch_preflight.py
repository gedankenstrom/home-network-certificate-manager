import importlib.util
from pathlib import Path
import tempfile
import os
import json
import unittest
from unittest.mock import patch, MagicMock

SPEC = importlib.util.spec_from_file_location(
    "host_batch", Path(__file__).resolve().parents[1] / "bin/pki-host-batch-preflight.py")
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)


class HostBatchPreflightTests(unittest.TestCase):
    def test_https_target_must_be_local(self):
        addresses = [{"addr_info": [{"local": "192.0.2.10"}, {"local": "127.0.0.1"}]}]
        with patch.object(preflight.subprocess, "run") as run:
            run.return_value.stdout = json.dumps(addresses)
            self.assertIsNone(preflight.local_https_target({}))
            self.assertEqual(preflight.local_https_target({"PKI_HTTPS_CONNECT_IP": "192.0.2.10"}), "192.0.2.10")
            with self.assertRaises(ValueError):
                preflight.local_https_target({"PKI_HTTPS_CONNECT_IP": "192.0.2.20"})
            with self.assertRaises(ValueError):
                preflight.local_https_target({"PKI_HTTPS_CONNECT_IP": "example.test"})

    def test_endpoint_rejects_cleartext_remote_and_credentials(self):
        for value in ("http://example.test:81", "https://user:pass@example.test",
                      "https://example.test/api", "file:///tmp/token"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                preflight.endpoint(value)
        self.assertEqual(preflight.endpoint("http://127.0.0.1:81").port, 81)
        self.assertEqual(preflight.endpoint("https://npm.example.test").scheme, "https")

    def test_token_requires_private_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "token"
            path.write_text("abc.def.ghi")
            path.chmod(0o600)
            self.assertEqual(preflight.read_token(path, os.geteuid()), "abc.def.ghi")
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                preflight.read_token(path, os.geteuid())
            path.chmod(0o600)
            link = path.with_name("link")
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                preflight.read_token(link, os.geteuid())

    def test_api_is_get_only_and_rejects_redirects(self):
        connection = MagicMock()
        response = connection.getresponse.return_value
        response.status = 302
        with patch.object(preflight.http.client, "HTTPConnection", return_value=connection):
            with self.assertRaises(ValueError):
                preflight.get_json(preflight.endpoint("http://127.0.0.1:81"), "abc.def", "/api/nginx/certificates")
        self.assertEqual(connection.request.call_args.args[0], "GET")
        connection.close.assert_called_once()
        with self.assertRaises(ValueError):
            preflight.get_json(preflight.endpoint("http://127.0.0.1:81"), "abc", "/api/tokens")

    def test_bindings_reader_uses_all_host_types(self):
        data = {"proxy-hosts": [{"id": 1, "domain_names": ["one.example.test"], "certificate_id": 2}],
                "certificates": [{"id": 2, "domain_names": ["one.example.test"]}],
                "redirection-hosts": [], "dead-hosts": [], "streams": []}
        result = preflight.npm.read_bindings(["one.example.test"], lambda path: data[path.split("/")[-1]])
        self.assertEqual(result["one.example.test"]["certificate_id"], 2)
