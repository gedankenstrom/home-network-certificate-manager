import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "bin"))
spec = importlib.util.spec_from_file_location("dashboard_setup", ROOT / "bin/setup-dashboard-proxy.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class DashboardSetupTests(unittest.TestCase):
    def setUp(self):
        self.state = {"name": "cert-manager.home.arpa", "zone": "home.arpa",
                      "address": "192.0.2.10", "port": 443}

    def test_dns_adds_only_missing_record(self):
        with patch.object(setup, "dns_api", side_effect=[{"records": []}, {}]) as api:
            setup.ensure_dns({}, self.state)
            self.assertEqual(api.call_args.args[1], "zones/records/add")
            self.assertEqual(api.call_args.kwargs["ipAddress"], self.state["address"])
        records = [{"type": "A", "rData": {"ipAddress": "192.0.2.10"}}]
        with patch.object(setup, "dns_api", return_value={"records": records}) as api:
            setup.ensure_dns({}, self.state)
            self.assertEqual(api.call_count, 1)

    def test_dns_conflicts_are_not_overwritten(self):
        for record in ({"type": "CNAME"}, {"type": "AAAA"},
                       {"type": "A", "rData": {"ipAddress": "192.0.2.11"}}):
            with self.subTest(record=record), patch.object(
                    setup, "dns_api", return_value={"records": [record]}) as api:
                with self.assertRaises(RuntimeError):
                    setup.ensure_dns({}, self.state)
                self.assertEqual(api.call_count, 1)

    def test_dns_ignores_records_for_subdomains(self):
        records = [{"name": "child.cert-manager.home.arpa", "type": "A",
                    "rData": {"ipAddress": "192.0.2.11"}}]
        with patch.object(setup, "dns_api", side_effect=[{"records": records}, {}]) as api:
            setup.ensure_dns({}, self.state)
            self.assertEqual(api.call_args.args[1], "zones/records/add")

    def test_foreign_proxy_is_not_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("test-token")
            config = {"NPM_URL": "http://localhost:81", "NPM_TOKEN_FILE": str(token)}
            hosts = [{"id": 4, "domain_names": [self.state["name"]]}]
            with patch.object(setup, "request_json", return_value=hosts) as api:
                with self.assertRaises(RuntimeError):
                    setup.ensure_proxy(config, self.state)
                self.assertEqual(api.call_count, 1)

    def test_new_proxy_is_recorded_for_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("test-token")
            config = {"NPM_URL": "http://localhost:81", "NPM_TOKEN_FILE": str(token)}
            with patch.object(setup, "request_json", side_effect=[[], {"id": 7}]) as api, \
                    patch.object(setup, "save_proxy_id") as save:
                setup.ensure_proxy(config, self.state)
                self.assertEqual(self.state["proxy_id"], 7)
                self.assertEqual(api.call_args.args[1]["forward_host"], "cert-manager-frontend")
                save.assert_called_once_with(7)
