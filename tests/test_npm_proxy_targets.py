import sys
from pathlib import Path
import unittest
import importlib.util
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from npm_proxy_targets import suggestions
from npm_readonly import endpoint, get_json

spec = importlib.util.spec_from_file_location("npm_test_control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)


class NpmProxyTargetsTests(unittest.TestCase):
    def test_only_enabled_private_ipv4_http_upstreams_are_suggested(self):
        base = {"enabled": 1, "domain_names": ["nas.home.arpa"], "forward_host": "192.168.1.42",
                "forward_port": 8080, "forward_scheme": "http"}
        hosts = [base, base, {**base, "enabled": 0}, {**base, "forward_host": "nas.local"},
                 {**base, "forward_host": "127.0.0.1"}, {**base, "forward_host": "8.8.8.8"},
                 {**base, "forward_port": 0}, {**base, "forward_scheme": "tcp"},
                 {**base, "domain_names": ["*.home.arpa", "bad name"]}]
        self.assertEqual(suggestions(hosts), [("nas.home.arpa", "192.168.1.42", 8080, "http")])

    def test_rejects_invalid_response(self):
        with self.assertRaises(ValueError):
            suggestions({"error": "unauthorized"})

    def test_local_readonly_api_roundtrip(self):
        requests = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.path, self.headers.get("Authorization")))
                body = json.dumps([{"enabled": 1, "domain_names": ["nas.home.arpa"],
                    "forward_host": "192.168.1.42", "forward_port": 8080, "forward_scheme": "http"}]).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        server = HTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = endpoint("http://127.0.0.1:" + str(server.server_port))
            rows = suggestions(get_json(url, "test.token", "/api/nginx/proxy-hosts"))
            self.assertEqual(rows, [("nas.home.arpa", "192.168.1.42", 8080, "http")])
            self.assertEqual(requests, [("/api/nginx/proxy-hosts", "Bearer test.token")])
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_controller_requires_opt_in_and_filters_by_host_rules(self):
        state = {"enabled": True, "services": {}}
        row = {"domain": "nas.home.arpa", "address": "192.168.1.42", "port": 8080, "scheme": "http"}
        policy = {"targets": [], "dashboard_private_network_targets": False}
        with patch.object(control, "policy", return_value=policy), patch("npm_proxy_targets.load", return_value=[row]) as read:
            self.assertEqual(control.handle({"action": "npm_targets"}, state)["targets"], [])
            policy["dashboard_private_network_targets"] = True
            self.assertEqual(control.handle({"action": "npm_targets"}, state)["targets"], [row])
            policy["npm_proxy_suggestions"] = False
            with self.assertRaises(control.Refused):
                control.handle({"action": "npm_targets"}, state)
            self.assertEqual(read.call_count, 2)
