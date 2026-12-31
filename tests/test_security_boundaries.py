import http.server
import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import main as backend
from secure_http import open_no_redirect, require_secure_service_url


class SecurityBoundaryTests(unittest.TestCase):
    def test_service_credentials_require_tls_or_loopback(self):
        with patch.dict("os.environ", {}, clear=True):
            for url in ("https://npm.home.arpa:81/api", "http://127.0.0.1:81", "http://[::1]:81"):
                require_secure_service_url(url)
            for url in ("http://192.168.1.2:81", "https://user:pass@npm.home.arpa", "file:///tmp/x"):
                with self.assertRaises(ValueError):
                    require_secure_service_url(url)

    def request(self, host="manager.home.arpa", proto="https", scheme="http"):
        return SimpleNamespace(url=SimpleNamespace(scheme=scheme), headers={
            "host": host, "x-forwarded-proto": proto}, client=SimpleNamespace(host="192.0.2.1"))

    def test_forwarded_https_requires_trusted_frontend_and_expected_host(self):
        with patch.object(backend, "DASHBOARD_URL", "https://manager.home.arpa/"), \
             patch.object(backend, "trusted_frontend", return_value=False):
            self.assertFalse(backend.dashboard_https_request(self.request()))
            self.assertTrue(backend.dashboard_https_request(self.request(scheme="https")))
        with patch.object(backend, "DASHBOARD_URL", "https://manager.home.arpa/"), \
             patch.object(backend, "trusted_frontend", return_value=True):
            self.assertTrue(backend.dashboard_https_request(self.request()))
            self.assertFalse(backend.dashboard_https_request(self.request(host="other.home.arpa")))
            self.assertFalse(backend.dashboard_https_request(self.request(proto="http")))

    def test_login_rejects_spoofed_https_before_authentication(self):
        request = self.request(host="manager.home.arpa")
        request.url.path = "/api/auth/login"
        async def proceed(_):
            return backend.Response(status_code=200)
        with patch.object(backend, "https_required", return_value=True), \
             patch.object(backend, "DASHBOARD_URL", "https://manager.home.arpa/"), \
             patch.object(backend, "trusted_frontend", return_value=False):
            self.assertEqual(asyncio.run(backend.protect_api(request, proceed)).status_code, 403)
        with patch.object(backend, "https_required", return_value=True), \
             patch.object(backend, "DASHBOARD_URL", "https://manager.home.arpa/"), \
             patch.object(backend, "trusted_frontend", return_value=True):
            self.assertEqual(asyncio.run(backend.protect_api(request, proceed)).status_code, 200)

    def test_npm_token_is_not_a_process_argument(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            fake = Path(temporary) / "curl"
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CAPTURE/args"\ncat > "$CAPTURE/input"\n')
            fake.chmod(0o700)
            env = dict(os.environ, PATH=temporary + os.pathsep + os.environ["PATH"],
                       CAPTURE=temporary, TOKEN="test-token-only", PROJECT_DIR=str(root),
                       NPM_URL="http://127.0.0.1:81")
            subprocess.run(["bash", "-c", 'source "$PROJECT_DIR/bin/npm-deploy/secure-curl.sh"; npm_curl -s "$NPM_URL"'],
                           env=env, check=True)
            self.assertNotIn("test-token-only", (Path(temporary) / "args").read_text())
            self.assertIn("test-token-only", (Path(temporary) / "input").read_text())

    def test_credential_requests_do_not_follow_redirects(self):
        visited = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                visited.append(self.path)
                self.send_response(302 if self.path == "/start" else 200)
                if self.path == "/start":
                    self.send_header("Location", "/destination")
                self.end_headers()

            def log_message(self, *args):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                request = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/start",
                                                 headers={"Authorization": "Bearer test-only"})
                with self.assertRaises(urllib.error.HTTPError) as error:
                    open_no_redirect(request, timeout=3, use_proxy=False)
                self.assertEqual(error.exception.code, 302)
                self.assertEqual(visited, ["/start"])
            finally:
                server.shutdown()
                thread.join()
