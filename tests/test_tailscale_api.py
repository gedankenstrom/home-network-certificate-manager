import sys
import asyncio
import json
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import main as backend
from starlette.requests import Request


class TailscaleApiTests(unittest.TestCase):
    def oauth_request(self, body, scheme="https", site="same-origin"):
        raw = json.dumps(body).encode()
        async def receive():
            return {"type": "http.request", "body": raw, "more_body": False}
        return Request({"type": "http", "method": "POST", "scheme": scheme, "path": "/api/tailscale/oauth",
                        "query_string": b"", "headers": [(b"content-type", b"application/json"),
                        (b"sec-fetch-site", site.encode())], "server": ("localhost", 443)}, receive)

    def test_oauth_requires_https_and_rejects_cross_site(self):
        body = {"client_id": "client123", "client_secret": "secret123", "tailnet": "-", "replace_confirmed": False}
        with patch.object(backend, "COOKIE_SECURE", True), patch.object(backend, "host_agent_request") as host:
            for scheme, site in [("http", "same-origin"), ("https", "cross-site")]:
                with self.assertRaises(backend.HTTPException) as error:
                    asyncio.run(backend.configure_tailscale_oauth(self.oauth_request(body, scheme, site)))
                self.assertEqual(error.exception.status_code, 403)
            host.assert_not_called()

    def test_oauth_never_echoes_credentials_on_failure(self):
        body = {"client_id": "client123", "client_secret": "secret123", "tailnet": "-", "replace_confirmed": False}
        with patch.object(backend, "COOKIE_SECURE", True), patch.object(backend, "host_agent_request", return_value={"error": "secret123"}):
            with self.assertRaises(backend.HTTPException) as error:
                asyncio.run(backend.configure_tailscale_oauth(self.oauth_request(body)))
            self.assertNotIn("secret123", error.exception.detail)
        with patch.object(backend, "COOKIE_SECURE", True), patch.object(backend, "host_agent_request", return_value={"ok": True}) as host:
            self.assertEqual(asyncio.run(backend.configure_tailscale_oauth(self.oauth_request(body))), {"ok": True})
            self.assertEqual(host.call_args.args[2]["action"], "configure_oauth")

    def test_summary_uses_read_only_host_route(self):
        with patch.object(backend, "host_agent_request", return_value={"enabled": False}) as request:
            self.assertEqual(backend.tailscale_summary(), {"enabled": False})
        request.assert_called_once_with("/tailscale/summary", timeout=120)

    def test_local_only_is_forwarded_to_host(self):
        payload = backend.TailscaleAction(action="remove", id="a" * 32,
                                         confirmed=True, local_only=True)
        with patch.object(backend, "host_agent_request", return_value={"ok": True}) as request:
            backend.tailscale_action(payload)
        self.assertIs(request.call_args.args[2]["local_only"], True)
