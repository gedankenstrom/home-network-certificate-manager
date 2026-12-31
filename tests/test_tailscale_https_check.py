import importlib.util
from pathlib import Path
import socket
import ssl
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location(
    "ts_https_check", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class HttpsCheckTests(unittest.TestCase):
    def connection(self, status):
        conn = MagicMock()
        conn.sock.getpeercert.return_value = {"notAfter": "test-expiry"}
        conn.getresponse.return_value.status = status
        return conn

    def test_get_fallback_for_unsupported_head(self):
        for status in (405, 501):
            with self.subTest(status=status):
                head, get = self.connection(status), self.connection(200)
                with patch.object(ts.http.client, "HTTPSConnection", side_effect=[head, get]) as factory:
                    result = ts.check_https("example.ts.net")
                self.assertEqual(result, {"reachable": True, "http_status": 200, "expires": "test-expiry"})
                head.request.assert_called_once_with("HEAD", "/")
                get.request.assert_called_once_with("GET", "/")
                head.close.assert_called_once()
                get.close.assert_called_once()
                self.assertTrue(factory.call_args.kwargs["context"].check_hostname)

    def test_normal_head_and_connection_failure(self):
        head = self.connection(401)
        with patch.object(ts.http.client, "HTTPSConnection", return_value=head):
            self.assertEqual(ts.check_https("example.ts.net")["http_status"], 401)
        head.request.assert_called_once_with("HEAD", "/")
        broken = self.connection(200)
        broken.connect.side_effect = OSError("offline")
        with patch.object(ts.http.client, "HTTPSConnection", return_value=broken):
            self.assertEqual(ts.check_https("example.ts.net"), {"reachable": False, "reason": "connection"})
        broken.close.assert_called_once()

    def test_dns_and_certificate_failures_are_distinguished(self):
        for error, reason in ((socket.gaierror(), "dns"), (ssl.SSLError(), "tls")):
            with self.subTest(reason=reason):
                conn = self.connection(200)
                conn.connect.side_effect = error
                with patch.object(ts.http.client, "HTTPSConnection", return_value=conn):
                    self.assertEqual(ts.check_https("example.ts.net"),
                                     {"reachable": False, "reason": reason})
                conn.close.assert_called_once()
