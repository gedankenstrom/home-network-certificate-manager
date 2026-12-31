import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import main as backend


class TailscaleApiTests(unittest.TestCase):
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
