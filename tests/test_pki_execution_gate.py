import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


service = load("approval_service", "bin/pki-approval-service.py")
socket_client = load("approval_socket", "host-agent/pki_approval_socket.py")


class ExecutionGateTests(unittest.TestCase):
    def test_execution_requires_exact_confirmation(self):
        execute = Mock()
        target = SimpleNamespace(BASE=Path("/unused"), enqueue=execute)
        with patch.object(service, "os", SimpleNamespace(geteuid=lambda: 0)), \
             patch.object(service, "module", return_value=target), \
             patch.object(service.approval, "protected"):
            for value in ("", "APPROVE " + "a" * 64, "EXECUTE " + "A" * 64, None):
                with self.assertRaises(ValueError):
                    service.handle({"action": "execute", "confirmation": value})
            execute.assert_not_called()
            self.assertEqual(service.handle({"action": "execute", "confirmation": "EXECUTE " + "a" * 64}),
                             {"started": True})
            execute.assert_called_once_with("a" * 64)

    def test_socket_rejects_unscoped_actions(self):
        for action, confirmation in (("shell", ""), ("execute", "EXECUTE short"), ("execute", "")):
            with self.assertRaises(ValueError):
                socket_client.request(action, confirmation)


if __name__ == "__main__":
    unittest.main()
