import contextlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("refresh_baseline", ROOT / "bin/pki-refresh-baseline.py")
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)


class BaselineRefreshTests(unittest.TestCase):
    def test_requires_root_and_explicit_confirmation(self):
        with patch.object(refresh.os, "geteuid", return_value=0), patch.object(refresh, "module") as modules:
            with self.assertRaises(ValueError):
                refresh.refresh("receipt", "key", False)
            modules.assert_not_called()
        with patch.object(refresh.os, "geteuid", return_value=1000):
            with self.assertRaises(ValueError):
                refresh.refresh("receipt", "key", True)

    def test_rejects_replacement_signing_key_before_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            pinned = base / "signing.pub"
            pinned.write_text("original key")
            (base / "production-plan.json").write_text(json.dumps({"paths": {"public_key": str(pinned)}}))
            approval = SimpleNamespace(protected=lambda path, *args, **kwargs: path)
            host = SimpleNamespace(approval=approval, BASE=base, locked=lambda _: contextlib.nullcontext())
            modules = {
                "pki-wizard-stage.py": SimpleNamespace(inputs=Mock()),
                "pki-host-migration.py": host,
                "pki-wizard-backup.py": SimpleNamespace(public_status=Mock()),
                "pki-maintenance-gate.py": SimpleNamespace(read=lambda: None),
            }
            with patch.object(refresh.os, "geteuid", return_value=0), patch.object(
                    refresh, "module", side_effect=modules.__getitem__):
                with self.assertRaisesRegex(ValueError, "Prüfschlüssel"):
                    refresh.refresh("receipt", "different key", True)
            modules["pki-wizard-backup.py"].public_status.assert_not_called()
            self.assertFalse(list(base.glob("prepared-*")))

    def test_socket_requires_confirmation_and_bounds(self):
        spec = importlib.util.spec_from_file_location("approval_socket", ROOT / "host-agent/pki_approval_socket.py")
        socket = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(socket)
        with patch.object(socket.socket, "socket") as connect:
            for args in ({"confirmed": False}, {"confirmed": True, "receipt": "x" * 4097, "public_key": "key"}):
                with self.assertRaises(ValueError):
                    socket.request("baseline-refresh", **args)
            connect.assert_not_called()
