import importlib.util
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

SPEC = importlib.util.spec_from_file_location(
    "batch", Path(__file__).resolve().parents[1] / "bin/pki-renew-batch.py")
batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(batch)


class BatchInventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)

    def add(self, domain):
        folder = self.home / (domain + "_ecc")
        folder.mkdir()
        (folder / (domain + ".conf")).touch()

    def test_inventory_excludes_agent_and_detects_added_domains(self):
        self.add("agent.example")
        self.add("app.example")
        self.assertEqual(batch.managed_domains(self.home, "agent.example"), ["app.example"])
        self.add("other.example")
        self.assertEqual(batch.managed_domains(self.home, "agent.example"), ["app.example", "other.example"])

    def test_rejects_symlink_and_incomplete_entry(self):
        (self.home / "app.example_ecc").symlink_to(self.home, target_is_directory=True)
        with self.assertRaises(ValueError):
            batch.managed_domains(self.home, "agent.example")
        (self.home / "app.example_ecc").unlink()
        (self.home / "app.example_ecc").mkdir()
        with self.assertRaises(FileNotFoundError):
            batch.managed_domains(self.home, "agent.example")

    def test_all_plan_binds_inventory(self):
        self.add("app.example")
        with patch.object(batch, "plan_data", side_effect=lambda d, names, h, a, uid, **kwargs: {"entries": names}):
            first = batch.all_plan_data(Path("transition"), self.home, "agent.example")
            self.add("other.example")
            second = batch.all_plan_data(Path("transition"), self.home, "agent.example")
        self.assertEqual(first["scope"], "all")
        self.assertNotEqual(first, second)

    def test_https_requires_the_new_served_certificate(self):
        context = MagicMock()
        tls = context.wrap_socket.return_value.__enter__.return_value
        tls.getpeercert.return_value = b"served certificate"
        with patch.object(batch.ssl, "create_default_context", return_value=context), \
                patch.object(batch.socket, "create_connection"):
            batch.verify_https("app.example", Path("root.crt"), hashlib.sha256(b"served certificate").hexdigest())
            with self.assertRaises(ValueError):
                batch.verify_https("app.example", Path("root.crt"), "wrong")
        context.wrap_socket.assert_called()

    def test_agent_only_inventory_is_valid_for_complete_plan(self):
        self.add("agent.example")
        with patch.object(batch.transition, "verify", return_value={"verified": True}):
            plan = batch.all_plan_data(Path("transition"), self.home, "agent.example")
            self.assertEqual(plan["entries"], [])
            self.assertEqual(plan["agent_excluded"], "agent.example")
            self.assertEqual(plan["scope"], "all")
            with self.assertRaises(ValueError):
                batch.plan_data(Path("transition"), [], self.home, "agent.example")
