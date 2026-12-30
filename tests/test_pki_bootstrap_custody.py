import importlib.util
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "provision", Path(__file__).resolve().parents[1] / "bin/provision-services.py")
provision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provision)


class CustodyTests(unittest.TestCase):
    def exercise(self, result, changed=False):
        with tempfile.TemporaryDirectory() as temp:
            stack = Path(temp)
            key = stack / "step/secrets/root_ca_key"
            key.parent.mkdir(parents=True)
            key.write_text("synthetic test key")
            identity = (1, 2, 3, 4)
            fake = SimpleNamespace(guide=lambda *_: result,
                                   key_identity=lambda _: (0, 0, 0, 0) if changed else identity)
            fake_spec = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda _: None))
            state = {}
            with patch.object(provision, "STACK", stack), patch.object(provision, "save_state") as save, \
                 patch.object(provision.importlib.util, "spec_from_file_location", return_value=fake_spec), \
                 patch.object(provision.importlib.util, "module_from_spec", return_value=fake), \
                 patch("builtins.input", return_value="1"):
                if changed:
                    with self.assertRaises(ValueError):
                        provision.guide_root_custody(state)
                    self.assertTrue(key.exists())
                    save.assert_not_called()
                else:
                    provision.guide_root_custody(state)
                    self.assertFalse(key.exists())
                    self.assertTrue(state["root_custody_confirmed"])
                    save.assert_called_once_with(state)

    def test_confirmed_key_removed(self):
        self.exercise((1, 2, 3, 4))

    def test_changed_key_preserved(self):
        self.exercise((1, 2, 3, 4), changed=True)

    def test_failed_guide_preserves_key(self):
        with tempfile.TemporaryDirectory() as temp:
            stack = Path(temp)
            key = stack / "step/secrets/root_ca_key"
            key.parent.mkdir(parents=True)
            key.write_text("synthetic test key")
            def fail(*_):
                raise ValueError("abgebrochen")
            fake = SimpleNamespace(guide=fail)
            fake_spec = SimpleNamespace(loader=SimpleNamespace(exec_module=lambda _: None))
            with patch.object(provision, "STACK", stack), \
                 patch.object(provision.importlib.util, "spec_from_file_location", return_value=fake_spec), \
                 patch.object(provision.importlib.util, "module_from_spec", return_value=fake), \
                 patch("builtins.input", return_value="1"):
                with self.assertRaises(ValueError):
                    provision.guide_root_custody({})
            self.assertTrue(key.exists())


if __name__ == "__main__":
    unittest.main()
