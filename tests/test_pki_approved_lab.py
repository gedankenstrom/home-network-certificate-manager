import importlib.util
from pathlib import Path
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "runner", Path(__file__).resolve().parents[1] / "bin/pki-approved-lab-run.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class ApprovedLabTests(unittest.TestCase):
    def test_existing_lab_name_is_rejected(self):
        with (
            patch.object(runner.os, "geteuid", return_value=0),
            patch.object(runner.lab, "lab_path", return_value=Path("/root/hnc-pki-lab")),
            patch.object(runner.lab, "load_lab") as load,
        ):
            with self.assertRaises(ValueError):
                runner.execute(Path("/root/hnc-pki-lab"), Path("plan"), Path("grant"))
            load.assert_not_called()

    def test_simulated_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / ("hnc-pki-lab-execution-" + "a" * 32)
            config = path / "step/config/ca.json"
            config.parent.mkdir(parents=True)
            config.write_bytes(b"original")
            root = path / "step/certs/root_ca.crt"
            candidate, intermediate = path / "new-root", path / "new-inter"
            candidate.write_bytes(b"root")
            intermediate.write_bytes(b"inter")
            result = {"paths": {"ca_config": str(config), "current_root": str(root)},
                      "transition": {"new_root_sha256": "root", "new_intermediate_sha256": "inter"}}
            def migrate(*args):
                config.write_bytes(b"changed")
                return "b" * 32
            def rollback(*args):
                config.write_bytes(b"original")
            with ExitStack() as stack:
                for obj, attr, value in (
                    (runner.os, "geteuid", Mock(return_value=0)),
                    (runner.lab, "lab_path", Mock(return_value=path)),
                    (runner.approval, "protected", Mock()),
                    (runner.lab, "load_lab", Mock(return_value={})),
                    (runner.lab, "container_info", Mock(return_value=("lab", {"State": {"Running": True}}))),
                    (runner.lab, "lab_lock", Mock(return_value=nullcontext())),
                    (runner.approval, "check_approval", Mock(return_value=result)),
                    (runner.lab, "validate_candidate", Mock(return_value=(candidate, intermediate, None))),
                    (runner.approval.transition, "fingerprint", Mock(side_effect=lambda b: b.decode())),
                    (runner.lab, "health", Mock()),
                    (runner.lab, "command", Mock(return_value=Mock(stdout=b"fingerprint=AA:BB"))),
                    (runner.lab, "migrate", Mock(side_effect=migrate)),
                    (runner.lab, "rollback", Mock(side_effect=rollback)),
                ):
                    stack.enter_context(patch.object(obj, attr, value))
                with self.assertRaises(runner.SimulatedFailure):
                    runner.execute(path, Path("plan"), Path("grant"), simulate=True)
                self.assertEqual(config.read_bytes(), b"original")
                runner.lab.rollback.assert_called_once()
