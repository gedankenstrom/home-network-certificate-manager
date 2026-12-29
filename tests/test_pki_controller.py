import hashlib
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "pki_controller", Path(__file__).resolve().parents[1] / "bin/pki-lab-controller.py")
controller = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controller)


class ControllerTests(unittest.TestCase):
    def test_rehearsal_requires_current_confirmation(self):
        with patch.object(controller.approval_fixture, "approved_digest", return_value="a" * 64), \
                patch.object(controller.approval_fixture, "migrate") as migrate:
            with self.assertRaises(ValueError):
                controller.run_rehearsal("PROBE wrong", lambda _: None)
            migrate.assert_not_called()

    def test_rehearsal_runs_approved_steps_and_rechecks(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(controller, "LAB", Path(temp)), \
                patch.object(controller.approval_fixture, "approved_digest", return_value="a" * 64), \
                patch.object(controller.approval_fixture.approval, "check_approval"), \
                patch.object(controller.approval_fixture.approval, "sha", return_value="a" * 64), \
                patch.object(controller.approval_fixture, "migrate") as migrate, \
                patch.object(controller, "run_suite") as suite:
            controller.run_rehearsal("PROBE " + "a" * 64, lambda _: None)
            migrate.assert_called_once()
            self.assertEqual(migrate.call_args.args[0], "LABOR " + "a" * 64)
            self.assertEqual(suite.call_args.args[0], "GESAMTTEST " + "a" * 64)
            self.assertTrue(suite.call_args.kwargs["approved"])

    def test_rehearsal_recovers_open_journal_after_failure(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(controller, "LAB", Path(temp)), \
                patch.object(controller.approval_fixture, "approved_digest", return_value="a" * 64), \
                patch.object(controller.approval_fixture, "migrate", side_effect=RuntimeError()), \
                patch.object(controller.approval_fixture, "recover_pending") as recover, \
                patch.object(controller, "run_suite") as suite:
            (Path(temp) / "execution-journal").mkdir()
            with self.assertRaises(RuntimeError):
                controller.run_rehearsal("PROBE " + "a" * 64, lambda _: None)
            recover.assert_called_once()
            suite.assert_not_called()
    def test_integration_progress_does_not_forward_untrusted_output(self):
        self.assertEqual(controller.integration_step("CA-Wechsel"), "Labor-CA wechseln")
        self.assertIsNone(controller.integration_step("Token: secret"))

    def test_integration_requires_exact_lab_fingerprint(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.subprocess, "Popen") as process:
            with self.assertRaises(ValueError):
                controller.run_integration("TEST wrong", lambda _: None)
            process.assert_not_called()

    def test_suite_requires_exact_lab_fingerprint(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.subprocess, "Popen") as process:
            with self.assertRaises(ValueError):
                controller.run_suite("TEST wrong", lambda _: None)
            process.assert_not_called()

    def test_approved_integration_requires_current_matching_approval(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.approval_fixture, "approved_digest", return_value=None), \
                patch.object(controller.subprocess, "Popen") as process:
            with self.assertRaises(ValueError):
                controller.run_integration("INTEGRATION " + "a" * 64, lambda _: None, approved=True)
            process.assert_not_called()

    def test_approved_integration_rejects_wrong_confirmation(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.approval_fixture, "approved_digest", return_value="a" * 64), \
                patch.object(controller.subprocess, "Popen") as process:
            with self.assertRaises(ValueError):
                controller.run_integration("INTEGRATION wrong", lambda _: None, approved=True)
            process.assert_not_called()

    def test_approved_integration_passes_only_fixed_paths(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.approval_fixture, "approved_digest", return_value="a" * 64), \
                patch.object(controller.subprocess, "Popen") as process:
            child = process.return_value.__enter__.return_value
            child.stdout = iter(["CA-Wechsel\n"])
            child.wait.return_value = 0
            steps = []
            controller.run_integration("INTEGRATION " + "a" * 64, steps.append, approved=True)
            args = process.call_args.args[0]
            self.assertIn("--approval-plan", args)
            self.assertIn(str(controller.approval_fixture.BASE / "approval.json"), args)
            self.assertIn("Labor-CA wechseln", steps)

    def test_approved_suite_requires_current_matching_approval(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.approval_fixture, "approved_digest", return_value=None), \
                patch.object(controller.subprocess, "Popen") as process:
            with self.assertRaises(ValueError):
                controller.run_suite("GESAMTTEST " + "a" * 64, lambda _: None, approved=True)
            process.assert_not_called()

    def test_approved_suite_passes_fixed_approval_paths(self):
        with patch.object(controller, "status", return_value={"fingerprint": "AA:BB"}), \
                patch.object(controller.approval_fixture, "approved_digest", return_value="a" * 64), \
                patch.object(controller.subprocess, "Popen") as process:
            child = process.return_value.__enter__.return_value
            child.stdout = iter(["=== PKI-Unit-Tests ===\n"])
            child.wait.return_value = 0
            steps = []
            controller.run_suite("GESAMTTEST " + "a" * 64, steps.append, approved=True)
            args = process.call_args.args[0]
            self.assertIn("--approval-plan", args)
            self.assertIn(str(controller.approval_fixture.BASE / "approval.json"), args)
            self.assertIn("PKI-Unit-Tests", steps)

    def test_selects_latest_matching_backup(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            config = b'{"root":"/home/step/certs/hnc-lab-new-root.crt"}'
            (path / "step/config").mkdir(parents=True)
            (path / "step/config/ca.json").write_bytes(config)
            for name, stamp in (("a" * 32, 1), ("b" * 32, 2)):
                folder = path / "backups" / name
                folder.mkdir(parents=True)
                manifest = folder / "manifest.json"
                manifest.write_text(json.dumps({"lab_id": "c" * 32,
                    "updated": hashlib.sha256(config).hexdigest()}))
                os.utime(manifest, ns=(stamp, stamp))
            with ExitStack() as stack:
                stack.enter_context(patch.object(controller, "LAB", path))
                stack.enter_context(patch.object(controller.lab, "lab_path", return_value=path))
                stack.enter_context(patch.object(controller.lab, "load_lab", return_value={"id": "c" * 32}))
                stack.enter_context(patch.object(controller.lab, "container_info"))
                stack.enter_context(patch.object(controller.lab, "validate_candidate", return_value=(path, None, None)))
                stack.enter_context(patch.object(controller.lab, "command", return_value=Mock(stdout=b"fingerprint=AA:BB")))
                self.assertEqual(controller.status()["backup_id"], "b" * 32)
