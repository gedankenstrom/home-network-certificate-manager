import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import stat
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('wizard_backup', ROOT / 'bin/pki-wizard-backup.py')
wizard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wizard)


class WizardBackupTests(unittest.TestCase):
    def test_repeated_request_never_starts_another_job(self):
        request_id = "a" * 32
        previous = {"phase": "ready", "request_id": request_id, "recipient": "age1" + "b" * 58}
        with patch.object(wizard, "public_status", return_value=previous), patch.object(wizard.subprocess, "run") as run:
            self.assertEqual(wizard.start_locked(previous["recipient"], request_id), previous)
            with self.assertRaises(ValueError):
                wizard.start_locked("age1" + "c" * 58, request_id)
            run.assert_not_called()

    def test_reused_old_request_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            (private / "requests").mkdir(mode=0o700)
            (private / "requests" / ("a" * 32)).touch()
            with patch.object(wizard, "PRIVATE", private), patch.object(wizard, "public_status", return_value={"phase": "idle"}), \
                 patch.object(wizard.subprocess, "run") as run:
                # The test directory belongs to the test user on developer machines.
                real_stat = Path.stat
                def root_stat(path, *args, **kwargs):
                    info = real_stat(path, *args, **kwargs)
                    if path == private / "requests":
                        return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
                    return info
                with patch.object(Path, "stat", root_stat):
                    with self.assertRaisesRegex(ValueError, "request_already_used"):
                        wizard.start_locked("age1" + "b" * 58, "a" * 32)
                run.assert_not_called()

    def test_ready_status_binds_public_recipient_and_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'state.json'
            recipient = 'age1' + 'a' * 58
            with patch.object(wizard, 'STATE', path):
                wizard.state('ready', '12', recipient, 'b' * 64)
                root_file = SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0)
                with patch.object(Path, 'lstat', return_value=root_file):
                    self.assertEqual(wizard.public_status()['recipient'], recipient)
                    self.assertEqual(wizard.public_status()['archive_sha256'], 'b' * 64)
                with patch.object(Path, 'lstat', return_value=root_file):
                    wizard.state('failed', 'backup', recipient, 'b' * 64)
                    self.assertNotIn('recipient', wizard.public_status())
                    self.assertNotIn('archive_sha256', wizard.public_status())

    def test_recipient_only_accepts_public_age_keys(self):
        self.assertTrue(wizard.recipient_ok('age1' + 'a' * 58))
        for value in ('AGE-SECRET-KEY-1ABC', '/root/key', 'age1a\n--help', None):
            self.assertFalse(wizard.recipient_ok(value))

    def test_unconfirmed_start_does_not_run_commands(self):
        with patch.object(wizard.os, 'geteuid', return_value=0), patch.object(wizard.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                wizard.request_start('age1' + 'a' * 58, False)
            run.assert_not_called()

    def test_recovery_keeps_snapshot_until_encryption_and_preserves_failed_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            journal = private / 'resume.json'
            journal.write_text('{"containers": {}, "units": []}')
            snapshot = private / 'snapshot'
            snapshot.mkdir()
            helper = Mock()
            with patch.multiple(wizard, PRIVATE=private, JOURNAL=journal, REQUEST=private / 'request.json'), \
                 patch.object(wizard, 'module', return_value=helper), \
                 patch.object(wizard, 'read_private', side_effect=lambda p: json.loads(p.read_text())):
                wizard.recover()
                self.assertTrue(snapshot.exists())
                self.assertFalse(journal.exists())
                journal.write_text('{}')
                helper.resume.side_effect = ValueError('restart failed')
                with self.assertRaises(ValueError):
                    wizard.recover(cleanup=True)
                self.assertTrue(journal.exists())
                self.assertTrue(snapshot.exists())

    def test_missing_tools_block_preflight(self):
        with patch.object(wizard.shutil, 'which', return_value=None):
            self.assertEqual(wizard.preflight(), {'ready': False, 'reason': 'tools'})

    def test_busy_or_invalid_layout_blocks_preflight(self):
        helper = Mock()
        helper.inspect.side_effect = ValueError('layout')
        with patch.object(wizard.shutil, 'which', return_value='/usr/bin/tool'), \
             patch.object(wizard, 'module', return_value=helper):
            self.assertEqual(wizard.preflight(), {'ready': False, 'reason': 'layout'})


if __name__ == '__main__':
    unittest.main()
