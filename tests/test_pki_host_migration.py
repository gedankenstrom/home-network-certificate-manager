import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "host_migration", Path(__file__).resolve().parents[1] / "bin/pki-host-migration.py")
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)


class HostMigrationTests(unittest.TestCase):
    def test_step_defaults_follow_active_root_and_reject_stale_trust(self):
        with tempfile.TemporaryDirectory() as temp:
            step = Path(temp)
            (step / 'config').mkdir()
            defaults = step / 'config/defaults.json'
            defaults.write_text(json.dumps({'root': '/home/step/certs/root_ca.crt', 'fingerprint': 'aa',
                                            'ca-url': 'https://ca.example'}))
            ca = {'root': '/home/step/certs/root_ca.crt'}
            with patch.object(host.approval, 'protected', side_effect=lambda path, *_: path), \
                    patch.object(host.preflight, 'mounted_path', return_value=step / 'root'), \
                    patch.object(Path, 'read_bytes', autospec=True, side_effect=lambda p: (
                        defaults.read_text().encode() if p == defaults else b'old')), \
                    patch.object(host.approval.transition, 'fingerprint', side_effect=lambda data: 'AA' if data == b'old' else 'BB'):
                path, old, updated = host.defaults_update(step, ca, b'new', '/home/step/certs/new.crt')
                self.assertEqual(path, defaults)
                self.assertEqual(json.loads(updated)['fingerprint'], 'bb')
                self.assertEqual(json.loads(updated)['ca-url'], 'https://ca.example')
                with self.assertRaises(ValueError):
                    host.defaults_update(step, {'root': '/wrong'}, b'new', '/new')

    def test_active_paths_allow_only_complete_matching_generations(self):
        tag = "a" * 32
        initial = dict(root="/home/step/certs/root_ca.crt",
                       crt="/home/step/certs/intermediate_ca.crt",
                       key="/home/step/secrets/intermediate_ca_key")
        generated = dict(root=f"/home/step/certs/hnc-{tag}-root.crt",
                         crt=f"/home/step/certs/hnc-{tag}-intermediate.crt",
                         key=f"/home/step/secrets/hnc-{tag}-intermediate-key")
        with patch.object(host.preflight, "mounted_path", side_effect=lambda base, p: base / p.removeprefix('/home/step/')), \
                patch.object(host.approval, "protected") as protected:
            for config in (initial, generated):
                protected.reset_mock()
                paths = host.active_ca_paths(config, Path('/step'))
                self.assertEqual(len(paths), 3)
                self.assertEqual(protected.call_count, 3)
            for config in (dict(generated, key=initial['key']),
                           dict(generated, crt=generated['crt'].replace(tag, 'b' * 32)),
                           dict(generated, root='/home/step/certs/../root.crt')):
                with self.assertRaises(ValueError):
                    host.active_ca_paths(config, Path('/step'))

    def test_live_apply_is_locked(self):
        with self.assertRaisesRegex(ValueError, "gesperrt"):
            host.apply(Path("/unused"))

    def test_does_not_replace_an_existing_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "migration-journal").mkdir()
            with patch.object(host, "check", return_value=({}, {}, "a" * 64, None, None, None, None)), \
                    patch.object(host, "prepare") as prepare, patch.object(host, "recover") as recover:
                with self.assertRaises(ValueError):
                    host.switch(base, "a" * 64)
                prepare.assert_not_called()
                recover.assert_not_called()

    def test_changed_plan_never_starts_preparation(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(host, "check", return_value=({}, {}, "b" * 64, None, None, None, None)), \
                patch.object(host, "prepare") as prepare:
            with self.assertRaises(ValueError):
                host.switch(Path(temp), "a" * 64)
            prepare.assert_not_called()

    def test_failed_switch_recovers_only_its_new_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            def prepare(_):
                journal = base / "migration-journal"
                journal.mkdir()
                (journal / "manifest.json").write_text(json.dumps({"plan_sha256": "a" * 64}))
                return base / "ca.json", b"old", b"new", "container"
            with patch.object(host, "check", return_value=({}, {}, "a" * 64, None, None, None, None)), \
                    patch.object(host, "prepare", side_effect=prepare), \
                    patch.object(host, "recover") as recover:
                with self.assertRaises(FileNotFoundError):
                    host.switch(base, "a" * 64)
                recover.assert_called_once_with(base)

    def test_atomic_replace_keeps_requested_mode(self):
        import os
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config"
            path.write_bytes(b"old")
            host.replace_file(path, b"new", 0o600, os.getuid(), os.getgid())
            self.assertEqual(path.read_bytes(), b"new")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
