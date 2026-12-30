import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


setup = load('protected_setup', 'bin/pki-protected-setup.py')
ssh = load('ssh_access', 'bin/pki_ssh_access.py')
client = load('setup_client', 'host-agent/pki_setup_socket.py')


class RecipientTests(unittest.TestCase):
    def test_only_active_plan_selects_verified_recipient(self):
        wizard = load("wizard", "bin/pki-wizard-backup.py")
        approval = SimpleNamespace(protected=lambda path, uid, private: path)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            plan = base / "production-plan.json"
            def activate(folder, digest):
                plan.write_text(json.dumps({"archive_sha256": digest,
                    "paths": {"archive": str(folder / "snapshot.tar.age")}}))
            previous = None
            for char in ("a", "b"):
                folder = base / ("prepared-" + char * 32)
                folder.mkdir()
                digest = char * 64
                key = "age1" + char * 58
                proof = {"archive_sha256": digest}
                status = dict(proof, phase="ready", recipient=key)
                for bad in (dict(status, phase="failed"), dict(status, recipient="private"),
                            dict(status, archive_sha256="0"*64)):
                    with self.assertRaises(ValueError):
                        wizard.save_verified_recipient(folder, proof, bad)
                self.assertFalse((folder / "backup-recipient.json").exists())
                wizard.save_verified_recipient(folder, proof, status)
                if previous:
                    self.assertEqual(setup.verified_recipient(base, approval), previous)
                activate(folder, "0"*64)
                self.assertIsNone(setup.verified_recipient(base, approval))
                activate(folder, digest)
                self.assertEqual(setup.verified_recipient(base, approval), key)
                previous = key

    def test_legacy_plan_does_not_inherit_last_download(self):
        with patch.object(setup, "exists", return_value="present"), patch.object(
                setup, "unit_state", return_value="active"), patch.object(
                setup, "enabled_state", return_value="enabled"), patch.object(
                setup, "verified_recipient", side_effect=FileNotFoundError):
            self.assertNotIn("verified_recipient", setup.status())


class TunnelTests(unittest.TestCase):
    def test_prefers_ssh_interface_and_excludes_virtual_interfaces(self):
        interfaces = [
            {'ifname': name, 'addr_info': [{'local': ip, 'scope': 'global'}]}
            for name, ip in [('eth0', '192.168.1.8'), ('eth1', '10.0.0.8'), ('docker0', '172.17.0.1')]
        ]
        candidates = ssh.addresses(interfaces, lambda name: name.startswith('eth'))
        self.assertEqual(len(candidates), 2)
        with patch.object(ssh, 'addresses', return_value=candidates):
            result = ssh.discover(33255, {'SUDO_USER': 'alice', 'SSH_CONNECTION': '10.0.0.1 123 10.0.0.8 22'}, interfaces)
        self.assertEqual(result[0]['address'], '10.0.0.8')
        self.assertIn('alice@10.0.0.8', result[0]['command'])
        self.assertIn('33255:127.0.0.1:33255', result[0]['command'])

    def test_rejects_untrusted_user_and_port(self):
        self.assertEqual(ssh.discover(123, {'USER': 'root'}, []), [])
        self.assertEqual(ssh.discover(123, {'USER': 'a; touch /tmp/x'}, []), [])
        with self.assertRaises(ValueError):
            ssh.discover(0, {}, [])


class SetupTests(unittest.TestCase):
    def test_invalid_backup_blocks_layout_before_any_permission_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            step = Path(temp)
            step.chmod(0o777)
            args = SimpleNamespace(step_directory=step, apply_layout=True, archive=step/'archive',
                                   receipt=step/'receipt', public_key=step/'public',
                                   password_file=step.parent/'password')
            approval = SimpleNamespace(protected=lambda path, uid: path,
                                       load_receipt=lambda *a: (_ for _ in ()).throw(ValueError('Nachweis ungültig')))
            with (patch.object(setup, 'module', return_value=SimpleNamespace(approval=approval)),
                  patch.object(setup.subprocess, 'run') as run):
                with self.assertRaisesRegex(ValueError, 'Nachweis ungültig'):
                    setup.prepare_layout(args)
                run.assert_not_called()

    def test_plan_must_match_before_activation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / 'base'
            with (patch.multiple(setup, BASE=base, PROJECT=Path('/opt/cert-manager')),
                  patch.object(setup.os, 'geteuid', return_value=0), patch.object(setup, 'validate_stage', return_value='a' * 64)):
                with self.assertRaises(ValueError):
                    setup.activate('b' * 64)
            self.assertFalse(base.exists())

    def test_client_rejects_unconfirmed_or_invalid_activation(self):
        for digest, confirmed in [('a' * 64, False), ('bad', True), ('A' * 64, True)]:
            with self.assertRaises(ValueError):
                client.request('activate', digest, confirmed)
        with self.assertRaises(ValueError):
            client.request('run-shell')

    def exercise_activation(self, fail=False):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base, stage, status = (root / n for n in ('base', 'stage', 'status'))
            stage.mkdir()
            for name in setup.FILES:
                (stage / name).write_text('{}')
            calls = []
            def ctl(*args):
                calls.append(args)
                return SimpleNamespace(returncode=1 if args == ('enable', '--now', setup.UNITS[0]) and fail else
                                       1 if args[0] in ('is-active', 'is-enabled') else 0)
            pre = SimpleNamespace(inspect_batch=lambda *a, **k: {})
            with (patch.multiple(setup, BASE=base, STAGE=stage, STATUS_DIR=status, PROJECT=Path('/opt/cert-manager')),
                  patch.object(setup.os, 'geteuid', return_value=0), patch.object(setup.os, 'chown'),
                  patch.object(setup.grp, 'getgrnam', return_value=SimpleNamespace(gr_gid=123)),
                  patch.object(setup, 'validate_stage', return_value='a' * 64), patch.object(setup, 'ctl', side_effect=ctl),
                  patch.object(setup, 'verify_socket'), patch.object(setup, 'enabled_state', return_value='enabled'),
                  patch.object(setup, 'unit_state', return_value='active'), patch.object(setup, 'module', return_value=pre)):
                if fail:
                    with self.assertRaises(ValueError):
                        setup.activate('a' * 64)
                    self.assertFalse(base.exists())
                    self.assertFalse(status.exists())
                    self.assertIn(('disable', '--now', setup.UNITS[0]), calls)
                    self.assertIn(('disable', setup.UNITS[3]), calls)
                else:
                    self.assertTrue(setup.activate('a' * 64)['configured'])
                    self.assertTrue((base / 'production-plan.json').exists())
                    self.assertIn(('enable', setup.UNITS[3]), calls)

    def test_activation_and_rollback(self):
        self.exercise_activation()
        self.exercise_activation(fail=True)

    def test_existing_configuration_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / 'existing'
            base.mkdir()
            with patch.multiple(setup, BASE=base, PROJECT=Path('/opt/cert-manager')), patch.object(setup.os, 'geteuid', return_value=0):
                with self.assertRaises(ValueError):
                    setup.activate('a' * 64)
            self.assertTrue(base.is_dir())
