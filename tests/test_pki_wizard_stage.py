import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('wizard_stage', ROOT / 'bin/pki-wizard-stage.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


class StageTests(unittest.TestCase):
    def test_layout_includes_only_expected_internal_password(self):
        step = Path('/opt/step-ca')
        journal = Path('/root/hnc-pki-layout-' + 'a' * 32 + '.json')
        internal = stage.layout_arguments(step, step / 'secrets/password', 1000, 1000, journal)
        self.assertEqual(internal[7:], [str(journal), '--include-internal-password'])
        external = stage.layout_arguments(step, Path('/opt/hnc-services/secrets/step-password'), 1000, 1000, journal)
        self.assertEqual(len(external), 8)
        with self.assertRaises(ValueError):
            stage.layout_arguments(step, step / 'secrets/other', 1000, 1000, journal)

    def test_setup_socket_never_returns_child_output(self):
        import subprocess
        import sys
        script = """
import importlib.util, subprocess, sys
spec = importlib.util.spec_from_file_location('setup', sys.argv[1])
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)
def noisy_request():
    print('internal progress')
    subprocess.run([sys.executable, '-c', \"print('child progress')\"], check=True)
    return {'prepared': True}
setup.main = noisy_request
sys.exit(setup.socket_main())
"""
        result = subprocess.run([sys.executable, '-B', '-c', script,
                                 str(ROOT / 'bin/pki-protected-setup.py')],
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), {'prepared': True})
        self.assertEqual(result.stderr, '')

    def test_service_ids_include_pid_and_reject_root(self):
        spec = importlib.util.spec_from_file_location('setup_ids', ROOT / 'bin/pki-protected-setup.py')
        setup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(setup)
        with patch.object(setup.subprocess, 'check_output', return_value='PID UID GID COMMAND\n123 1000 1000 step-ca\n') as run:
            self.assertEqual(setup.service_ids('step-ca'), (1000, 1000))
            self.assertIn('pid,uid,gid,comm', run.call_args.args[0])
        with patch.object(setup.subprocess, 'check_output', return_value='PID UID GID COMMAND\n123 0 0 step-ca\n'):
            with self.assertRaises(ValueError):
                setup.service_ids('step-ca')

    def test_only_public_key_and_structured_receipt(self):
        record = dict(version=1, archive_sha256='a'*64, root_sha256='A'*64,
                      file_count=1, verified_at=123, check='age-manifest')
        receipt = json.dumps(dict(record=record, signature='YWJj'))
        key = '-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n'
        stage.inputs(receipt, key)
        for invalid in ('-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----', '/root/key'):
            with self.assertRaises(ValueError):
                stage.inputs(receipt, invalid)
        with self.assertRaises(ValueError):
            stage.inputs('{"secret":"not a receipt"}', key)

    def test_apply_requires_explicit_matching_plan(self):
        with patch.object(stage, 'preview') as preview:
            with self.assertRaises(ValueError):
                stage.apply('', '', 'a'*64, False)
            preview.assert_not_called()
        with patch.object(stage, 'preview', return_value=('a'*64, 'b'*64, {}, [], [], 'c'*64)):
            with self.assertRaises(ValueError):
                stage.apply('', '', 'd'*64, True)

    def test_recovery_refuses_to_change_existing_stage(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            proof = Path(temp)
            (proof / 'pending.json').write_text('{}')
            with patch.object(stage, 'PROOF', proof), patch.object(stage, 'module') as module:
                module.side_effect = ValueError('invalid')
                with self.assertRaises(ValueError):
                    stage.recover()
                self.assertTrue((proof / 'pending.json').exists())


if __name__ == '__main__':
    unittest.main()
