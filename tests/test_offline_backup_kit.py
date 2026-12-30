import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('snapshot', ROOT / 'bin/pki-snapshot-backup.py')
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)

def command(args, **kw):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    if result.returncode:
        raise AssertionError(result.stderr.decode(errors="replace"))
    return result

def classic_age_key(path):
    help_text = subprocess.run(['age-keygen', '--help'], capture_output=True, text=True)
    flags = ['-pq=false'] if '-pq' in help_text.stdout + help_text.stderr else []
    command(['age-keygen', *flags, '-o', str(path)])

class OfflineKitTests(unittest.TestCase):
    def test_download_matches_sources(self):
        with zipfile.ZipFile(ROOT / 'frontend/public/hnc-backup-pruefung.zip') as archive:
            for name, path in [('hnc-backup-pruefen.py', ROOT / 'tools/offline-backup/hnc-backup-pruefen.py'),
                               ('pki-snapshot-backup.py', ROOT / 'bin/pki-snapshot-backup.py'),
                               ('README.txt', ROOT / 'tools/offline-backup/README.txt')]:
                self.assertEqual(archive.read(name), path.read_bytes())
        with zipfile.ZipFile(ROOT / 'frontend/public/hnc-pruefung.pyz') as archive:
            for name, path in [('__main__.py', ROOT / 'tools/offline-backup/launcher.py'),
                               ('hnc-backup-pruefen.py', ROOT / 'tools/offline-backup/hnc-backup-pruefen.py'),
                               ('pki-snapshot-backup.py', ROOT / 'bin/pki-snapshot-backup.py')]:
                self.assertEqual(archive.read(name), path.read_bytes())

    @unittest.skipUnless(all(shutil.which(x) for x in ('age', 'age-keygen', 'openssl')), 'age/OpenSSL fehlen')
    def test_offline_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            with zipfile.ZipFile(ROOT / 'frontend/public/hnc-backup-pruefung.zip') as archive:
                archive.extractall(d)
            classic_age_key(d / 'backup.key')
            (d / 'backup.key').chmod(0o600)
            recipient = command(['age-keygen', '-y', str(d / 'backup.key')]).stdout.decode().strip()
            command(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
                     '-out', str(d / 'signing.key')])
            (d / 'signing.key').chmod(0o600)
            command(['openssl', 'pkey', '-in', str(d / 'signing.key'), '-pubout', '-out', str(d / 'signing.pub')])
            command(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                     '-subj', '/CN=Offline Test', '-addext', 'basicConstraints=critical,CA:TRUE',
                     '-keyout', str(d / 'test.key'), '-out', str(d / 'root.crt')])
            command(['openssl', 'req', '-new', '-key', str(d / 'test.key'), '-subj', '/CN=Intermediate',
                     '-out', str(d / 'intermediate.csr')])
            (d / 'ca-ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n')
            command(['openssl', 'x509', '-req', '-in', str(d / 'intermediate.csr'), '-CA', str(d / 'root.crt'),
                     '-CAkey', str(d / 'test.key'), '-set_serial', '2', '-days', '1',
                     '-extfile', str(d / 'ca-ext'), '-out', str(d / 'intermediate.crt')])
            root = d / 'snapshot'
            root.mkdir(mode=0o700)
            (root / 'npm-letsencrypt').mkdir()
            for name in (*snapshot.REQUIRED, 'step/db/data', 'acme/account', 'manager/config'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'test')
                path.chmod(0o600)
            (root / 'step/config/ca.json').write_text(json.dumps(snapshot.INITIAL_CA))
            (root / 'step/certs/root_ca.crt').write_bytes((d / 'root.crt').read_bytes())
            (root / 'step/certs/intermediate_ca.crt').write_bytes((d / 'intermediate.crt').read_bytes())
            with (d / 'snapshot.age').open('wb') as out:
                proc = subprocess.Popen(['age', '-r', recipient], stdin=subprocess.PIPE, stdout=out)
                snapshot.write_snapshot(proc.stdin, snapshot.inventory(root, os.geteuid()))
                proc.stdin.close()
                self.assertEqual(proc.wait(), 0)
            result = command([sys.executable, 'hnc-backup-pruefen.py', 'verify', '--archive', 'snapshot.age'], cwd=d)
            self.assertIn(b'Sicherung gepr', result.stdout)
            receipt = json.loads((d / 'receipt.json').read_text())
            self.assertEqual(receipt['record']['check'], 'age-manifest')
            home = d / 'home'
            good = home / 'hnc-backup-pruefung'
            wrong = home / 'Downloads/hnc-backup-pruefung'
            good.mkdir(parents=True)
            wrong.mkdir(parents=True)
            for name in ('backup.key', 'signing.key', 'signing.pub'):
                shutil.copy2(d / name, good / name)
                shutil.copy2(d / name, wrong / name)
            (wrong / 'backup.key').unlink()
            classic_age_key(wrong / 'backup.key')
            env = dict(os.environ, HOME=str(home), HNC_NO_CLIPBOARD="1")
            kit = ROOT / 'frontend/public/hnc-pruefung.pyz'
            setup = command([sys.executable, str(kit), 'setup-keys', '--mode', 'existing',
                             '--keys-dir', str(good)], env=env)
            self.assertIn(b'age1', setup.stdout)
            self.assertIn(str(good).encode(), setup.stdout)
            before = (good / 'backup.key').read_bytes()
            ambiguous = subprocess.run([sys.executable, str(kit), 'setup-keys', '--mode', 'new'],
                                       env=env, capture_output=True)
            self.assertNotEqual(ambiguous.returncode, 0)
            (wrong / 'backup.key').unlink()
            reuse = command([sys.executable, str(kit), 'setup-keys', '--mode', 'new'], env=env)
            self.assertIn(str(good).encode(), reuse.stdout)
            self.assertEqual((good / 'backup.key').read_bytes(), before)
            result = command([sys.executable, str(kit), 'guide', '--archive', str(d / 'snapshot.age')], env=env)
            self.assertIn(str(good).encode(), result.stdout)
            reports = list((home / 'HNC-Pruefung').glob('*/dashboard-nachweis.json'))
            self.assertEqual(len(reports), 1)
            bundle = json.loads(reports[0].read_text())
            self.assertEqual(bundle['public_key'], (good / 'signing.pub').read_text())
            self.assertEqual(bundle['receipt']['record']['archive_sha256'], receipt['record']['archive_sha256'])
            self.assertEqual({p.name for p in reports[0].parent.iterdir()}, {reports[0].name})
            previous = reports[0].read_bytes()
            again = command([sys.executable, str(kit), 'guide', '--archive', str(d / 'snapshot.age')], env=env)
            self.assertIn(b'wiederverwendet', again.stdout)
            self.assertEqual(reports[0].read_bytes(), previous)
            downloads = home / 'Downloads'
            downloads.mkdir(exist_ok=True)
            shutil.copy2(kit, downloads / 'hnc-pruefung.pyz')
            shutil.copy2(d / 'snapshot.age', downloads / 'hnc-pki-snapshot.tar.age')
            collected = command([sys.executable, str(downloads / 'hnc-pruefung.pyz'), 'workspace'], env=env)
            workspace = home / 'HNC-KEY-SETUP'
            self.assertIn(str(workspace).encode(), collected.stdout)
            self.assertEqual({p.name for p in workspace.iterdir()},
                             {'hnc-pruefung.pyz', 'hnc-pki-snapshot.tar.age', 'dashboard-nachweis.json'})
            original = (workspace / 'dashboard-nachweis.json').read_bytes()
            repeated = command([sys.executable, str(workspace / 'hnc-pruefung.pyz'), 'workspace'], env=env)
            self.assertIn(b'wiederverwendet', repeated.stdout)
            self.assertEqual((workspace / 'dashboard-nachweis.json').read_bytes(), original)
            relocated = d / 'relocated-home'
            relocated_keys = relocated / 'HNC_BK' / 'HNC-Schluessel'
            relocated_keys.mkdir(parents=True)
            for name in ('backup.key', 'signing.key', 'signing.pub'):
                shutil.copy2(d / name, relocated_keys / name)
            (relocated / 'Downloads').mkdir()
            shutil.copy2(d / 'snapshot.age', relocated / 'Downloads/hnc-pki-snapshot.tar.age')
            relocated_env = dict(env, HOME=str(relocated))
            found = command([sys.executable, str(kit), 'workspace', '--archive-sha256',
                             receipt['record']['archive_sha256']], env=relocated_env)
            self.assertIn(str(relocated_keys).encode(), found.stdout)
            self.assertTrue((relocated / 'HNC-KEY-SETUP' / receipt['record']['archive_sha256'] /
                             'dashboard-nachweis.json').is_file())
            numbered = downloads / 'hnc-pki-snapshot.tar.age-2'
            shutil.copy2(d / 'snapshot.age', numbered)
            (downloads / 'hnc-pki-snapshot.tar.age').write_bytes(b'different')
            digest = receipt['record']['archive_sha256']
            args = [sys.executable, str(kit), 'workspace', '--archive-sha256']
            selected = command([*args, digest, '--keys-dir', str(good)], env=env)
            self.assertIn(str(numbered).encode(), selected.stdout)
            self.assertTrue((workspace / digest / 'dashboard-nachweis.json').is_file())
            missing = subprocess.run([*args, '0' * 64], env=env, capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            ambiguous = subprocess.run(args[:-1], env=env, capture_output=True)
            self.assertIn(b'Mehrere Sicherungen', ambiguous.stderr)
            numbered.unlink()
            rejected = subprocess.run([sys.executable, str(workspace / 'hnc-pruefung.pyz'), 'workspace'],
                                      env=env, capture_output=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual((workspace / 'dashboard-nachweis.json').read_bytes(), original)
            before = (good / 'backup.key').read_bytes()
            rejected = subprocess.run([sys.executable, str(kit), 'new-keys'], env=env, capture_output=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual((good / 'backup.key').read_bytes(), before)
            (d / 'snapshot.age').write_bytes(b'broken')
            failed = subprocess.run([sys.executable, 'hnc-backup-pruefen.py', 'verify', '--archive', 'snapshot.age',
                                     '--output', 'bad.json'], cwd=d, capture_output=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse((d / 'bad.json').exists())
