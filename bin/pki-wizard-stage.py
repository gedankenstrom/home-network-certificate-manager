"""Prepare the protected setup from a separately signed backup receipt."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile

PROOF = Path('/etc/cert-manager/pki-wizard-proof')


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def inputs(receipt, public):
    if (not isinstance(receipt, str) or not isinstance(public, str) or
            len(receipt) > 4096 or len(public) > 4096 or
            not re.fullmatch(r'-----BEGIN PUBLIC KEY-----[\sA-Za-z0-9+/=]+-----END PUBLIC KEY-----\s*', public)):
        raise ValueError('Nur signierter Prüfbericht und öffentlicher Prüfschlüssel sind erlaubt.')
    value = json.loads(receipt)
    if not isinstance(value, dict) or set(value) != {'record', 'signature'}:
        raise ValueError('Ungültiger Prüfbericht.')
    record = value['record']
    if (not isinstance(record, dict) or set(record) != {'version', 'archive_sha256', 'root_sha256',
            'file_count', 'verified_at', 'check'} or record['version'] != 1 or record['check'] != 'age-manifest'
            or not re.fullmatch('[0-9a-f]{64}', str(record['archive_sha256']))
            or not re.fullmatch('[0-9A-F]{64}', str(record['root_sha256']))
            or type(record['file_count']) is not int or record['file_count'] < 1
            or type(record['verified_at']) is not int or not base64.b64decode(value['signature'], validate=True)):
        raise ValueError('Ungültiger Prüfbericht.')


def key_fingerprint(path):
    der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', str(path), '-outform', 'DER'],
                                  stderr=subprocess.DEVNULL, timeout=30)
    return hashlib.sha256(der).hexdigest()


def layout_arguments(step, password, uid, gid, journal):
    common = ['--step-directory', str(step), '--service-uid', str(uid),
              '--service-gid', str(gid), '--journal', str(journal)]
    if password == step / 'secrets/password':
        common.append('--include-internal-password')
    elif password.is_relative_to(step):
        raise ValueError('Interner Passwortpfad benötigt einen gesonderten Rechteplan.')
    return common


def preview(receipt, public):
    if os.geteuid() != 0:
        raise ValueError('Root erforderlich.')
    inputs(receipt, public)
    setup = module('pki-protected-setup.py')
    backup = module('pki-wizard-backup.py')
    if setup.BASE.exists() or setup.STAGE.exists() or PROOF.exists() or PROOF.is_symlink():
        raise ValueError('Vorhandene Einrichtung wird nicht überschrieben.')
    if backup.public_status()['phase'] != 'ready':
        raise ValueError('Keine geprüfte Sicherung vorhanden.')
    approval = module('pki-production-approval.py')
    approval.protected(PROOF.parent, 0, directory=True)
    approval.protected(backup.ARCHIVE, 0)
    with tempfile.TemporaryDirectory(prefix='hnc-proof-', dir='/root') as temp:
        folder = Path(temp)
        report, key = folder / 'receipt.json', folder / 'signing.pub'
        report.write_text(receipt)
        key.write_text(public)
        report.chmod(0o600)
        key.chmod(0o600)
        proof = approval.load_receipt(report, backup.ARCHIVE, key, 0)
        fingerprint = key_fingerprint(key)
    settings = setup.discover_host()
    step = Path(settings['step'])
    vault = module('pki-snapshot-backup.py')
    root_name, _, _ = vault.active_ca_files(json.loads((step / 'config/ca.json').read_text()))
    root = step / Path(root_name).relative_to('step')
    if approval.transition.fingerprint(root.read_bytes()) != proof['root_sha256']:
        raise ValueError('Sicherung gehört nicht zur aktuellen Root-CA.')
    setup.module('pki-publish-production-status.py').preflight.preflight(
        settings['container'], step, settings['url'], proof['root_sha256'])
    uid, gid = setup.service_ids(settings['container'])
    journal = Path('/root') / ('hnc-pki-layout-' + secrets.token_hex(16) + '.json')
    common = layout_arguments(step, Path(settings['password']), uid, gid, journal)
    tool = ['/usr/bin/python3', str(setup.PROJECT / 'bin/pki-step-layout.py')]
    output = subprocess.check_output([*tool, 'plan', *common], text=True, timeout=60)
    match = re.search(r'Rechteplan SHA-256: ([0-9a-f]{64})', output)
    if not match:
        raise ValueError('Rechteplan fehlt.')
    data = {'archive': sha(backup.ARCHIVE), 'receipt': hashlib.sha256(receipt.encode()).hexdigest(),
            'key': fingerprint, 'settings': settings, 'layout': match[1]}
    digest = hashlib.sha256(approval.encode(data)).hexdigest()
    return digest, fingerprint, settings, common, tool, match[1]


def apply(receipt, public, expected, confirmed):
    if confirmed is not True or not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('Bestätigung erforderlich.')
    digest, fingerprint, settings, common, tool, layout = preview(receipt, public)
    if digest != expected:
        raise ValueError('Einrichtungsplan wurde verändert.')
    setup = module('pki-protected-setup.py')
    backup = module('pki-wizard-backup.py')
    approval = setup.module('pki-host-migration.py').approval
    journal = Path(common[7])
    PROOF.mkdir(mode=0o700)
    changed = False
    try:
        # Keep a stable, root-owned copy for the subsequent approval plan.
        with backup.ARCHIVE.open('rb') as src, (PROOF / 'snapshot.tar.age').open('xb') as dst:
            os.chmod(PROOF / 'snapshot.tar.age', 0o600)
            shutil.copyfileobj(src, dst, 1024 * 1024)
        approval.write_new(PROOF / 'receipt.json', receipt.encode(), 0)
        approval.write_new(PROOF / 'signing.pub', public.encode(), 0)
        proof = approval.load_receipt(PROOF / 'receipt.json', PROOF / 'snapshot.tar.age', PROOF / 'signing.pub', 0)
        backup.save_verified_recipient(PROOF, proof, backup.public_status())
        if sha(PROOF / 'snapshot.tar.age') != sha(backup.ARCHIVE):
            raise ValueError('Sicherung wurde verändert.')
        approval.write_new(PROOF / 'pending.json', approval.encode({
            'common': common, 'layout': layout}), 0)
        subprocess.run([*tool, 'apply', *common, '--confirm', 'APPLY ' + layout], check=True, timeout=60)
        changed = True
        approval.write_new(PROOF / 'layout-journal-path.txt', (str(journal) + '\n').encode(), 0)
        args = argparse.Namespace(step_directory=Path(settings['step']), container=settings['container'],
                                  ca_url=settings['url'], password_file=Path(settings['password']),
                                  archive=PROOF / 'snapshot.tar.age', receipt=PROOF / 'receipt.json',
                                  public_key=PROOF / 'signing.pub')
        setup.stage(args)
    except Exception:
        if changed:
            result = subprocess.run([*tool, 'restore', *common, '--confirm', 'RESTORE ' + layout],
                                    capture_output=True, timeout=60)
            if result.returncode:
                raise ValueError('Rechte-Rückweg fehlgeschlagen. Journal: ' + str(journal))
        shutil.rmtree(PROOF)
        raise
    # A completed stage must never trigger permission rollback if cleanup fails.
    try:
        (PROOF / 'pending.json').unlink()
    except OSError:
        pass  # The boot recovery check will require an administrator to inspect it.
    return {'prepared': True}


def recover():
    """Recover an interrupted permission change on boot; never overwrite a staged plan."""
    pending = PROOF / 'pending.json'
    if not pending.exists():
        return
    setup = module('pki-protected-setup.py')
    approval = setup.module('pki-host-migration.py').approval
    approval.protected(pending, 0, private=True)
    record = json.loads(pending.read_bytes())
    common, layout = record['common'], record['layout']
    if (not isinstance(common, list) or len(common) not in (8, 9)
            or (len(common) == 9 and common[8] != '--include-internal-password')
            or common[:8:2] != ['--step-directory', '--service-uid', '--service-gid', '--journal']
            or not re.fullmatch('[0-9a-f]{64}', layout)
            or not re.fullmatch(r'/root/hnc-pki-layout-[0-9a-f]{32}\.json', common[7])):
        raise ValueError('Rechtejournal ungültig.')
    if setup.STAGE.exists() or setup.BASE.exists():
        raise ValueError('Unterbrochene Einrichtung mit vorhandenen Plänen. Administration prüfen lassen.')
    journal = Path(common[7])
    if journal.exists():
        tool = ['/usr/bin/python3', str(setup.PROJECT / 'bin/pki-step-layout.py')]
        subprocess.run([*tool, 'restore', *common, '--confirm', 'RESTORE ' + layout], check=True, timeout=60)
    shutil.rmtree(PROOF)


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0 or sys.argv[1:] != ['recover']:
        sys.exit(1)
    try:
        recover()
    except Exception:
        print('Geschützte Einrichtungswiederherstellung prüfen.', file=sys.stderr)
        sys.exit(1)
