#!/usr/bin/env python3
"""Root-only, fixed-scope backup job for the managed installation wizard."""
import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

PRIVATE = Path('/var/lib/cert-manager/pki-wizard-private')
PUBLIC = Path('/var/lib/cert-manager/pki-wizard-download')
REQUEST = PRIVATE / 'request.json'
JOURNAL = PRIVATE / 'resume.json'
STATE = PUBLIC / 'state.json'
ARCHIVE = PUBLIC / 'snapshot.tar.age'
UNIT = 'cert-manager-pki-wizard-backup.service'


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def recipient_ok(value):
    return isinstance(value, str) and re.fullmatch(r'age1[a-z0-9]{58}', value) is not None


def save_verified_recipient(directory, proof, status):
    """Call only after load_receipt verified this exact snapshot."""
    digest = proof['archive_sha256']
    if (status.get('phase') != 'ready' or status.get('archive_sha256') != digest
            or not re.fullmatch('[0-9a-f]{64}', digest)
            or not recipient_ok(status.get('recipient'))):
        raise ValueError('Sicherungsauftrag und geprüfter Nachweis stimmen nicht überein.')
    write_json(directory / 'backup-recipient.json',
               {'archive_sha256': digest, 'recipient': status['recipient']})


def write_json(path, value, mode=0o600):
    tmp = path.with_name('.' + path.name + '-' + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        tmp.unlink(missing_ok=True)


def state(phase, detail=None, recipient=None, archive_sha256=None, request_id=None, services_restored=None):
    value = {'phase': phase, 'updated': int(time.time())}
    if request_id is None and REQUEST.exists():
        request_id = read_private(REQUEST).get('request_id')
    if request_id is None and STATE.exists():
        request_id = public_status().get('request_id')
    if isinstance(request_id, str) and re.fullmatch(r'[0-9a-f]{32}', request_id):
        value['request_id'] = request_id
    if isinstance(services_restored, bool):
        value['services_restored'] = services_restored
    elif phase in ('stopping', 'copying', 'restarting', 'encrypting', 'verifying'):
        value['services_restored'] = phase in ('encrypting', 'verifying')
    if detail:
        value['detail'] = detail
    if phase == 'ready' and recipient_ok(recipient):
        value['recipient'] = recipient
    if phase == 'ready' and isinstance(archive_sha256, str) and re.fullmatch(r'[0-9a-f]{64}', archive_sha256):
        value['archive_sha256'] = archive_sha256
    write_json(STATE, value, 0o640)
    # The directory has the cert-manager setgid group.
    os.chmod(STATE, 0o640)


def directories():
    import grp
    gid = grp.getgrnam('cert-manager').gr_gid
    for path, mode, group in ((PRIVATE, 0o700, 0), (PUBLIC, 0o2750, gid)):
        for parent in path.parents:
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('unsafe_parent')
        path.mkdir(mode=mode, parents=True, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
            raise ValueError('unsafe_directory')
        os.chown(path, 0, group)
        os.chmod(path, mode)


def read_private(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError('unsafe_request')
    return json.loads(path.read_text())


def request_start(recipient, confirmed, request_id=None):
    """Called only by the root setup socket. No caller-supplied paths or commands."""
    if os.geteuid() != 0 or confirmed is not True or not recipient_ok(recipient):
        raise ValueError('invalid_request')
    if request_id is None:
        request_id = secrets.token_hex(16)
    if not isinstance(request_id, str) or not re.fullmatch(r'[0-9a-f]{32}', request_id):
        raise ValueError('invalid_request_id')
    directories()
    fd = os.open(PRIVATE / 'start.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return start_locked(recipient, request_id)


def start_locked(recipient, request_id):
    previous = public_status()
    if previous.get('request_id') == request_id:
        if REQUEST.exists() and read_private(REQUEST).get('recipient') != recipient:
            raise ValueError('request_mismatch')
        if previous.get('recipient') and previous['recipient'] != recipient:
            raise ValueError('request_mismatch')
        return previous
    history = PRIVATE / 'requests'
    history.mkdir(mode=0o700, exist_ok=True)
    if history.is_symlink() or history.stat().st_uid != 0 or history.stat().st_mode & 0o077:
        raise ValueError('unsafe_history')
    if (history / request_id).exists() or (history / request_id).is_symlink():
        raise ValueError('request_already_used')
    if JOURNAL.exists():
        raise ValueError('recovery_required')
    result = subprocess.run(['systemctl', 'show', UNIT, '--property=ActiveState', '--value'],
                            capture_output=True, text=True, timeout=10)
    if result.returncode or result.stdout.strip() not in ('inactive', 'failed'):
        raise ValueError('busy')
    fd = os.open(history / request_id, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    directory = os.open(history, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    fd = os.open(REQUEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump({'recipient': recipient, 'request_id': request_id}, stream)
    try:
        state('queued', request_id=request_id)
        subprocess.run(['systemctl', 'start', '--no-block', UNIT], check=True, timeout=20)
    except Exception:
        REQUEST.unlink(missing_ok=True)
        state('failed', 'start', request_id=request_id)
        raise
    return {'phase': 'queued', 'request_id': request_id}


def public_status():
    if not STATE.exists():
        return {'phase': 'idle'}
    info = STATE.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('unsafe_state')
    value = json.loads(STATE.read_text())
    if value.get('phase') not in ('idle', 'queued', 'checking', 'stopping', 'copying',
                                   'restarting', 'encrypting', 'verifying', 'ready', 'failed'):
        raise ValueError('invalid_state')
    result = {k: value[k] for k in ('phase', 'detail', 'updated') if k in value}
    if re.fullmatch(r'[0-9a-f]{32}', str(value.get('request_id', ''))):
        result['request_id'] = value['request_id']
    if isinstance(value.get('services_restored'), bool):
        result['services_restored'] = value['services_restored']
    if value['phase'] == 'ready' and recipient_ok(value.get('recipient')):
        result['recipient'] = value['recipient']
    if value['phase'] == 'ready' and re.fullmatch(r'[0-9a-f]{64}', str(value.get('archive_sha256', ''))):
        result['archive_sha256'] = value['archive_sha256']
    return result


def preflight():
    if not all(shutil.which(tool) for tool in ('age', 'age-keygen', 'docker', 'systemctl')):
        return {'ready': False, 'reason': 'tools'}
    try:
        helper = module('pki-test-host-backup.py')
        _, sources = helper.inspect()
        helper.check_space(sources)
        if any(helper.active(unit) for unit in ('cert-manager-renew.service', 'npm-token-refresh.service')):
            return {'ready': False, 'reason': 'busy'}
        return {'ready': True}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'ready': False, 'reason': 'layout'}


def recover(cleanup=False):
    if JOURNAL.exists():
        helper = module('pki-test-host-backup.py')
        helper.resume(read_private(JOURNAL))
        JOURNAL.unlink()
    # Only the fixed, private staging directory belongs to this job.
    if cleanup:
        if (PRIVATE / 'snapshot').exists():
            shutil.rmtree(PRIVATE / 'snapshot')
        REQUEST.unlink(missing_ok=True)


def verify_with_ephemeral(archive, identity):
    # The temporary identity is a Linux memory file, never a persistent key file.
    fd = os.memfd_create('hnc-backup-check', flags=0)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, identity)
        os.lseek(fd, 0, os.SEEK_SET)
        vault = module('pki-snapshot-backup.py')
        proc = subprocess.Popen(['age', '-d', '-i', f'/proc/{os.getpid()}/fd/{fd}', str(archive)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            count = vault.verify_stream(proc.stdout)
            while proc.stdout.read(1024 * 1024):
                pass
            if proc.wait():
                raise ValueError('verification')
            return count
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        os.close(fd)


def run():
    # A backup stops services. Exclude CA switching for the entire snapshot.
    host = module('pki-host-migration.py')
    base = host.BASE
    try:
        with contextlib.ExitStack() as stack:
            if base.exists():
                host.approval.protected(base, 0, directory=True, private=True)
                stack.enter_context(host.locked(base))
                if any((base / name).exists() or (base / name).is_symlink() for name in
                       ('full-migration', 'migration-journal', 'execute-request.json')):
                    raise ValueError('migration_active')
            if module('pki-maintenance-gate.py').read():
                raise ValueError('maintenance_active')
            run_locked()
    except Exception:
        state('failed', 'recovery' if JOURNAL.exists() else 'backup', services_restored=not JOURNAL.exists())
        REQUEST.unlink(missing_ok=True)
        raise


def run_locked():
    if os.geteuid() != 0:
        raise ValueError('root_required')
    os.umask(0o077)
    directories()
    recipient = read_private(REQUEST).get('recipient')
    if not recipient_ok(recipient) or JOURNAL.exists():
        raise ValueError('invalid_request')
    # Validate the age checksum before stopping any service.
    subprocess.run(['age', '-r', recipient], input=b'hnc-recipient-check',
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=30)
    helper = module('pki-test-host-backup.py')
    vault = module('pki-snapshot-backup.py')
    snapshot = PRIVATE / 'snapshot'
    tmp_archive = PRIVATE / 'snapshot.tar.age'
    recipients = PRIVATE / 'recipients.txt'
    try:
        state('checking')
        objects, sources = helper.inspect()
        helper.check_space(sources)
        for unit in ('cert-manager-renew.service', 'npm-token-refresh.service'):
            if helper.active(unit):
                raise ValueError('busy')
        units = [u for u in (helper.AGENT, *helper.TIMERS) if helper.active(u)]
        record = {'containers': {n: obj['Id'] for n, obj in objects.items()}, 'units': units}
        write_json(JOURNAL, record)
        snapshot.mkdir(mode=0o700)
        for part in vault.PARTS:
            (snapshot / part).mkdir(mode=0o700)
        try:
            state('stopping')
            for unit in units:
                subprocess.run(['systemctl', 'stop', unit], check=True, timeout=90)
            for unit in ('cert-manager-renew.service', 'npm-token-refresh.service'):
                if helper.active(unit):
                    raise ValueError('busy')
            # Keep the dashboard, proxy and DNS online for status and downloads.
            for name in ('step-ca',):
                subprocess.run(['docker', 'stop', '--time', '60', name], check=True, timeout=90,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            state('copying')
            metadata = {}
            online = module('pki-online-copy.py')
            live = {target: source for target, source in sources.items()
                    if target in ('npm', 'npm-letsencrypt', 'manager/technitium')}
            initial = {target: online.scan(source) for target, source in live.items()}
            sqlite_snapshots = {}
            for target, source in sources.items():
                if target in ('npm', 'npm-letsencrypt', 'manager/technitium'):
                    sqlite_snapshots[target] = online.copy_live(
                        source, snapshot / target, target, metadata, helper.copy_tree)
                else:
                    helper.copy_tree(source, snapshot / target, target, metadata)
            for target, source in live.items():
                online.validate_unchanged(initial[target], online.scan(source), sqlite_snapshots[target])
            extras = [Path('/etc/cert-manager'), Path('/opt/cert-manager/.env'),
                      helper.ca_password(objects)]
            extras += sorted(Path('/etc/systemd/system').glob('cert-manager*'))
            extras += sorted(Path('/etc/systemd/system').glob('npm-token-refresh*'))
            for source in extras:
                if source.exists() and not source.is_symlink():
                    logical = 'manager/host' + str(source)
                    helper.copy_tree(source, snapshot / logical, logical, metadata)
            helper.write_private(snapshot / 'manager/docker-inspect.json', json.dumps(objects).encode())
            helper.write_private(snapshot / 'manager/restore-metadata.json', json.dumps(metadata).encode())
        finally:
            state('restarting')
            recover()
        # A second, ephemeral recipient verifies the encrypted stream without storing
        # an offline private identity on the host. This does not prove offline custody.
        generated = subprocess.run(['age-keygen'], capture_output=True, check=True, timeout=30)
        match = re.search(rb'# public key: (age1[a-z0-9]{58})', generated.stdout)
        if not match:
            raise ValueError('keygen')
        helper.write_private(recipients, (recipient + '\n' + match[1].decode() + '\n').encode())
        state('encrypting')
        vault.create(snapshot, recipients, tmp_archive, 0)
        state('verifying')
        count = verify_with_ephemeral(tmp_archive, generated.stdout)
        del generated
        # Publish only ciphertext; preserve a previous successful backup on failure.
        import grp
        os.chown(tmp_archive, 0, grp.getgrnam('cert-manager').gr_gid)
        os.chmod(tmp_archive, 0o640)
        os.replace(tmp_archive, ARCHIVE)
        digest = hashlib.sha256()
        with ARCHIVE.open('rb') as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        state('ready', str(count), recipient, digest.hexdigest(), services_restored=True)
    except BaseException:
        state('failed', 'backup')
        raise
    finally:
        if JOURNAL.exists():
            recover()
        if snapshot.exists():
            shutil.rmtree(snapshot)
        for path in (REQUEST, tmp_archive, recipients):
            path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'recover'))
    args = parser.parse_args()
    if os.geteuid() != 0:
        return 1
    try:
        if args.action == 'recover':
            if PRIVATE.exists():
                try:
                    recover(cleanup=True)
                except Exception:
                    state('failed', 'recovery', services_restored=False)
                    raise
                current = public_status()
                if current['phase'] not in ('idle', 'ready', 'failed') or current.get('detail') == 'recovery':
                    state('failed', 'interrupted', services_restored=True)
        else:
            run()
    except Exception:
        print('PKI-Wizard-Sicherung fehlgeschlagen. Geschützten Dienststatus prüfen.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
