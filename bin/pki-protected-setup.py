#!/usr/bin/env python3
"""Activate a root-staged, independently verified PKI setup. Never migrate a CA."""
import importlib.util
import argparse
import grp
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import pwd
import re
import secrets
import socket
from urllib.parse import urlsplit

BASE = Path('/etc/cert-manager/pki-production')
STAGE = Path('/etc/cert-manager/pki-setup')
STATUS_DIR = Path('/etc/cert-manager/pki-status')
PROJECT = Path(__file__).resolve().parents[1]
UNITS = ('cert-manager-pki-approval.socket', 'cert-manager-pki-approval@.service',
         'cert-manager-pki-migrate.service', 'cert-manager-pki-recovery.service')
FILES = ('config.json', 'migration.json', 'production-plan.json')


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def ctl(*args):
    return subprocess.run(['systemctl', *args], capture_output=True, text=True, timeout=90)


def unit_state(unit):
    result = ctl('show', unit, '--property=LoadState,ActiveState,UnitFileState')
    fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    if fields.get('LoadState') == 'not-found':
        return 'missing'
    if result.returncode or not fields:
        return 'unknown'
    return 'active' if fields.get('ActiveState') == 'active' else 'inactive'


def enabled_state(unit):
    result = ctl('is-enabled', unit)
    state = result.stdout.strip()
    return {'enabled': 'enabled', 'disabled': 'disabled', 'not-found': 'missing'}.get(state, 'unknown')


def verify_socket():
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(180)
        connection.connect('/run/cert-manager-pki-approval.sock')
        connection.sendall(b'{"action":"csr-status"}\n')
        with connection.makefile('rb') as stream:
            raw = stream.readline(4097)
    if len(raw) > 4096 or json.loads(raw).get('available') is not True:
        raise ValueError('Freigabedienst antwortet nicht korrekt.')


def exists(path):
    try:
        path.lstat()
        return 'present'
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'unknown'


def verified_recipient(base, approval):
    plan = json.loads(approval.protected(base / 'production-plan.json', 0, private=True).read_bytes())
    folder = Path(plan['paths']['archive']).parent
    if not (folder == Path('/etc/cert-manager/pki-wizard-proof') or
            (folder.parent == base and re.fullmatch('prepared-[0-9a-f]{32}', folder.name))):
        return None
    record = json.loads(approval.protected(folder / 'backup-recipient.json', 0, private=True).read_bytes())
    if (isinstance(record, dict) and record.get('archive_sha256') == plan['archive_sha256']
            and re.fullmatch('[0-9a-f]{64}', plan['archive_sha256'])
            and re.fullmatch('age1[a-z0-9]{58}', record.get('recipient', ''))):
        return record['recipient']
    return None


def status():
    socket = unit_state(UNITS[0])
    recovery = enabled_state(UNITS[3])
    stage = exists(STAGE)
    base = exists(BASE)
    result = {'socket': socket, 'recovery': recovery, 'configuration': base, 'stage': stage}
    if base == 'present':
        try:
            recipient = verified_recipient(BASE, module('pki-production-approval.py'))
            if recipient:
                result['verified_recipient'] = recipient
        except (OSError, ValueError, KeyError, TypeError):
            pass  # Older plans have no recipient binding.
    if base == 'missing' and stage == 'missing':
        try:
            result['suggested'] = discover_host()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass
    return result


def discover_host():
    """Return only non-secret settings for a single running Step-CA mount."""
    ids = subprocess.check_output(['docker', 'ps', '-q'], timeout=20).decode().split()
    matches = []
    for ident in ids:
        info = json.loads(subprocess.check_output(['docker', 'inspect', ident], timeout=20))[0]
        mounts = info.get('Mounts', [])
        steps = [m for m in mounts if m.get('Destination') == '/home/step']
        if len(steps) == 1:
            matches.append(info)
    if len(matches) != 1:
        raise ValueError('CA nicht eindeutig.')
    info = matches[0]
    layout = module('pki-test-host-backup.py')
    step = layout.mount_source(info, '/home/step')
    password = layout.ca_password({'step-ca': info})
    batch = module('pki-renew-batch.py')
    address = urlsplit(batch.settings(batch.NPM_ENV).get('ACME_SERVER_URL', ''))
    if address.scheme != 'https' or not address.hostname or address.username or address.password:
        raise ValueError('CA-Adresse nicht eindeutig.')
    return {'step': str(step), 'container': info['Name'].lstrip('/'), 'password': str(password),
            'url': 'https://' + address.netloc}


def validate_stage():
    if os.geteuid() != 0:
        raise ValueError('Root erforderlich.')
    host = module('pki-host-migration.py')
    approval = host.approval
    approval.protected(STAGE, 0, directory=True, private=True)
    for name in FILES:
        approval.protected(STAGE / name, 0, private=True)
    # A staged transition must refer to persistent, root-controlled inputs.
    try:
        plan, digest = approval.recheck(STAGE / 'production-plan.json', 0)
    except Exception as error:
        raise SetupProblem('backup_or_plan') from error
    try:
        module('pki-host-batch-preflight.py').inspect_batch(STAGE, require_approval=False)
    except Exception as error:
        raise SetupProblem('host_preflight') from error
    for unit in UNITS:
        installed = approval.protected(Path('/etc/systemd/system') / unit, 0)
        if installed.read_bytes() != (PROJECT / 'systemd' / (unit + '.example')).read_bytes():
            raise SetupProblem('unit_mismatch')
    return digest


class SetupProblem(ValueError):
    pass


def service_ids(container):
    # Docker's ps output must include PID on some hosts.
    top = subprocess.check_output(['docker', 'top', container, '-eo', 'pid,uid,gid,comm'],
                                  timeout=30, text=True, stderr=subprocess.PIPE)
    matches = [line.split() for line in top.splitlines()[1:] if line.split()[-1:] == ['step-ca']]
    if len(matches) != 1 or len(matches[0]) != 4:
        raise ValueError('Dienstkennung der CA ist nicht eindeutig.')
    uid, gid = map(int, matches[0][1:3])
    if uid <= 0 or gid <= 0:
        raise ValueError('CA muss mit einer unprivilegierten Dienstkennung laufen.')
    return uid, gid


def prepare_layout(args):
    """Use the existing journalled permission tool only after backup verification."""
    host = module('pki-host-migration.py')
    approval = host.approval
    step = args.step_directory.absolute()
    password = args.password_file.absolute()
    internal_password = password == step / 'secrets/password'
    if password.is_relative_to(step) and not internal_password:
        raise ValueError('Interner Passwortpfad benötigt einen gesonderten Rechteplan.')
    checked = [step, step / 'config', step / 'certs', step / 'secrets']
    if internal_password:
        checked.append(password)
    if all((p.stat().st_uid == 0 and not p.stat().st_mode & 0o022)
           for p in checked):
        return None
    if not args.apply_layout:
        raise ValueError('CA-Dateirechte müssen zuerst geschützt werden.')
    for path in (args.archive, args.receipt, args.public_key):
        approval.protected(path.absolute(), 0)
    proof = approval.load_receipt(args.receipt.absolute(), args.archive.absolute(), args.public_key.absolute(), 0)
    pre = module('pki-publish-production-status.py').preflight
    pre.preflight(args.container, step, args.ca_url, proof['root_sha256'])
    uid, gid = service_ids(args.container)
    journal = Path('/root') / ('hnc-pki-layout-' + secrets.token_hex(16) + '.json')
    common = ['--step-directory', str(step), '--service-uid', str(uid), '--service-gid', str(gid), '--journal', str(journal)]
    if internal_password:
        common.append('--include-internal-password')
    tool = [sys.executable, str(PROJECT / 'bin/pki-step-layout.py')]
    output = subprocess.check_output([*tool, 'plan', *common], text=True, timeout=60)
    digest = output.splitlines()[0].split()[-1]
    if len(digest) != 64 or not sys.stdin.isatty():
        raise ValueError('Interaktive Bestätigung des Rechteplans erforderlich.')
    print('Die CA-Dateirechte werden für die geschützte Wartung angepasst. Journal:', journal, flush=True)
    if input('Zur Bestätigung RECHTE ' + digest + ' eingeben: ') != 'RECHTE ' + digest:
        raise ValueError('Rechteänderung nicht bestätigt.')
    subprocess.run([*tool, 'apply', *common, '--confirm', 'APPLY ' + digest], check=True, timeout=60)
    return tool, common, digest, journal


def stage(args):
    """Prepare a baseline using an independently signed backup receipt.

    The administrator selects host settings and protected evidence. No live CA
    files or services are changed. The staged plan is not a migration approval.
    """
    if os.geteuid() != 0 or PROJECT != Path('/opt/cert-manager'):
        raise ValueError('Installierte Host-Version und Root erforderlich.')
    if BASE.exists() or BASE.is_symlink() or STAGE.exists() or STAGE.is_symlink():
        raise ValueError('Vorhandene Einrichtung wird nicht überschrieben.')
    host = module('pki-host-migration.py')
    approval = host.approval
    step = args.step_directory.absolute()
    for folder in (step, step / 'config', step / 'certs', step / 'secrets'):
        approval.protected(folder, 0, directory=True)
    ca_file = approval.protected(step / 'config/ca.json', 0)
    config = json.loads(ca_file.read_bytes())
    root, intermediate, key = host.active_ca_paths(config, step)
    approval.protected(root, 0)
    approval.protected(intermediate, 0)
    approval.protected(key, 0)
    password = approval.protected(args.password_file.absolute(), 0)
    for path in (args.archive, args.receipt, args.public_key):
        approval.protected(path.absolute(), 0)
    if host.key_public(key, password) != approval.transition.openssl('x509', '-in', intermediate, '-pubkey', '-noout'):
        raise ValueError('Zwischenstellen-Schlüssel passt nicht.')
    module('pki-publish-production-status.py').preflight.preflight(args.container, step, args.ca_url)
    STAGE.mkdir(mode=0o700)
    try:
        def write(name, data):
            approval.write_new(STAGE / name, data, 0)
        write('candidate.key', key.read_bytes())
        write('password', password.read_bytes())
        settings = {'step_directory': str(step), 'container': args.container, 'ca_url': args.ca_url}
        write('config.json', approval.encode(settings))
        write('migration.json', approval.encode({**settings, 'candidate_key': str(STAGE / 'candidate.key'), 'password_file': str(STAGE / 'password')}))
        transition = STAGE / 'transition'
        approval.transition.prepare(root, root, intermediate, transition)
        batch = module('pki-renew-batch.py')
        agent = batch.settings(batch.AGENT_ENV).get('HOST_AGENT_TLS_NAME')
        uid = pwd.getpwnam('cert-manager').pw_uid
        write('batch.json', batch.encode(batch.all_plan_data(transition, batch.ACME_HOME, agent, uid)))
        paths = {'transition': transition, 'ca_config': ca_file, 'current_root': root,
                 'batch': STAGE / 'batch.json', 'archive': args.archive.absolute(),
                 'receipt': args.receipt.absolute(), 'public_key': args.public_key.absolute()}
        write('production-plan.json', approval.encode(approval.plan_data(paths, 0)))
        module('pki-host-batch-preflight.py').inspect_batch(STAGE, require_approval=False)
    except Exception:
        shutil.rmtree(STAGE)
        raise


def activate(expected):
    """Install only a verified root-owned bundle; never replace an existing setup."""
    if PROJECT != Path('/opt/cert-manager') or os.geteuid() != 0:
        raise ValueError('Installierte Host-Version und Root erforderlich.')
    if BASE.exists() or BASE.is_symlink():
        raise ValueError('Vorhandene Einrichtung wird nicht überschrieben.')
    if validate_stage() != expected:
        raise ValueError('Der vorbereitete Plan wurde verändert.')
    if ctl('is-active', UNITS[0]).returncode == 0 or ctl('is-enabled', UNITS[0]).returncode == 0:
        raise ValueError('Freigabedienst läuft bereits. Einrichtung prüfen.')
    if ctl('is-enabled', UNITS[3]).returncode == 0:
        raise ValueError('Wiederherstellung ist bereits aktiviert. Einrichtung prüfen.')
    created = False
    status_created = False
    enabled_recovery = enabled_socket = False
    try:
        BASE.mkdir(mode=0o700)
        created = True
        for name in FILES:
            fd = os.open(BASE / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as out, (STAGE / name).open('rb') as src:
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
        module('pki-host-batch-preflight.py').inspect_batch(BASE, require_approval=False)
        status_dir = STATUS_DIR
        if not status_dir.exists() and not status_dir.is_symlink():
            status_dir.mkdir(mode=0o750)
            status_created = True
            os.chown(status_dir, 0, grp.getgrnam('cert-manager').gr_gid)
        else:
            module('pki-host-migration.py').approval.protected(status_dir, 0, directory=True)
        if ctl('daemon-reload').returncode:
            raise ValueError('Systemd konnte nicht neu geladen werden.')
        # Set flags before calls to cover partial systemctl failures.
        enabled_recovery = True
        if ctl('enable', UNITS[3]).returncode:
            raise ValueError('Wiederherstellung konnte nicht aktiviert werden.')
        enabled_socket = True
        if ctl('enable', '--now', UNITS[0]).returncode or unit_state(UNITS[0]) != 'active':
            raise ValueError('Freigabedienst konnte nicht gestartet werden.')
        verify_socket()
        if enabled_state(UNITS[3]) != 'enabled':
            raise ValueError('Wiederherstellung ist nicht aktiviert.')
        return {'configured': True}
    except Exception:
        rollback_ok = True
        if enabled_socket:
            try:
                rollback_ok = ctl('disable', '--now', UNITS[0]).returncode == 0
            except (OSError, subprocess.SubprocessError):
                rollback_ok = False
        if enabled_recovery:
            try:
                rollback_ok = ctl('disable', UNITS[3]).returncode == 0 and rollback_ok
            except (OSError, subprocess.SubprocessError):
                rollback_ok = False
        if created and rollback_ok:
            for name in FILES:
                (BASE / name).unlink(missing_ok=True)
            BASE.rmdir()
        if status_created and rollback_ok:
            STATUS_DIR.rmdir()
        if not rollback_ok:
            raise ValueError('Rücknahme unvollständig. Host-Dienste und geschützte Einrichtung prüfen.')
        raise


def main():
    if os.geteuid() != 0:
        return 1
    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser(description=__doc__)
        sub = parser.add_subparsers(dest='action', required=True)
        prepare = sub.add_parser('stage', help='Geschützten Ausgangsplan vorbereiten')
        for name in ('step-directory', 'password-file', 'archive', 'receipt', 'public-key'):
            prepare.add_argument('--' + name, type=Path, required=True)
        prepare.add_argument('--container', required=True)
        prepare.add_argument('--ca-url', required=True)
        prepare.add_argument('--apply-layout', action='store_true', help='Geprüften Rechteplan nach Bestätigung anwenden')
        args = parser.parse_args()
        layout = None
        try:
            if (os.geteuid() != 0 or PROJECT != Path('/opt/cert-manager') or BASE.exists() or BASE.is_symlink()
                    or STAGE.exists() or STAGE.is_symlink()):
                raise ValueError('Installierte, noch nicht eingerichtete Host-Version erforderlich.')
            layout = prepare_layout(args)
            stage(args)
            if layout:
                print('Rechtejournal für Wiederherstellung aufbewahren:', layout[3])
            print('PKI_SETUP_VORBEREITET: Keine CA geändert. Im Dashboard fortfahren.')
            return 0
        except Exception as error:
            if layout:
                tool, common, digest, journal = layout
                restore = subprocess.run([*tool, 'restore', *common, '--confirm', 'RESTORE ' + digest], capture_output=True, timeout=60)
                if restore.returncode:
                    print('Rechtewiederherstellung prüfen. Journal:', journal, file=sys.stderr)
            detail = str(error) if isinstance(error, ValueError) else type(error).__name__
            print('Vorbereitung fehlgeschlagen:', detail, file=sys.stderr)
            return 1
    try:
        raw = sys.stdin.buffer.readline(16385)
        if len(raw) > 16384 or not raw.endswith(b'\n'):
            raise ValueError()
        request = json.loads(raw)
        if request == {'action': 'backup-status'}:
            result = module('pki-wizard-backup.py').public_status()
        elif request == {'action': 'backup-check'}:
            result = module('pki-wizard-backup.py').preflight()
        elif isinstance(request, dict) and request.get('action') in ('stage-preview', 'stage-apply'):
            wizard = module('pki-wizard-stage.py')
            if request['action'] == 'stage-preview' and set(request) == {'action', 'receipt', 'public_key'}:
                digest, fingerprint, *_ = wizard.preview(request['receipt'], request['public_key'])
                result = {'plan_sha256': digest, 'key_sha256': fingerprint}
            elif request['action'] == 'stage-apply' and set(request) == {
                    'action', 'receipt', 'public_key', 'plan_sha256', 'confirmed'}:
                result = wizard.apply(request['receipt'], request['public_key'], request['plan_sha256'], request['confirmed'])
            else:
                raise ValueError()
        elif (isinstance(request, dict) and set(request) in (
                {'action', 'recipient', 'confirmed'}, {'action', 'recipient', 'confirmed', 'request_id'})
              and request['action'] == 'backup-start'):
            result = module('pki-wizard-backup.py').request_start(
                request['recipient'], request['confirmed'], request.get('request_id'))
        elif request == {'action': 'status'}:
            result = status()
            if result['stage'] == 'present' and result['configuration'] == 'missing':
                try:
                    result['plan_sha256'] = validate_stage()
                except SetupProblem as error:
                    result['stage'] = 'invalid'
                    result['reason'] = str(error)
                except Exception:
                    result['stage'] = 'invalid'
        elif (isinstance(request, dict) and set(request) == {'action', 'plan_sha256', 'confirmed'} and
              request['action'] == 'activate' and request['confirmed'] is True and
              isinstance(request['plan_sha256'], str) and len(request['plan_sha256']) == 64):
            result = activate(request['plan_sha256'])
        else:
            raise ValueError()
    except Exception:
        result = {'error': 'setup_check_failed'}
    return result


def socket_main():
    # The socket is a one-line JSON protocol. Child tools must never write
    # their progress to it, or the client may close before the result arrives.
    reply = os.dup(1)
    try:
        with open(os.devnull, 'wb') as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
        result = main()
        if not isinstance(result, dict):
            return 1
        data = (json.dumps(result) + '\n').encode()
        while data:
            data = data[os.write(reply, data):]
        return 0
    finally:
        os.close(reply)


if __name__ == '__main__':
    sys.exit(socket_main() if len(sys.argv) == 1 else main())
