"""Fixed-scope interface to the root-owned PKI setup service."""
import json
import re
import socket
import subprocess

SOCKET = '/run/cert-manager-pki-setup.sock'
UNIT = 'cert-manager-pki-setup.socket'


def request(action, plan_sha256=None, confirmed=False, recipient=None, receipt=None, public_key=None, request_id=None):
    payload = {'action': action}
    if action == 'activate':
        if confirmed is not True or not isinstance(plan_sha256, str) or not re.fullmatch('[0-9a-f]{64}', plan_sha256):
            raise ValueError('Bestätigung und Plan erforderlich.')
        payload.update(plan_sha256=plan_sha256, confirmed=True)
    elif action == 'backup-start':
        if confirmed is not True or not isinstance(recipient, str) or not re.fullmatch(r'age1[a-z0-9]{58}', recipient):
            raise ValueError('Öffentlicher Sicherungsschlüssel und Bestätigung erforderlich.')
        payload.update(recipient=recipient, confirmed=True)
        if request_id is not None:
            if not isinstance(request_id, str) or not re.fullmatch('[0-9a-f]{32}', request_id):
                raise ValueError('Ungültige Auftragsnummer.')
            payload['request_id'] = request_id
    elif action in ('stage-preview', 'stage-apply'):
        if not isinstance(receipt, str) or not isinstance(public_key, str) or len(receipt) > 4096 or len(public_key) > 4096:
            raise ValueError('Prüfnachweis und öffentlicher Schlüssel erforderlich.')
        payload.update(receipt=receipt, public_key=public_key)
        if action == 'stage-apply':
            if confirmed is not True or not isinstance(plan_sha256, str) or not re.fullmatch('[0-9a-f]{64}', plan_sha256):
                raise ValueError('Bestätigung und Plan erforderlich.')
            payload.update(plan_sha256=plan_sha256, confirmed=True)
    elif action not in ('status', 'backup-status', 'backup-check'):
        raise ValueError('Unbekannte Aktion.')
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(590)
        connection.connect(SOCKET)
        connection.sendall(json.dumps(payload).encode() + b'\n')
        with connection.makefile('rb') as stream:
            raw = stream.readline(4097)
    if len(raw) > 4096 or not raw.endswith(b'\n'):
        raise ValueError('Ungültige Antwort.')
    result = json.loads(raw)
    if not isinstance(result, dict) or 'error' in result:
        raise ValueError('Geschützte Prüfung fehlgeschlagen.')
    return result


def availability():
    try:
        result = subprocess.run(['systemctl', 'show', UNIT, '--property=LoadState,ActiveState'],
                                capture_output=True, text=True, timeout=5)
        fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        if fields.get('LoadState') == 'not-found':
            return 'missing'
        if result.returncode or not fields:
            return 'unknown'
        return 'active' if fields.get('ActiveState') == 'active' else 'inactive'
    except (OSError, subprocess.SubprocessError):
        return 'unknown'
