"""Suggest loopback tunnel commands using the host's actual IPv4 interfaces."""
import ipaddress
import json
import os
import pwd
import re
import shlex
import subprocess
from pathlib import Path


def addresses(interfaces, device_exists=lambda name: (Path('/sys/class/net') / name / 'device').exists()):
    result = []
    for interface in interfaces:
        name = interface.get('ifname', '')
        if not re.fullmatch(r'[a-zA-Z0-9_.:-]+', name) or not device_exists(name):
            continue
        for item in interface.get('addr_info', []):
            try:
                ip = ipaddress.ip_address(item['local'])
            except (KeyError, ValueError):
                continue
            if (ip.version == 4 and item.get('scope') == 'global' and
                    not ip.is_loopback and not ip.is_link_local and not ip.is_multicast):
                result.append({'interface': name, 'address': str(ip)})
    return sorted(result, key=lambda x: (x['interface'], x['address']))


def discover(port, environ=None, interfaces=None):
    env = os.environ if environ is None else environ
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError('Ungültiger Port.')
    user = env.get('SUDO_USER') or env.get('USER', '')
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]*', user) or user == 'root':
        return []
    if interfaces is None:
        try:
            interfaces = json.loads(subprocess.check_output(
                ['ip', '-j', '-4', 'address', 'show', 'up'], timeout=5))
        except (OSError, ValueError, subprocess.SubprocessError):
            return []
    candidates = addresses(interfaces)
    connection = env.get('SSH_CONNECTION', '').split()
    candidates.sort(key=lambda c: not ipaddress.ip_address(c['address']).is_private)
    if len(connection) == 4:
        candidates.sort(key=lambda c: c['address'] != connection[2])
    for candidate in candidates:
        target = shlex.quote(user + '@' + candidate['address'])
        candidate['command'] = f'ssh -N -o ExitOnForwardFailure=yes -L {port}:127.0.0.1:{port} {target}'
    return candidates
