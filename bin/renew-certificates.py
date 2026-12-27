#!/usr/bin/env python3
"""Renew managed ACME certificates and install the host-agent certificate safely."""
import email.utils
import fcntl
import grp
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
LIMIT = 1024 * 1024


def run(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=600, **kwargs).stdout


def needs_renewal(start, end, now):
    if end <= start:
        raise ValueError("Ungültige Zertifikatslaufzeit")
    return end - now <= (end - start) / 3


def worker(target=None):
    if os.geteuid() != pwd.getpwnam("cert-manager").pw_uid:
        raise ValueError("ACME muss als cert-manager laufen")
    home = Path(os.environ["ACME_HOME"])
    acme = os.environ["ACME_BIN"]
    env = dict(os.environ, LE_WORKING_DIR=str(home), LE_CONFIG_HOME=str(home))
    failed = False
    found = False
    with (home / ".management.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for directory in sorted(home.glob("*_ecc")):
            name = directory.name[:-4]
            if not DOMAIN.fullmatch(name) or not (directory / (name + ".conf")).is_file():
                continue
            if target is not None and name != target:
                continue
            found = True
            cert = directory / (name + ".cer")
            pending = home / (".renew-pending-" + name)
            try:
                dates = run(["openssl", "x509", "-in", str(cert), "-noout",
                             "-startdate", "-enddate"]).decode().splitlines()
                values = dict(line.split("=", 1) for line in dates)
                start = email.utils.parsedate_to_datetime(values["notBefore"])
                end = email.utils.parsedate_to_datetime(values["notAfter"])
                if target is None and not pending.exists() and not needs_renewal(start, end, datetime.now(timezone.utc)):
                    continue
                print("Erneuere:", name, flush=True)
                pending.touch(mode=0o600, exist_ok=True)
                bundle = os.environ.get("CA_BUNDLE", "")
                ca_args = ["--ca-bundle", bundle] if bundle else []
                result = subprocess.run(
                    [acme, "--home", str(home), "--config-home", str(home), *ca_args,
                     "--renew", "--force", "--ecc", "-d", name],
                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=600)
                if result.returncode:
                    raise RuntimeError("ACME-Exit-Code " + str(result.returncode))
                pending.unlink()
                print("Erneuert:", name, flush=True)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError, RuntimeError) as error:
                print("Erneuerung fehlgeschlagen:", name, type(error).__name__, flush=True)
                failed = True
    return int(failed or (target is not None and not found))


def read_owned_file(directory_fd, name, uid):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
            raise ValueError("Unsichere ACME-Datei")
        data = file.read(LIMIT + 1)
        if not data or len(data) > LIMIT:
            raise ValueError("Ungültige ACME-Dateigröße")
        return data


def sync_agent():
    name = os.environ["HOST_AGENT_TLS_NAME"]
    if not DOMAIN.fullmatch(name):
        raise ValueError("Ungültiger Agent-Name")
    home = Path(os.environ["ACME_HOME"])
    cert_path = Path(os.environ["HOST_AGENT_TLS_CERT_FILE"])
    key_path = Path(os.environ["HOST_AGENT_TLS_KEY_FILE"])
    uid = pwd.getpwnam("cert-manager").pw_uid
    gid = grp.getgrnam("cert-manager").gr_gid
    home_fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_fd = os.open(name + "_ecc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                               dir_fd=home_fd)
        try:
            cert = read_owned_file(directory_fd, "fullchain.cer", uid)
            key = read_owned_file(directory_fd, name + ".key", uid)
        finally:
            os.close(directory_fd)
    finally:
        os.close(home_fd)

    # Stage in the root-controlled destination directory before validating or replacing.
    if cert_path.parent != key_path.parent or cert_path.parent != Path("/etc/cert-manager"):
        raise ValueError("Agent-Zieldateien müssen unter /etc/cert-manager liegen")
    with tempfile.TemporaryDirectory(dir=cert_path.parent) as tmp:
        staged_cert, staged_key = Path(tmp) / "cert", Path(tmp) / "key"
        staged_cert.write_bytes(cert)
        staged_key.write_bytes(key)
        staged_key.chmod(0o600)
        run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", name,
             "-CAfile", "/etc/cert-manager/ca/root_ca.crt", "-untrusted",
             str(staged_cert), str(staged_cert)])
        cert_pub = run(["openssl", "x509", "-in", str(staged_cert), "-pubkey", "-noout"])
        key_pub = run(["openssl", "pkey", "-in", str(staged_key), "-passin", "pass:", "-pubout"])
        if cert_pub != key_pub:
            raise ValueError("Zertifikat und Schlüssel passen nicht zusammen")
        if cert_path.is_file() and key_path.is_file() and cert_path.read_bytes() == cert and key_path.read_bytes() == key:
            print("Agent-Zertifikat unverändert.", flush=True)
            return
        for path in (staged_cert, staged_key):
            os.chown(path, 0, gid)
            path.chmod(0o640)
        os.replace(staged_key, key_path)
        os.replace(staged_cert, cert_path)
    run(["systemctl", "restart", "cert-manager-host-agent.service"])
    print("Agent-Zertifikat installiert und Dienst neu gestartet.", flush=True)


def main():
    if sys.argv[1:] == ["--worker"]:
        return worker()
    if len(sys.argv) == 4 and sys.argv[1:3] == ["--worker", "--domain"]:
        if not DOMAIN.fullmatch(sys.argv[3]):
            return 1
        return worker(sys.argv[3])
    if sys.argv[1:] or os.geteuid() != 0:
        print("Als root ohne Argumente starten.", file=sys.stderr)
        return 1
    # ACME and its deployment hooks run only as the unprivileged service account.
    result = subprocess.run(["runuser", "--preserve-environment", "-u", "cert-manager",
                             "--", sys.executable, __file__, "--worker"],
                            env=dict(os.environ, HOME="/var/lib/cert-manager"), timeout=3600)
    try:
        sync_agent()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("Agent-Zertifikat konnte nicht installiert werden.", file=sys.stderr)
        return 1
    return result.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("Zertifikatserneuerung fehlgeschlagen.", file=sys.stderr)
        sys.exit(1)
