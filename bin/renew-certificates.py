#!/usr/bin/env python3
"""Renew managed ACME certificates and install the host-agent certificate safely."""
import email.utils
import grp
import importlib.util
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone

DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
LIMIT = 1024 * 1024
ACME_ERRORS = (
    ("tls", ("certificate verify failed", "ssl certificate problem", "tls handshake", "bad certificate")),
    ("dns", ("error add txt", "error removing txt", "dns problem", "dns api error")),
    ("deployment", ("error deploy", "error installing", "reloadcmd error", "reload command failed")),
    ("connection", ("connection refused", "connection timed out", "could not resolve host", "failed to connect")),
    ("authorization", ("unauthorized", "invalid authorization", "invalid status", "challenge failed")),
)
ACME_HINTS = (
    ("order", ("error creating new order", "cannot get new order for domain")),
    ("signing", ("signing failed", "signing error", "a signing error occurred")),
    ("account", ("cannot register account", "cannot find account id url", "account url is empty")),
    ("authorization", ("cannot get new authz", "error getting authz", "invalid authorization")),
    ("dns", ("error checking dns", "error add txt", "error removing txt")),
    ("hook", ("error calling hook", "error encountered while running", "error encountered while deploying")),
    ("key", ("error creating domain key", "error creating csr", "cannot create domain key")),
    ("file", ("cannot find path", "cannot save", "cannot create temp file")),
)


def acme_failure_hint(output):
    """Return a fixed diagnostic label without exposing client output."""
    text = output.decode("utf-8", errors="replace").lower()
    for label, patterns in ACME_HINTS:
        if any(pattern in text for pattern in patterns):
            return label
    return "unclassified"


def acme_error_category(output):
    """Return only fixed labels. ACME output can contain credentials and commands."""
    text = output.decode("utf-8", errors="replace").lower()
    for label, patterns in ACME_ERRORS:
        if any(pattern in text for pattern in patterns):
            return label
    return "unknown"
SPEC = importlib.util.spec_from_file_location("maintenance_gate", Path(__file__).with_name("pki-maintenance-gate.py"))
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def run(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=600, **kwargs).stdout


def needs_renewal(start, end, now):
    if end <= start:
        raise ValueError("Ungültige Zertifikatslaufzeit")
    return end - now <= (end - start) / 3


@contextmanager
def migration_account_config(home, bundle, env):
    """Keep acme.sh's saved CA_BUNDLE from overriding the migration bundle.

    acme.sh sources account.conf after parsing --ca-bundle. Use a private
    memory-backed copy so a crash cannot alter the normal renewal settings.
    """
    if not re.fullmatch(r"/etc/cert-manager/ca/pki-transition-[0-9a-f]{32}\.pem", bundle):
        raise ValueError("Ungültiges Übergangsbundle")
    fd = os.open(home / "account.conf", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise ValueError("Unsichere ACME-Kontokonfiguration")
        contents = source.read(LIMIT + 1)
    if not contents or len(contents) > LIMIT:
        raise ValueError("Ungültige ACME-Kontokonfiguration")
    contents = re.sub(rb"(?m)^CA_BUNDLE=.*(?:\n|$)", b"", contents)
    with tempfile.TemporaryDirectory(prefix="hnc-acme-", dir="/dev/shm") as tmp:
        config = Path(tmp) / "account.conf"
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as target:
            target.write(contents.rstrip(b"\n") + b"\nCA_BUNDLE='" + bundle.encode() + b"'\n")
        yield dict(env, ACCOUNT_CONF_PATH=str(config))


def worker(target=None, migration_id=None):
    if os.geteuid() != pwd.getpwnam("cert-manager").pw_uid:
        raise ValueError("ACME muss als cert-manager laufen")
    home = Path(os.environ["ACME_HOME"])
    acme = os.environ["ACME_BIN"]
    env = dict(os.environ, LE_WORKING_DIR=str(home), LE_CONFIG_HOME=str(home))
    failed = False
    found = False
    with gate.service_lock(home, os.geteuid(), os.getegid(), ".management.lock"):
        gate.permit(target, migration_id)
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
                command = [acme, "--home", str(home), "--config-home", str(home), *ca_args,
                           "--renew", "--force", "--ecc", "-d", name]
                if migration_id:
                    with migration_account_config(home, bundle, env) as migration_env:
                        result = subprocess.run(command, env=migration_env, stdout=subprocess.PIPE,
                                                stderr=subprocess.STDOUT, timeout=600)
                else:
                    result = subprocess.run(command, env=env, stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, timeout=600)
                if result.returncode:
                    print("ACME-Fehlerkategorie:", acme_error_category(result.stdout),
                          "Exit:", result.returncode, flush=True)
                    print("ACME-Diagnose:", acme_failure_hint(result.stdout), flush=True)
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
             "-CAfile", os.environ.get("CA_BUNDLE") or "/etc/cert-manager/ca/root_ca.crt", "-untrusted",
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
    if len(sys.argv) == 6 and sys.argv[1:3] == ["--migration-worker", "--domain"] and sys.argv[4] == "--migration-id":
        if not DOMAIN.fullmatch(sys.argv[3]) or not gate.HEX32.fullmatch(sys.argv[5]):
            return 1
        return worker(sys.argv[3], sys.argv[5])
    if sys.argv[1:] or os.geteuid() != 0:
        print("Als root ohne Argumente starten.", file=sys.stderr)
        return 1
    # ACME and its deployment hooks run only as the unprivileged service account.
    uid = pwd.getpwnam("cert-manager").pw_uid
    gid = grp.getgrnam("cert-manager").gr_gid
    with gate.service_lock(Path(os.environ["ACME_HOME"]), uid, gid):
        if gate.read() is not None:
            print("Erneuerung wegen PKI-Wartung ausgesetzt.", flush=True)
            return 0
        result = subprocess.run(["runuser", "--preserve-environment", "-u", "cert-manager",
                                 "--", sys.executable, __file__, "--worker"],
                                env=dict(os.environ, HOME="/var/lib/cert-manager"), timeout=3600)
        if gate.read() is not None:
            print("Agent-Aktualisierung wegen PKI-Wartung ausgesetzt.", flush=True)
            return result.returncode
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
