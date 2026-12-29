#!/usr/bin/env python3
"""Bound ACME snapshots for a future guarded host migration.

The worker runs as cert-manager. NPM deployment and CA changes are deliberately
outside this worker. The caller must retain the returned digest in a root-owned
journal before changing the CA or renewing certificates.
"""
import contextlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


snapshot = module("pki-certificate-snapshot.py")
batch = module("pki-renew-batch.py")
ID = re.compile(r"[0-9a-f]{32}")
SHA = re.compile(r"[0-9a-f]{64}")


@contextlib.contextmanager
def locked(home):
    snapshot.directory(home)
    fd = os.open(home / ".management.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError("ACME-Sperre ist nicht geschützt.")
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def location(home, ident, create=False):
    if not isinstance(ident, str) or not ID.fullmatch(ident):
        raise ValueError("Ungültige Sicherungs-ID.")
    parent = home / ".hnc-migration-snapshots"
    if create:
        parent.mkdir(mode=0o700, exist_ok=True)
        snapshot.sync_dir(home)
    snapshot.directory(parent, private=True)
    return parent / ident


def capture(home, ident, entries, root, agent, verify=batch.verify_leaf, include_agent=False):
    if (not isinstance(entries, list) or not 1 <= len(entries) <= 100
            or not all(isinstance(e, dict) and isinstance(e.get("domain"), str)
                       and batch.valid_name(e["domain"]) and (include_agent or e["domain"] != agent)
                       and isinstance(e.get("previous_sha256"), str) and SHA.fullmatch(e["previous_sha256"])
                       for e in entries)):
        raise ValueError("Ungültiger Zertifikatsplan.")
    domains = [e["domain"] for e in entries]
    if len(set(domains)) != len(domains):
        raise ValueError("Doppelte Domain.")
    with locked(home):
        target = location(home, ident, create=True)
        for entry in entries:
            domain = entry["domain"]
            if (home / (".renew-pending-" + domain)).exists():
                raise ValueError("Erneuerung für Domain ausstehend.")
            if verify(home, domain, root, os.geteuid()) != entry["previous_sha256"]:
                raise ValueError("Zertifikat weicht vom Plan ab.")
        return snapshot.capture(home, target, domains)


def restore(home, ident, digest, entries, selected, root, verify=batch.verify_leaf):
    if (not isinstance(digest, str) or not SHA.fullmatch(digest) or not isinstance(entries, list)
            or not 1 <= len(entries) <= 100 or not isinstance(selected, list) or not selected):
        raise ValueError("Ungültiger Rückweg.")
    expected = {}
    for entry in entries:
        domain, fingerprint = entry.get("domain"), entry.get("previous_sha256")
        if (not isinstance(domain, str) or not batch.valid_name(domain) or domain in expected
                or not isinstance(fingerprint, str) or not SHA.fullmatch(fingerprint)):
            raise ValueError("Ungültiger Zertifikatsplan.")
        expected[domain] = fingerprint
    if (not all(isinstance(d, str) and d in expected for d in selected)
            or len(set(selected)) != len(selected)):
        raise ValueError("Ungültige Auswahl für den Rückweg.")
    with locked(home):
        target = location(home, ident)
        snapshot.restore(home, target, digest, selected)
        for domain in selected:
            if verify(home, domain, root, os.geteuid()) != expected[domain]:
                raise ValueError("Wiederhergestelltes Zertifikat stimmt nicht überein.")
            (home / (".renew-pending-" + domain)).unlink(missing_ok=True)
        snapshot.sync_dir(home)


def main():
    try:
        if sys.argv[1:] != ["--worker"] or os.geteuid() != pwd.getpwnam("cert-manager").pw_uid:
            raise ValueError("Ausführung nur als cert-manager.")
        raw = sys.stdin.buffer.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            raise ValueError("Anfrage zu groß.")
        data = json.loads(raw)
        home = Path(os.environ["ACME_HOME"])
        if home != batch.ACME_HOME:
            raise ValueError("Unerwartetes ACME-Verzeichnis.")
        agent = os.environ["HOST_AGENT_TLS_NAME"]
        if not batch.valid_name(agent):
            raise ValueError("Ungültiger Host-Agent-Name.")
        zones = batch.parse_zones(os.environ.get("MANAGED_DOMAIN_SUFFIXES") or os.environ.get("MANAGED_DOMAIN_SUFFIX", ""))
        entries = data["entries"]
        include_agent = data.get("include_agent") is True
        if (not isinstance(entries, list) or not all(isinstance(e, dict) and
                batch.allowed_domain(e.get("domain"), zones) and (include_agent or e["domain"] != agent) for e in entries)):
            raise ValueError("Domain außerhalb des verwalteten Bestands.")
        # The public root is supplied by the privileged caller through stdin.
        pem = data["root_pem"].encode()
        if len(pem) > 65536:
            raise ValueError("Root CA zu groß.")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root.crt"
            root.write_bytes(pem)
            batch.transition.public_ca(root)
            if data["action"] == "capture":
                digest = capture(home, data["id"], entries, root, agent, include_agent=include_agent)
                print(json.dumps({"snapshot_sha256": digest}))
            elif data["action"] == "restore":
                restore(home, data["id"], data["snapshot_sha256"], entries, data["selected"], root)
                print(json.dumps({"restored": data["selected"]}))
            else:
                raise ValueError("Unbekannte Aktion.")
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("ACME-Sicherung fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
