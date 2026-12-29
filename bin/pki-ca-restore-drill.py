#!/usr/bin/env python3
"""Restore a freshly created disposable Step-CA from an encrypted test snapshot."""
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile


def module(filename):
    spec = importlib.util.spec_from_file_location(filename, Path(__file__).with_name(filename))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


lab = module("pki-lab.py")
snapshot = module("pki-snapshot-backup.py")
LABEL = "org.home-network-certificate-manager.pki-restore-drill"


def remove_container(name, label, value):
    result = lab.command("docker", "inspect", name, check=False)
    if result.returncode:
        return
    info = json.loads(result.stdout)[0]
    if (info["Config"].get("Labels") or {}).get(label) != value:
        raise ValueError("Container gehört nicht zur Wiederherstellungsprobe.")
    lab.command("docker", "rm", "-f", "-v", name)


def main():
    if os.geteuid() != 0 or not sys.stdin.isatty():
        raise ValueError("Interaktives Root-Terminal erforderlich.")
    for binary in ("docker", "openssl", "age", "age-keygen"):
        if not shutil.which(binary):
            raise ValueError("Voraussetzung fehlt: " + binary)
    if input("Isolierte CA-Wiederherstellungsprobe mit RESTORE-TEST bestätigen: ") != "RESTORE-TEST":
        raise ValueError("Probe nicht bestätigt.")
    os.umask(0o077)
    ident = secrets.token_hex(16)
    source = lab.lab_path(str(Path.home() / ("hnc-pki-lab-drill-" + ident)))
    restored_name = "hnc-pki-restore-" + ident
    original_id = None
    try:
        # This creates a new CA. No existing lab or production container is used.
        lab.init(source, "smallstep/step-ca:latest")
        original_id = lab.load_lab(source)["id"]
        ca, _ = lab.container_info(source, {"id": original_id})
        lab.command("docker", "stop", ca)
        with tempfile.TemporaryDirectory(prefix="hnc-restore-drill-", dir=Path.home()) as tmp:
            work = Path(tmp).resolve()
            source_copy = work / "snapshot"
            source_copy.mkdir(mode=0o700)
            shutil.copytree(source / "step", source_copy / "step", symlinks=True)
            # Other components are synthetic markers for the snapshot format.
            for name in ("acme/test", "npm/database.sqlite", "npm-letsencrypt/test", "manager/test"):
                path = source_copy / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic placeholder")
            shutil.copyfile(source / "password", source_copy / "manager/step-password")
            (source_copy / "manager/step-password").chmod(0o600)
            identity, recipients = work / "identity", work / "recipients"
            subprocess.run(["age-keygen", "-o", str(identity)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            identity.chmod(0o600)
            recipients.write_bytes(subprocess.check_output(["age-keygen", "-y", str(identity)]))
            recipients.chmod(0o600)
            archive = work / "backup.age"
            snapshot.create(source_copy, recipients, archive, 0)
            restored = work / "restored"
            restored.mkdir(mode=0o700)
            snapshot.verify(archive, identity, restored)
            try:
                lab.command("docker", "run", "-d", "--name", restored_name,
                            "--label", LABEL + "=" + ident, "--user", "0:0",
                            "-p", "127.0.0.1::9000", "-v", str(restored / "step") + ":/home/step",
                            "-v", str(restored / "manager/step-password") + ":/run/hnc-password:ro",
                            "--entrypoint", "/usr/local/bin/step-ca", "smallstep/step-ca:latest",
                            "--password-file=/run/hnc-password", "/home/step/config/ca.json")
                root = restored / "step/certs/root_ca.crt"
                lab.health(restored, restored_name, root)
                port = int(lab.command("docker", "port", restored_name, "9000/tcp")
                           .stdout.decode().strip().split(":")[-1])
                connection = http.client.HTTPSConnection(
                    "localhost", port, context=ssl.create_default_context(cafile=str(root)), timeout=10)
                try:
                    connection.request("GET", "/acme/acme/directory")
                    response = connection.getresponse()
                    data = json.loads(response.read())
                    if response.status != 200 or not data.get("newOrder"):
                        raise ValueError("ACME-Verzeichnis nicht erreichbar.")
                finally:
                    connection.close()
            finally:
                remove_container(restored_name, LABEL, ident)
        print("PKI_CA_RESTORE_OK: Labor-CA aus verschlüsselter Sicherung per HTTPS und ACME geprüft.")
        return 0
    finally:
        if source.exists() and (source / "lab.json").is_file():
            data = lab.load_lab(source)
            if original_id and data["id"] != original_id:
                raise ValueError("Laboridentität hat sich geändert.")
            remove_container("hnc-pki-lab-" + data["id"], lab.LABEL, data["id"])
            shutil.rmtree(source)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("CA-Wiederherstellungsprobe fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
