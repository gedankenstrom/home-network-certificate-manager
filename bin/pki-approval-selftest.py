#!/usr/bin/env python3
"""Test signed approval receipts with an isolated, encrypted synthetic snapshot."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


SPEC = importlib.util.spec_from_file_location(
    "approval", Path(__file__).with_name("pki-production-approval.py"))
approval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(approval)


def run(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True).stdout


def must_reject(receipt, archive, public, uid):
    try:
        approval.load_receipt(receipt, archive, public, uid)
    except ValueError:
        return
    raise ValueError("Manipulation wurde nicht erkannt.")


def main():
    os.umask(0o077)
    if not all(shutil.which(name) for name in ("age", "age-keygen", "openssl")):
        print("age, age-keygen und openssl werden benötigt.", file=sys.stderr)
        return 1
    phase = "Testdaten"
    try:
        with tempfile.TemporaryDirectory(prefix="hnc-approval-test-") as temp:
            base = Path(temp).resolve()
            uid = os.geteuid()
            identity, recipients = base / "identity", base / "recipients"
            run("age-keygen", "-o", identity)
            identity.chmod(0o600)
            recipients.write_bytes(run("age-keygen", "-y", identity))
            key, public = base / "signing.key", base / "signing.pub"
            run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                "rsa_keygen_bits:2048", "-out", key)
            key.chmod(0o600)
            run("openssl", "pkey", "-in", key, "-pubout", "-out", public)
            snapshot = base / "snapshot"
            snapshot.mkdir(mode=0o700)
            vault = approval.vault
            for name in (*vault.REQUIRED, "step/db/test", "acme/test",
                         "npm-letsencrypt/test", "manager/test"):
                path = snapshot / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic test data only")
            (snapshot / "step/config/ca.json").write_text(json.dumps(vault.INITIAL_CA))
            root = snapshot / "step/certs/root_ca.crt"
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=HNC Test Root",
                "-keyout", base / "root.key", "-out", root)
            archive, receipt = base / "snapshot.age", base / "receipt.json"
            phase = "Verschlüsselung"
            vault.create(snapshot, recipients, archive, uid)
            phase = "Signierter Nachweis"
            run(sys.executable, Path(__file__).with_name("pki-production-approval.py"),
                "receipt", "--archive", archive, "--identity", identity,
                "--signing-key", key, "--output", receipt)
            record = approval.load_receipt(receipt, archive, public, uid)
            if record["root_sha256"] != approval.transition.fingerprint(root.read_bytes()):
                raise ValueError("Root-Fingerabdruck stimmt nicht.")
            phase = "Manipulationsprüfung"
            original = receipt.read_bytes()
            altered = json.loads(original)
            altered["record"]["file_count"] += 1
            receipt.write_bytes(approval.encode(altered))
            must_reject(receipt, archive, public, uid)
            receipt.write_bytes(original)
            data = bytearray(archive.read_bytes())
            data[-1] ^= 1
            archive.write_bytes(data)
            must_reject(receipt, archive, public, uid)
        print("PKI_FREIGABE_SELBSTTEST_OK: Verschlüsselung, Signatur, Root und Manipulation geprüft.")
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, approval.vault.tarfile.TarError) as error:
        print("Freigabe-Selbsttest fehlgeschlagen:", phase, type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
