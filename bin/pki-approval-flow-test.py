#!/usr/bin/env python3
"""Exercise the approval CLI with synthetic files only. Requires root."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pty
import shutil
import subprocess
import sys
import tempfile


BIN = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("approval", BIN / "pki-production-approval.py")
approval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(approval)


def run(*args, expected=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=60)
    if result.returncode != expected:
        raise ValueError("Unerwarteter Exit-Code.")
    return result.stdout


def cli(*args, expected=0):
    return run(sys.executable, BIN / "pki-production-approval.py", *args, expected=expected)


def make_root(folder, name):
    cert, key = folder / (name + ".crt"), folder / (name + ".key")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=" + name, "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", key, "-out", cert)
    return cert, key


def make_intermediate(folder, root, key):
    csr, inter, ext = folder / "inter.csr", folder / "inter.crt", folder / "extensions"
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test Intermediate",
        "-keyout", folder / "inter.key", "-out", csr)
    ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", root, "-CAkey", key,
        "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", inter)
    return inter


def approve_interactively(plan, output, fingerprint):
    digest = hashlib.sha256(plan.read_bytes()).hexdigest()
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(
            [sys.executable, str(BIN / "pki-production-approval.py"), "approve",
             "--plan", str(plan), "--output", str(output)],
            stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        os.close(slave)
        slave = -1
        try:
            os.write(master, ("TRUST " + fingerprint + "\nAPPROVE " + digest + "\n").encode())
            process.communicate(timeout=30)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        if process.returncode:
            raise ValueError("Laborfreigabe fehlgeschlagen.")
    finally:
        os.close(master)
        if slave != -1:
            os.close(slave)


def main():
    if os.geteuid() != 0:
        print("Dieser isolierte CLI-Test benötigt root.", file=sys.stderr)
        return 1
    if not all(shutil.which(name) for name in ("age", "age-keygen", "openssl")):
        print("age, age-keygen und openssl werden benötigt.", file=sys.stderr)
        return 1
    os.umask(0o077)
    phase = "Test-CA"
    try:
        with tempfile.TemporaryDirectory(prefix="hnc-approval-flow-") as temp:
            base = Path(temp).resolve()
            old, _ = make_root(base, "Old Test Root")
            new, key = make_root(base, "New Test Root")
            inter = make_intermediate(base, new, key)
            transition = base / "transition"
            record = approval.transition.prepare(old, new, inter, transition)
            phase = "Verschlüsselte Sicherung"
            identity, recipients = base / "identity", base / "recipients"
            run("age-keygen", "-o", identity)
            recipients.write_bytes(run("age-keygen", "-y", identity))
            snapshot = base / "snapshot"
            snapshot.mkdir()
            for name in (*approval.vault.REQUIRED, "step/db/test", "acme/test",
                         "npm-letsencrypt/test", "manager/test"):
                path = snapshot / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic test data only")
            (snapshot / "step/config/ca.json").write_text(json.dumps(approval.vault.INITIAL_CA))
            (snapshot / "step/certs/root_ca.crt").write_bytes(old.read_bytes())
            archive, receipt = base / "snapshot.age", base / "receipt.json"
            approval.vault.create(snapshot, recipients, archive, 0)
            signing, public = base / "signing.key", base / "signing.pub"
            run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                "rsa_keygen_bits:2048", "-out", signing)
            run("openssl", "pkey", "-in", signing, "-pubout", "-out", public)
            cli("receipt", "--archive", archive, "--identity", identity,
                "--signing-key", signing, "--output", receipt)
            phase = "Plan"
            config, batch, plan, grant = (base / name for name in
                                          ("ca.json", "batch.json", "plan.json", "approval.json"))
            config.write_text(json.dumps({name: "/home/step/" + name for name in ("root", "crt", "key")}))
            batch.write_text(json.dumps({"version": 1, "transition": record,
                "agent_excluded": "agent.example.internal",
                "entries": [{"domain": "app.example.internal", "previous_sha256": "a" * 64}]}))
            cli("plan", "--transition", transition, "--ca-config", config, "--current-root", old,
                "--batch", batch, "--archive", archive, "--receipt", receipt,
                "--public-key", public, "--output", plan)
            phase = "Bestätigung"
            approve_interactively(plan, grant, record["new_root_sha256"])
            cli("check", "--plan", plan, "--approval", grant)
            phase = "Geänderter Plan"
            original = config.read_bytes()
            config.write_bytes(original + b"\n")
            cli("check", "--plan", plan, "--approval", grant, expected=1)
            config.write_bytes(original)
            phase = "Abgelaufene Freigabe"
            expired = json.loads(grant.read_bytes())
            expired["approved_at"] = 1
            expired["expires_at"] = 3601
            grant.write_bytes(approval.encode(expired))
            cli("check", "--plan", plan, "--approval", grant, expected=1)
        print("PKI_FREIGABE_ABLAUF_OK: Plan, Bestätigung, Änderung und Ablauf geprüft.")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, approval.vault.tarfile.TarError) as error:
        print("Freigabe-Ablauftest fehlgeschlagen:", phase, type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
