#!/usr/bin/env python3
"""Refresh the plan baseline from a newly verified backup. Never switch a CA."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def refresh(receipt, public_key, confirmed):
    if os.geteuid() != 0 or confirmed is not True:
        raise ValueError("Bestätigung erforderlich.")
    inputs = module("pki-wizard-stage.py")
    inputs.inputs(receipt, public_key)
    host = module("pki-host-migration.py")
    approval, base = host.approval, host.BASE
    backup = module("pki-wizard-backup.py")
    approval.protected(base, 0, directory=True, private=True)
    with host.locked(base):
        if any((base / name).exists() or (base / name).is_symlink() for name in
               ("full-migration", "migration-journal", "execute-request.json")):
            raise ValueError("Offene Migration zuerst prüfen.")
        if module("pki-maintenance-gate.py").read():
            raise ValueError("Wartungssperre aktiv.")
        old_file = approval.protected(base / "production-plan.json", 0, private=True)
        old = json.loads(old_file.read_bytes())
        # Pin the previously independently approved signing key. A caller cannot
        # substitute their own key and sign an arbitrary archive.
        pinned = approval.protected(Path(old["paths"]["public_key"]), 0)
        if pinned.read_bytes() != public_key.encode():
            raise ValueError("Der Prüfschlüssel stimmt nicht mit dem hinterlegten Schlüssel überein.")
        status = backup.public_status()
        if status.get("phase") != "ready":
            raise ValueError("Neue Sicherung fehlt.")
        approval.protected(backup.ARCHIVE, 0)
        config = host.settings(base, require_candidate=False)
        step = Path(config["step_directory"])
        ca_path = approval.protected(step / "config/ca.json", 0)
        ca = json.loads(ca_path.read_bytes())
        root, intermediate, active_key = host.active_ca_paths(ca, step)
        approval.protected(active_key, 0)
        if host.key_public(active_key, Path(config["password_file"])) != approval.transition.openssl(
                "x509", "-in", intermediate, "-pubkey", "-noout"):
            raise ValueError("Aktiver Zwischenstellen-Schlüssel passt nicht.")
        stage = base / ("prepared-" + secrets.token_hex(16))
        stage.mkdir(mode=0o700)
        installed = False
        try:
            def write(name, data):
                approval.write_new(stage / name, data, 0)
            # Copy ciphertext without loading the complete archive into memory.
            with backup.ARCHIVE.open("rb") as src, (stage / "snapshot.tar.age").open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                shutil.copyfileobj(src, dst, 1024 * 1024)
                dst.flush()
                os.fsync(dst.fileno())
            if approval.sha(stage / "snapshot.tar.age") != status.get("archive_sha256"):
                raise ValueError("Sicherung hat sich geändert.")
            write("receipt.json", receipt.encode())
            write("signing.pub", public_key.encode())
            proof = approval.load_receipt(stage / "receipt.json", stage / "snapshot.tar.age", stage / "signing.pub", 0)
            if proof["root_sha256"] != approval.transition.fingerprint(root.read_bytes()):
                raise ValueError("Sicherung gehört nicht zur aktiven Root-CA.")
            backup.save_verified_recipient(stage, proof, status)
            write("config.json", approval.protected(base / "config.json", 0, private=True).read_bytes())
            write("migration.json", approval.protected(base / "migration.json", 0, private=True).read_bytes())
            write("intermediate.key", approval.protected(active_key, 0).read_bytes())
            transition = stage / "transition"
            approval.transition.prepare(root, root, intermediate, transition)
            batch = module("pki-renew-batch.py")
            import pwd
            uid = pwd.getpwnam("cert-manager").pw_uid
            agent = batch.settings(batch.AGENT_ENV).get("HOST_AGENT_TLS_NAME")
            write("batch.json", batch.encode(batch.all_plan_data(transition, batch.ACME_HOME, agent, uid)))
            paths = {"transition": transition, "ca_config": ca_path, "current_root": root,
                     "batch": stage / "batch.json", "archive": stage / "snapshot.tar.age",
                     "receipt": stage / "receipt.json", "public_key": stage / "signing.pub"}
            write("production-plan.json", approval.encode(approval.plan_data(paths, 0)))
            module("pki-host-batch-preflight.py").inspect_batch(stage, require_approval=False)
            write("previous-plan.json", old_file.read_bytes())
            # Do not leave an approval valid for a replaced plan.
            grant = base / "approval.json"
            if grant.exists() or grant.is_symlink():
                approval.protected(grant, 0, private=True).unlink()
            report = Path("/etc/cert-manager/pki-status/status.json")
            if report.exists() or report.is_symlink():
                approval.protected(report, 0).unlink()
            installed = True
            host.replace_file(old_file, (stage / "production-plan.json").read_bytes(), 0o600, 0, 0)
            return {"refreshed": True}
        finally:
            if not installed:
                shutil.rmtree(stage)
