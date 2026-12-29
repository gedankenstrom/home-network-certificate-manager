#!/usr/bin/env python3
"""Prepare and recover a guarded Step-CA switch on a supported host.

The certificate batch is intentionally a separate operation. No dashboard
request can invoke this tool.
"""
import argparse
import contextlib
import fcntl
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time

BASE = Path("/etc/cert-manager/pki-production")


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


publisher = module("pki-publish-production-status.py")
approval, preflight = publisher.approval, publisher.preflight


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_file(path, data, mode, uid, gid):
    temp = path.with_name(".hnc-" + secrets.token_hex(16))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fchown(file.fileno(), uid, gid)
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
        os.replace(temp, path)
        sync_dir(path.parent)
    finally:
        temp.unlink(missing_ok=True)


@contextlib.contextmanager
def locked(base):
    fd = os.open(base / "migration.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as file:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError("Docker-Vorgang fehlgeschlagen.")
    return result.stdout


def settings(base, recovery=False, require_candidate=True):
    approval.protected(base, 0, directory=True, private=True)
    file = approval.protected(base / "migration.json", 0, private=True)
    config = json.loads(file.read_bytes())
    if set(config) != {"step_directory", "container", "ca_url", "candidate_key", "password_file"}:
        raise ValueError("Migrationskonfiguration unvollständig.")
    if not recovery:
        for key in (("candidate_key", "password_file") if require_candidate else ("password_file",)):
            approval.protected(Path(config[key]), 0, private=True)
    return config


def key_public(path, password):
    result = subprocess.run(["openssl", "pkey", "-in", str(path), "-passin",
                             "file:" + str(password), "-pubout"], capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("CA-Schlüssel kann nicht mit dem Dienstpasswort gelesen werden.")
    return result.stdout


def active_ca_paths(ca, step):
    """Accept the initial paths or the matched paths written by this migrator."""
    values = tuple(ca.get(key) for key in ("root", "crt", "key"))
    initial = ("/home/step/certs/root_ca.crt", "/home/step/certs/intermediate_ca.crt",
               "/home/step/secrets/intermediate_ca_key")
    if values != initial:
        match = re.fullmatch(r"/home/step/certs/hnc-([0-9a-f]{32})-root\.crt", str(values[0]))
        if not match or values != (
                f"/home/step/certs/hnc-{match[1]}-root.crt",
                f"/home/step/certs/hnc-{match[1]}-intermediate.crt",
                f"/home/step/secrets/hnc-{match[1]}-intermediate-key"):
            raise ValueError("Nicht unterstützte aktive CA-Pfade.")
    paths = tuple(preflight.mounted_path(step, value) for value in values)
    for path in paths:
        approval.protected(path, 0)
    return paths


def defaults_update(step, ca, next_root, next_root_name):
    """Keep the Step CLI and the image healthcheck on the active trust anchor."""
    path = approval.protected(step / "config/defaults.json", 0)
    old = path.read_bytes()
    defaults = json.loads(old)
    active_root = preflight.mounted_path(step, ca["root"])
    old_fingerprint = approval.transition.fingerprint(active_root.read_bytes()).lower()
    if defaults.get("root") != ca["root"] or defaults.get("fingerprint", "").lower() != old_fingerprint:
        raise ValueError("Step-Standardvertrauen stimmt nicht mit der aktiven Root überein.")
    defaults.update(root=next_root_name, fingerprint=approval.transition.fingerprint(next_root).lower())
    return path, old, (json.dumps(defaults, indent=2) + "\n").encode()


def check(base, require_approval=True):
    plan_path, grant = base / "production-plan.json", base / "approval.json"
    if require_approval:
        plan = approval.check_approval(plan_path, grant, 0)
    else:
        plan, _ = approval.recheck(plan_path, 0)
    transition = Path(plan["paths"]["transition"])
    staged_key = transition.parent / "intermediate.key"
    has_staged_key = staged_key.exists() or staged_key.is_symlink()
    config = settings(base, require_candidate=not has_staged_key)
    args = type("Host", (), {"step_directory": Path(config["step_directory"]),
                            "container": config["container"], "ca_url": config["ca_url"]})()
    publisher.check_host(plan, args)
    step = args.step_directory
    for folder in (step, step / "config", step / "certs", step / "secrets"):
        approval.protected(folder, 0, directory=True)
    info = preflight.inspect_container(args.container)
    preflight.check_mount(info, step)
    ca_path = preflight.mounted_path(step, "/home/step/config/ca.json")
    approval.protected(ca_path, 0)
    if Path(plan["paths"]["ca_config"]) != ca_path:
        raise ValueError("Plan gehört nicht zur aktiven CA.")
    ca = json.loads(ca_path.read_bytes())
    active_ca_paths(ca, step)
    if has_staged_key:
        stage = transition.parent
        if (stage != base and stage.parent != base) or not re.fullmatch(r"prepared-[0-9a-f]{32}", stage.name):
            raise ValueError("Zwischenschlüssel außerhalb des geschützten Plans.")
        config["candidate_key"] = str(approval.protected(staged_key, 0, private=True))
    root = transition / "new-root.crt"
    intermediate = transition / "new-intermediate.crt"
    public = approval.transition.openssl("x509", "-in", intermediate, "-pubkey", "-noout")
    if key_public(Path(config["candidate_key"]), Path(config["password_file"])) != public:
        raise ValueError("Intermediate-Schlüssel passt nicht zum Plan.")
    return config, plan, approval.sha(plan_path), info["Id"], ca_path, root, intermediate


def prepare(base):
    config, plan, plan_hash, container_id, ca_path, root, intermediate = check(base)
    journal = base / "migration-journal"
    if journal.exists() or journal.is_symlink():
        raise ValueError("Offenes Migrationsjournal zuerst prüfen.")
    original = ca_path.read_bytes()
    updated = json.loads(original)
    tag = secrets.token_hex(16)
    names = ("hnc-" + tag + "-root.crt", "hnc-" + tag + "-intermediate.crt",
             "hnc-" + tag + "-intermediate-key")
    step = Path(config["step_directory"])
    targets = (step / "certs" / names[0], step / "certs" / names[1], step / "secrets" / names[2])
    updated.update(root="/home/step/certs/" + names[0], crt="/home/step/certs/" + names[1],
                   key="/home/step/secrets/" + names[2])
    new = (json.dumps(updated, indent=2) + "\n").encode()
    _, old_defaults, new_defaults = defaults_update(step, json.loads(original), root.read_bytes(), updated["root"])
    manifest = {"version": 2, "plan_sha256": plan_hash, "container_id": container_id,
                "config_path": str(ca_path), "original_sha256": digest(original),
                "updated_sha256": digest(new), "old_root_sha256": plan["transition"]["current_root_sha256"],
                "new_root_sha256": plan["transition"]["new_root_sha256"],
                "defaults_old_sha256": digest(old_defaults), "defaults_new_sha256": digest(new_defaults)}
    pending = base / (".journal-" + tag)
    pending.mkdir(mode=0o700)
    try:
        approval.write_new(pending / "original.json", original, 0)
        approval.write_new(pending / "updated.json", new, 0)
        approval.write_new(pending / "original-defaults.json", old_defaults, 0)
        approval.write_new(pending / "updated-defaults.json", new_defaults, 0)
        approval.write_new(pending / "manifest.json", approval.encode(manifest), 0)
        sync_dir(pending)
        pending.rename(journal)
        sync_dir(base)
    finally:
        if pending.exists():
            import shutil
            shutil.rmtree(pending)
    # Journal is durable before any CA files are created or changed.
    source_key = Path(config["candidate_key"])
    _, _, active_key = active_ca_paths(json.loads(original), step)
    key_info = active_key.stat()
    for target, data, mode, owner, group in (
        (targets[0], root.read_bytes(), 0o644, 0, 0),
        (targets[1], intermediate.read_bytes(), 0o644, 0, 0),
        (targets[2], source_key.read_bytes(), stat.S_IMODE(key_info.st_mode),
         key_info.st_uid, key_info.st_gid)):
        if target.exists() or target.is_symlink():
            raise ValueError("Zieldatei besteht bereits.")
        replace_file(target, data, mode, owner, group)
    return ca_path, original, new, container_id


def recover(base):
    approval.protected(base, 0, directory=True, private=True)
    journal = approval.protected(base / "migration-journal", 0, directory=True, private=True)
    for name in ("manifest.json", "original.json", "updated.json"):
        approval.protected(journal / name, 0, private=True)
    manifest = json.loads((journal / "manifest.json").read_bytes())
    config = settings(base, recovery=True)
    step = Path(config["step_directory"])
    info = preflight.inspect_container(config["container"])
    preflight.check_mount(info, step)
    ca_path = preflight.mounted_path(step, "/home/step/config/ca.json")
    old, new = (journal / "original.json").read_bytes(), (journal / "updated.json").read_bytes()
    if (manifest.get("version") not in (1, 2) or info["Id"] != manifest["container_id"] or
            str(ca_path) != manifest["config_path"] or digest(old) != manifest["original_sha256"] or
            digest(new) != manifest["updated_sha256"] or ca_path.read_bytes() not in (old, new)):
        raise ValueError("Journal oder aktueller CA-Stand stimmt nicht überein.")
    defaults_restore = None
    if manifest["version"] == 2:
        for name in ("original-defaults.json", "updated-defaults.json"):
            approval.protected(journal / name, 0, private=True)
        previous = (journal / "original-defaults.json").read_bytes()
        updated = (journal / "updated-defaults.json").read_bytes()
        path = approval.protected(step / "config/defaults.json", 0)
        if (digest(previous) != manifest["defaults_old_sha256"] or digest(updated) != manifest["defaults_new_sha256"]
                or path.read_bytes() not in (previous, updated)):
            raise ValueError("Step-Standardkonfiguration stimmt nicht mit dem Journal überein.")
        defaults_restore = (path, previous, path.stat())
    old_root = preflight.mounted_path(step, json.loads(old)["root"])
    if approval.transition.fingerprint(approval.transition.public_ca(old_root)) != manifest["old_root_sha256"]:
        raise ValueError("Bisherige Root CA stimmt nicht überein.")
    meta = ca_path.stat()
    docker("stop", "-t", "60", config["container"])
    replace_file(ca_path, old, stat.S_IMODE(meta.st_mode), meta.st_uid, meta.st_gid)
    if defaults_restore:
        path, data, meta = defaults_restore
        replace_file(path, data, stat.S_IMODE(meta.st_mode), meta.st_uid, meta.st_gid)
    docker("start", config["container"])
    health(config["ca_url"], old_root)
    # Preserve the journal as evidence. Staged keys are retained for review.
    journal.rename(base / ("recovered-" + secrets.token_hex(16)))
    sync_dir(base)


def health(url, root):
    for attempt in range(30):
        try:
            preflight.endpoint(url, root)
            return
        except (OSError, ValueError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError):
            if attempt == 29:
                raise
            time.sleep(2)


def switch(base, expected_hash):
    """Internal switch, called with the migration lock held."""
    config, plan, plan_hash, _, _, _, _ = check(base)
    if plan_hash != expected_hash or (base / "migration-journal").exists() or (base / "migration-journal").is_symlink():
        raise ValueError("Plan geändert oder offenes Journal vorhanden.")
    try:
        ca_path, old, new, _ = prepare(base)
        manifest = json.loads((base / "migration-journal/manifest.json").read_bytes())
        if manifest["plan_sha256"] != expected_hash:
            raise ValueError("Plan wurde während der Vorbereitung geändert.")
        meta = ca_path.stat()
        if ca_path.read_bytes() != old:
            raise ValueError("CA-Konfiguration wurde geändert.")
        journal = base / "migration-journal"
        defaults = approval.protected(Path(config["step_directory"]) / "config/defaults.json", 0)
        previous = (journal / "original-defaults.json").read_bytes()
        updated = (journal / "updated-defaults.json").read_bytes()
        manifest = json.loads((journal / "manifest.json").read_bytes())
        if (defaults.read_bytes() != previous or digest(previous) != manifest["defaults_old_sha256"] or
                digest(updated) != manifest["defaults_new_sha256"]):
            raise ValueError("Step-Standardkonfiguration wurde geändert.")
        defaults_meta = defaults.stat()
        docker("stop", "-t", "60", config["container"])
        replace_file(ca_path, new, stat.S_IMODE(meta.st_mode), meta.st_uid, meta.st_gid)
        replace_file(defaults, updated, stat.S_IMODE(defaults_meta.st_mode), defaults_meta.st_uid, defaults_meta.st_gid)
        docker("start", config["container"])
        health(config["ca_url"], Path(plan["paths"]["transition"]) / "new-root.crt")
        if approval.sha(base / "production-plan.json") != plan_hash:
            raise ValueError("Plan während des Wechsels geändert.")
    except Exception:
        if (base / "migration-journal").is_dir():
            recover(base)
        raise


def apply(base):
    # A CA-only switch cannot safely commit a partially renewed NPM/ACME
    # inventory. Keep live execution disabled until full rollback is verified.
    raise ValueError("Produktive Umstellung bleibt bis zur vollständigen Rückwegprüfung gesperrt.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "apply", "recover", "recover-if-pending"))
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("Root erforderlich.")
        approval.protected(BASE, 0, directory=True, private=True)
        with locked(BASE):
            if args.action == "check":
                print("Plan SHA-256:", check(BASE)[2])
            elif args.action == "apply":
                apply(BASE)
            elif args.action == "recover-if-pending":
                journal = BASE / "migration-journal"
                if journal.exists() or journal.is_symlink():
                    recover(BASE)
            elif args.action == "recover":
                recover(BASE)
        print("PKI_HOST_MIGRATION_OK:", args.action)
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print("Host-Migration fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        print("Offenes Migrationsjournal gegebenenfalls prüfen.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
