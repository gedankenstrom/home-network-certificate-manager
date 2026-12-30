#!/usr/bin/env python3
"""Handle one fixed-scope approval request from a systemd socket."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
import traceback
from types import SimpleNamespace

BASE = Path("/etc/cert-manager/pki-production")


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


publisher = module("pki-publish-production-status.py")
approval = publisher.approval


def preparation_failure(error):
    """Return only fixed codes; never return paths, key data or command output."""
    if isinstance(error, BlockingIOError):
        return "prepare_busy"
    message = str(error)
    if message in ("Intermediate-Schlüssel passt nicht zum Zertifikat.",
                   "Das Zertifikat passt nicht zur angeforderten Zwischenstelle.",
                   "Der Name der Zwischenstelle stimmt nicht mit der Anforderung überein.",
                   "CA-Schlüssel kann nicht mit dem Dienstpasswort gelesen werden.",
                   "Mehrere passende Anforderungen gefunden. Bitte die ursprüngliche Anforderung auswählen."):
        return "prepare_key"
    if message in ("Offene Migration zuerst prüfen.", "Wartungssperre aktiv."):
        return "prepare_busy"
    files = {Path(frame.filename).name for frame in traceback.extract_tb(error.__traceback__)}
    if "pki-production-approval.py" in files and message in (
            "Plan oder Eingabedateien haben sich geändert.",
            "Sicherungsnachweis passt nicht zur Sicherung.",
            "Sicherung gehört nicht zur bisherigen Root CA."):
        return "prepare_backup"
    if "prepare-pki-transition.py" in files or "pki-offline-csr.py" in files:
        return "prepare_chain"
    if "pki-host-batch-preflight.py" in files or "pki-renew-batch.py" in files:
        return "prepare_inventory"
    return "prepare_host"


def handle(request):
    if os.geteuid() != 0 or not isinstance(request, dict):
        raise ValueError()
    action = request.get("action")
    if action == "baseline-refresh":
        if set(request) != {"action", "receipt", "public_key", "confirmed"} or request["confirmed"] is not True:
            raise ValueError()
        approval.protected(BASE, 0, directory=True, private=True)
        fd = os.open(BASE / "approval.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return module("pki-refresh-baseline.py").refresh(
                request["receipt"], request["public_key"], request["confirmed"])
    if action == "renewal-preflight":
        if set(request) != {"action"}:
            raise ValueError()
        execution = module("pki-host-execute.py")
        try:
            approval.protected(BASE, 0, directory=True, private=True)
            if any((BASE / name).exists() or (BASE / name).is_symlink() for name in
                   ("full-migration", "migration-journal", "execute-request.json")):
                return {"ready": False, "reason": "busy"}
            execution.prerequisites()
            execution.host.settings(BASE, require_candidate=False)
        except (OSError, ValueError, KeyError, RuntimeError, execution.subprocess.SubprocessError):
            return {"ready": False, "reason": "host"}
        try:
            approval.recheck(BASE / "production-plan.json", 0)
        except (OSError, ValueError, KeyError, RuntimeError, execution.subprocess.SubprocessError):
            return {"ready": False, "reason": "baseline"}
        return {"ready": True}
    if action == "csr-status":
        if set(request) != {"action"}:
            raise ValueError()
        host = module("pki-host-migration.py")
        config = host.settings(BASE, require_candidate=False)
        root_key = Path(config["step_directory"]) / "secrets/root_ca_key"
        return {"available": True, "known_root_key_present": root_key.exists() or root_key.is_symlink()}
    if action == "csr-create":
        if set(request) != {"action", "confirmed"} or request["confirmed"] is not True:
            raise ValueError()
        approval.protected(BASE, 0, directory=True, private=True)
        fd = os.open(BASE / "approval.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if any((BASE / name).exists() or (BASE / name).is_symlink() for name in
                   ("full-migration", "migration-journal", "execute-request.json")):
                raise ValueError("Offene Migration.")
            return module("pki-offline-csr.py").create(BASE, module("pki-host-migration.py"), approval)
    # Root signing is deliberately unavailable through the host service.
    if action == "prepare":
        if set(request) not in ({"action", "root", "intermediate"}, {"action", "root", "intermediate", "issuance_id"}):
            raise ValueError()
        approval.protected(BASE, 0, directory=True, private=True)
        fd = os.open(BASE / "approval.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return module("pki-prepare-host-plan.py").prepare(BASE, request["root"], request["intermediate"], request.get("issuance_id"))
        except Exception as error:
            return {"error": preparation_failure(error)}
    if action == "progress":
        if set(request) != {"action"}:
            raise ValueError()
        execution = module("pki-host-execute.py")
        approval.protected(execution.BASE, 0, directory=True, private=True)
        # A journal can be renamed while the migration finishes.
        for attempt in range(3):
            try:
                return execution.execution_status()
            except FileNotFoundError:
                if attempt == 2:
                    raise
    if action in ("execution-status", "execute"):
        execution = module("pki-host-execute.py")
        approval.protected(execution.BASE, 0, directory=True, private=True)
        if action == "execute":
            if set(request) != {"action", "confirmation"}:
                raise ValueError()
            confirmation = request["confirmation"]
            if not isinstance(confirmation, str) or not re.fullmatch(r"EXECUTE [0-9a-f]{64}", confirmation):
                raise ValueError()
            execution.enqueue(confirmation[8:])
            return {"started": True}
        if set(request) != {"action"}:
            raise ValueError()
        status = execution.execution_status()
        status["available"] = False
        if status["phase"] in ("idle", "completed", "recovered", "failed"):
            try:
                execution.prerequisites()
                digest = execution.host.check(execution.BASE)[2]
                if not (execution.BASE / "execute-request.json").exists():
                    status.update(available=True, approved_plan_sha256=digest)
            except (OSError, ValueError, KeyError, RuntimeError, execution.subprocess.SubprocessError):
                pass
        return status
    if action not in ("preview", "approve"):
        raise ValueError()
    expected = {"action"} if action == "preview" else {"action", "confirmation", "trust_confirmation"}
    if set(request) != expected:
        raise ValueError()
    approval.protected(BASE, 0, directory=True, private=True)
    config_file = approval.protected(BASE / "config.json", 0, private=True)
    config = json.loads(config_file.read_bytes())
    if set(config) != {"step_directory", "container", "ca_url"}:
        raise ValueError()
    plan_file, grant_file = BASE / "production-plan.json", BASE / "approval.json"
    args = SimpleNamespace(plan=plan_file, approval=grant_file,
                           step_directory=Path(config["step_directory"]),
                           container=config["container"], ca_url=config["ca_url"])
    lock_fd = os.open(BASE / "approval.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan, digest = approval.recheck(plan_file, 0)
        publisher.check_host(plan, args)
        # Check the candidate key and the complete live certificate/NPM inventory
        # before offering or recording a grant. This does not change services.
        execution = module("pki-host-execute.py")
        execution.pre.inspect_batch(execution.BASE, require_approval=False)
        execution.HostAdapter().inspect_local(execution.host.settings(execution.BASE, require_candidate=False), plan)
        root = plan["transition"]["new_root_sha256"]
        changed = plan["transition"]["current_root_sha256"] != root
        # Check again after the host checks.
        if approval.recheck(plan_file, 0) != (plan, digest):
            raise ValueError()
        if action == "preview":
            return {"available": True, "plan_sha256": digest, "root_changed": changed,
                    "current_root_sha256": plan["transition"]["current_root_sha256"],
                    "new_root_sha256": root,
                    "new_intermediate_sha256": plan["transition"]["new_intermediate_sha256"]}
        if request["confirmation"] != "APPROVE " + digest:
            raise ValueError()
        if request["trust_confirmation"] != ("TRUST " + root if changed else ""):
            raise ValueError()
        if grant_file.exists() or grant_file.is_symlink():
            approval.protected(grant_file, 0, private=True)
        now = int(time.time())
        grant = {"version": 1, "plan_sha256": digest, "approved_at": now,
                 "expires_at": now + 3600, "trust_distribution_attested": True if changed else None}
        temporary = BASE / (".approval-" + secrets.token_hex(16))
        try:
            approval.write_new(temporary, approval.encode(grant), 0)
            os.replace(temporary, grant_file)
            directory = os.open(BASE, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)
        try:
            publisher.publish(args)
        except Exception:
            # A failed publication must not leave the new approval usable.
            grant_file.unlink(missing_ok=True)
            report = publisher.REPORT
            try:
                publisher.trusted(report.parent, 0, directory=True)
                publisher.trusted(report, 0)
                if json.loads(report.read_bytes()).get("plan_sha256") == digest:
                    report.unlink()
            except (OSError, ValueError, TypeError):
                pass
            raise
        return {"approved": True, "plan_sha256": digest}


def main():
    try:
        raw = sys.stdin.buffer.readline(40001)
        if len(raw) > 40000 or not raw.endswith(b"\n"):
            raise ValueError()
        result = handle(json.loads(raw))
    except Exception:
        result = {"error": "Freigabeprüfung fehlgeschlagen oder Dienst nicht eingerichtet."}
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
