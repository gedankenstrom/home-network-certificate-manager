#!/usr/bin/env python3
"""Prepare a host plan from public CA certificates without changing services."""
import importlib.util
import os
from pathlib import Path
import secrets
import shutil


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def prepare(base, root, intermediate, issuance_id=None):
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    host = module("pki-host-migration.py")
    pre = module("pki-host-batch-preflight.py")
    approval = host.approval
    transition = approval.transition
    approval.protected(base, 0, directory=True, private=True)
    for value in (root, intermediate):
        if not isinstance(value, str) or len(value) > 16384:
            raise ValueError("Ungültiges öffentliches Zertifikat.")
        if not transition.PEM.fullmatch(value.encode("ascii")):
            raise ValueError("Genau ein öffentliches PEM-Zertifikat erforderlich.")
    with host.locked(base):
        if any((base / name).exists() or (base / name).is_symlink() for name in
               ("full-migration", "migration-journal", "execute-request.json")):
            raise ValueError("Offene Migration zuerst prüfen.")
        if module("pki-maintenance-gate.py").read():
            raise ValueError("Wartungssperre aktiv.")
        seed, seed_hash = approval.recheck(base / "production-plan.json", 0)
        paths = {key: Path(value) for key, value in seed["paths"].items()}
        # A lost response must not replace an already prepared plan or revoke
        # its grant. Reuse only a protected staged key and a fully rechecked
        # plan for exactly these public certificates.
        staged_key = paths["transition"].parent / "intermediate.key"
        if (staged_key.exists() and seed["transition"]["new_root_sha256"] == transition.fingerprint(root.encode("ascii"))
                and seed["transition"]["new_intermediate_sha256"] == transition.fingerprint(intermediate.encode("ascii"))):
            approval.protected(staged_key, 0, private=True)
            if issuance_id is not None:
                _, key = module("pki-offline-csr.py").resolve_candidate(
                    base, issuance_id, paths["transition"] / "new-intermediate.crt", approval)
                settings = host.settings(base, require_candidate=False)
                if host.key_public(key, Path(settings["password_file"])) != host.key_public(
                        staged_key, Path(settings["password_file"])):
                    raise ValueError("Anforderung und vorbereiteter Schlüssel stimmen nicht überein.")
            result = pre.inspect_batch(base, require_approval=False)
            if result["plan_sha256"] != seed_hash:
                raise ValueError("Plan wurde während der Prüfung geändert.")
            return {"prepared": True, "plan_sha256": seed_hash, "reused": True}
        stage = base / ("prepared-" + secrets.token_hex(16))
        stage.mkdir(mode=0o700)
        installed = False
        try:
            for name in ("config.json", "migration.json"):
                source = approval.protected(base / name, 0, private=True)
                approval.write_new(stage / name, source.read_bytes(), 0)
            for name, value in (("root.crt", root), ("intermediate.crt", intermediate)):
                approval.write_new(stage / name, value.encode("ascii"), 0)
            # A browser can retain an older ID. The certificate and its unique
            # verified stored request determine the key, even after resumption.
            match = module("pki-offline-csr.py").resolve_candidate(
                base, issuance_id, stage / "intermediate.crt", approval)
            if match is not None:
                issuance_id, key = match
                approval.write_new(stage / "intermediate.key", key.read_bytes(), 0)
            settings = host.settings(base, require_candidate=issuance_id is None)
            candidate_key = stage / "intermediate.key" if issuance_id is not None else Path(settings["candidate_key"])
            public = transition.openssl("x509", "-in", stage / "intermediate.crt", "-pubkey", "-noout")
            if host.key_public(candidate_key, Path(settings["password_file"])) != public:
                raise ValueError("Intermediate-Schlüssel passt nicht zum Zertifikat.")
            transition.prepare(paths["current_root"], stage / "root.crt",
                               stage / "intermediate.crt", stage / "transition")
            import pwd
            uid = pwd.getpwnam("cert-manager").pw_uid
            agent = pre.batch.settings(pre.batch.AGENT_ENV).get("HOST_AGENT_TLS_NAME")
            batch = pre.batch.all_plan_data(stage / "transition", pre.batch.ACME_HOME, agent, uid)
            approval.write_new(stage / "batch.json", pre.batch.encode(batch), 0)
            paths.update(transition=stage / "transition", batch=stage / "batch.json")
            plan = approval.plan_data(paths, 0)
            approval.write_new(stage / "production-plan.json", approval.encode(plan), 0)
            result = pre.inspect_batch(stage, require_approval=False)
            # Revoke any previous grant before replacing the plan.
            grant = base / "approval.json"
            if grant.exists() or grant.is_symlink():
                approval.protected(grant, 0, private=True).unlink()
            report = Path("/etc/cert-manager/pki-status/status.json")
            if report.exists() or report.is_symlink():
                approval.protected(report, 0).unlink()
            # Keep the stage if the atomic replacement succeeds but fsync fails.
            installed = True
            host.replace_file(base / "production-plan.json", approval.encode(plan), 0o600, 0, 0)
            return {"prepared": True, "plan_sha256": result["plan_sha256"]}
        finally:
            if not installed:
                shutil.rmtree(stage)
