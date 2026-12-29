"""Durable orchestration for a host migration. Caller holds the host lock.

Adapters must make recovery idempotent. The journal is root-private and is
retained on failure. No service is selected by this module.
"""
import importlib.util
import json
from pathlib import Path
import re

SPEC = importlib.util.spec_from_file_location("journal", Path(__file__).with_name("pki-migration-journal.py"))
journal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(journal)
HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[0-9a-f]{32}")
PUBLIC_FAILURES = frozenset("acme_" + name for name in
                            ("tls", "dns", "deployment", "connection", "authorization", "unknown"))


class PublicStepError(ValueError):
    def __init__(self, code):
        if code not in PUBLIC_FAILURES:
            raise ValueError("Unbekannte Fehlerkategorie.")
        super().__init__(code)
        self.code = code


def load(path):
    journal.private_directory(path.parent)
    import os
    import stat
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Migrationsjournal ist nicht geschützt.")
        data = file.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("Migrationsjournal zu groß.")
    state = json.loads(data)
    domains, started, verified = state.get("domains"), state.get("started"), state.get("verified")
    if (state.get("version") != 1 or not HEX.fullmatch(state.get("plan_sha256", ""))
            or not ID.fullmatch(state.get("id", "")) or not isinstance(domains, list)
            or not 1 <= len(domains) <= 100 or not all(isinstance(d, str) and journal.DOMAIN.fullmatch(d) for d in domains)
            or len(set(domains)) != len(domains) or not isinstance(started, list) or not isinstance(verified, dict)
            or started != domains[:len(started)] or set(verified) != set(started[:len(verified)])
            or not all(isinstance(v, str) and HEX.fullmatch(v) for v in verified.values())
            or ("failure_code" in state and (not isinstance(state["failure_code"], str)
                                            or state["failure_code"] not in PUBLIC_FAILURES))
            or state.get("phase") not in ("preparing", "ready", "switching", "renewing", "verifying",
                                          "completed", "recovering", "recovered")):
        raise ValueError("Migrationsjournal ungültig.")
    return state


def run(path, state, adapter):
    """Persist intent before every externally visible operation."""
    state = dict(state, version=1, phase="preparing", started=[], verified={})
    journal.save(path, state, initial=True)
    try:
        adapter.begin(state)
        state["snapshot_sha256"] = adapter.prepare(state)
        state["phase"] = "ready"
        journal.save(path, state)
        state["phase"] = "switching"
        journal.save(path, state)
        adapter.switch(state)
        state["phase"] = "renewing"
        journal.save(path, state)
        for domain in state["domains"]:
            state["started"].append(domain)
            journal.save(path, state)
            fingerprint = adapter.renew(state, domain)
            adapter.verify_domain(state, domain, fingerprint)
            state["verified"][domain] = fingerprint
            journal.save(path, state)
        state["phase"] = "verifying"
        journal.save(path, state)
        adapter.verify_new(state)
        state["phase"] = "completed"
        journal.save(path, state)
        adapter.finish(state)
    except Exception as error:
        if isinstance(error, PublicStepError):
            state["failure_code"] = error.code
            try:
                journal.save(path, state)
            except OSError:
                pass  # Recovery must still be attempted if the diagnostic cannot be saved.
        recover(path, adapter)
        raise


def recover(path, adapter):
    state = load(path)
    if state["phase"] == "completed":
        adapter.verify_new(state)
        adapter.finish(state)
        return
    if state["phase"] == "recovered":
        adapter.finish_recovery(state)
        return
    previous = state["phase"]
    state["phase"] = "recovering"
    # Preparing cannot have changed a CA or certificate. Preserve that fact on retry.
    state["live_changes_possible"] = state.get("live_changes_possible", previous not in ("preparing", "ready"))
    journal.save(path, state)
    if state["live_changes_possible"]:
        adapter.restore_ca(state)
        if state["started"]:
            adapter.restore_certificates(state)
        adapter.verify_old(state)
    state["phase"] = "recovered"
    journal.save(path, state)
    adapter.finish_recovery(state)
