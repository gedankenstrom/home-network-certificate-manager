#!/usr/bin/env python3
"""Root-only Unix socket controller for the fixed, isolated PKI lab."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socketserver
import subprocess
import sys
import threading
import uuid

WORK = Path("/root/hnc-pki-ui-test")
SOCKET = WORK / "control.sock"
LAB = Path("/root/hnc-pki-lab")
spec = importlib.util.spec_from_file_location("pki_lab", Path(__file__).with_name("pki-lab.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
spec = importlib.util.spec_from_file_location("approval_fixture", Path(__file__).with_name("pki-lab-approval-fixture.py"))
approval_fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(approval_fixture)
lock = threading.Lock()
jobs = {}
active = False
last_suite = None

FAILURE_STEPS = {
    "PREFLIGHT": "Vorprüfung fehlgeschlagen",
    "DNS": "Technitium-Testeinrichtung fehlgeschlagen",
    "NPM_SETUP": "NPM-Testeinrichtung fehlgeschlagen",
    "CA_START": "Labor-CA konnte nicht gestartet werden",
    "ISSUE": "DNS-01-Ausstellung fehlgeschlagen",
    "DEPLOY": "NPM-Deployment oder HTTPS-Prüfung fehlgeschlagen",
    "BACKUP": "Zertifikatssicherung fehlgeschlagen",
    "ROTATE": "CA-Wechsel fehlgeschlagen",
    "RENEW": "Erneuerung oder HTTPS-Prüfung fehlgeschlagen",
    "ROLLBACK": "Rückweg fehlgeschlagen. Geschützten Laborstand prüfen.",
}


class IntegrationFailure(RuntimeError):
    pass


def integration_step(line):
    # Only fixed messages are returned to the dashboard.
    for prefix, label in (
        ("DNS-01-Ausstellung ", "DNS-01-Ausstellung"),
        ("NPM-Deployment ", "NPM-Deployment und HTTPS prüfen"),
        ("Zertifikatssicherung vorbereiten", "Zertifikatssicherung vorbereiten"),
        ("CA-Wechsel", "Labor-CA wechseln"),
        ("Erneuerung und NPM-Deployment ", "Zertifikate erneuern und prüfen"),
        ("Labor-Rückweg", "CA und NPM zurücksetzen"),
        ("NPM-Rückweg geprüft", "NPM-Rückweg geprüft"),
    ):
        if line.startswith(prefix):
            return label
    return None


def run_integration(confirmation, progress, approved=False):
    fingerprint = status()["fingerprint"]
    options = []
    if approved:
        digest = approval_fixture.approved_digest()
        if not digest or confirmation != "INTEGRATION " + digest:
            raise ValueError("Aktuelle Laborfreigabe erforderlich.")
        options = ["--approval-plan", str(approval_fixture.BASE / "production-plan.json"),
                   "--approval", str(approval_fixture.BASE / "approval.json")]
        progress("Freigabe und Rückweg prüfen")
    elif confirmation != "TEST " + fingerprint:
        raise ValueError("Laborbestätigung stimmt nicht überein.")
    script = Path(__file__).with_name("pki-integration-smoke.py")
    with subprocess.Popen([sys.executable, "-u", str(script), "--apply", "--confirm-lab", fingerprint, *options],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as process:
        failure = "PREFLIGHT"
        for line in process.stdout:
            if line.startswith("INTEGRATION_FEHLER "):
                code = line.strip().split(" ", 1)[1]
                if code in FAILURE_STEPS:
                    failure = code
            step = integration_step(line.strip())
            if step:
                progress(step)
        if process.wait():
            raise IntegrationFailure(FAILURE_STEPS[failure])


def run_suite(confirmation, progress, approved=False):
    fingerprint = status()["fingerprint"]
    options = []
    if approved:
        digest = approval_fixture.approved_digest()
        if not digest or confirmation != "GESAMTTEST " + digest:
            raise ValueError("Aktuelle Laborfreigabe erforderlich.")
        options = ["--approval-plan", str(approval_fixture.BASE / "production-plan.json"),
                   "--approval", str(approval_fixture.BASE / "approval.json")]
        progress("Freigabe und Rückweg prüfen")
    elif confirmation != "TEST " + fingerprint:
        raise ValueError("Laborbestätigung stimmt nicht überein.")
    script = Path(__file__).with_name("pki-test-suite.py")
    stages = {
        "=== PKI-Unit-Tests ===": "PKI-Unit-Tests",
        "=== Verschlüsselte Sicherung ===": "Verschlüsselte Sicherung",
        "=== Signierter Sicherungsnachweis ===": "Signierten Nachweis prüfen",
        "=== Freigabeablauf ===": "Freigabeablauf prüfen",
        "=== CA-Wechsel, DNS-01 und NPM-Rückweg ===": "CA-Wechsel, DNS und NPM prüfen",
        "=== Batch-Fehler und Zertifikatsrückweg ===": "Batch-Fehler und Zertifikatsrückweg prüfen",
        "=== Wiederherstellung und Erneuerung ===": "Wiederherstellung und Erneuerung prüfen",
    }
    with subprocess.Popen([sys.executable, "-u", str(script), "--labor", "--confirm-lab", fingerprint, *options],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as process:
        for line in process.stdout:
            if line.strip() in stages:
                progress(stages[line.strip()])
        if process.wait():
            raise IntegrationFailure("Gesamttest fehlgeschlagen. Für Details den Gesamttest im Terminal starten.")


def run_rehearsal(confirmation, progress):
    """Rehearse the approved migration and recovery on the registered lab only."""
    digest = approval_fixture.approved_digest()
    if not digest or confirmation != "PROBE " + digest:
        raise ValueError("Aktuelle Laborfreigabe erforderlich.")
    progress("Freigabe und Rückweg prüfen")
    try:
        approval_fixture.migrate("LABOR " + digest, progress)
        progress("Integration und Wiederherstellung prüfen")
        run_suite("GESAMTTEST " + digest, progress, approved=True)
        plan = approval_fixture.BASE / "production-plan.json"
        grant = approval_fixture.BASE / "approval.json"
        approval_fixture.approval.check_approval(plan, grant, 0)
        if approval_fixture.approval.sha(plan) != digest:
            raise ValueError("Laborplan wurde während der Probe geändert.")
    finally:
        if (LAB / "execution-journal").exists() or (LAB / "execution-journal").is_symlink():
            progress("Offenen Labor-Rückweg wiederherstellen")
            approval_fixture.recover_pending()
    progress("Migrationsprobe und Rückweg geprüft")


def status():
    path = lab.lab_path(str(LAB))
    data = lab.load_lab(path)
    lab.container_info(path, data)
    root, _, _ = lab.validate_candidate(path)
    fingerprint = lab.command("openssl", "x509", "-in", root, "-noout", "-fingerprint",
                              "-sha256").stdout.decode().strip().split("=")[-1]
    config = (path / "step/config/ca.json").read_bytes()
    current = json.loads(config).get("root")
    backup_id = None
    manifests = list((path / "backups").glob("*/manifest.json"))
    for manifest_path in sorted(manifests, key=lambda p: p.stat().st_mtime_ns, reverse=True):
        folder = manifest_path.parent
        if not re.fullmatch(r"[0-9a-f]{32}", folder.name):
            continue
        try:
            manifest = json.loads(manifest_path.read_text())
            if (manifest["lab_id"] == data["id"] and
                    manifest["updated"] == hashlib.sha256(config).hexdigest()):
                backup_id = folder.name
                break
        except (OSError, ValueError, KeyError):
            continue
    return {"fingerprint": fingerprint, "migrated": current == "/home/step/certs/hnc-lab-new-root.crt",
            "backup_id": backup_id}


def refresh_public_certs():
    config = json.loads((LAB / "step/config/ca.json").read_text())
    allowed = {
        "/home/step/certs/root_ca.crt": ("root_ca.crt", "intermediate_ca.crt"),
        "/home/step/certs/hnc-lab-new-root.crt":
            ("hnc-lab-new-root.crt", "hnc-lab-new-intermediate.crt")}
    for source, target in zip(allowed[config["root"]], ("root_ca.crt", "intermediate_ca.crt")):
        content = (LAB / "step/certs" / source).read_bytes()
        lab.atomic_write(WORK / "ca" / target, content, 0o644)


def start_job(action, confirmation, backup_id):
    global active, last_suite
    with lock:
        if active:
            raise ValueError("Ein Laborauftrag läuft bereits.")
        active = True
        if action in ("suite", "approved-suite"):
            last_suite = None
        job_id = uuid.uuid4().hex
        jobs.clear()
        jobs[job_id] = {"id": job_id, "status": "running", "step": "Vorprüfung", "steps": ["Vorprüfung"]}
    def progress(step):
        with lock:
            jobs[job_id]["step"] = step
            if jobs[job_id]["steps"][-1] != step:
                jobs[job_id]["steps"].append(step)
                jobs[job_id]["steps"] = jobs[job_id]["steps"][-20:]
    def run():
        global active, last_suite
        try:
            if action == "approved-rehearsal":
                run_rehearsal(confirmation, progress)
                refresh_public_certs()
                with lock:
                    jobs[job_id].update(status="completed", step="Migrationsprobe und Rückweg geprüft")
                    active = False
                return
            if action == "approved-migrate":
                approval_fixture.migrate(confirmation, progress)
                refresh_public_certs()
                with lock:
                    jobs[job_id].update(status="completed", step="Laborwechsel und Rückweg geprüft")
                    active = False
                return
            if action in ("suite", "approved-suite"):
                run_suite(confirmation, progress, approved=action == "approved-suite")
                with lock:
                    jobs[job_id].update(status="completed", step="PKI-Gesamttest bestanden")
                    last_suite = dict(jobs[job_id])
                    active = False
                return
            if action in ("integration", "approved-integration"):
                run_integration(confirmation, progress, approved=action == "approved-integration")
                with lock:
                    jobs[job_id].update(status="completed", step="Integration und Rückweg geprüft")
                    active = False
                return
            path = lab.lab_path(str(LAB))
            lab.load_lab(path)
            with lab.lab_lock(path):
                if action == "migrate":
                    result = lab.migrate(path, True, confirmation, progress)
                else:
                    lab.rollback(path, backup_id, confirmation, progress)
                    result = None
                refresh_public_certs()
            with lock:
                jobs[job_id].update(status="completed", step="Abgeschlossen", backup_id=result)
                active = False
        except IntegrationFailure as error:
            with lock:
                jobs[job_id].update(status="failed", step=str(error))
                if action in ("suite", "approved-suite"):
                    last_suite = dict(jobs[job_id])
                active = False
        except Exception:
            with lock:
                message = ("Labor-Rückweg offen. Geschütztes Journal prüfen."
                           if (LAB / "execution-journal").exists() else
                           "Fehlgeschlagen. Laborstatus prüfen.")
                jobs[job_id].update(status="failed", step=message)
                if action in ("suite", "approved-suite"):
                    last_suite = dict(jobs[job_id])
                active = False
    threading.Thread(target=run, daemon=True).start()
    return {"id": job_id}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.connection.settimeout(10)
            raw = self.rfile.readline(4097)
            if len(raw) > 4096 or not raw.endswith(b"\n"):
                raise ValueError("Ungültige Anfrage.")
            request = json.loads(raw)
            action = request.get("action")
            if action == "status":
                with lock:
                    running = active
                    job_id = next(iter(jobs), None)
                    suite = dict(last_suite) if last_suite else None
                result = {"busy": True, "job_id": job_id} if running else {
                    **status(), "last_suite": suite, "approved_plan": approval_fixture.approved_digest()}
            elif action == "production-status":
                result = approval_fixture.status()
            elif action in ("approval-preview", "approve"):
                with lock:
                    if active:
                        raise ValueError("Laborauftrag läuft bereits.")
                    if action == "approval-preview":
                        result = approval_fixture.request({"action": "preview"})
                    else:
                        result = approval_fixture.request({"action": "approve",
                            "confirmation": request["confirmation"],
                            "trust_confirmation": request["trust_confirmation"]})
            elif action == "job":
                with lock:
                    result = dict(jobs[request["id"]])
            elif action in ("migrate", "rollback", "integration", "suite", "approved-migrate", "approved-integration", "approved-suite", "approved-rehearsal"):
                confirmation = request.get("confirmation", "")
                backup_id = request.get("backup_id", "")
                if not isinstance(confirmation, str) or len(confirmation) > 128:
                    raise ValueError("Ungültige Bestätigung.")
                if action == "rollback" and not re.fullmatch(r"[0-9a-f]{32}", backup_id):
                    raise ValueError("Ungültige Sicherungs-ID.")
                result = start_job(action, confirmation, backup_id)
            elif action == "shutdown":
                with lock:
                    if active:
                        raise ValueError("Laborauftrag läuft noch.")
                result = {"ok": True}
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                raise ValueError("Unbekannte Aktion.")
        except Exception:
            result = {"error": "Laboranfrage fehlgeschlagen."}
        self.wfile.write(json.dumps(result).encode() + b"\n")


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    if os.geteuid() != 0 or SOCKET.exists() or SOCKET.is_symlink():
        sys.exit("Root erforderlich oder Kontrollsocket besteht bereits.")
    os.umask(0o077)
    approval_fixture.recover_pending()
    with Server(str(SOCKET), Handler) as server:
        try:
            server.serve_forever()
        finally:
            SOCKET.unlink(missing_ok=True)
