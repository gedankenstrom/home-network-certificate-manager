#!/usr/bin/env python3
import hmac
import json
import os
import re
import secrets
import signal
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PROJECT_DIR = Path(os.environ.get("CERT_MANAGER_DIR", Path(__file__).resolve().parents[1])).resolve()
HOST = os.environ.get("HOST_AGENT_HOST", "127.0.0.1")
PORT = int(os.environ.get("HOST_AGENT_PORT", "8765"))
TOKEN_FILE = Path(os.environ.get("HOST_AGENT_TOKEN_FILE", PROJECT_DIR / "host-agent" / "api-token"))
ADD_SCRIPT = Path(os.environ.get("ADD_DOMAIN_SCRIPT", PROJECT_DIR / "bin" / "npm-deploy" / "add-domain.sh"))
REMOVE_SCRIPT = Path(os.environ.get("REMOVE_DOMAIN_SCRIPT", PROJECT_DIR / "bin" / "npm-deploy" / "remove-domain.sh"))
TLS_CERT_FILE = Path(os.environ.get("HOST_AGENT_TLS_CERT_FILE", ""))
TLS_KEY_FILE = Path(os.environ.get("HOST_AGENT_TLS_KEY_FILE", ""))
sys.path.insert(0, str(PROJECT_DIR / "backend"))
from domain_policy import allowed_domain, configured_zones
from renewal_status import renewal_status
from pki_production_status import public_status as pki_public_status
import pki_approval_socket
import pki_setup_socket
import tailscale_socket

DOMAIN_ZONES = configured_zones()
MAX_BODY_SIZE = 4096
MAX_LOG_CHARS = 60000
JOB_RETENTION_SECONDS = 86400
operation_lock = threading.Lock()
jobs = {}
jobs_lock = threading.Lock()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def valid_domain(value):
    return allowed_domain(value, DOMAIN_ZONES)


def send_json(handler, status, data):
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(payload)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(payload)


def public_job(job):
    return {k: v for k, v in job.items() if k != "process"}


def append_log(job_id, line):
    with jobs_lock:
        job = jobs.get(job_id)
        if not job:
            return
        job["logs"] = (job["logs"] + line + "\n")[-MAX_LOG_CHARS:]
        job["updated_at"] = utc_now()


def collect_process_output(job_id, output):
    try:
        for line in output:
            append_log(job_id, line.rstrip("\r\n"))
    except OSError as error:
        append_log(job_id, f"FEHLER beim Lesen der Prozessausgabe: {error}")
    finally:
        output.close()


def run_job(job_id, action, domain):
    with jobs_lock:
        job = jobs[job_id]
        job["status"] = "running"
        job["started_at"] = utc_now()
    append_log(job_id, f"[{utc_now()}] Auftrag gestartet: {action} {domain}")

    script = (PROJECT_DIR / "bin/setup-dashboard-proxy.py" if action == "https"
              else ADD_SCRIPT if action == "issue" else REMOVE_SCRIPT if action == "delete"
              else PROJECT_DIR / "bin" / "renew-certificates.py")
    timeout = 900 if action == "https" else 660 if action in ("issue", "renew") else 120
    if not script.is_file():
        append_log(job_id, "FEHLER: Verwaltungsskript fehlt.")
        with jobs_lock:
            jobs[job_id].update(status="failed", success=False, finished_at=utc_now(), returncode=None)
        return

    try:
        with operation_lock:
            append_log(job_id, "Warte auf exklusiven Verwaltungszugriff …")
            command = ([sys.executable, str(script), "--activate", domain] if action == "https"
                       else [sys.executable, str(script), "--worker", "--domain", domain]
                       if action == "renew" else [str(script), domain])
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE if action == "delete" else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=str(PROJECT_DIR),
                shell=False,
                start_new_session=True,
            )
            with jobs_lock:
                jobs[job_id]["process"] = process
            output_reader = threading.Thread(
                target=collect_process_output,
                args=(job_id, process.stdout),
                daemon=True,
            )
            output_reader.start()
            if action == "delete":
                process.stdin.write(f"{domain}\n")
                process.stdin.close()

            timed_out = False
            try:
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                returncode = process.wait(timeout=5)
            output_reader.join(timeout=5)
            if timed_out:
                append_log(job_id, "FEHLER: Zeitüberschreitung; Prozessgruppe wurde beendet.")
        success = returncode == 0
        append_log(job_id, f"[{utc_now()}] Auftrag {'erfolgreich abgeschlossen' if success else 'fehlgeschlagen'} (Exit-Code {returncode}).")
        with jobs_lock:
            jobs[job_id].update(
                status="completed" if success else "failed",
                success=success,
                returncode=returncode,
                finished_at=utc_now(),
            )
    except Exception as error:
        append_log(job_id, f"FEHLER im Host-Agent: {type(error).__name__}: {error}")
        with jobs_lock:
            jobs[job_id].update(status="failed", success=False, finished_at=utc_now(), error=str(error))


class AgentHandler(BaseHTTPRequestHandler):
    server_version = "CertificateHostAgent/2.0"

    def log_message(self, fmt, *args):
        print(f"[Host-Agent] {fmt % args}", flush=True)

    def authorized(self):
        try:
            token = TOKEN_FILE.read_text().strip()
        except OSError:
            return False, "Token nicht verfügbar"
        if not token:
            return False, "Token nicht verfügbar"
        expected = f"Bearer {token}"
        if not hmac.compare_digest(self.headers.get("Authorization", ""), expected):
            return False, "Nicht autorisiert"
        return True, ""

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/tailscale/status", "/tailscale/summary") and not parsed.query:
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                action = "summary" if parsed.path == "/tailscale/summary" else "status"
                send_json(self, 200, tailscale_socket.request({"action": action}))
            except (OSError, ValueError):
                send_json(self, 503, {"error": "Optionale HTTPS-Verwaltung nicht erreichbar."})
            return
        if parsed.path == "/pki/wizard-backup-download" and not parsed.query:
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            import stat
            from shutil import copyfileobj
            folder = Path('/var/lib/cert-manager/pki-wizard-download')
            try:
                status = json.loads((folder / 'state.json').read_text())
                if status.get('phase') != 'ready':
                    raise ValueError()
                fd = os.open(folder / 'snapshot.tar.age', os.O_RDONLY | os.O_NOFOLLOW)
                stream = os.fdopen(fd, 'rb')
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    stream.close()
                    raise ValueError()
            except (OSError, ValueError):
                send_json(self, 409, {"error": "Keine geprüfte Sicherung verfügbar."})
                return
            with stream:
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Disposition', 'attachment; filename="hnc-pki-snapshot.tar.age"')
                self.send_header('Content-Length', str(info.st_size))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                try:
                    copyfileobj(stream, self.wfile, 1024 * 1024)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            return
        if parsed.path in ("/pki/wizard-backup-status", "/pki/wizard-backup-check"):
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                send_json(self, 200, pki_setup_socket.request(
                    'backup-status' if parsed.path.endswith('-status') else 'backup-check'))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Sicherungsdienst nicht erreichbar."})
            return
        if parsed.path == "/pki/setup-status":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            service = pki_setup_socket.availability()
            if service != "active":
                send_json(self, 200, {"service": service})
                return
            try:
                send_json(self, 200, {"service": service, **pki_setup_socket.request("status")})
            except (OSError, ValueError, TypeError):
                send_json(self, 200, {"service": "unreachable"})
            return
        if parsed.path == "/pki/renewal-preflight":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                send_json(self, 200, pki_approval_socket.request("renewal-preflight"))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Host-Prüfung nicht verfügbar."})
            return
        if parsed.path == "/pki/csr-status":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                send_json(self, 200, pki_approval_socket.request("csr-status"))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Host-Konfiguration nicht verfügbar."})
            return
        if parsed.path == "/pki/progress":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                send_json(self, 200, pki_approval_socket.request("progress"))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Fortschritt nicht verfügbar."})
            return
        if parsed.path == "/pki/execution-status":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                send_json(self, 200, pki_approval_socket.request("execution-status"))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Ausführungsstatus nicht verfügbar."})
            return
        if parsed.path == "/pki/approval-preview":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                send_json(self, 200, pki_approval_socket.request("preview"))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Freigabedienst nicht verfügbar oder Host-Prüfung fehlgeschlagen."})
            return
        if parsed.path == "/pki/production-status":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401 if message == "Nicht autorisiert" else 500, {"error": message})
                return
            send_json(self, 200, pki_public_status())
            return
        if parsed.path == "/renewal/status":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401 if message == "Nicht autorisiert" else 500, {"error": message})
                return
            send_json(self, 200, renewal_status(valid_domain))
            return
        match = re.fullmatch(r"/jobs/([A-Za-z0-9_-]{20,80})", parsed.path)
        if not match:
            send_json(self, 404, {"error": "Unbekannter Endpunkt"})
            return
        ok, message = self.authorized()
        if not ok:
            send_json(self, 401 if message == "Nicht autorisiert" else 500, {"error": message})
            return
        job_id = match.group(1)
        with jobs_lock:
            job = jobs.get(job_id)
            if job:
                result = public_job(job)
            else:
                result = None
        if result is None:
            send_json(self, 404, {"error": "Auftrag nicht gefunden"})
        else:
            send_json(self, 200, result)

    def do_POST(self):
        action = self.path.lstrip("/")
        if action == "tailscale/action":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 8192:
                    raise ValueError()
                send_json(self, 200, tailscale_socket.request(json.loads(self.rfile.read(length))))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Optionale HTTPS-Verwaltung nicht erreichbar."})
            return
        if action in ('pki/wizard-stage-preview', 'pki/wizard-stage-apply'):
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 16384:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                mode = 'stage-preview' if action.endswith('preview') else 'stage-apply'
                allowed = {'receipt', 'public_key'} if mode == 'stage-preview' else {
                    'receipt', 'public_key', 'plan_sha256', 'confirmed'}
                if not isinstance(body, dict) or set(body) != allowed:
                    raise ValueError()
                send_json(self, 200, pki_setup_socket.request(mode, **body))
            except (OSError, ValueError, TypeError):
                send_json(self, 409, {"error": "Nachweis oder Host-Vorprüfung fehlgeschlagen. Keine Freigabe erteilt."})
            return
        if action == "pki/wizard-backup-start":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= MAX_BODY_SIZE:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) not in (
                        {'recipient', 'confirmed'}, {'recipient', 'confirmed', 'request_id'}):
                    raise ValueError()
                send_json(self, 200, pki_setup_socket.request('backup-start', **body))
            except (OSError, ValueError, TypeError):
                send_json(self, 409, {"error": "Sicherung konnte nicht gestartet werden. Dienststatus und Voraussetzungen prüfen."})
            return
        if action == "pki/setup-activate":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY_SIZE:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"plan_sha256", "confirmed"}:
                    raise ValueError()
                result = pki_setup_socket.request("activate", **body)
                send_json(self, 200, {"configured": result.get("configured") is True})
            except (OSError, ValueError, TypeError):
                send_json(self, 409, {"error": "Einrichtung nicht aktiviert. Voraussetzungen erneut prüfen."})
            return
        if action == "pki/csr-create":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 1024:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"confirmed"}:
                    raise ValueError()
                send_json(self, 200, pki_approval_socket.request("csr-create", **body))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Anforderung konnte nicht erstellt werden. Geschützte Host-Konfiguration prüfen."})
            return
        if action == "pki/baseline-refresh":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 16384:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"receipt", "public_key", "confirmed"}:
                    raise ValueError()
                send_json(self, 200, pki_approval_socket.request("baseline-refresh", **body))
            except (OSError, ValueError, TypeError):
                send_json(self, 409, {"error": "Ausgangssicherung konnte nicht übernommen werden."})
            return
        if action == "pki/prepare":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 40000:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) not in ({"root", "intermediate"}, {"root", "intermediate", "issuance_id"}):
                    raise ValueError()
                send_json(self, 200, pki_approval_socket.request("prepare", **body))
            except pki_approval_socket.PreparationFailure as error:
                send_json(self, 409, {"code": error.code})
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"code": "prepare_host"})
            return
        if action == "pki/execute":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= MAX_BODY_SIZE:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"confirmation"}:
                    raise ValueError()
                send_json(self, 200, pki_approval_socket.request("execute", **body))
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Ausführung konnte nicht gestartet werden."})
            return
        if action == "pki/approve":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= MAX_BODY_SIZE:
                    raise ValueError()
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"confirmation", "trust_confirmation"}:
                    raise ValueError()
                result = pki_approval_socket.request("approve", **body)
                send_json(self, 200, result)
            except (OSError, ValueError, TypeError):
                send_json(self, 503, {"error": "Freigabe konnte nicht bestätigt werden. Host-Status prüfen."})
            return
        if action == "dashboard-https":
            ok, message = self.authorized()
            if not ok:
                send_json(self, 401, {"error": message})
                return
            try:
                state = json.loads(Path("/etc/cert-manager/dashboard-setup.json").read_text())
                domain = state["name"]
                if not state.get("http_bootstrap") or not valid_domain(domain):
                    raise ValueError()
            except (OSError, ValueError, KeyError):
                send_json(self, 409, {"error": "Keine HTTP-Ersteinrichtung konfiguriert."})
                return
            self.start_job("https", domain)
            return
        if action not in ("issue", "delete", "renew"):
            send_json(self, 404, {"error": "Unbekannter Endpunkt"})
            return
        ok, message = self.authorized()
        if not ok:
            send_json(self, 401 if message == "Nicht autorisiert" else 500, {"error": message})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            send_json(self, 400, {"error": "Ungültige Anfragegröße"})
            return
        if length < 1 or length > MAX_BODY_SIZE:
            send_json(self, 400, {"error": "Ungültige Anfragegröße"})
            return
        try:
            body = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            send_json(self, 400, {"error": "Ungültiges JSON"})
            return
        if not isinstance(body, dict) or set(body) != {"domain"}:
            send_json(self, 400, {"error": "Erwartet wird ausschließlich domain"})
            return
        domain = body["domain"]
        if not isinstance(domain, str):
            send_json(self, 400, {"error": "Ungültige Domain"})
            return
        domain = domain.lower()
        if not valid_domain(domain):
            send_json(self, 400, {"error": "Nur einzelne Domains unter dem konfigurierten Suffix sind erlaubt"})
            return
        if action == "renew":
            exports = Path(os.environ.get("CERT_EXPORT_DIR", "/var/lib/cert-manager/certs"))
            if not (exports / (domain + ".cer")).is_file():
                send_json(self, 404, {"error": "Kein verwaltetes Zertifikat gefunden."})
                return
        script = (ADD_SCRIPT if action == "issue" else REMOVE_SCRIPT if action == "delete"
                  else PROJECT_DIR / "bin" / "renew-certificates.py")
        if not script.is_file() or (action != "renew" and not script.stat().st_mode & 0o111):
            send_json(self, 500, {"error": "Verwaltungsskript fehlt oder ist nicht ausführbar"})
            return

        self.start_job(action, domain)

    def start_job(self, action, domain):
        job_id = secrets.token_urlsafe(24)
        job = {
            "job_id": job_id, "domain": domain, "action": action,
            "status": "queued", "success": None, "returncode": None,
            "logs": f"[{utc_now()}] Auftrag angenommen.\n",
            "created_at": utc_now(), "updated_at": utc_now(),
            "started_at": None, "finished_at": None,
        }
        with jobs_lock:
            cutoff = time.time() - JOB_RETENTION_SECONDS
            # Keep recent in-memory jobs; avoid deleting active jobs.
            for old_id, old_job in list(jobs.items()):
                if old_job["status"] in ("completed", "failed") and old_job.get("_created_epoch", 0) < cutoff:
                    jobs.pop(old_id, None)
            job["_created_epoch"] = time.time()
            jobs[job_id] = job
        thread = threading.Thread(target=run_job, args=(job_id, action, domain), daemon=True)
        thread.start()
        send_json(self, 202, {"job_id": job_id, "status": "queued", "domain": domain, "action": action})


if __name__ == "__main__":
    if not TOKEN_FILE.is_file():
        raise SystemExit("API-Token fehlt")
    if not TLS_CERT_FILE.is_file() or not TLS_KEY_FILE.is_file():
        raise SystemExit("TLS-Serverzertifikat oder privater TLS-Schlüssel fehlt")
    if not ADD_SCRIPT.is_file() or not REMOVE_SCRIPT.is_file():
        raise SystemExit("Verwaltungsskript fehlt")
    if not ADD_SCRIPT.stat().st_mode & 0o111 or not REMOVE_SCRIPT.stat().st_mode & 0o111:
        raise SystemExit("Verwaltungsskript ist nicht ausführbar")
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.options |= ssl.OP_NO_COMPRESSION
    tls_context.load_cert_chain(certfile=TLS_CERT_FILE, keyfile=TLS_KEY_FILE)
    print(f"Certificate Host Agent startet auf {HOST}:{PORT}", flush=True)
    server = ThreadingHTTPServer((HOST, PORT), AgentHandler)
    server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
