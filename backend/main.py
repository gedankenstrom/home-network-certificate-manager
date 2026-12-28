from datetime import datetime, timezone
from pathlib import Path
import hmac
import http.client
import socket
import ssl
import time
import os
import struct
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import re
import json

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
import auth

from domain_policy import allowed_domain, configured_zones
from service_links import public_links

CERT_DIR = Path(os.environ.get("CERT_DIR", "/app/certs"))
CA_DIR = Path(os.environ.get("CA_DIR", "/app/ca"))

# The Docker host alias and certificate hostname can be configured independently
# so the TCP route and TLS/SNI identity do not need to be the same value.
CA_DOCKER_HOST = os.environ.get("CA_DOCKER_HOST", "step-ca")
CA_TLS_HOST = os.environ.get("CA_TLS_HOST", "step-ca.example.internal")
CA_PORT = int(os.environ.get("CA_PORT", "9000"))
CA_ROOT_CERT = CA_DIR / os.environ.get("CA_ROOT_CERT_FILE", "root_ca.crt")
CA_INTERMEDIATE_CERT = CA_DIR / os.environ.get("CA_INTERMEDIATE_CERT_FILE", "intermediate_ca.crt")
CA_HEALTH_PATH = os.environ.get("CA_HEALTH_PATH", "/health")
ACME_DIRECTORY_PATH = os.environ.get("ACME_DIRECTORY_PATH", "/acme/acme/directory")
REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", "5"))

APP_VERSION = "0.6.3"

app = FastAPI(
    title="Home Network Certificate Manager",
    description="Zentrale Verwaltung und Überwachung der Home-Network-PKI",
    version=APP_VERSION
)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, error: RequestValidationError):
    if request.url.path == "/api/auth/login":
        return JSONResponse({"detail": "Ungültige Anmeldedaten."}, status_code=400)
    return await request_validation_exception_handler(request, error)


def get_name_attribute(name, oid):
    attributes = name.get_attributes_for_oid(oid)
    return attributes[0].value if attributes else None


def certificate_status(not_before, not_after, now):
    days_remaining = (not_after - now).days

    if now < not_before:
        status = "not_yet_valid"
    elif now >= not_after:
        status = "expired"
    elif days_remaining <= 30:
        status = "critical"
    elif days_remaining <= 60:
        status = "warning"
    else:
        status = "valid"

    return status, days_remaining


def read_certificates():
    certificates = []

    for cert_file in sorted(CERT_DIR.glob("*.cer")):
        try:
            certificate = x509.load_pem_x509_certificate(
                cert_file.read_bytes()
            )

            now = datetime.now(timezone.utc)
            not_before = certificate.not_valid_before_utc
            not_after = certificate.not_valid_after_utc
            status, days_remaining = certificate_status(
                not_before, not_after, now
            )

            try:
                san_extension = certificate.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                )
                sans = san_extension.value.get_values_for_type(
                    x509.DNSName
                )
            except x509.ExtensionNotFound:
                sans = []

            certificates.append({
                "domain": cert_file.stem,
                "subject": get_name_attribute(
                    certificate.subject, NameOID.COMMON_NAME
                ),
                "issuer": get_name_attribute(
                    certificate.issuer, NameOID.COMMON_NAME
                ),
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_remaining": days_remaining,
                "status": status,
                "sans": sans,
                "serial_number": format(
                    certificate.serial_number, "x"
                )
            })

        except Exception as error:
            certificates.append({
                "domain": cert_file.stem,
                "status": "error",
                "error": str(error)
            })

    return certificates


class SmallstepHTTPSConnection(http.client.HTTPSConnection):
    """Connect to the Docker alias while validating the certificate hostname."""

    def connect(self):
        raw_socket = socket.create_connection(
            (CA_DOCKER_HOST, self.port),
            timeout=self.timeout,
            source_address=self.source_address
        )
        self.sock = self._context.wrap_socket(
            raw_socket,
            server_hostname=CA_TLS_HOST
        )


def request_smallstep(path):
    started = time.perf_counter()
    context = ssl.create_default_context(cafile=str(CA_ROOT_CERT))
    connection = SmallstepHTTPSConnection(
        CA_TLS_HOST,
        port=CA_PORT,
        timeout=REQUEST_TIMEOUT,
        context=context
    )

    try:
        connection.request("GET", path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        body = response.read()
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

        result = {
            "reachable": 200 <= response.status < 300,
            "http_status": response.status,
            "response_time_ms": elapsed_ms
        }

        if body:
            try:
                import json
                result["response"] = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                result["response"] = body.decode("utf-8", errors="replace")

        return result

    except Exception as error:
        return {
            "reachable": False,
            "error": str(error),
            "response_time_ms": round(
                (time.perf_counter() - started) * 1000, 1
            )
        }
    finally:
        connection.close()


def read_ca_certificate(filename, display_name):
    path = CA_DIR / filename

    try:
        certificate = x509.load_pem_x509_certificate(path.read_bytes())
        now = datetime.now(timezone.utc)
        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc
        status, days_remaining = certificate_status(
            not_before, not_after, now
        )

        return {
            "name": display_name,
            "subject": certificate.subject.rfc4514_string(),
            "issuer": certificate.issuer.rfc4514_string(),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_remaining": days_remaining,
            "status": status,
            "serial_number": format(certificate.serial_number, "x"),
            "sha256_fingerprint": certificate.fingerprint(hashes.SHA256()).hex(":").upper(),
            "signature_algorithm": certificate.signature_algorithm_oid.dotted_string
        }
    except Exception as error:
        return {
            "name": display_name,
            "status": "error",
            "error": str(error)
        }


def read_ca_status():
    checked_at = datetime.now(timezone.utc).isoformat()

    health = request_smallstep(CA_HEALTH_PATH)
    acme = request_smallstep(ACME_DIRECTORY_PATH)
    root = read_ca_certificate(CA_ROOT_CERT.name, "Root CA")
    intermediate = read_ca_certificate(
        CA_INTERMEDIATE_CERT.name, "Intermediate CA"
    )

    certificate_statuses = [root["status"], intermediate["status"]]
    if not health["reachable"] or not acme["reachable"]:
        overall_status = "error"
    elif any(status in ("expired", "not_yet_valid", "error")
             for status in certificate_statuses):
        overall_status = "critical"
    elif any(status in ("critical", "warning")
             for status in certificate_statuses):
        overall_status = "warning"
    else:
        overall_status = "ok"

    return {
        "status": overall_status,
        "checked_at": checked_at,
        "health": health,
        "acme": acme,
        "root_ca": root,
        "intermediate_ca": intermediate
    }


NPM_HOST = os.environ.get("NPM_HOST", "nginx-proxy-manager")
NPM_PORT = int(os.environ.get("NPM_PORT", "81"))
DNS_HOST = os.environ.get("DNS_HOST", "technitium-dns-server")
DNS_PORT = int(os.environ.get("DNS_PORT", "53"))
DNS_WEB_PORT = int(os.environ.get("DNS_WEB_PORT", "5380"))
DNS_TEST_NAME = os.environ.get("DNS_TEST_NAME", "cert-manager.example.internal")

def check_http_service(host, port):
    started=time.perf_counter()
    conn=http.client.HTTPConnection(host, port, timeout=REQUEST_TIMEOUT)
    try:
        conn.request("GET", "/", headers={"Connection":"close"})
        response=conn.getresponse()
        response.read(1024)
        return {"reachable":200 <= response.status < 400,
                "http_status":response.status,
                "response_time_ms":round((time.perf_counter()-started)*1000,1)}
    except Exception as error:
        return {"reachable":False,"error":str(error),
                "response_time_ms":round((time.perf_counter()-started)*1000,1)}
    finally:
        conn.close()

def check_dns_service():
    started=time.perf_counter()
    txid=struct.unpack("!H",os.urandom(2))[0]
    qname=b"".join(bytes([len(x)])+x.encode("ascii") for x in DNS_TEST_NAME.split("."))+b"\x00"
    packet=struct.pack("!HHHHHH",txid,0x0100,1,0,0,0)+qname+struct.pack("!HH",1,1)
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(REQUEST_TIMEOUT)
            sock.sendto(packet,(DNS_HOST,DNS_PORT))
            response,_=sock.recvfrom(4096)
        if len(response)<12: raise ValueError("DNS-Antwort zu kurz")
        rid,flags,_,answers,_,_=struct.unpack("!HHHHHH",response[:12])
        if rid!=txid or not flags&0x8000: raise ValueError("Ungültige DNS-Antwort")
        if flags&0x000f: raise ValueError(f"DNS RCODE {flags&0x000f}")
        if answers<1: raise ValueError(f"{DNS_TEST_NAME} liefert keinen A-Record")
        return {"reachable":True,"query_name":DNS_TEST_NAME,"answers":answers,
                "response_time_ms":round((time.perf_counter()-started)*1000,1)}
    except Exception as error:
        return {"reachable":False,"query_name":DNS_TEST_NAME,"error":str(error),
                "response_time_ms":round((time.perf_counter()-started)*1000,1)}

def read_infrastructure_status():
    npm=check_http_service(NPM_HOST,NPM_PORT)
    dns=check_dns_service()
    dns_web=check_http_service(DNS_HOST,DNS_WEB_PORT)
    values=[npm["reachable"],dns["reachable"],dns_web["reachable"]]
    status="ok" if all(values) else ("warning" if any(values) else "error")
    return {"status":status,"checked_at":datetime.now(timezone.utc).isoformat(),
            "nginx_proxy_manager":npm,"technitium_dns":dns,"technitium_web":dns_web}


@app.get("/health")
def health():
    return {
        "status": "ok",
        "application": "Home Network Certificate Manager",
        "version": APP_VERSION
    }


@app.get("/api")
def api_info():
    return {
        "name": "Home Network Certificate Manager",
        "status": "online",
        "mode": "monitoring-with-authenticated-management"
    }


@app.get("/api/certificates")
def api_certificates():
    certificates = read_certificates()

    return {
        "total": len(certificates),
        "valid": sum(c.get("status") == "valid" for c in certificates),
        "warning": sum(c.get("status") == "warning" for c in certificates),
        "critical": sum(c.get("status") == "critical" for c in certificates),
        "expired": sum(c.get("status") == "expired" for c in certificates),
        "errors": sum(c.get("status") == "error" for c in certificates),
        "certificates": certificates
    }


@app.get("/api/ca")
def api_ca():
    return read_ca_status()


def ca_certificate_download(intermediate=False):
    try:
        root = x509.load_pem_x509_certificate(CA_ROOT_CERT.read_bytes())
        certificate = (x509.load_pem_x509_certificate(CA_INTERMEDIATE_CERT.read_bytes())
                       if intermediate else root)
        for ca in (root, certificate):
            if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError("Kein CA-Zertifikat")
        if intermediate and certificate == root:
            raise ValueError("Intermediate und Root CA sind identisch")
        root.verify_directly_issued_by(root)
        certificate.verify_directly_issued_by(root)
        public_certificate = certificate.public_bytes(Encoding.PEM)
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound, InvalidSignature, UnsupportedAlgorithm):
        raise HTTPException(status_code=503, detail="CA-Zertifikat nicht verfügbar.") from None
    filename = "intermediate_ca.crt" if intermediate else "root_ca.crt"
    return Response(
        content=public_certificate,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.get("/api/ca/root-certificate")
def api_root_certificate():
    return ca_certificate_download()


@app.get("/api/ca/intermediate-certificate")
def api_intermediate_certificate():
    return ca_certificate_download(intermediate=True)


@app.get("/api/infrastructure")
def api_infrastructure():
    return read_infrastructure_status()
# ---------------------------------------------------------------------------
# Zertifikatsverwaltung über den eingeschränkten Host-Agent
# ---------------------------------------------------------------------------

HOST_AGENT_URL = os.environ.get(
    "HOST_AGENT_URL", ""
).rstrip("/")

HOST_AGENT_TOKEN_FILE = Path(
    os.environ.get(
        "HOST_AGENT_TOKEN_FILE",
        "/run/secrets/host-agent-token"
    )
)
HOST_AGENT_CA_FILE = Path(
    os.environ.get("HOST_AGENT_CA_FILE", CA_ROOT_CERT)
)
MANAGED_DOMAIN_ZONES = configured_zones()


def validate_managed_domain(domain):
    return allowed_domain(domain, MANAGED_DOMAIN_ZONES)


@app.get("/api/service-links")
def api_service_links():
    return {"links": public_links(os.environ)}


@app.get("/api/domain-policy")
def api_domain_policy():
    return {"zones": list(MANAGED_DOMAIN_ZONES)}


def host_agent_request(path, method="GET", payload=None, timeout=10):
    if not HOST_AGENT_URL:
        raise HTTPException(status_code=503, detail="HOST_AGENT_URL ist nicht konfiguriert.")
    if not HOST_AGENT_URL.startswith("https://"):
        raise HTTPException(status_code=503, detail="HOST_AGENT_URL muss HTTPS verwenden.")
    try:
        token = HOST_AGENT_TOKEN_FILE.read_text().strip()
    except OSError:
        raise HTTPException(status_code=500, detail="Host-Agent-Zugangsschlüssel nicht verfügbar.")
    if not token:
        raise HTTPException(status_code=500, detail="Host-Agent-Zugangsschlüssel ist leer.")

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{HOST_AGENT_URL}{path}", data=data, headers=headers, method=method
    )
    try:
        tls_context = ssl.create_default_context(cafile=str(HOST_AGENT_CA_FILE))
        with urllib.request.urlopen(request, timeout=timeout, context=tls_context) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise HTTPException(status_code=502, detail=detail)
    except Exception:
        raise HTTPException(status_code=502, detail="Host-Agent ist nicht erreichbar.")
    if not isinstance(result, dict):
        raise HTTPException(status_code=502, detail="Ungültige Antwort vom Host-Agent.")
    return result


sessions = auth.Sessions()
COOKIE_NAME = "hnc_session"
COOKIE_SECURE = os.environ.get("AUTH_COOKIE_SECURE", "true").lower() != "false"
DASHBOARD_BOOTSTRAP = os.environ.get("DASHBOARD_HTTP_BOOTSTRAP", "false").lower() == "true"
DASHBOARD_URL = os.environ.get("DASHBOARD_PUBLIC_URL", "")
DASHBOARD_STATE = Path(os.environ.get("DASHBOARD_STATE_DIR", "/run/hnc-dashboard"))


def https_required():
    return COOKIE_SECURE or (DASHBOARD_BOOTSTRAP and (DASHBOARD_STATE / "https-required").is_file())


def dashboard_https_request(request):
    target = urlsplit(DASHBOARD_URL)
    host = urlsplit("//" + request.headers.get("host", "")).hostname
    return (target.scheme == "https" and bool(target.hostname) and host == target.hostname
            and request.headers.get("x-forwarded-proto") == "https")


def current_session(request):
    try:
        users = auth.load_users()
    except (OSError, ValueError, TypeError):
        return None, False
    return sessions.resolve(request.cookies.get(COOKIE_NAME, ""), users), True


@app.middleware("http")
async def protect_api(request: Request, call_next):
    path = request.url.path
    if (DASHBOARD_BOOTSTRAP and (DASHBOARD_STATE / "https-required").is_file()
            and (path == "/api" or path.startswith("/api/"))
            and not dashboard_https_request(request)):
        return JSONResponse({"detail": "Bitte die HTTPS-Adresse des Dashboards öffnen.",
                             "https_url": DASHBOARD_URL}, status_code=403)
    if (path == "/api" or path.startswith("/api/")) and path != "/api/auth/login":
        session, configured = current_session(request)
        if not configured:
            return JSONResponse({"detail": "Benutzerverwaltung ist nicht konfiguriert."}, status_code=503)
        if not session:
            return JSONResponse({"detail": "Anmeldung erforderlich."}, status_code=401)
        if request.method not in ("GET", "HEAD", "OPTIONS") and not hmac.compare_digest(
            request.headers.get("X-CSRF-Token", "").encode(), session["csrf"].encode()
        ):
            return JSONResponse({"detail": "Sicherheitsprüfung fehlgeschlagen."}, status_code=403)
        request.state.session = session
    response = await call_next(request)
    if path == "/api" or path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request):
    if (request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json"
            or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none")):
        raise HTTPException(status_code=403, detail="Anmeldung nur von der Dashboard-Seite möglich.")
    try:
        users = auth.load_users()
        result = sessions.login(payload.username, payload.password, users)
    except (OSError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail="Benutzerverwaltung ist nicht konfiguriert.")
    except OverflowError:
        raise HTTPException(status_code=429, detail="Zu viele Anmeldeversuche. Bitte später erneut versuchen.")
    if not result:
        raise HTTPException(status_code=401, detail="Benutzername oder Passwort ist falsch.")
    token, csrf = result
    sessions.logout(request.cookies.get(COOKIE_NAME, ""))
    response = JSONResponse({"username": payload.username, "csrf": csrf})
    response.set_cookie(COOKIE_NAME, token, max_age=auth.SESSION_SECONDS, path="/",
                        secure=https_required() or request.headers.get("x-forwarded-proto") == "https",
                        httponly=True, samesite="strict")
    return response


@app.get("/api/auth/session")
def session_info(request: Request):
    return request.state.session


@app.post("/api/auth/logout")
def logout(request: Request):
    sessions.logout(request.cookies.get(COOKIE_NAME, ""))
    response = JSONResponse({"status": "ok"})
    response.delete_cookie(COOKIE_NAME, path="/", secure=https_required(), httponly=True, samesite="strict")
    return response


@app.post("/api/dashboard-https")
def prepare_dashboard_https():
    if not DASHBOARD_BOOTSTRAP or https_required():
        raise HTTPException(status_code=409, detail="HTTP-Ersteinrichtung ist nicht aktiv.")
    if (DASHBOARD_STATE / "https-ready").is_file():
        raise HTTPException(status_code=409, detail="HTTPS ist bereits vorbereitet.")
    return host_agent_request("/dashboard-https", method="POST", payload={})


@app.post("/api/dashboard-https/confirm")
def confirm_dashboard_https(request: Request):
    if not DASHBOARD_BOOTSTRAP or not (DASHBOARD_STATE / "https-ready").is_file():
        raise HTTPException(status_code=409, detail="HTTPS wurde noch nicht vorbereitet.")
    if not dashboard_https_request(request):
        raise HTTPException(status_code=400, detail="Bitte die konfigurierte HTTPS-Adresse öffnen.")
    try:
        fd = os.open(DASHBOARD_STATE / "https-required", os.O_WRONLY | os.O_CREAT |
                     os.O_EXCL | os.O_NOFOLLOW, 0o640)
        os.close(fd)
    except FileExistsError:
        pass
    except OSError:
        raise HTTPException(status_code=500, detail="HTTPS-Einstellung konnte nicht gespeichert werden.")
    # Discard all sessions created before the transport switch.
    with sessions.lock:
        sessions.sessions.clear()
    response = JSONResponse({"status": "ok"})
    response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")
    return response


def start_host_agent_job(action, domain):
    if action not in ("issue", "delete", "renew"):
        raise HTTPException(status_code=400, detail="Unzulässige Verwaltungsaktion.")
    if not validate_managed_domain(domain):
        raise HTTPException(status_code=400, detail="Die Domain muss zu einer konfigurierten DNS-Zone gehören.")
    return host_agent_request(f"/{action}", method="POST", payload={"domain": domain}, timeout=10)


@app.post("/api/manage/issue")
def api_manage_issue(payload: dict):
    domain = payload.get("domain", "")
    if not isinstance(domain, str):
        raise HTTPException(status_code=400, detail="Ungültige Domain.")
    return start_host_agent_job("issue", domain.lower())


@app.post("/api/manage/delete")
def api_manage_delete(payload: dict):
    domain = payload.get("domain", "")
    confirmation = payload.get("confirmation", "")
    if not isinstance(domain, str) or not isinstance(confirmation, str):
        raise HTTPException(status_code=400, detail="Ungültige Eingabe.")
    domain = domain.lower()
    if confirmation.lower() != domain:
        raise HTTPException(status_code=400, detail="Die Domain-Bestätigung stimmt nicht überein.")
    return start_host_agent_job("delete", domain)


@app.get("/api/acme")
def api_acme():
    directory = request_smallstep(ACME_DIRECTORY_PATH)
    try:
        renewal = host_agent_request("/renewal/status")
    except HTTPException:
        renewal = {"available": False, "error": "Erneuerungsstatus des Host-Agenten nicht erreichbar."}
    return {"checked_at": datetime.now(timezone.utc).isoformat(),
            "directory": directory, "renewal": renewal}


@app.get("/api/system-status")
def api_system_status():
    ca = read_ca_status()
    infrastructure = read_infrastructure_status()
    certificates = api_certificates()
    try:
        renewal = host_agent_request("/renewal/status")
        agent = bool(renewal.get("available"))
    except HTTPException:
        renewal, agent = {}, False
    timer = renewal.get("timer") or {}
    service = renewal.get("service") or {}
    checks = [
        {"name": "Step-CA", "ok": ca["health"]["reachable"]},
        {"name": "ACME", "ok": ca["acme"]["reachable"]},
        {"name": "CA-Zertifikate", "ok": ca["status"] == "ok"},
        *[{"name": name, "ok": infrastructure[key]["reachable"]}
          for name, key in (("Nginx Proxy Manager", "nginx_proxy_manager"),
                            ("Technitium DNS", "technitium_dns"),
                            ("Technitium Webinterface", "technitium_web"))],
        {"name": "Host-Agent", "ok": agent},
        {"name": "Erneuerungstimer", "ok": timer.get("ActiveState") == "active"},
        {"name": "Letzte Erneuerungsprüfung", "ok": service.get("Result") == "success"},
    ]
    certificate_alerts = sum(certificates[key] for key in ("warning", "critical", "expired", "errors"))
    return {"checked_at": datetime.now(timezone.utc).isoformat(),
            "status": "ok" if all(c["ok"] for c in checks) and not certificate_alerts else "warning",
            "checks": checks, "timer": timer,
            "certificates": {key: certificates[key] for key in
                             ("total", "valid", "warning", "critical", "expired", "errors")}}


@app.get("/api/settings")
def api_settings():
    # Explicit allowlist. Never return tokens, credentials or private key paths.
    return {"version": APP_VERSION, "managed_zones": list(MANAGED_DOMAIN_ZONES),
            "dashboard_https": {"bootstrap": DASHBOARD_BOOTSTRAP and not https_required(),
                "ready": (DASHBOARD_STATE / "https-ready").is_file(),
                "required": https_required(), "url": DASHBOARD_URL if DASHBOARD_BOOTSTRAP else ""},
            "ca": {"host": CA_TLS_HOST, "port": CA_PORT},
            "npm": {"host": NPM_HOST, "port": NPM_PORT},
            "dns": {"host": DNS_HOST, "port": DNS_PORT, "web_port": DNS_WEB_PORT,
                    "test_name": DNS_TEST_NAME},
            "renewal": {"remaining_fraction": 1 / 3}}


@app.post("/api/manage/renew")
def api_manage_renew(payload: dict):
    domain = payload.get("domain", "")
    if not isinstance(domain, str):
        raise HTTPException(status_code=400, detail="Ungültige Domain.")
    return start_host_agent_job("renew", domain.lower())


@app.get("/api/manage/jobs/{job_id}")
def api_manage_job(job_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,80}", job_id):
        raise HTTPException(status_code=400, detail="Ungültige Auftrags-ID.")
    return host_agent_request(f"/jobs/{job_id}", method="GET", timeout=10)
