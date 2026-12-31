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
from functools import lru_cache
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
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
import auth
from secure_http import open_no_redirect
import pki_lab_client
import pki_backup_status

from domain_policy import allowed_domain, configured_zones, valid_name
from service_links import public_links
from pki_lifecycle import parse_ca, describe, chain_valid, migration_plan
from pki_policy import assess, lifecycle
from pki_readiness import readiness
from pki_production_review import review as production_review

CERT_DIR = Path(os.environ.get("CERT_DIR", "/app/certs"))
CA_DIR = Path(os.environ.get("CA_DIR", "/app/ca"))

# The Docker host alias and certificate hostname can be configured independently
# so the TCP route and TLS/SNI identity do not need to be the same value.
CA_DOCKER_HOST = os.environ.get("CA_DOCKER_HOST", "step-ca")
CA_TLS_HOST = os.environ.get("CA_TLS_HOST", "step-ca.example.internal")
CA_PORT = int(os.environ.get("CA_PORT", "9000"))
CA_ROOT_CERT = CA_DIR / os.environ.get("CA_ROOT_CERT_FILE", "root_ca.crt")
CA_TRUST_BUNDLE = Path(os.environ.get("CA_TRUST_BUNDLE_FILE") or CA_ROOT_CERT)
CA_INTERMEDIATE_CERT = CA_DIR / os.environ.get("CA_INTERMEDIATE_CERT_FILE", "intermediate_ca.crt")
CA_HEALTH_PATH = os.environ.get("CA_HEALTH_PATH", "/health")
ACME_DIRECTORY_PATH = os.environ.get("ACME_DIRECTORY_PATH", "/acme/acme/directory")
REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", "5"))

APP_VERSION = "0.8.9"

app = FastAPI(
    title="Home Network Certificate Manager",
    description="Zentrale Verwaltung und Überwachung der Home-Network-PKI",
    version=APP_VERSION
)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, error: RequestValidationError):
    if request.url.path == "/api/auth/login":
        return JSONResponse({"detail": "Ungültige Anmeldedaten."}, status_code=400)
    if request.url.path.startswith("/api/pki/"):
        return JSONResponse({"detail": "Ungültige öffentliche CA-Daten."}, status_code=400)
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
    context = ssl.create_default_context(cafile=str(CA_TRUST_BUNDLE))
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
        policy = assess("root" if display_name == "Root CA" else "intermediate", not_before, not_after, now)
        status, days_remaining = policy["status"], policy["days_remaining"]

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
    elif any(status in ("critical", "expired", "not_yet_valid", "error")
             for status in certificate_statuses):
        overall_status = "critical"
    elif any(status == "warning"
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


def current_pki():
    certs = []
    for path in (CA_ROOT_CERT, CA_INTERMEDIATE_CERT):
        try:
            certs.append(parse_ca(path.read_bytes()))
        except (OSError, ValueError, TypeError, x509.ExtensionNotFound, UnsupportedAlgorithm):
            certs.append(None)
    root, intermediate = certs
    return lifecycle(describe(root) if root else None,
                     describe(intermediate) if intermediate else None,
                     bool(root and intermediate and chain_valid(root, intermediate)))


@app.get("/api/pki/lifecycle")
def api_pki_lifecycle():
    return current_pki()


class PublicCAPair(BaseModel):
    root: str = Field(max_length=16384)
    intermediate: str = Field(max_length=16384)


@app.post("/api/pki/plan")
def api_pki_plan(payload: PublicCAPair):
    try:
        return migration_plan(current_pki(), payload.root.encode("ascii"),
                              payload.intermediate.encode("ascii"))
    except (ValueError, TypeError, UnicodeError, x509.ExtensionNotFound, UnsupportedAlgorithm):
        raise HTTPException(status_code=400, detail="Öffentliche CA-Zertifikate oder Vertrauenskette ungültig.") from None


@app.post("/api/pki/readiness")
def api_pki_readiness(payload: PublicCAPair):
    current = current_pki()
    try:
        plan = migration_plan(current, payload.root.encode("ascii"), payload.intermediate.encode("ascii"))
    except (ValueError, TypeError, UnicodeError, x509.ExtensionNotFound, UnsupportedAlgorithm):
        raise HTTPException(status_code=400, detail="Öffentliche CA-Zertifikate oder Vertrauenskette ungültig.") from None
    return readiness(plan, current, read_ca_status(), read_infrastructure_status())


@app.post("/api/pki/production-review")
def api_pki_production_review(payload: PublicCAPair):
    current = current_pki()
    try:
        plan = migration_plan(current, payload.root.encode("ascii"), payload.intermediate.encode("ascii"))
    except (ValueError, TypeError, UnicodeError, x509.ExtensionNotFound, UnsupportedAlgorithm):
        raise HTTPException(status_code=400, detail="Öffentliche CA-Kette ungültig.") from None
    return production_review(current, plan, api_pki_production_status())


def lab_request(action, **values):
    if not pki_lab_client.SOCKET:
        raise HTTPException(status_code=404, detail="Laborsteuerung deaktiviert.")
    try:
        return pki_lab_client.request(action, **values)
    except (OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=503, detail="Laborsteuerung nicht erreichbar.") from None


@app.get("/api/pki/lab")
def api_pki_lab():
    if not pki_lab_client.SOCKET:
        return {"enabled": False}
    return {"enabled": True, **lab_request("status")}


class LabConfirmation(BaseModel):
    confirmation: str = Field(max_length=128)
    backup_id: str | None = Field(default=None, max_length=32)


@app.post("/api/pki/lab/{action}")
def api_pki_lab_action(action: str, payload: LabConfirmation):
    if action not in ("migrate", "rollback", "integration", "suite", "approved-migrate", "approved-integration", "approved-suite", "approved-rehearsal"):
        raise HTTPException(status_code=404)
    if action == "rollback" and not re.fullmatch(r"[0-9a-f]{32}", payload.backup_id or ""):
        raise HTTPException(status_code=400, detail="Ungültige Sicherungs-ID.")
    return lab_request(action, confirmation=payload.confirmation, backup_id=payload.backup_id or "")


@app.get("/api/pki/lab/jobs/{job_id}")
def api_pki_lab_job(job_id: str):
    if not re.fullmatch(r"[0-9a-f]{32}", job_id):
        raise HTTPException(status_code=400, detail="Ungültige Auftrags-ID.")
    return lab_request("job", id=job_id)


def ca_certificate_download(intermediate=False):
    try:
        root = parse_ca(CA_ROOT_CERT.read_bytes())
        certificate = parse_ca(CA_INTERMEDIATE_CERT.read_bytes()) if intermediate else root
        if intermediate:
            if not chain_valid(root, certificate):
                raise ValueError("Ungültige CA-Kette")
        else:
            root.verify_directly_issued_by(root)
        public_certificate = certificate.public_bytes(Encoding.PEM)
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound, InvalidSignature, UnsupportedAlgorithm):
        raise HTTPException(status_code=503, detail="CA-Zertifikat nicht verfügbar.") from None
    filename = "intermediate-ca.crt" if intermediate else "root-ca.crt"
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
        with open_no_redirect(request, timeout=timeout, context=tls_context) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise HTTPException(status_code=502, detail=detail)
    except Exception:
        raise HTTPException(status_code=502, detail="Host-Agent ist nicht erreichbar.")
    if not isinstance(result, dict):
        raise HTTPException(status_code=502, detail="Ungültige Antwort vom Host-Agent.")
    return result


class TailscaleAction(BaseModel):
    action: str = Field(pattern=r"^(enable|disable|pull|create|mode|remove|check|resume|enroll|remove_target|npm_targets|settings|diagnostics|save_preferences|disconnect|verify_oauth|remove_oauth|version_info|version_check|update_node|recover_node)$")
    id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    name: str | None = Field(default=None, max_length=63)
    container: str | None = Field(default=None, max_length=128)
    network_target: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]{0,61}[a-z0-9]$")
    address: str | None = Field(default=None, max_length=15)
    scheme: str | None = Field(default=None, pattern=r"^(http|https)$")
    tls_name: str | None = Field(default=None, max_length=253)
    port: int | None = Field(default=None, ge=1, le=65535)
    mode: str | None = Field(default=None, pattern=r"^(off|serve|funnel)$")
    confirmed: bool = False
    public_confirmed: bool = False
    local_only: bool = False
    default_mode: str | None = Field(default=None, pattern=r"^(serve|funnel)$")
    name_prefix: str | None = Field(default=None, max_length=20)


@app.get("/api/tailscale/status")
def tailscale_status():
    return host_agent_request("/tailscale/status", timeout=120)


@app.get("/api/tailscale/summary")
def tailscale_summary():
    return host_agent_request("/tailscale/summary", timeout=120)


@app.post("/api/tailscale/action")
def tailscale_action(payload: TailscaleAction):
    return host_agent_request("/tailscale/action", "POST", payload.model_dump(exclude_none=True), timeout=330)


@app.post("/api/tailscale/oauth")
async def configure_tailscale_oauth(request: Request):
    # Parse secrets explicitly so validation errors never echo request contents.
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    if not COOKIE_SECURE or not secure or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise HTTPException(status_code=403, detail="OAuth-Einrichtung ist nur über HTTPS möglich.")
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(status_code=400, detail="Ungültige OAuth-Eingaben.")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 2048:
            raise HTTPException(status_code=400, detail="Ungültige OAuth-Eingaben.")
        raw.extend(chunk)
    try:
        body = json.loads(raw)
        if not isinstance(body, dict) or set(body) != {"client_id", "client_secret", "tailnet", "replace_confirmed"}:
            raise ValueError()
        if (not all(isinstance(body[k], str) and re.fullmatch(r"[A-Za-z0-9._-]{8,256}", body[k])
                    for k in ("client_id", "client_secret"))
                or not isinstance(body["tailnet"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", body["tailnet"])
                or type(body["replace_confirmed"]) is not bool):
            raise ValueError()
    except (ValueError, TypeError, UnicodeError):
        raise HTTPException(status_code=400, detail="Ungültige OAuth-Eingaben.") from None
    try:
        result = await run_in_threadpool(host_agent_request, "/tailscale/action", "POST",
            {**body, "action": "configure_oauth", "confirmed": True}, 120)
    except HTTPException:
        raise HTTPException(status_code=503, detail="OAuth-Einrichtung nicht erreichbar.") from None
    if result.get("error"):
        # Host errors are deliberately generic here.
        raise HTTPException(status_code=400, detail="OAuth-Prüfung fehlgeschlagen. Zugang, Berechtigungen und Host-Freigabe prüfen.")
    return {"ok": result.get("ok") is True}


@app.get("/api/pki/production-status")
def api_pki_production_status():
    try:
        result = (pki_lab_client.request("production-status") if pki_lab_client.SOCKET
                  else host_agent_request("/pki/production-status"))
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"available": False, "reason": "Host-Agent oder Statusschnittstelle nicht erreichbar."}
    if result.get("available") is not True:
        return {"available": False, "reason": "Kein gültiger, aktueller Host-Prüfbericht verfügbar."}
    keys = ("plan_sha256", "current_root_sha256", "new_root_sha256", "new_intermediate_sha256")
    if (not all(isinstance(result.get(key), str) and len(result[key]) == 64
                and all(char in "0123456789abcdefABCDEF" for char in result[key]) for key in keys)
            or type(result.get("checked_at")) is not int or type(result.get("expires_at")) is not int
            or type(result.get("root_changed")) is not bool):
        return {"available": False, "reason": "Host-Prüfbericht konnte nicht validiert werden."}
    return {"available": True, **{key: result[key] for key in
            (*keys, "checked_at", "expires_at", "root_changed")}}


@app.get("/api/pki/approval-preview")
def api_pki_approval_preview():
    lab = bool(pki_lab_client.SOCKET)
    try:
        result = (pki_lab_client.request("approval-preview") if pki_lab_client.SOCKET
                  else host_agent_request("/pki/approval-preview", timeout=190))
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"available": False, "lab": lab}
    keys = ("plan_sha256", "current_root_sha256", "new_root_sha256", "new_intermediate_sha256")
    if (result.get("available") is not True or type(result.get("root_changed")) is not bool
            or not all(isinstance(result.get(k), str) and re.fullmatch(r"[0-9A-Fa-f]{64}", result[k])
                       for k in keys)):
        return {"available": False, "lab": lab}
    return {"available": True, "lab": lab, "root_changed": result["root_changed"],
            **{key: result[key] for key in keys}}


class IssuedPair(PublicCAPair):
    issuance_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


class CSRRequest(BaseModel):
    confirmed: bool


@app.get("/api/pki/renewal-preflight")
def api_renewal_preflight():
    if pki_lab_client.SOCKET:
        return {"ready": False, "reason": "host"}
    try:
        result = host_agent_request("/pki/renewal-preflight", timeout=190)
        if result.get("ready") is True:
            return {"ready": True}
        return {"ready": False, "reason": result.get("reason") if result.get("reason") in
                ("busy", "host", "baseline") else "host"}
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"ready": False, "reason": "host"}


@app.get("/api/pki/csr-status")
def api_csr_status():
    if pki_lab_client.SOCKET:
        return {"available": False}
    try:
        result = host_agent_request("/pki/csr-status")
        return {"available": result.get("available") is True,
                "known_root_key_present": result.get("known_root_key_present") is True}
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"available": False}


@app.post("/api/pki/csr-create")
def api_csr_create(payload: CSRRequest):
    if pki_lab_client.SOCKET or payload.confirmed is not True:
        raise HTTPException(status_code=403, detail="Die Erstellung wurde nicht bestätigt.")
    try:
        result = host_agent_request("/pki/csr-create", method="POST",
                                    payload=payload.model_dump(), timeout=190)
        if (not re.fullmatch(r"[0-9a-f]{32}", str(result.get("issuance_id", ""))) or
                not isinstance(result.get("csr"), str) or len(result["csr"]) > 16384 or
                not result["csr"].startswith("-----BEGIN CERTIFICATE REQUEST-----")):
            raise ValueError()
        return {"issuance_id": result["issuance_id"], "csr": result["csr"]}
    except (HTTPException, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=503, detail="Die Anforderung konnte nicht erstellt werden. Bitte Host-Dienst und geschützte CA-Konfiguration prüfen lassen.") from None


class ProductionApproval(BaseModel):
    confirmation: str = Field(pattern=r"^APPROVE [0-9a-f]{64}$", max_length=72)
    trust_confirmation: str = Field(pattern=r"^(?:TRUST [0-9A-F]{64})?$", max_length=70)


class ProductionExecution(BaseModel):
    confirmation: str = Field(pattern=r"^EXECUTE [0-9a-f]{64}$", max_length=72)


@app.post("/api/pki/prepare")
def api_pki_prepare(payload: IssuedPair):
    if pki_lab_client.SOCKET:
        raise HTTPException(status_code=503, detail="Host-Planung im Labor nicht verfügbar.")
    try:
        result = host_agent_request("/pki/prepare", method="POST",
                                    payload=payload.model_dump(exclude_none=True), timeout=190)
    except (HTTPException, OSError, ValueError, RuntimeError) as error:
        messages = {
            "prepare_busy": "Auf dem Host läuft noch ein geschützter Vorgang. Warte auf dessen Abschluss und prüfe den Plan erneut.",
            "prepare_key": "Die gespeicherte Anforderung und der Zwischenstellen-Schlüssel passen nicht zum Zertifikat. Wähle das zur ursprünglichen Anforderung signierte Zertifikat.",
            "prepare_backup": "Der Ausgangsplan oder Sicherungsnachweis hat sich geändert. Aktualisiere zuerst die Ausgangssicherung.",
            "prepare_chain": "Die öffentliche CA-Kette oder die Zwischenstellen-Anforderung ist ungültig. Prüfe die ausgewählten Zertifikate.",
            "prepare_inventory": "Der Host konnte den Zertifikatsbestand oder die Dienstverbindungen nicht bestätigen. Prüfe die Host-Verbindungen vor einem erneuten Versuch.",
            "prepare_host": "Die geschützte Host-Prüfung ist nicht erreichbar oder fehlgeschlagen. Bitte die Host-Anbindung durch die Administration prüfen lassen.",
        }
        code = "prepare_host"
        if isinstance(error, HTTPException) and isinstance(error.detail, str):
            try:
                detail = json.loads(error.detail)
                if isinstance(detail, dict) and detail.get("code") in messages:
                    code = detail["code"]
            except (ValueError, TypeError):
                pass
        raise HTTPException(status_code=409, detail=messages[code]) from None
    if result.get("prepared") is not True or not re.fullmatch(r"[0-9a-f]{64}", str(result.get("plan_sha256", ""))):
        raise HTTPException(status_code=502, detail="Ungültige Antwort der Host-Planung.")
    return {"prepared": True, "plan_sha256": result["plan_sha256"]}


class WizardBackupRequest(BaseModel):
    recipient: str = Field(pattern=r'^age1[a-z0-9]{58}$')
    confirmed: bool
    request_id: str | None = Field(default=None, pattern=r'^[0-9a-f]{32}$')


class BaselineRefreshRequest(BaseModel):
    receipt: str = Field(min_length=1, max_length=4096)
    public_key: str = Field(min_length=1, max_length=4096)
    confirmed: bool


@app.post("/api/pki/baseline-refresh")
def api_baseline_refresh(payload: BaselineRefreshRequest):
    if pki_lab_client.SOCKET or payload.confirmed is not True:
        raise HTTPException(status_code=403, detail="Die Übernahme muss bestätigt werden.")
    try:
        result = host_agent_request("/pki/baseline-refresh", method="POST",
                                    payload=payload.model_dump(), timeout=190)
        if result.get("refreshed") is not True:
            raise ValueError()
        return {"refreshed": True}
    except (HTTPException, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=409, detail="Die Sicherung konnte nicht als Ausgangspunkt übernommen werden. Prüfe, ob sie zur aktuellen Root gehört und mit dem bisherigen Prüfschlüssel bestätigt wurde. Bei erneutem Fehler die Administration hinzuziehen.") from None


class WizardStageRequest(BaseModel):
    receipt: str = Field(max_length=4096)
    public_key: str = Field(max_length=4096)
    plan_sha256: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$')
    confirmed: bool = False


@app.post('/api/pki/wizard-stage-preview')
def wizard_stage_preview(payload: WizardStageRequest):
    result = host_agent_request('/pki/wizard-stage-preview', method='POST',
        payload=payload.model_dump(include={'receipt', 'public_key'}), timeout=180)
    if not all(re.fullmatch(r'[0-9a-f]{64}', str(result.get(k, ''))) for k in ('plan_sha256', 'key_sha256')):
        raise HTTPException(status_code=502, detail='Ungültiger Einrichtungsplan.')
    return {k: result[k] for k in ('plan_sha256', 'key_sha256')}


@app.post('/api/pki/wizard-stage-apply')
def wizard_stage_apply(payload: WizardStageRequest):
    if not payload.confirmed or not payload.plan_sha256:
        raise HTTPException(status_code=400, detail='Einrichtungsplan muss bestätigt werden.')
    result = host_agent_request('/pki/wizard-stage-apply', method='POST', payload=payload.model_dump(), timeout=590)
    return {'prepared': result.get('prepared') is True}


@app.get('/api/pki/wizard-backup-status')
def wizard_backup_status():
    try:
        result = pki_backup_status.read_status()
    except FileNotFoundError:
        # Older installations may not yet have the read-only status mount.
        result = host_agent_request('/pki/wizard-backup-status', timeout=15)
    except (OSError, ValueError, TypeError):
        raise HTTPException(status_code=503, detail='Sicherungsstatus kann nicht gelesen werden.') from None
    phases = ('idle', 'queued', 'checking', 'stopping', 'copying', 'restarting',
              'encrypting', 'verifying', 'ready', 'failed')
    if result.get('phase') not in phases:
        raise HTTPException(status_code=502, detail='Ungültiger Sicherungsstatus.')
    output = {key: result[key] for key in ('phase', 'detail', 'updated', 'request_id', 'services_restored') if key in result}
    if result.get('phase') == 'ready' and re.fullmatch(r'age1[a-z0-9]{58}', str(result.get('recipient', ''))):
        output['recipient'] = result['recipient']
    if result.get('phase') == 'ready' and re.fullmatch(r'[0-9a-f]{64}', str(result.get('archive_sha256', ''))):
        output['archive_sha256'] = result['archive_sha256']
    return output


@app.get('/api/pki/wizard-backup-check')
def wizard_backup_check():
    result = host_agent_request('/pki/wizard-backup-check', timeout=60)
    return {'ready': result.get('ready') is True,
            'reason': result.get('reason') if result.get('reason') in ('tools', 'busy', 'layout') else None}


@app.post('/api/pki/wizard-backup-start')
def wizard_backup_start(payload: WizardBackupRequest):
    if not payload.confirmed:
        raise HTTPException(status_code=400, detail='Sicherung muss bestätigt werden.')
    return host_agent_request('/pki/wizard-backup-start', method='POST', payload=payload.model_dump(exclude_none=True), timeout=20)


@app.get('/api/pki/wizard-backup-download')
def wizard_backup_download():
    try:
        token = HOST_AGENT_TOKEN_FILE.read_text().strip()
        if not token or not HOST_AGENT_URL.startswith('https://'):
            raise ValueError()
        request = urllib.request.Request(HOST_AGENT_URL + '/pki/wizard-backup-download',
                                         headers={'Authorization': 'Bearer ' + token})
        response = open_no_redirect(request, timeout=60,
            context=ssl.create_default_context(cafile=str(HOST_AGENT_CA_FILE)))
    except (OSError, ValueError, urllib.error.URLError):
        raise HTTPException(status_code=503, detail='Sicherung ist nicht zum Download verfügbar.') from None

    def chunks():
        try:
            while chunk := response.read(1024 * 1024):
                yield chunk
        finally:
            response.close()
    return StreamingResponse(chunks(), media_type='application/octet-stream', headers={
        'Content-Disposition': 'attachment; filename="hnc-pki-snapshot.tar.age"', 'Cache-Control': 'no-store'})


@app.get("/api/pki/setup-status")
def api_pki_setup_status():
    if pki_lab_client.SOCKET:
        return {"service": "labor"}
    try:
        result = host_agent_request("/pki/setup-status", timeout=590)
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"service": "unreachable"}
    allowed = {"service": ("active", "missing", "inactive", "unknown", "unreachable"),
               "socket": ("active", "inactive", "missing", "unknown"),
               "recovery": ("enabled", "disabled", "missing", "unknown"),
               "configuration": ("present", "missing", "unknown"),
               "stage": ("present", "missing", "unknown", "invalid")}
    output = {key: result[key] for key, values in allowed.items() if result.get(key) in values}
    if re.fullmatch(r"[0-9a-f]{64}", str(result.get("plan_sha256", ""))):
        output["plan_sha256"] = result["plan_sha256"]
    if result.get("reason") in ("backup_or_plan", "host_preflight", "unit_mismatch"):
        output["reason"] = result["reason"]
    recipient = result.get("verified_recipient")
    if output.get("configuration") == "present" and isinstance(recipient, str) and re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        output["verified_recipient"] = recipient
    suggested = result.get("suggested")
    if isinstance(suggested, dict):
        output["suggested"] = {key: value for key, value in suggested.items()
                               if key in ("step", "container", "url", "password") and isinstance(value, str)
                               and 0 < len(value) <= 1024 and "\n" not in value and "\x00" not in value}
    return output or {"service": "unreachable"}


class ProtectedSetupActivation(BaseModel):
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    confirmed: bool


@app.post("/api/pki/setup-activate")
def api_pki_setup_activate(payload: ProtectedSetupActivation):
    if pki_lab_client.SOCKET or payload.confirmed is not True:
        raise HTTPException(status_code=403, detail="Einrichtung nicht bestätigt.")
    try:
        result = host_agent_request("/pki/setup-activate", method="POST", payload=payload.model_dump(), timeout=590)
        if result.get("configured") is not True:
            raise ValueError()
    except (HTTPException, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=409, detail="Einrichtung fehlgeschlagen. Host-Voraussetzungen erneut prüfen.") from None
    return {"configured": True}


@app.get("/api/pki/execution-status")
def api_pki_execution_status():
    # The laboratory never receives access to the production execution socket.
    if pki_lab_client.SOCKET:
        return {"available": False, "phase": "idle"}
    try:
        result = host_agent_request("/pki/execution-status", timeout=190)
        if result.get("phase") not in ("idle", "preparing", "ready", "switching", "renewing", "verifying",
                                       "completed", "recovering", "recovered", "failed"):
            raise ValueError()
        output = {"phase": result["phase"], "available": False}
        for key in ("plan_sha256", "approved_plan_sha256"):
            if isinstance(result.get(key), str) and re.fullmatch(r"[0-9a-f]{64}", result[key]):
                output[key] = result[key]
        for key in ("verified", "total"):
            if type(result.get(key)) is int and 0 <= result[key] <= 100:
                output[key] = result[key]
        if result["phase"] == "recovered" and result.get("failure_code") in (
                "acme_tls", "acme_dns", "acme_deployment", "acme_connection", "acme_authorization", "acme_unknown"):
            output["failure_code"] = result["failure_code"]
        output["available"] = result.get("available") is True and "approved_plan_sha256" in output
        return output
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"available": False, "phase": "unavailable"}


@app.get("/api/pki/progress")
def api_pki_progress():
    """Fast, read-only progress. Never performs approval or host readiness checks."""
    if pki_lab_client.SOCKET:
        return {"phase": "unavailable"}
    try:
        result = host_agent_request("/pki/progress", timeout=8)
        if result.get("phase") not in ("idle", "preparing", "ready", "switching", "renewing", "verifying",
                                       "completed", "recovering", "recovered", "failed"):
            raise ValueError()
        output = {"phase": result["phase"]}
        if isinstance(result.get("plan_sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", result["plan_sha256"]):
            output["plan_sha256"] = result["plan_sha256"]
        for key in ("verified", "total"):
            if type(result.get(key)) is int and 0 <= result[key] <= 100:
                output[key] = result[key]
        if result["phase"] == "renewing" and isinstance(result.get("current_domain"), str) and valid_name(result["current_domain"]):
            output["current_domain"] = result["current_domain"]
        if result["phase"] == "recovered" and result.get("failure_code") in (
                "acme_tls", "acme_dns", "acme_deployment", "acme_connection", "acme_authorization", "acme_unknown"):
            output["failure_code"] = result["failure_code"]
        return output
    except (HTTPException, OSError, ValueError, RuntimeError):
        return {"phase": "unavailable"}


@app.post("/api/pki/execute")
def api_pki_execute(payload: ProductionExecution):
    if pki_lab_client.SOCKET:
        raise HTTPException(status_code=403, detail="Produktive Ausführung im Labor gesperrt.")
    try:
        result = host_agent_request("/pki/execute", method="POST", payload=payload.model_dump(), timeout=190)
        if result.get("started") is not True:
            raise ValueError()
    except (HTTPException, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=503, detail="Ausführung konnte nicht gestartet werden.") from None
    return {"started": True}


@app.post("/api/pki/approve")
def api_pki_approve(payload: ProductionApproval):
    try:
        result = (pki_lab_client.request("approve", **payload.model_dump()) if pki_lab_client.SOCKET
                  else host_agent_request("/pki/approve", method="POST",
                                          payload=payload.model_dump(), timeout=190))
    except (HTTPException, OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=503, detail="Freigabe konnte nicht bestätigt werden.") from None
    if result.get("approved") is not True or not re.fullmatch(r"[0-9a-f]{64}", str(result.get("plan_sha256", ""))):
        raise HTTPException(status_code=502, detail="Ungültige Freigabeantwort.")
    return {"approved": True, "plan_sha256": result["plan_sha256"]}


DASHBOARD_STATE = Path(os.environ.get("DASHBOARD_STATE_DIR", "/run/hnc-dashboard"))
sessions = auth.Sessions(clock=time.time, store=(DASHBOARD_STATE / "sessions.json"
                         if os.environ.get("DASHBOARD_STATE_DIR") else None))
COOKIE_NAME = "hnc_session"
COOKIE_SECURE = os.environ.get("AUTH_COOKIE_SECURE", "true").lower() != "false"
DASHBOARD_BOOTSTRAP = os.environ.get("DASHBOARD_HTTP_BOOTSTRAP", "false").lower() == "true"
DASHBOARD_URL = os.environ.get("DASHBOARD_PUBLIC_URL", "")


def https_required():
    return COOKIE_SECURE or (DASHBOARD_BOOTSTRAP and (DASHBOARD_STATE / "https-required").is_file())


@lru_cache(maxsize=1)
def frontend_addresses():
    # Resolve the compose alias periodically, never a hostname supplied by the request.
    try:
        return frozenset(item[4][0] for item in socket.getaddrinfo(
            "cert-manager-frontend", None, type=socket.SOCK_STREAM))
    except OSError:
        return frozenset()


_frontend_resolved_at = 0.0


def trusted_frontend(request):
    global _frontend_resolved_at
    now = time.monotonic()
    if now - _frontend_resolved_at > 15:
        frontend_addresses.cache_clear()
        _frontend_resolved_at = now
    return bool(request.client and request.client.host in frontend_addresses())


def dashboard_https_request(request):
    target = urlsplit(DASHBOARD_URL)
    host = urlsplit("//" + request.headers.get("host", "")).hostname
    host_ok = not DASHBOARD_URL or (target.scheme == "https" and bool(target.hostname) and host == target.hostname)
    return host_ok and (request.url.scheme == "https" or
                        (trusted_frontend(request) and request.headers.get("x-forwarded-proto") == "https"))


@app.get("/transport-check", include_in_schema=False)
def transport_check(request: Request):
    # Used by nginx during the explicitly enabled HTTP bootstrap only.
    allowed = dashboard_https_request(request) or (DASHBOARD_BOOTSTRAP and not https_required())
    return Response(status_code=204 if allowed else 403)


def current_session(request):
    try:
        users = auth.load_users()
    except (OSError, ValueError, TypeError):
        return None, False
    return sessions.resolve(request.cookies.get(COOKIE_NAME, ""), users), True


@app.middleware("http")
async def protect_api(request: Request, call_next):
    path = request.url.path
    if (https_required()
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
                        secure=https_required() or dashboard_https_request(request),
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
    sessions.clear()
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
