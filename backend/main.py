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
import re
import json

from cryptography import x509
from cryptography.x509.oid import NameOID
from fastapi import Depends, FastAPI, Header, HTTPException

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

app = FastAPI(
    title="Home Network Certificate Manager",
    description="Zentrale Verwaltung und Überwachung der Home-Network-PKI",
    version="0.3.0"
)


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
            "serial_number": format(certificate.serial_number, "x")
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
        "version": "0.3.0"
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
MANAGEMENT_TOKEN_FILE = Path(
    os.environ.get("MANAGEMENT_TOKEN_FILE", "/run/secrets/management-token")
)
MANAGED_DOMAIN_SUFFIX = os.environ.get("MANAGED_DOMAIN_SUFFIX", "example.internal").strip(".").lower()
DOMAIN_LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
if any(not DOMAIN_LABEL_PATTERN.fullmatch(label) for label in MANAGED_DOMAIN_SUFFIX.split(".")):
    raise RuntimeError("MANAGED_DOMAIN_SUFFIX must be a DNS suffix")

MANAGED_DOMAIN_PATTERN = re.compile(
    rf"^(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{re.escape(MANAGED_DOMAIN_SUFFIX)}$"
)


def validate_managed_domain(domain):
    """Allow only individual hostnames below the configured domain suffix."""
    return (
        isinstance(domain, str)
        and len(domain) <= 253
        and MANAGED_DOMAIN_PATTERN.fullmatch(domain) is not None
    )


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


def require_management_token(authorization: str | None = Header(default=None)):
    try:
        expected = MANAGEMENT_TOKEN_FILE.read_text().strip()
    except OSError:
        raise HTTPException(status_code=503, detail="Verwaltungszugriff ist nicht konfiguriert.")
    if not expected:
        raise HTTPException(status_code=503, detail="Verwaltungszugriff ist nicht konfiguriert.")
    scheme, separator, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not separator or not hmac.compare_digest(
        supplied.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="Authentifizierung erforderlich.", headers={"WWW-Authenticate": "Bearer"})


def start_host_agent_job(action, domain):
    if action not in ("issue", "delete"):
        raise HTTPException(status_code=400, detail="Unzulässige Verwaltungsaktion.")
    if not validate_managed_domain(domain):
        raise HTTPException(status_code=400, detail="Nur einzelne Domains unter dem konfigurierten Suffix sind erlaubt.")
    return host_agent_request(f"/{action}", method="POST", payload={"domain": domain}, timeout=10)


@app.post("/api/manage/issue", dependencies=[Depends(require_management_token)])
def api_manage_issue(payload: dict):
    domain = payload.get("domain", "")
    if not isinstance(domain, str):
        raise HTTPException(status_code=400, detail="Ungültige Domain.")
    return start_host_agent_job("issue", domain.lower())


@app.post("/api/manage/delete", dependencies=[Depends(require_management_token)])
def api_manage_delete(payload: dict):
    domain = payload.get("domain", "")
    confirmation = payload.get("confirmation", "")
    if not isinstance(domain, str) or not isinstance(confirmation, str):
        raise HTTPException(status_code=400, detail="Ungültige Eingabe.")
    domain = domain.lower()
    if confirmation.lower() != domain:
        raise HTTPException(status_code=400, detail="Die Domain-Bestätigung stimmt nicht überein.")
    return start_host_agent_job("delete", domain)


@app.get("/api/manage/jobs/{job_id}", dependencies=[Depends(require_management_token)])
def api_manage_job(job_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,80}", job_id):
        raise HTTPException(status_code=400, detail="Ungültige Auftrags-ID.")
    return host_agent_request(f"/jobs/{job_id}", method="GET", timeout=10)
