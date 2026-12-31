#!/usr/bin/env python3
"""Prepare the first HTTPS dashboard login through Nginx Proxy Manager."""
import argparse
import grp
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INSTALL = Path("/opt/cert-manager")
ETC = Path("/etc/cert-manager")
STATE = ETC / "dashboard-setup.json"
RUNTIME = Path("/var/lib/cert-manager/dashboard")
PROXY_STATE = RUNTIME / "proxy.json"
READY = RUNTIME / "https-ready"
COMPOSE_ENV = INSTALL / ".env"
NPM_ENV = ETC / "npm-deploy.env"
ROOT_CA = ETC / "ca/root_ca.crt"
sys.path.insert(0, str(INSTALL / "backend"))
from domain_policy import allowed_domain, parse_zones, valid_name
from secure_http import open_no_redirect, require_secure_service_url
from lan_network import detect_ipv4



def values(path):
    return dict((key.strip(), value.strip().strip('"').strip("'"))
                for line in path.read_text().splitlines()
                if line.strip() and not line.lstrip().startswith("#") and "=" in line
                for key, value in [line.split("=", 1)])


def update_env(path, updates):
    lines = path.read_text().splitlines()
    lines = [line for line in lines if line.split("=", 1)[0].strip() not in updates]
    path.write_text("\n".join(lines + [f"{k}={v}" for k, v in updates.items()]) + "\n")


def save_state(state):
    # State contains addresses and IDs only. Keep it root-owned and private.
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as file:
        os.fchmod(file.fileno(), 0o600)
        os.fchown(file.fileno(), 0, grp.getgrnam("cert-manager").gr_gid)
        os.fchmod(file.fileno(), 0o640)
        json.dump(state, file)
        file.write("\n")


def save_proxy_id(proxy_id):
    fd = os.open(PROXY_STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump({"proxy_id": proxy_id}, file)


def request_json(url, payload=None, token=None, form=False, method=None):
    if token or form:
        require_secure_service_url(url)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if payload is not None:
        if form:
            data = urllib.parse.urlencode(payload).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with open_no_redirect(req, timeout=30, use_proxy=False) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"API antwortet mit HTTP {error.code}.") from None


def dns_api(config, path, **params):
    params["token"] = config["Technitium_Token"]
    result = request_json(config["Technitium_Server"].rstrip("/") + "/api/" + path,
                          params, form=True)
    if result.get("status") != "ok":
        raise RuntimeError("Technitium-Anfrage fehlgeschlagen: " + path)
    return result.get("response", {})


def configure():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise RuntimeError("Interaktives Terminal erforderlich.")
    env = values(COMPOSE_ENV)
    zones = parse_zones(env["MANAGED_DOMAIN_SUFFIXES"])
    print("Für die Erstanmeldung kann HTTP vorübergehend im LAN freigegeben werden.")
    print("Dabei werden Passwort und Sitzung unverschlüsselt übertragen. Nur in einem vertrauenswürdigen Netz verwenden.")
    bootstrap = input("HTTP-Erstanmeldung statt sofortigem HTTPS einrichten? [j/N]: ").strip().lower() == "j"
    if bootstrap and input("Unverschlüsselte Übertragung im LAN ausdrücklich erlauben? [j/N]: ").strip().lower() != "j":
        raise RuntimeError("HTTP-Freigabe abgebrochen.")
    default = "cert-manager." + zones[0]
    name = input(f"HTTPS-DNS-Name des Dashboards [{default}]: ").strip().lower() or default
    if not valid_name(name) or not allowed_domain(name, zones):
        raise ValueError("Dashboard-Name muss in einer erlaubten DNS-Zone liegen.")
    try:
        default_ip = detect_ipv4()
    except ValueError:
        default_ip = ""
    address = str(ipaddress.IPv4Address(input(f"LAN-IPv4 des NPM-Hosts [{default_ip}]: ").strip() or default_ip))
    if ipaddress.ip_address(address).is_loopback or ipaddress.ip_address(address).is_unspecified:
        raise ValueError("Eine erreichbare LAN-Adresse ist erforderlich.")
    port = int(input("HTTPS-Port des NPM-Hosts [443]: ").strip() or "443")
    if not 1 <= port <= 65535:
        raise ValueError("Ungültiger HTTPS-Port.")
    zone = max((z for z in zones if name == z or name.endswith("." + z)), key=len)
    print(f"Dashboard: {name}, DNS-A-Ziel: {address}, NPM-HTTPS-Port: {port}")
    print("Ein DNS-A-Eintrag und ein NPM-Proxy-Host werden bei Bedarf angelegt.")
    if input("Diese Einrichtung bestätigen [j/N]: ").strip().lower() != "j":
        raise RuntimeError("HTTPS-Einrichtung abgebrochen.")
    if STATE.exists():
        old = json.loads(STATE.read_text())
        if old.get("name") != name or old.get("address") != address or old.get("port") != port:
            raise RuntimeError("Vorhandenen HTTPS-Einrichtungsstand zuerst prüfen.")
        state = old
    else:
        state = {"name": name, "address": address, "port": port, "zone": zone}
    state["http_bootstrap"] = bootstrap
    save_state(state)
    suffix = "" if port == 443 else ":" + str(port)
    settings = {"DASHBOARD_PUBLIC_URL": "https://" + name + suffix + "/",
                "AUTH_COOKIE_SECURE": "false" if bootstrap else "true",
                "DASHBOARD_HTTP_BOOTSTRAP": "true" if bootstrap else "false"}
    if bootstrap:
        try:
            local_ip = detect_ipv4()
        except ValueError:
            local_ip = ""
        bind = str(ipaddress.IPv4Address(input(f"LAN-IPv4 dieses Debian-Hosts [{local_ip}]: ").strip() or local_ip))
        if ipaddress.ip_address(bind).is_loopback or ipaddress.ip_address(bind).is_unspecified:
            raise ValueError("Eine erreichbare LAN-Adresse ist erforderlich.")
        http_port = int(input("Port für die vorübergehende HTTP-Anmeldung [8080]: ").strip() or "8080")
        if not 1 <= http_port <= 65535:
            raise ValueError("Ungültiger HTTP-Port.")
        settings.update(COMPOSE_FILE="compose.yaml:compose.lan.yaml", SERVICE_BIND_IP=bind,
                        DASHBOARD_PORT=str(http_port))
    update_env(COMPOSE_ENV, settings)


def ensure_dns(config, state):
    name, address, zone = state["name"], state["address"], state["zone"]
    records = dns_api(config, "zones/records/get", zone=zone, domain=name).get("records", [])
    active = [r for r in records if not r.get("disabled")
              and r.get("name", name).rstrip(".").lower() == name]
    if any(r.get("type") == "CNAME" for r in active):
        raise RuntimeError("Dashboard-DNS-Name ist bereits ein CNAME.")
    addresses = [r.get("rData", {}).get("ipAddress") for r in active if r.get("type") == "A"]
    if any(ip != address for ip in addresses) or any(r.get("type") == "AAAA" for r in active):
        raise RuntimeError("Vorhandene Dashboard-DNS-Adresse prüfen. Sie wird nicht überschrieben.")
    if not addresses:
        dns_api(config, "zones/records/add", zone=zone, domain=name, type="A", ipAddress=address)


def ensure_proxy(config, state):
    base = config["NPM_URL"].rstrip("/") + "/api/nginx/proxy-hosts"
    token = Path(config["NPM_TOKEN_FILE"]).read_text().strip()
    if not token:
        raise RuntimeError("NPM-Token fehlt.")
    hosts = request_json(base, token=token)
    matches = [h for h in hosts if state["name"] in (h.get("domain_names") or [])]
    if matches:
        if len(matches) != 1 or matches[0].get("id") != state.get("proxy_id"):
            raise RuntimeError("Für den Dashboard-Namen besteht bereits ein fremder Proxy-Host.")
        host = matches[0]
        if (host.get("domain_names") != [state["name"]] or host.get("forward_host") != "cert-manager-frontend"
                or int(host.get("forward_port", 0)) != 80 or host.get("forward_scheme") != "http"):
            raise RuntimeError("Der gespeicherte Proxy-Host wurde verändert.")
        return
    if state.get("proxy_id"):
        raise RuntimeError("Der gespeicherte Proxy-Host fehlt. NPM-Konfiguration prüfen.")
    payload = {"domain_names": [state["name"]], "forward_scheme": "http",
               "forward_host": "cert-manager-frontend", "forward_port": 80,
               "access_list_id": 0, "certificate_id": 0, "ssl_forced": False,
               "caching_enabled": False, "block_exploits": True, "advanced_config": "",
               "allow_websocket_upgrade": True, "http2_support": False,
               "hsts_enabled": False, "hsts_subdomains": False, "locations": []}
    host = request_json(base, payload, token)
    state["proxy_id"] = int(host["id"])
    save_proxy_id(state["proxy_id"])


def verify_https(state):
    bundle = values(NPM_ENV).get("CA_BUNDLE") or str(ROOT_CA)
    context = ssl.create_default_context(cafile=bundle)
    for attempt in range(30):
        try:
            with socket.create_connection((state["address"], state["port"]), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=state["name"]) as tls:
                    tls.sendall(("GET /health HTTP/1.1\r\nHost: " + state["name"]
                                 + "\r\nConnection: close\r\n\r\n").encode())
                    response = http.client.HTTPResponse(tls)
                    response.begin()
                    if response.status == 200 and json.load(response).get("status") == "ok":
                        return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(2)
    raise RuntimeError("HTTPS-Dashboard nicht erreichbar. DNS, NPM-Port und Proxy-Host prüfen.")


def prepare(activate=False):
    if not STATE.is_file():
        raise RuntimeError("Zuerst die HTTPS-Einrichtung mit --configure ausführen.")
    state = json.loads(STATE.read_text())
    if activate and (not state.get("http_bootstrap") or sys.argv[-1] != state["name"]):
        raise RuntimeError("HTTPS-Auftrag passt nicht zur Dashboard-Konfiguration.")
    if PROXY_STATE.is_file():
        state.update(json.loads(PROXY_STATE.read_text()))
    config = values(NPM_ENV)
    zones = parse_zones(config["MANAGED_DOMAIN_SUFFIXES"])
    if not allowed_domain(state["name"], zones) or state["zone"] not in zones:
        raise RuntimeError("Dashboard-Name passt nicht mehr zu den erlaubten Zonen.")
    ensure_dns(config, state)
    ensure_proxy(config, state)
    env = dict(os.environ, **config)
    env.update(HOME="/var/lib/cert-manager", LE_WORKING_DIR=config["ACME_HOME"],
               LE_CONFIG_HOME=config["ACME_HOME"])
    log_path = (RUNTIME if activate else ETC) / "dashboard-setup.log"
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as log:
        os.fchmod(log.fileno(), 0o600)
        command = [str(INSTALL / "bin/npm-deploy/add-domain.sh"), state["name"]]
        if os.geteuid() == 0:
            command = ["runuser", "--preserve-environment", "-u", "cert-manager", "--", *command]
        result = subprocess.run(command,
                                env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                timeout=660)
    if result.returncode:
        raise RuntimeError("Zertifikatseinrichtung fehlgeschlagen. Geschütztes Protokoll: " + str(log_path))
    verify_https(state)
    if activate:
        fd = os.open(READY, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write("ready\n")
    print("Dashboard über HTTPS geprüft:", values(COMPOSE_ENV)["DASHBOARD_PUBLIC_URL"])
    print("Root CA auf dem Browser-Gerät vertrauenswürdig installieren und DNS-Auflösung prüfen.")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--configure", action="store_true")
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--activate", metavar="DOMAIN")
    args = parser.parse_args()
    if os.geteuid() != 0 and not args.activate:
        parser.error("Bitte als root ausführen.")
    if args.activate and os.geteuid() == 0:
        parser.error("HTTPS-Aktivierung muss als Dienstbenutzer laufen.")
    try:
        if args.configure:
            configure()
        else:
            prepare(bool(args.activate))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        # HTTP errors and command output can contain credentials.
        if isinstance(error, (ValueError, RuntimeError)) and not isinstance(error, urllib.error.HTTPError):
            message = str(error)
        else:
            message = type(error).__name__
        raise SystemExit("HTTPS-Einrichtung: " + message) from None


if __name__ == "__main__":
    main()
