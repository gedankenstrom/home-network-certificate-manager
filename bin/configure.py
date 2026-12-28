#!/usr/bin/env python3
"""Configure DNS zones and public links for an installed instance."""
import argparse
import getpass
import grp
import os
from pathlib import Path
import sys

INSTALL = Path("/opt/cert-manager")
sys.path.insert(0, str(INSTALL / "backend"))
from domain_policy import parse_zones, valid_name
from service_links import LINKS, public_links, valid_public_url
from lan_network import detect_ipv4

ENV = INSTALL / ".env"
ZONE_FILES = (ENV, Path("/etc/cert-manager/host-agent.env"),
              Path("/etc/cert-manager/npm-deploy.env"))
NPM_CREDENTIALS = Path("/etc/cert-manager/npm-credentials")
DNS_CREDENTIALS = Path("/etc/cert-manager/technitium-credentials")


def read_values(path):
    result = {}
    for line in path.read_text().splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip().strip('"').strip("'")
    return result


def update_values(path, updates):
    lines = path.read_text().splitlines()
    lines = [line for line in lines if line.split("=", 1)[0].strip() not in updates]
    lines.extend(f"{key}={value}" for key, value in updates.items())
    path.write_text("\n".join(lines) + "\n")


def prompt_credentials(label, user_key, password_key):
    if input(f"{label} Zugangsdaten hinterlegen oder ersetzen? [j/N]: ").strip().lower() not in ("j", "ja"):
        return None
    username = input(f"{label} Benutzername: ").strip()
    password = getpass.getpass(f"{label} Passwort: ")
    if not username or not password or password != password.strip():
        raise ValueError("Benutzername und Passwort müssen ausgefüllt sein. Keine Leerzeichen am Passwortanfang oder -ende.")
    return {user_key: username, password_key: password}


def save_credentials(path, values, mode, group=None):
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "w") as file:
        if group:
            os.fchown(file.fileno(), 0, grp.getgrnam(group).gr_gid)
        os.fchmod(file.fileno(), mode)
        file.write("".join(f"{key}={value}\n" for key, value in values.items()))


def show_links():
    values = read_values(ENV)
    print("\nWebadressen")
    for name, key in LINKS:
        url = values.get(key, "")
        print(f"  {name}: {url if valid_public_url(url) else 'nicht konfiguriert'}")


def suggested_dns_server_name(zones):
    name = "ns." + parse_zones(zones)[0]
    if not valid_name(name):
        raise ValueError("Aus der DNS-Zone lässt sich kein gültiger Servername bilden.")
    return name


def dns_server_name_default(zones, previous_zones, configured):
    """Follow the first zone when the previous name was the suggested default."""
    suggested = suggested_dns_server_name(zones)
    if not configured:
        return suggested
    try:
        previous_default = suggested_dns_server_name(previous_zones)
    except ValueError:
        previous_default = None
    return suggested if configured == previous_default else configured


def lan_values(values, address, dashboard_port, npm_port, dns_port):
    compose = values.get("COMPOSE_FILE", "")
    if compose not in ("", "compose.yaml", "compose.yaml:compose.lan.yaml"):
        raise ValueError("COMPOSE_FILE ist angepasst. Bitte die LAN-Compose-Datei manuell ergänzen.")
    ports = (dashboard_port, npm_port, dns_port)
    if any(not 1 <= int(port) <= 65535 for port in ports) or len(set(ports)) != 3:
        raise ValueError("Bitte drei unterschiedliche gültige Ports angeben.")
    return {
        "COMPOSE_FILE": "compose.yaml:compose.lan.yaml",
        "SERVICE_BIND_IP": address,
        "DASHBOARD_PORT": str(dashboard_port),
        "NPM_LAN_PORT": str(npm_port),
        "TECHNITIUM_LAN_PORT": str(dns_port),
        "DASHBOARD_PUBLIC_URL": f"http://{address}:{dashboard_port}/",
        "NPM_PUBLIC_URL": f"http://{address}:{npm_port}/",
        "TECHNITIUM_PUBLIC_URL": f"http://{address}:{dns_port}/",
    }


def enable_lan(args):
    values = read_values(ENV)
    address = detect_ipv4()
    dashboard = args.dashboard_port if args.dashboard_port is not None else int(values.get("DASHBOARD_PORT") or 8080)
    npm = args.npm_port if args.npm_port is not None else int(values.get("NPM_LAN_PORT") or 81)
    dns = args.dns_port if args.dns_port is not None else int(values.get("TECHNITIUM_LAN_PORT") or 5380)
    updates = lan_values(values, address, dashboard, npm, dns)
    if not values.get("TECHNITIUM_SERVER_DOMAIN"):
        zones = values.get("MANAGED_DOMAIN_SUFFIXES") or values.get("MANAGED_DOMAIN_SUFFIX")
        if zones:
            updates["TECHNITIUM_SERVER_DOMAIN"] = suggested_dns_server_name(zones)
    if args.services_env and not args.services_env.is_file():
        raise ValueError("Die angegebene Umgebungsdatei des Dienst-Stacks fehlt.")
    update_values(ENV, updates)
    if args.services_env:
        update_values(args.services_env, {key: updates[key] for key in
                      ("SERVICE_BIND_IP", "NPM_LAN_PORT", "TECHNITIUM_LAN_PORT")})
        print(f"LAN-Variablen synchronisiert: {args.services_env}")
    print(f"LAN-Adresse ermittelt: {address}")
    show_links()
    print("Dashboard mit docker compose up -d neu erstellen.")
    print("NPM- und Technitium-Webports in deren Compose-Konfiguration für diese Adresse freigeben.")


def configure(runtime_setup=False):
    if not sys.stdin.isatty():
        raise SystemExit("Interaktive Eingabe erforderlich.")
    values = read_values(ENV)
    current = values.get("MANAGED_DOMAIN_SUFFIXES") or values.get("MANAGED_DOMAIN_SUFFIX") or "home.arpa"
    print("DNS-Zonen kommagetrennt eingeben, zum Beispiel home.arpa,example.org.")
    while True:
        entered = input(f"Erlaubte DNS-Zonen [{current}]: ").strip() or current
        try:
            zones = ",".join(parse_zones(entered))
            break
        except ValueError as error:
            print(error)
    default_dns_name = dns_server_name_default(zones, current, values.get("TECHNITIUM_SERVER_DOMAIN"))
    while True:
        dns_name = input(f"Technitium-Servername für Neuinstallationen [{default_dns_name}]: ").strip().lower() or default_dns_name
        if valid_name(dns_name):
            break
        print("Bitte einen gültigen vollständigen DNS-Namen eingeben.")
    lan = {}
    if runtime_setup:
        # The guided setup configures the HTTPS proxy after service discovery.
        links = {key: values.get(key, "") for _, key in LINKS}
    elif input("LAN-IPv4 automatisch ermitteln und Dashboard freigeben? [j/N]: ").strip().lower() in ("j", "ja"):
        address = values.get("HNC_MANAGED_LAN_IP") or detect_ipv4()
        print(f"LAN-IPv4: {address}")
        def port_input(label, key, default):
            current_port = values.get(key) or str(default)
            while True:
                try:
                    port = int(input(f"{label} Port [{current_port}]: ").strip() or current_port)
                    if 1 <= port <= 65535:
                        return port
                except ValueError:
                    pass
                print("Bitte einen Port zwischen 1 und 65535 eingeben.")
        dashboard_port = port_input("Dashboard", "DASHBOARD_PORT", 8080)
        if "HNC_MANAGED_LAN_ADMIN" in values:
            lan = lan_values(values, address, dashboard_port, 81, 5380)
        else:
            lan = lan_values(values, address, dashboard_port,
                             port_input("NPM", "NPM_LAN_PORT", 81),
                             port_input("Technitium Web", "TECHNITIUM_LAN_PORT", 5380))
        links = {key: lan[key] for _, key in LINKS}
        if values.get("HNC_MANAGED_LAN_ADMIN") == "0":
            links.update(NPM_PUBLIC_URL="", TECHNITIUM_PUBLIC_URL="")
        elif values.get("HNC_MANAGED_LAN_ADMIN") == "1":
            links.update(NPM_PUBLIC_URL=f"http://{address}:81/",
                         TECHNITIUM_PUBLIC_URL=f"http://{address}:5380/")
        if "HNC_MANAGED_LAN_ADMIN" in values:
            lan.update({key: links[key] for key in ("NPM_PUBLIC_URL", "TECHNITIUM_PUBLIC_URL")})
    else:
        links = {}
        print("Webadressen für Browser eingeben. Leer übernimmt den bisherigen Wert, '-' entfernt ihn.")
        for name, key in LINKS:
            current_url = values.get(key, "")
            while True:
                entered = input(f"{name} URL [{current_url or 'nicht konfiguriert'}]: ").strip()
                url = "" if entered == "-" else (entered or current_url)
                if not url or valid_public_url(url):
                    links[key] = url
                    break
                print("Bitte eine HTTP- oder HTTPS-Adresse ohne Zugangsdaten, Query oder Fragment eingeben.")
    print("DNS-Zonen:", zones)
    for link in public_links(links):
        print(f"  {link['name']}: {link['url']}")
    npm = None if runtime_setup else prompt_credentials("Nginx Proxy Manager", "NPM_IDENTITY", "NPM_SECRET")
    dns = None if runtime_setup else prompt_credentials("Technitium DNS", "TECHNITIUM_USERNAME", "TECHNITIUM_PASSWORD")
    if input("Konfiguration speichern? [j/N]: ").strip().lower() not in ("j", "ja"):
        print("Keine Änderungen gespeichert.")
        raise SystemExit(1)
    for path in ZONE_FILES:
        update_values(path, {"MANAGED_DOMAIN_SUFFIXES": zones,
                             **({**links, **lan, "TECHNITIUM_SERVER_DOMAIN": dns_name} if path == ENV else {})})
    if npm:
        npm_env = read_values(ZONE_FILES[2])
        save_credentials(Path(npm_env.get("NPM_CREDENTIALS_FILE") or NPM_CREDENTIALS), npm, 0o640, "cert-manager")
    if dns:
        save_credentials(DNS_CREDENTIALS, dns, 0o600)
    print("Konfiguration gespeichert. DNS-Zonen und Proxy Hosts müssen in den jeweiligen Diensten eingerichtet sein.")
    print(f"Technitium-Servername für Neuinstallationen: {dns_name}")
    print("Für einen neuen Technitium-Container kann config/compose.technitium-init.yaml.example verwendet werden.")
    print("Nach Änderungen an einer laufenden Installation Host-Agent und Compose-Backend neu starten.")
    if lan:
        if "HNC_MANAGED_LAN_ADMIN" not in values:
            print("NPM- und Technitium-Webports in deren Compose-Konfiguration für diese Adresse freigeben.")
    show_links()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--show-links", action="store_true")
    parser.add_argument("--detect-ipv4", action="store_true")
    parser.add_argument("--enable-lan", action="store_true")
    parser.add_argument("--runtime-setup", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dashboard-port", type=int)
    parser.add_argument("--npm-port", type=int)
    parser.add_argument("--dns-port", type=int)
    parser.add_argument("--services-env", type=Path,
                        help="LAN-Variablen zusätzlich in die .env des separaten Dienst-Stacks schreiben")
    args = parser.parse_args()
    if args.show_links:
        show_links()
    elif args.detect_ipv4:
        print(detect_ipv4())
    elif args.enable_lan:
        enable_lan(args)
    else:
        configure(args.runtime_setup)
