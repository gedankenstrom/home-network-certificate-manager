#!/usr/bin/env python3
"""Provision a separate, local Docker stack for a new HNC installation."""
import argparse
import getpass
import grp
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

STACK = Path("/opt/hnc-services")
MARKER = STACK / ".hnc-managed.json"
INSTALL = Path("/opt/cert-manager")
ETC = Path("/etc/cert-manager")
IMAGES = {"step-ca": "smallstep/step-ca:latest",
          "technitium-dns-server": "technitium/dns-server:latest",
          "nginx-proxy-manager": "jc21/nginx-proxy-manager:2.17.1"}
NETWORKS = ("ca-dns", "nginx-proxy-manager_default")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, **kwargs).stdout


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def save_state(state):
    write_private(MARKER, json.dumps(state, indent=2) + "\n")


def update_env(path, updates, group=None):
    if any("\n" in str(v) or "\r" in str(v) for v in updates.values()):
        raise ValueError("Ungültiger Konfigurationswert.")
    lines = path.read_text().splitlines() if path.exists() else []
    lines = [line for line in lines if line.split("=", 1)[0].strip() not in updates]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o640)
        if group:
            os.fchown(f.fileno(), 0, grp.getgrnam(group).gr_gid)
        f.write("\n".join(lines + [f"{k}={v}" for k, v in updates.items()]) + "\n")


def valid_zone(zone):
    import re
    labels = zone.split(".")
    return (len(zone) <= 253 and len(labels) >= 2 and not labels[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", l) for l in labels)
            and len("step-ca." + zone) <= 253 and len("cert-manager-agent." + zone) <= 253)


def choose_subnet(routes):
    occupied = []
    for route in routes:
        try:
            net = ipaddress.ip_network(route, strict=False)
            if net.version == 4 and net.prefixlen != 0:
                occupied.append(net)
        except ValueError:
            continue
    for candidate in (ipaddress.ip_network(f"172.30.{n}.0/24") for n in range(68, 256)):
        if not any(candidate.overlaps(net) for net in occupied):
            return candidate
    raise ValueError("Kein freies privates Docker-Subnetz gefunden.")


def detected_routes():
    routes = []
    for route in json.loads(run(["ip", "-j", "-4", "route", "show", "table", "all"])):
        dest = route.get("dst")
        if dest and dest != "default":
            routes.append(dest)
    for network in run(["docker", "network", "ls", "-q"]).decode().split():
        info = json.loads(run(["docker", "network", "inspect", network]))[0]
        routes.extend(c["Subnet"] for c in info.get("IPAM", {}).get("Config", []) or []
                      if c.get("Subnet"))
    return routes


def check_ports(bindings):
    """Check TCP/UDP binds without retaining sockets or changing the host."""
    sockets = []
    try:
        for host, port, proto in bindings:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
            sockets.append(sock)
            try:
                sock.bind((host, port))
            except OSError:
                raise ValueError(f"{host}:{port}/{proto} ist belegt.") from None
    finally:
        for sock in sockets:
            sock.close()


def check_existing():
    names = run(["docker", "ps", "-a", "--format", "{{.Names}} {{.Image}}"]).decode().splitlines()
    for line in names:
        name, _, image = line.partition(" ")
        if name in IMAGES or any(image.split("@", 1)[0].split(":")[0].endswith(ref.split(":")[0])
                                 for ref in IMAGES.values()):
            raise ValueError("Vorhandener Dienst erkannt: " + name + ". Bitte vorhandene Dienste verwenden.")
    existing = set(run(["docker", "network", "ls", "--format", "{{.Name}}"]).decode().splitlines())
    if existing.intersection(NETWORKS):
        raise ValueError("Ein vorgesehenes Docker-Netzwerk existiert bereits. Bitte vorhandene Dienste verwenden.")
    volumes = set(run(["docker", "volume", "ls", "--format", "{{.Name}}"]).decode().splitlines())
    if volumes.intersection({"hnc-services_dns-data", "hnc-services_npm-data", "hnc-services_npm-le"}):
        raise ValueError("Vorhandene Dienst-Volumes erkannt. Daten zuerst manuell prüfen.")


def make_compose(state, images):
    net = ipaddress.ip_network(state["subnet"])
    if net.version != 4 or net.prefixlen > 24:
        raise ValueError("Für das Dienstnetz wird ein IPv4-Subnetz bis /24 benötigt.")
    dns_ip = str(net.network_address + 2)
    ca_ip = str(net.network_address + 3)
    # Keep fixed service addresses outside the pool used by Docker's allocator.
    dynamic_pool = str(list(net.subnets(prefixlen_diff=1))[1])
    lan = state["lan"]
    admin_hosts = ["127.0.0.1"] + ([lan] if state["lan_admin"] else [])
    ports = lambda hosts, port, proto="tcp": [
        {"host_ip": host, "published": str(port), "target": port, "protocol": proto} for host in hosts]
    return {
        "services": {
            "step-ca": {
                "image": images["step-ca"], "container_name": "step-ca", "restart": "unless-stopped",
                "entrypoint": ["/usr/local/bin/step-ca"],
                "command": ["--password-file=/run/secrets/step-password",
                            "--resolver=" + dns_ip, "/home/step/config/ca.json"],
                "volumes": ["./step:/home/step", "./secrets/step-password:/run/secrets/step-password:ro"],
                "ports": ports(["127.0.0.1", lan], 9000),
                "networks": {"ca": {"ipv4_address": ca_ip, "aliases": ["step-ca." + state["zone"]]}},
            },
            "technitium-dns-server": {
                "image": images["technitium-dns-server"], "container_name": "technitium-dns-server",
                "restart": "unless-stopped", "environment": {"DNS_SERVER_DOMAIN": "ns." + state["zone"]},
                "volumes": ["dns-data:/etc/dns"],
                "ports": ports(admin_hosts, 5380) + ports([lan], 53) + ports([lan], 53, "udp"),
                "networks": {"ca": {"ipv4_address": dns_ip}},
            },
            "nginx-proxy-manager": {
                "image": images["nginx-proxy-manager"], "container_name": "nginx-proxy-manager",
                "restart": "unless-stopped", "volumes": ["npm-data:/data", "npm-le:/etc/letsencrypt"],
                "ports": ports(admin_hosts, 81) + ports([lan], 80) + ports([lan], 443),
                "networks": ["npm"],
            },
        },
        "networks": {
            "ca": {"name": "ca-dns", "ipam": {"config": [
                {"subnet": str(net), "ip_range": dynamic_pool}
            ]}},
            "npm": {"name": "nginx-proxy-manager_default"},
        },
        "volumes": {"dns-data": {}, "npm-data": {}, "npm-le": {}},
    }


def api(base, path, data=None, form=False):
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        data = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
    with OPENER.open(urllib.request.Request(base + path, data=data, headers=headers), timeout=10) as r:
        return json.load(r)


def dns_api(path, **params):
    result = api("http://127.0.0.1:5380/api/", path, params, form=True)
    if result.get("status") != "ok":
        raise RuntimeError("Technitium-Anfrage fehlgeschlagen.")
    return result


def wait_for(check, label):
    for _ in range(90):
        try:
            return check()
        except (OSError, ValueError, RuntimeError, urllib.error.URLError):
            time.sleep(2)
    raise RuntimeError(label + " wurde nicht rechtzeitig bereit.")


def initialize_accounts(state):
    npm = "http://127.0.0.1:81/api"
    status = wait_for(lambda: api(npm, "/"), "NPM")
    if not status.get("setup"):
        api(npm, "/users", {"name": "Certificate Manager", "nickname": "HNC",
            "email": state["npm_user"], "auth": {"type": "password", "secret": state["npm_password"]}})
    def dns_login():
        try:
            return dns_api("user/login", user="admin", **{"pass": state["dns_password"]})
        except (OSError, RuntimeError, urllib.error.URLError):
            result = dns_api("user/login", user="admin", **{"pass": "admin"})
            dns_api("user/changePassword", token=result["token"], newPass=state["dns_password"],
                    **{"pass": "admin"})
            return result
    login = wait_for(dns_login, "Technitium")
    token = login["token"]
    zones = dns_api("zones/list", token=token)["response"]["zones"]
    zone = state["zone"]
    if not any(z["name"].lower() == zone for z in zones):
        dns_api("zones/create", token=token, zone=zone, type="Primary")
    for name in ("ns." + zone, "step-ca." + zone):
        records = dns_api("zones/records/get", token=token, zone=zone,
                          domain=name)["response"].get("records", [])
        if not any(r.get("type") == "A" and not r.get("disabled") for r in records):
            dns_api("zones/records/add", token=token, zone=zone, domain=name,
                    type="A", ipAddress=state["lan"])


def configure_manager(state):
    backup = STACK / "config-backup"
    backup.mkdir(mode=0o700, exist_ok=True)
    for path in (INSTALL / ".env", ETC / "npm-deploy.env", ETC / "host-agent.env",
                 ETC / "npm-credentials", ETC / "technitium-credentials"):
        target = backup / path.name
        if path.is_file() and not target.exists():
            write_private(target, path.read_text())
    zone = state["zone"]
    ca_name = "step-ca." + zone
    links = {"NPM_PUBLIC_URL": "", "TECHNITIUM_PUBLIC_URL": ""}
    if state["lan_admin"]:
        links = {"NPM_PUBLIC_URL": "http://" + state["lan"] + ":81/",
                 "TECHNITIUM_PUBLIC_URL": "http://" + state["lan"] + ":5380/"}
    update_env(INSTALL / ".env", {
        **links, "MANAGED_DOMAIN_SUFFIXES": zone, "TECHNITIUM_SERVER_DOMAIN": "ns." + zone,
        "NPM_NETWORK_NAME": NETWORKS[1], "CA_NETWORK_NAME": NETWORKS[0],
        "CA_DOCKER_HOST": "step-ca", "CA_TLS_HOST": ca_name, "CA_PORT": "9000",
        "NPM_HOST": "nginx-proxy-manager", "DNS_HOST": "technitium-dns-server",
        "DNS_TEST_NAME": "ns." + zone, "HNC_MANAGED_LAN_ADMIN": "1" if state["lan_admin"] else "0",
        "HNC_MANAGED_LAN_IP": state["lan"],
    }, "cert-manager")
    update_env(ETC / "npm-deploy.env", {
        "MANAGED_DOMAIN_SUFFIXES": zone, "NPM_URL": "http://127.0.0.1:81",
        "NPM_API_BASE_URL": "http://127.0.0.1:81/api",
        "ACME_SERVER_URL": "https://" + ca_name + ":9000/acme/acme/directory",
        "Technitium_Server": "http://127.0.0.1:5380",
    }, "cert-manager")
    update_env(ETC / "host-agent.env", {"MANAGED_DOMAIN_SUFFIXES": zone}, "cert-manager")
    write_private(ETC / "npm-credentials",
                  "NPM_IDENTITY=" + state["npm_user"] + "\nNPM_SECRET=" + state["npm_password"] + "\n")
    os.chown(ETC / "npm-credentials", 0, grp.getgrnam("cert-manager").gr_gid)
    (ETC / "npm-credentials").chmod(0o640)
    write_private(ETC / "technitium-credentials",
                  "TECHNITIUM_USERNAME=admin\nTECHNITIUM_PASSWORD=" + state["dns_password"] + "\n")


def ensure_hosts(zone):
    name = "step-ca." + zone
    hosts = Path("/etc/hosts")
    text = hosts.read_text()
    for line in text.splitlines():
        fields = line.split("#", 1)[0].split()
        if name in fields[1:]:
            if fields[0] != "127.0.0.1":
                raise ValueError("CA-Name ist bereits anders in /etc/hosts eingetragen.")
            return
    with hosts.open("a") as f:
        f.write("\n127.0.0.1 " + name + " # hnc-managed-ca\n")


def confirm_root_custody(state):
    """Do not start a new CA while its root signing key remains on the host."""
    root_key = STACK / "step/secrets/root_ca_key"
    if root_key.exists() or root_key.is_symlink():
        raise ValueError(
            "Der Root-Schlüssel liegt noch auf dem Host. Sichere ihn verschlüsselt "
            "auf einem getrennten Offline-System, prüfe die Wiederherstellung und "
            "entferne erst danach die Host-Kopie. Anschließend --resume verwenden."
        )
    if not state.get("root_custody_confirmed"):
        if input("Offline-Sicherung geprüft und Host-Kopie entfernt? OFFLINE eingeben: ").strip() != "OFFLINE":
            raise ValueError("Offline-Aufbewahrung der Root wurde nicht bestätigt.")
        state["root_custody_confirmed"] = True
        save_state(state)


def guide_root_custody(state):
    """Offer the local browser guide before any new services are started."""
    root = STACK / "step/certs/root_ca.crt"
    key = STACK / "step/secrets/root_ca_key"
    if not key.exists() or state.get("root_custody_confirmed"):
        confirm_root_custody(state)
        return
    print("Die Root-Sicherung kann im lokalen Browser-Assistenten erstellt werden.")
    print("Bei einer SSH-Verbindung wird dafür ein zweiter SSH-Tunnel benötigt.")
    choice = input("Browser-Assistent [1] / manuelle Offline-Sicherung [2] [1]: ").strip() or "1"
    if choice == "2":
        confirm_root_custody(state)
        return
    if choice != "1":
        raise ValueError("Ungültige Auswahl.")
    spec = importlib.util.spec_from_file_location("pki_bootstrap_guide", INSTALL / "bin/pki-bootstrap-guide.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    identity = module.guide(root, key, STACK / "secrets/step-password")
    if module.key_identity(key) != identity:
        raise ValueError("Root-Schlüssel wurde geändert. Keine Datei entfernt.")
    key.unlink()
    state["root_custody_confirmed"] = True
    save_state(state)
    print("Offline-Aufbewahrung bestätigt. Root-Datei vom Host entfernt.", flush=True)


def provision(state, resume=False):
    if not resume:
        STACK.mkdir(mode=0o700)
        (STACK / "secrets").mkdir(mode=0o700)
        (STACK / "step").mkdir(mode=0o750)
        os.chown(STACK / "step", 1000, 1000)
        write_private(STACK / "secrets/step-password", secrets.token_hex(32) + "\n")
        # Docker bind-mounts the file for the non-root step user.
        (STACK / "secrets/step-password").chmod(0o444)
        save_state(state)
    images = state.get("images")
    if not images:
        images = {}
        for name, image in IMAGES.items():
            print("Lade Dienst-Image:", name, flush=True)
            run(["docker", "pull", image])
            digests = json.loads(run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image]))
            if not digests:
                raise RuntimeError("Image-Digest fehlt.")
            images[name] = digests[0]
        state["images"] = images
        save_state(state)
    ca_config = STACK / "step/config/ca.json"
    if not ca_config.exists():
        if any((STACK / "step").iterdir()):
            raise RuntimeError("Unvollständige CA-Daten gefunden. Vor einer Wiederherstellung sichern und prüfen.")
        print("Initialisiere neue Step-CA.", flush=True)
        run(["docker", "run", "--rm", "--user", "1000:1000",
             "-v", str(STACK / "step") + ":/home/step",
             "-v", str(STACK / "secrets/step-password") + ":/run/secrets/step-password:ro",
             "--entrypoint", "step", images["step-ca"], "ca", "init",
             "--name", "Home Network CA", "--dns", "step-ca", "--dns", "step-ca." + state["zone"],
             "--address", ":9000", "--provisioner", "admin",
             "--password-file", "/run/secrets/step-password",
             "--provisioner-password-file", "/run/secrets/step-password", "--acme"])
    if not state.get("root_custody_confirmed"):
        run([sys.executable, str(INSTALL / "bin/normalize-initial-step-intermediate.py"),
             "--step-directory", str(STACK / "step"),
             "--password-file", str(STACK / "secrets/step-password")])
    guide_root_custody(state)
    run([sys.executable, str(INSTALL / "bin/configure-step-ca-lifetime.py"),
         "--ca-config", str(ca_config), "--apply"])
    # The helper preserves the CA config owner and creates a protected backup.
    compose_file = STACK / "compose.yaml"
    if not resume or not compose_file.exists():
        write_private(compose_file, json.dumps(make_compose(state, images), indent=2) + "\n")
    compose = ["docker", "compose", "-p", "hnc-services", "-f", str(compose_file)]
    run(compose + ["config", "--quiet"])
    ensure_hosts(state["zone"])
    print("Starte neue Dienste und initialisiere Konten.", flush=True)
    run(compose + ["up", "-d"])
    initialize_accounts(state)
    context = ssl.create_default_context(cafile=str(STACK / "step/certs/root_ca.crt"))
    def ca_ready():
        with urllib.request.build_opener(urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=context)).open(
                    "https://step-ca." + state["zone"] + ":9000/health", timeout=5) as response:
            return json.load(response)
    wait_for(ca_ready, "Step-CA")
    configure_manager(state)
    state["ready"] = True
    save_state(state)
    print("Dienst-Stack bereit. Das geführte Certificate-Manager-Setup kann fortfahren.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--choose", action="store_true", help="Im geführten Setup auswählen")
    parser.add_argument("--resume", action="store_true", help="Eigenen unvollständigen Stack fortsetzen")
    args = parser.parse_args()
    if os.geteuid() != 0 or not sys.stdin.isatty():
        raise SystemExit("Als root im interaktiven Terminal starten.")
    if args.choose:
        choice = input("Dienste verwenden [1] vorhanden / [2] neu installieren [1]: ").strip() or "1"
        if choice == "1":
            return
        if choice != "2":
            raise SystemExit("Ungültige Auswahl.")
    if STACK.exists():
        if not args.resume and not (args.choose and MARKER.is_file()
                                   and input("Eigenen Dienst-Stack fortsetzen? [j/N]: ").lower() == "j"):
            raise SystemExit("Dienstverzeichnis existiert bereits. Keine Änderungen.")
        if (STACK.is_symlink() or STACK.stat().st_uid != 0 or STACK.stat().st_mode & 0o077
                or MARKER.is_symlink() or not MARKER.is_file() or MARKER.stat().st_uid != 0):
            raise SystemExit("Keine gültige root-verwaltete Stack-Markierung.")
        state = json.loads(MARKER.read_text())
        if state.get("ready"):
            print("Eigener Dienst-Stack bereits eingerichtet.")
            return
        provision(state, resume=True)
        return
    if args.resume:
        raise SystemExit("Kein Dienst-Stack zum Fortsetzen vorhanden.")
    if not (INSTALL / ".env").is_file() or not (ETC / "npm-deploy.env").is_file():
        raise SystemExit("Zuerst die Certificate-Manager-Grundinstallation ausführen.")
    check_existing()
    from lan_network import detect_ipv4
    zone = input("DNS-Zone [home.arpa]: ").strip().lower() or "home.arpa"
    if not valid_zone(zone):
        raise SystemExit("Ungültige DNS-Zone.")
    lan = str(ipaddress.IPv4Address(input(f"LAN-IPv4 [{detect_ipv4()}]: ").strip() or detect_ipv4()))
    if ipaddress.ip_address(lan).is_loopback or ipaddress.ip_address(lan).is_unspecified:
        raise SystemExit("Eine erreichbare LAN-Adresse ist erforderlich.")
    lan_admin = input("NPM- und Technitium-Weboberflächen im LAN per HTTP freigeben? [j/N]: ").lower() == "j"
    bindings = [("127.0.0.1", p, "tcp") for p in (81, 5380, 9000)]
    bindings += [(lan, p, proto) for p, proto in ((80, "tcp"), (443, "tcp"), (9000, "tcp"), (53, "tcp"), (53, "udp"))]
    if lan_admin:
        bindings += [(lan, p, "tcp") for p in (81, 5380)]
    check_ports(bindings)
    subnet = choose_subnet(detected_routes())
    print("Neuer Stack:", STACK, "DNS-Zone:", zone, "LAN:", lan, "Netz:", subnet)
    print("Ports 53, 80, 443 und 9000 werden auf der LAN-Adresse geöffnet.")
    print("Die DNS-Zone erhält A-Einträge für ns und step-ca.")
    print("Die Certificate-Manager-Konfiguration und Zugangsdaten werden gesetzt.")
    print("Step erstellt bei der Ersteinrichtung vorübergehend einen Root-Schlüssel auf dem Host.")
    print("Vor dem Dienststart muss eine geprüfte Offline-Sicherung vorliegen und die Host-Kopie entfernt sein.")
    if lan_admin:
        print("Web-Adminzugriff über HTTP ist im LAN mitlesbar. Nur in vertrauenswürdigem Netz verwenden.")
    print("Ein Eintrag für step-ca." + zone + " wird in /etc/hosts ergänzt.")
    if input("Diesen neuen Stack installieren? [j/N]: ").lower() != "j":
        raise SystemExit("Abgebrochen.")
    state = {"zone": zone, "lan": lan, "lan_admin": lan_admin, "subnet": str(subnet),
             "npm_user": "admin@" + zone, "npm_password": secrets.token_hex(24),
             "dns_password": secrets.token_hex(24)}
    provision(state)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit("Abgebrochen. Ein angelegter Stack bleibt zur Prüfung erhalten.") from None
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        # Never print command arguments, API responses or generated passwords.
        detail = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        raise SystemExit("Dienstinstallation fehlgeschlagen: " + detail +
                         ". Vorhandene Daten bleiben erhalten; bei eigenem Stack --resume verwenden.") from None
