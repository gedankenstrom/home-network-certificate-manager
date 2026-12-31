#!/usr/bin/env python3
"""Configure and prepare host-side dependencies for an existing service stack."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

INSTALL = Path("/opt/cert-manager")
ETC = Path("/etc/cert-manager")
COMPOSE_ENV = INSTALL / ".env"
HOST_ENV = ETC / "host-agent.env"
NPM_ENV = ETC / "npm-deploy.env"
ROOT_CA = ETC / "ca/root_ca.crt"
INTERMEDIATE_CA = ETC / "ca/intermediate_ca.crt"
DNS_CREDENTIALS = ETC / "technitium-credentials"
ACME_COMMIT = "b97f768379c96213161ff2f8d2ae8a67dbf0411b"
sys.path.insert(0, str(INSTALL / "backend"))
from domain_policy import allowed_domain, parse_zones, valid_name
from secure_http import open_no_redirect, require_secure_service_url


def read_values(path):
    if not path.is_file():
        return {}
    return dict((key.strip(), value.strip().strip('"').strip("'"))
                for line in path.read_text().splitlines()
                if line.strip() and not line.lstrip().startswith("#") and "=" in line
                for key, value in [line.split("=", 1)])


def update_values(path, updates):
    if any("\n" in str(v) or "\r" in str(v) for v in updates.values()):
        raise ValueError("Zeilenumbrüche sind in Konfigurationswerten nicht erlaubt.")
    lines = path.read_text().splitlines()
    lines = [line for line in lines if line.split("=", 1)[0].strip() not in updates]
    path.write_text("\n".join(lines + [f"{k}={v}" for k, v in updates.items()]) + "\n")


def command(args, **kwargs):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


def executable_for_service(path):
    return bool(path) and subprocess.run(
        ["runuser", "-u", "cert-manager", "--", "test", "-x", str(path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def acme_ready(binary, home):
    plugin = Path(home) / "dnsapi/dns_technitium.sh"
    return executable_for_service(binary) and subprocess.run(
        ["runuser", "-u", "cert-manager", "--", "test", "-r", str(plugin)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def service_environment(*values):
    env = {**os.environ, **dict(item for mapping in values for item in mapping.items())}
    for key in list(env):
        if key.startswith("SUDO_"):
            del env[key]
    env.update(HOME="/var/lib/cert-manager", USER="cert-manager", LOGNAME="cert-manager")
    return env


def ask(label, default=""):
    value = input(f"{label}" + (f" [{default}]" if default else "") + ": ").strip()
    return value or default


def url(value, https=False):
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme not in (("https",) if https else ("http", "https"))
            or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or any(c.isspace() for c in value)):
        raise ValueError("Ungültige Dienstadresse.")
    return value.rstrip("/")


def usable(value):
    return bool(value and "CHANGE_ME" not in value and "example.internal" not in value)


def dns_api(server, path, **params):
    require_secure_service_url(server)
    request = urllib.request.Request(server.rstrip("/") + "/api/" + path,
                                     data=urllib.parse.urlencode(params).encode())
    with open_no_redirect(request, timeout=20, use_proxy=False) as response:
        result = json.load(response)
    if result.get("status") != "ok":
        raise RuntimeError("Technitium-API fehlgeschlagen: " + path)
    return result


def save_secret(path, values, group=False):
    import grp
    if any("\n" in value or "\r" in value for value in values.values()):
        raise ValueError("Ungültige Zugangsdaten.")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o640 if group else 0o600)
    with os.fdopen(fd, "w") as file:
        os.fchmod(file.fileno(), 0o640 if group else 0o600)
        if group:
            os.fchown(file.fileno(), 0, grp.getgrnam("cert-manager").gr_gid)
        for key, value in values.items():
            file.write(f"{key}={value}\n")


def public_certificate(source, destination):
    source = Path(source).expanduser().resolve()
    content = source.read_bytes()
    if b"PRIVATE KEY" in content:
        raise ValueError("Bitte ausschließlich ein öffentliches CA-Zertifikat angeben.")
    command(["openssl", "x509", "-in", str(source), "-noout", "-checkend", "0"])
    if source != destination.resolve():
        command(["install", "-o", "root", "-g", "cert-manager", "-m", "0644",
                 str(source), str(destination)])


def import_ca_certificate(network, filename, destination):
    """Offer only public certificate files from a local Step-CA container."""
    info = json.loads(command(["docker", "network", "inspect", network]).stdout)
    containers = info[0].get("Containers") or {}
    candidates = []
    for container_id, container in containers.items():
        result = subprocess.run(["docker", "exec", container_id, "test", "-r",
                                 "/home/step/certs/" + filename],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            candidates.append((container_id, container.get("Name", container_id)))
    if len(candidates) == 1:
        container_id, name = candidates[0]
        content = command(["docker", "exec", container_id, "cat", "/home/step/certs/" + filename]).stdout
        if b"PRIVATE KEY" in content:
            raise ValueError("CA-Datei enthält einen privaten Schlüssel.")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / filename
            source.write_bytes(content)
            fingerprint = command(["openssl", "x509", "-in", str(source), "-noout",
                                   "-fingerprint", "-sha256"]).stdout.decode().strip()
            print(f"Öffentliches Zertifikat aus {name}: {fingerprint}")
            if input("Dieses CA-Zertifikat übernehmen? [j/N]: ").strip().lower() == "j":
                public_certificate(source, destination)
                return
    source = ask(f"Pfad zum öffentlichen CA-Zertifikat {filename}")
    if not source:
        raise ValueError("Öffentliches CA-Zertifikat erforderlich.")
    public_certificate(source, destination)


def discover_services():
    """Read Docker metadata only. Never inspect container environment variables."""
    services = {"npm": [], "dns": [], "ca": []}
    try:
        rows = command(["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"]).stdout.decode()
        for row in rows.splitlines():
            container_id, name, image = row.split("\t", 2)
            image = image.split("@", 1)[0]
            if ":" in image.rsplit("/", 1)[-1]:
                image = image.rsplit(":", 1)[0]
            kind = next((key for key, suffix in
                         (("npm", "jc21/nginx-proxy-manager"),
                          ("dns", "technitium/dns-server"), ("ca", "smallstep/step-ca"))
                         if image == suffix or image.endswith("/" + suffix)), None)
            if not kind:
                continue
            networks = json.loads(command(["docker", "inspect", "--format",
                "{{json .NetworkSettings.Networks}}", container_id]).stdout)
            services[kind].append({"name": name, "networks": networks or {}})
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"npm": [], "dns": [], "ca": []}
    return services


def suggested_network(services, kinds):
    groups = []
    for kind in kinds:
        names = {network for service in services.get(kind, [])
                 for network in service["networks"] if network not in ("bridge", "host", "none")}
        if not names:
            return ""
        groups.append(names)
    matches = set.intersection(*groups) if groups else set()
    return next(iter(matches)) if len(matches) == 1 else ""


def suggested_host(services, kind, network, default):
    matches = [service for service in services.get(kind, []) if network in service["networks"]]
    if len(matches) != 1:
        return default
    service = matches[0]
    aliases = service["networks"][network].get("Aliases") or []
    return default if default in aliases else service["name"]


def configure():
    if not (os.isatty(0) and os.isatty(1)):
        raise RuntimeError("Interaktive Eingabe erforderlich.")
    compose, host, npm = map(read_values, (COMPOSE_ENV, HOST_ENV, NPM_ENV))
    zones = compose.get("MANAGED_DOMAIN_SUFFIXES") or compose.get("MANAGED_DOMAIN_SUFFIX", "")
    zones = parse_zones(zones)
    zone = zones[0]

    services = discover_services()
    networks = {}
    suggestions = {
        "NPM_NETWORK_NAME": suggested_network(services, ("npm",)),
        "CA_NETWORK_NAME": suggested_network(services, ("ca", "dns")),
    }
    for key in ("NPM_NETWORK_NAME", "CA_NETWORK_NAME"):
        name = compose.get(key, "")
        default = {"NPM_NETWORK_NAME": "nginx-proxy-manager_default",
                   "CA_NETWORK_NAME": "ca-dns"}[key]
        if suggestions[key] and name in ("", default) and name != suggestions[key]:
            print("Vorhandene Dienste erkannt. Vorgeschlagenes Netzwerk:", suggestions[key])
            name = ask(key, suggestions[key])
        while not name or subprocess.run(["docker", "network", "inspect", name],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            print("Vorhandene Docker-Netze:")
            print(command(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.decode().strip())
            name = ask(key, suggestions[key] or "")
            if not name:
                raise ValueError("Docker-Netzwerk fehlt.")
        networks[key] = name

    acme_url = npm.get("ACME_SERVER_URL", "")
    if not usable(acme_url):
        acme_url = ask("ACME-Verzeichnis der CA", f"https://step-ca.{zone}:9000/acme/acme/directory")
    acme_url = url(acme_url, https=True)
    ca_host = urllib.parse.urlsplit(acme_url).hostname
    ca_port = ask("Step-CA-Port im Docker-Netz", compose.get("CA_PORT") or "9000")
    if not ca_port.isdigit() or not 1 <= int(ca_port) <= 65535:
        raise ValueError("Ungültiger CA-Port.")
    if not ROOT_CA.is_file():
        import_ca_certificate(networks["CA_NETWORK_NAME"], "root_ca.crt", ROOT_CA)
    if not INTERMEDIATE_CA.is_file():
        import_ca_certificate(networks["CA_NETWORK_NAME"], "intermediate_ca.crt", INTERMEDIATE_CA)

    name = host.get("HOST_AGENT_TLS_NAME", "")
    if not usable(name):
        name = f"cert-manager-agent.{zone}"
    name = ask("DNS-Name des Host-Agenten", name).lower()
    if not valid_name(name):
        raise ValueError("Ungültiger Agent-DNS-Name.")
    gateway = host.get("HOST_AGENT_HOST", "")
    if not usable(gateway):
        info = json.loads(command(["docker", "network", "inspect", "bridge"]).stdout)
        gateway = next((v.get("Gateway", "") for v in info[0]["IPAM"]["Config"] if v.get("Gateway")), "")
    ip = ipaddress.IPv4Address(gateway)
    if ip.is_loopback or ip.is_unspecified:
        raise ValueError("Host-Gateway muss für Docker erreichbar sein.")
    print("Host-Agent-Gateway:", gateway)

    npm_url = npm.get("NPM_URL", "")
    # The browser address can be on the LAN. Host API credentials must stay
    # on loopback or use a separately configured HTTPS endpoint.
    npm_url = url(ask("NPM-API-Basisadresse (ohne /api)", npm_url or "http://127.0.0.1:81"))
    dns_url = npm.get("Technitium_Server") or compose.get("TECHNITIUM_PUBLIC_URL") or "http://127.0.0.1:5380"
    if dns_url == "http://127.0.0.1:5380" and compose.get("TECHNITIUM_PUBLIC_URL"):
        dns_url = compose["TECHNITIUM_PUBLIC_URL"].rstrip("/")
    dns_url = url(ask("Technitium-API-Basisadresse", dns_url))
    probe = ask("Vorhandener DNS-Testname", compose.get("DNS_TEST_NAME")
                if usable(compose.get("DNS_TEST_NAME")) else f"ns.{zone}")
    probe = probe.lower()
    if not allowed_domain(probe, zones):
        raise ValueError("Der DNS-Testname muss in einer erlaubten Zone liegen.")
    credentials_path = Path(npm.get("NPM_CREDENTIALS_FILE") or ETC / "npm-credentials")
    credentials = read_values(credentials_path)
    if not all(usable(credentials.get(k)) for k in ("NPM_IDENTITY", "NPM_SECRET")):
        identity = ask("NPM-Benutzer")
        secret = getpass.getpass("NPM-Passwort: ")
        if not identity or not secret or secret != secret.strip():
            raise ValueError("NPM-Zugangsdaten fehlen oder sind ungültig.")
        save_secret(credentials_path, {"NPM_IDENTITY": identity, "NPM_SECRET": secret}, group=True)

    token = npm.get("Technitium_Token", "")
    dns_credentials = read_values(DNS_CREDENTIALS)
    if not token and not all(dns_credentials.get(k) for k in ("TECHNITIUM_USERNAME", "TECHNITIUM_PASSWORD")):
        token = getpass.getpass("Vorhandener Technitium-API-Token (Enter erstellt einen aus Anmeldung): ").strip()
    if not token:
        identity = dns_credentials.get("TECHNITIUM_USERNAME") or ask("Technitium-Benutzer")
        secret = dns_credentials.get("TECHNITIUM_PASSWORD") or getpass.getpass("Technitium-Passwort: ")
        if not identity or not secret:
            raise ValueError("Technitium-Anmeldung fehlt.")
        token = dns_api(dns_url, "user/createToken", user=identity,
                        tokenName="hnc-certificate-manager", **{"pass": secret})["token"]
        save_secret(DNS_CREDENTIALS, {"TECHNITIUM_USERNAME": identity, "TECHNITIUM_PASSWORD": secret})
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ValueError("Ungültiges Technitium-Tokenformat.")
    dns_api(dns_url, "zones/list", token=token)
    settings = dns_api(dns_url, "settings/get", token=token)["response"]
    desired = (compose.get("TECHNITIUM_SERVER_DOMAIN")
               or (settings.get("dnsServerDomain") if services.get("dns") else "")
               or f"ns.{zone}")
    change_name = settings.get("dnsServerDomain") != desired
    if change_name:
        print("Technitium meldet den Servernamen", settings.get("dnsServerDomain"))
        if input(f"Servernamen auf {desired} ändern? [j/N]: ").lower() != "j":
            raise RuntimeError("Technitium-Servername wurde nicht geändert.")
    existing = {z["name"].lower() for z in dns_api(dns_url, "zones/list", token=token)["response"]["zones"]}
    missing = [z for z in zones if z not in existing]
    if missing:
        print("Fehlende DNS-Zonen:", ", ".join(missing))
        if input("Diese primären Zonen anlegen? [j/N]: ").lower() != "j":
            raise RuntimeError("DNS-Zonen fehlen.")

    home = npm.get("ACME_HOME") or "/var/lib/cert-manager/acme"
    acme = npm.get("ACME_BIN") or ""
    install = not acme_ready(acme, home)
    if install and input("acme.sh aus dem geprüften Git-Commit installieren? [j/N]: ").lower() != "j":
        raise RuntimeError("acme.sh muss installiert sein.")
    if install:
        acme = str(Path(home) / "acme.sh")
    if change_name:
        dns_api(dns_url, "settings/set", token=token, dnsServerDomain=desired)
    for zone_name in missing:
        dns_api(dns_url, "zones/create", token=token, zone=zone_name, type="Primary")
    probe_zone = max((z for z in zones if probe == z or probe.endswith("." + z)), key=len)
    records = dns_api(dns_url, "zones/records/get", token=token, zone=probe_zone,
                      domain=probe)["response"].get("records", [])
    if any(r.get("type") == "CNAME" and not r.get("disabled") for r in records):
        raise RuntimeError("DNS-Testname ist ein CNAME. Bitte einen direkten A-Eintrag als Testnamen wählen.")
    if not any(r.get("type") == "A" and not r.get("disabled") for r in records):
        from lan_network import detect_ipv4
        try:
            address = detect_ipv4()
        except ValueError:
            address = ""
        address = str(ipaddress.IPv4Address(ask(f"IPv4 für neuen DNS-A-Eintrag {probe}", address)))
        if input(f"A-Eintrag {probe} → {address} anlegen? [j/N]: ").lower() != "j":
            raise RuntimeError("Ein auflösbarer DNS-Testname ist erforderlich.")
        dns_api(dns_url, "zones/records/add", token=token, zone=probe_zone,
                domain=probe, type="A", ipAddress=address)
    port = host.get("HOST_AGENT_PORT") or "8765"
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Ungültiger Host-Agent-Port.")
    hosts = {}
    for key, kind, network_key, default in (
        ("NPM_HOST", "npm", "NPM_NETWORK_NAME", "nginx-proxy-manager"),
        ("DNS_HOST", "dns", "CA_NETWORK_NAME", "technitium-dns-server"),
        ("CA_DOCKER_HOST", "ca", "CA_NETWORK_NAME", "step-ca"),
    ):
        if compose.get(key, default) == default:
            hosts[key] = suggested_host(services, kind, networks[network_key], default)
    update_values(COMPOSE_ENV, {**networks, **hosts, "CA_TLS_HOST": ca_host, "CA_PORT": ca_port,
        "DNS_TEST_NAME": probe, "HOST_AGENT_TLS_NAME": name, "HOST_AGENT_URL": f"https://{name}:{port}",
        "TECHNITIUM_SERVER_DOMAIN": desired})
    update_values(HOST_ENV, {"HOST_AGENT_HOST": gateway, "HOST_AGENT_TLS_NAME": name})
    update_values(NPM_ENV, {"NPM_URL": npm_url, "NPM_API_BASE_URL": npm_url + "/api",
        "ACME_SERVER_URL": acme_url, "ACME_HOME": home, "ACME_BIN": acme,
        "CA_BUNDLE": str(ROOT_CA), "Technitium_Server": dns_url, "Technitium_Token": token,
        "HNC_INSTALL_ACME": "1" if install else "0"})
    print("Laufzeitkonfiguration gespeichert.")


def prepare():
    npm, host = read_values(NPM_ENV), read_values(HOST_ENV)
    home, acme = Path(npm["ACME_HOME"]), Path(npm["ACME_BIN"])
    if not acme_ready(acme, home):
        if npm.get("HNC_INSTALL_ACME") != "1" or acme != home / "acme.sh":
            raise RuntimeError("acme.sh fehlt. Starte die Laufzeitkonfiguration mit --setup.")
        print("Installiere acme.sh aus dem festgelegten Commit.", flush=True)
        env = dict(service_environment(), GIT_TERMINAL_PROMPT="0")
        with tempfile.TemporaryDirectory(prefix="hnc-acme-", dir="/tmp") as tmp:
            os.chmod(tmp, 0o755)
            source = Path(tmp) / "source"
            command(["git", "clone", "--quiet", "--no-checkout",
                     "https://github.com/acmesh-official/acme.sh.git", str(source)], env=env, umask=0o022)
            command(["git", "-C", str(source), "checkout", "--quiet", "--detach", ACME_COMMIT], env=env, umask=0o022)
            command(["runuser", "-u", "cert-manager", "--", "./acme.sh", "--install",
                     "--home", str(home), "--config-home", str(home), "--nocron", "--noprofile"],
                    cwd=source, env={**env, "HOME": "/var/lib/cert-manager"})
    if not acme_ready(acme, home) or not ROOT_CA.is_file():
        raise RuntimeError("acme.sh, Technitium-Plugin oder Root-CA fehlt.")
    name = host["HOST_AGENT_TLS_NAME"]
    domain_dir = home / (name + "_ecc")
    conf = domain_dir / (name + ".conf")
    complete = conf.is_file() and (domain_dir / "fullchain.cer").is_file() and (domain_dir / (name + ".key")).is_file()
    if complete:
        complete = subprocess.run(["openssl", "x509", "-in", str(domain_dir / "fullchain.cer"),
                                   "-noout", "-checkend", "0"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    env = service_environment(npm, host)
    env.update(HOME="/var/lib/cert-manager", LE_WORKING_DIR=str(home), LE_CONFIG_HOME=str(home))
    if not complete:
        print("Beantrage das erste Host-Agent-Zertifikat über ACME.", flush=True)
        args = ["runuser", "--preserve-environment", "-u", "cert-manager", "--",
                 str(acme), "--issue", "--home", str(home), "--config-home", str(home),
                 "--server", npm["ACME_SERVER_URL"], "--ca-bundle", str(ROOT_CA),
                 "--dns", npm["ACME_DNS_API"], "--dnssleep", npm.get("ACME_DNS_SLEEP", "60"),
                 "--keylength", npm.get("ACME_KEY_LENGTH", "ec-384"),
                 "--days", npm.get("ACME_CERT_DAYS", "-30"), "-d", name]
        if conf.is_file():
            args.append("--force")
        log_path = Path("/var/lib/cert-manager/host-agent-issue.log")
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as log:
            os.fchmod(log.fileno(), 0o600)
            result = subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT, timeout=600)
        if result.returncode:
            raise RuntimeError(f"ACME-Antrag fehlgeschlagen (Exit {result.returncode}). "
                               f"Geschütztes Protokoll: {log_path}")
    previous = os.environ.copy()
    try:
        os.environ.update(env)
        runpy.run_path(str(INSTALL / "bin/renew-certificates.py"))["sync_agent"]()
    finally:
        os.environ.clear()
        os.environ.update(previous)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--configure", action="store_true")
    parser.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0 or args.configure == args.prepare:
        raise SystemExit("Als root mit --configure oder --prepare ausführen.")
    try:
        configure() if args.configure else prepare()
    except KeyboardInterrupt:
        raise SystemExit("Einrichtung abgebrochen.") from None
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        # Do not print subprocess arguments, API responses, or secret values.
        if isinstance(error, subprocess.CalledProcessError):
            message = f"Aufgerufener Befehl fehlgeschlagen (Exit {error.returncode})."
        elif isinstance(error, urllib.error.URLError):
            message = "Technitium nicht erreichbar oder TLS-Prüfung fehlgeschlagen."
        elif isinstance(error, (OSError, subprocess.SubprocessError)):
            message = "Datei oder benötigtes Programm nicht verfügbar."
        else:
            message = str(error)
        raise SystemExit("Einrichtung fehlgeschlagen: " + message) from None


if __name__ == "__main__":
    main()
