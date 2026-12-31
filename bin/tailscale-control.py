#!/usr/bin/env python3
"""Restricted, socket-activated Tailscale controller. No shell or caller supplied commands."""
import fcntl
import grp
import http.client
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tailscale_policy import npm_suggestions_enabled, private_networks_enabled, relay_image
import tailscale_release
import tailscale_updates

BASE = Path("/var/lib/cert-manager/tailscale")
POLICY = Path("/etc/cert-manager/tailscale-targets.json")
RELAY = Path("/opt/cert-manager/bin/tailscale-relay.py")
OAUTH = Path("/etc/cert-manager/tailscale-oauth.json")
IMAGE = tailscale_release.IMAGE
LABEL = "org.hncm.tailscale"
NAME = re.compile(r"[a-z][a-z0-9-]{0,61}[a-z0-9]$")
ID = re.compile(r"[0-9a-f]{32}$")
CONTAINER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
FORBIDDEN = re.compile(r"(^|[^a-z0-9])(step-ca|smallstep|cert-manager|hncm|host-agent|nginx-proxy-manager|npm|technitium|docker|portainer|tailscale)([^a-z0-9]|$)", re.I)
DISCOVERY_FORBIDDEN = re.compile(
    r"(^|[^a-z0-9])(postgres(?:ql)?|mysql|mariadb|redis|mongo(?:db)?|traefik|caddy|"
    r"pihole|adguard|vault|vaultwarden|adminer|pgadmin)([^a-z0-9]|$)", re.I)


class Refused(Exception):
    pass


def docker(*args, timeout=60, optional=False):
    try:
        p = subprocess.run(["docker", *map(str, args)], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Refused("Docker ist nicht erreichbar oder die Aktion dauerte zu lange.") from None
    if p.returncode:
        if optional and re.search(r"no such (object|container|network|image)|not found", p.stderr, re.I):
            return None
        raise Refused("Docker-Aktion fehlgeschlagen. Geschützten Host-Status prüfen.")
    return p.stdout


def inspect(kind, name, optional=False):
    raw = docker(kind, "inspect", name, optional=optional)
    if raw is None:
        return None
    try:
        return json.loads(raw)[0]
    except (ValueError, IndexError, TypeError):
        raise Refused("Ungültige Docker-Antwort.") from None


def secure_json(path, default=None, private=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return default
    with os.fdopen(fd) as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & (0o077 if private else 0o022):
            raise Refused("Unsichere Konfigurationsdatei.")
        return json.load(f)


def save(path, value):
    tmp = path.with_name(path.name + "." + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    d = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def policy():
    p = secure_json(POLICY, {"targets": [], "relay_image": ""})
    if (not isinstance(p, dict) or not isinstance(p.get("targets"), list)
            or not isinstance(p.get("network_targets", []), list)):
        raise Refused("Zielkonfiguration ist ungültig.")
    return p


def resolve_relay_image(p):
    image = p.get("relay_image", "")
    if not image:
        try:
            image = relay_image()
        except ValueError:
            raise Refused("Relay-Image konnte nicht automatisch ermittelt werden.") from None
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise Refused("Ungültige Relay-Image-ID.")
    return image


def enrollment_rules(p):
    rules = []
    for rule in p.get("network_enrollment", []) if isinstance(p.get("network_enrollment", []), list) else []:
        try:
            net = ipaddress.IPv4Network(rule["cidr"], strict=True)
            private = any(net.subnet_of(ipaddress.IPv4Network(n)) for n in
                          ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
            ports = rule["ports"]
            schemes = rule.get("schemes", ["http", "https"])
            if (private and isinstance(ports, list) and ports
                    and all(type(x) is int and 1 <= x <= 65535 for x in ports)
                    and isinstance(schemes, list) and schemes and all(x in ("http", "https") for x in schemes)):
                rules.append({"cidr": str(net), "ports": ports, "schemes": schemes})
        except (KeyError, TypeError, ValueError):
            continue
    return rules


def validate_enrollment(p, target):
    if not isinstance(target, dict) or not isinstance(target.get("name"), str) or not NAME.fullmatch(target["name"]):
        raise Refused("Ungültiger Gerätename.")
    ports = target.get("ports")
    if not isinstance(ports, list) or len(ports) != 1:
        raise Refused("Genau ein Port ist erforderlich.")
    spec = network_target({"network_targets": [target]}, target["name"], ports[0])
    address = ipaddress.IPv4Address(spec["address"])
    # network_target has already restricted addresses to RFC 1918 IPv4 and HTTP(S).
    if not private_networks_enabled(p) and not any(address in ipaddress.IPv4Network(rule["cidr"]) and spec["port"] in rule["ports"]
               and spec["scheme"] in rule["schemes"] for rule in enrollment_rules(p)):
        raise Refused("Adresse, Port oder Protokoll liegen außerhalb der Host-Freigabe.")
    return {"name": target["name"], "address": spec["address"], "ports": [spec["port"]],
            "scheme": spec["scheme"], "tls_name": spec["tls_name"]}


def effective_policy(p, state):
    removed = {name for name in state.get("removed_configured_targets", []) if isinstance(name, str)}
    targets = [t for t in p.get("network_targets", [])
               if not isinstance(t, dict) or t.get("name") not in removed]
    for target in state.get("enrolled_targets", []):
        try:
            checked = validate_enrollment(p, target)
            if not any(isinstance(t, dict) and t.get("name") == checked["name"] for t in targets):
                targets.append(checked)
        except Refused:
            continue
    return {**p, "network_targets": targets}


def removable_network_target(state, record):
    """Only targets created with a share may be collected after their last use."""
    name = record.get("container")
    if record.get("kind") != "network" or not isinstance(name, str):
        return None
    enrolled = state.get("enrolled_targets", [])
    if not any(isinstance(t, dict) and t.get("name") == name and t.get("auto_created") is True
               for t in enrolled):
        return None
    if any(r.get("id") != record.get("id") and r.get("kind") == "network" and r.get("container") == name
           for r in state["services"].values()):
        return None
    return name


def preferences(state):
    p = state.get("preferences") or {}
    if not isinstance(p, dict):
        p = {}
    # Existing public shares remain untouched. New actions always favor private Serve.
    return {"default_mode": "serve",
            "name_prefix": p.get("name_prefix") if valid_prefix(p.get("name_prefix")) else ""}


def valid_prefix(value):
    return isinstance(value, str) and (value == "" or bool(re.fullmatch(r"[a-z][a-z0-9-]{0,18}-", value)))


def settings_view(p, state):
    try:
        oauth = bool(oauth_config())
        oauth_valid = True
    except (Refused, OSError, ValueError, TypeError):
        oauth, oauth_valid = False, False
    return {"preferences": preferences(state), "oauth_configured": oauth, "oauth_valid": oauth_valid,
            "oauth_management_allowed": p.get("dashboard_oauth_management") is True,
            "dashboard_private_network_targets": private_networks_enabled(p),
            "docker_discovery": p.get("docker_discovery") is True,
            "relay_configured": bool(re.fullmatch(r"sha256:[0-9a-f]{64}", str(p.get("relay_image", "")))),
            "relay_automatic": not bool(p.get("relay_image")),
            "network_enrollment": enrollment_rules(p),
            "target_count": len(p.get("targets", [])) + len(p.get("network_targets", []))}


def verify_oauth(config):
    """Request the required scope and read the device list without changing devices."""
    token = api_request("oauth/token", data={"grant_type": "client_credentials",
        "client_id": config["client_id"], "client_secret": config["client_secret"],
        "scope": "devices:core"}, method="POST")
    access = token.get("access_token")
    scope = token.get("scope")
    if not isinstance(access, str) or not access or (scope and not
            set(str(scope).split()).intersection({"devices", "devices:core", "all"})):
        raise Refused("Tailscale hat den erforderlichen Gerätezugang nicht bestätigt.")
    devices = api_request("tailnet/" + urllib.parse.quote(config["tailnet"], safe="") + "/devices", access)
    if not isinstance(devices.get("devices"), list):
        raise Refused("Tailscale-Gerätezugriff konnte nicht bestätigt werden.")


def manage_oauth(req, p):
    if p.get("dashboard_oauth_management") is not True:
        raise Refused("Die Host-Administration hat die OAuth-Verwaltung im Dashboard nicht freigegeben.")
    if req.get("confirmed") is not True:
        raise Refused("Bestätigung erforderlich.")
    directory = OAUTH.parent
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Refused("Unsicherer Host-Konfigurationsordner.")
    existing = OAUTH.exists() or OAUTH.is_symlink()
    if existing:
        info = OAUTH.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise Refused("Unsichere OAuth-Konfigurationsdatei.")
    action = req.get("action")
    if action == "remove_oauth":
        if not existing:
            raise Refused("Kein OAuth-Zugang hinterlegt.")
        OAUTH.unlink()
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return {"ok": True}
    if action == "verify_oauth":
        if not existing:
            raise Refused("Kein OAuth-Zugang hinterlegt.")
        config = oauth_config()
        if not config:
            raise Refused("Kein gültiger OAuth-Zugang hinterlegt.")
        verify_oauth(config)
        return {"ok": True}
    if existing and req.get("replace_confirmed") is not True:
        raise Refused("Ersetzen des vorhandenen OAuth-Zugangs muss bestätigt werden.")
    config = {k: req.get(k) for k in ("client_id", "client_secret", "tailnet")}
    if (not all(isinstance(config[k], str) and re.fullmatch(r"[A-Za-z0-9._-]{8,256}", config[k])
                for k in ("client_id", "client_secret"))
            or not isinstance(config["tailnet"], str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", config["tailnet"])):
        raise Refused("OAuth-Eingaben sind ungültig.")
    verify_oauth(config)
    save(OAUTH, config)
    return {"ok": True}


def diagnostics(state, p):
    checks = []
    docker_ready = False
    def add(name, status, detail):
        checks.append({"name": name, "status": status, "detail": detail})
    try:
        docker("info", "--format", "{{.ServerVersion}}", timeout=12)
        docker_ready = True
        add("Docker", "ok", "Docker ist erreichbar.")
    except Refused:
        add("Docker", "error", "Docker ist nicht erreichbar.")
    else:
        try:
            image_ready = bool(inspect("image", IMAGE, True))
            add("Tailscale-Image", "ok" if image_ready else "warning",
                "Image vorhanden." if image_ready else "Image fehlt.")
        except Refused:
            add("Tailscale-Image", "error", "Image konnte nicht geprüft werden.")
    view = settings_view(p, state)
    add("OAuth zur Geräteverwaltung", "ok" if view["oauth_configured"] else "warning",
        "Zugang hinterlegt." if view["oauth_configured"] else "Optionaler Zugang fehlt oder ist ungültig.")
    add("Relay-Konfiguration", "ok" if view["relay_configured"] or view["relay_automatic"] else "warning",
        "Image-ID hinterlegt." if view["relay_configured"] else "Image-ID wird bei Bedarf automatisch ermittelt."
        if view["relay_automatic"] else "Relay-Image-ID ist ungültig.")
    if state.get("enabled") and docker_ready:
        for r in state["services"].values():
            record = public_record(r)
            status = record.get("status", "Unavailable")
            add(r["name"], "ok" if status == "Running" else "warning", "Tailscale-Knoten: " + str(status))
    return {"checks": checks}


def network_target(p, name, port):
    if not isinstance(name, str) or not NAME.fullmatch(name) or type(port) is not int or not 1 <= port <= 65535:
        raise Refused("Ungültiges Netzwerkziel.")
    matches = [t for t in p.get("network_targets", []) if isinstance(t, dict) and t.get("name") == name]
    if (len(matches) != 1 or not isinstance(matches[0].get("ports"), list)
            or not all(type(p) is int and 1 <= p <= 65535 for p in matches[0]["ports"])
            or port not in matches[0]["ports"]):
        raise Refused("Netzwerkziel und Port müssen auf dem Host freigegeben sein.")
    target = matches[0]
    if not isinstance(target.get("address"), str):
        raise Refused("Eine feste private IPv4-Adresse ist erforderlich.")
    try:
        address = ipaddress.IPv4Address(target["address"])
    except (KeyError, ValueError, TypeError):
        raise Refused("Eine feste private IPv4-Adresse ist erforderlich.") from None
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if not any(address in ipaddress.IPv4Network(net) for net in private):
        raise Refused("Nur private IPv4-Netzwerkziele sind erlaubt.")
    scheme = target.get("scheme", "http")
    if scheme not in ("http", "https"):
        raise Refused("Nur HTTP und HTTPS werden unterstützt.")
    tls_name = target.get("tls_name") or str(address)
    if not isinstance(tls_name, str) or len(tls_name) > 253 or not re.fullmatch(
            r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", tls_name):
        raise Refused("Ungültiger TLS-Name.")
    return {"address": str(address), "scheme": scheme, "tls_name": tls_name, "port": port}


def validate_record_target(p, r):
    if r.get("kind") == "network":
        spec = network_target(p, r["container"], r["port"])
        if spec != r.get("network_target"):
            raise Refused("Netzwerkziel wurde geändert. Freigabe entfernen und neu anlegen.")
        return spec
    obj = target_for(p, r["container"], r["port"])
    if obj["Id"] != r.get("container_id"):
        raise Refused("Zieldienst wurde geändert. Freigabe entfernen und neu anlegen.")
    return obj


def safe_container(obj, name):
    cfg = obj.get("Config", {})
    labels = cfg.get("Labels") or {}
    host = obj.get("HostConfig") or {}
    identity = " ".join([name, str(cfg.get("Image", "")), str(labels.get("com.docker.compose.project", "")),
                         str(labels.get("com.docker.compose.service", ""))])
    return (bool(obj.get("State", {}).get("Running")) and not FORBIDDEN.search(identity)
            and not DISCOVERY_FORBIDDEN.search(identity)
            and "home-network-certificate-manager" not in identity.lower()
            and not labels.get(LABEL) and not host.get("Privileged")
            and not str(host.get("NetworkMode", "")).startswith(("host", "container:", "none"))
            and not any("docker.sock" in str(m.get("Source", "")) for m in obj.get("Mounts", [])))


def exposed_ports(obj):
    ports = (obj.get("Config") or {}).get("ExposedPorts") or {}
    return sorted({int(k[:-4]) for k in ports if re.fullmatch(r"[0-9]{1,5}/tcp", k)
                   and 1 <= int(k[:-4]) <= 65535})


def discover_containers():
    ids = docker("ps", "-q").split()
    found = []
    for start in range(0, len(ids), 100):
        try:
            objects = json.loads(docker("container", "inspect", *ids[start:start + 100]))
        except (ValueError, TypeError):
            raise Refused("Docker-Erkennung fehlgeschlagen.") from None
        for obj in objects:
            name = (obj.get("Name") or "").lstrip("/")
            ports = exposed_ports(obj)
            if CONTAINER.fullmatch(name) and ports and safe_container(obj, name):
                found.append({"container": name, "ports": ports})
    return sorted(found, key=lambda x: x["container"].lower())


def target_for(p, name, port):
    if not isinstance(name, str) or not CONTAINER.fullmatch(name) or type(port) is not int or not 1 <= port <= 65535:
        raise Refused("Ungültiges Ziel.")
    if FORBIDDEN.search(name):
        raise Refused("Verwaltungs- und Infrastrukturdienste dürfen nicht freigegeben werden.")
    matches = [t for t in p["targets"] if isinstance(t, dict)
               and t.get("container") == name and port in t.get("ports", [])]
    if len(matches) > 1 or (not matches and p.get("docker_discovery") is not True):
        raise Refused("Ziel und Port müssen in der geschützten Host-Konfiguration freigegeben sein.")
    obj = inspect("container", name)
    if not matches and (not safe_container(obj, name) or port not in exposed_ports(obj)):
        raise Refused("Nur erkannte, zulässige Container-Ports sind auswählbar.")
    cfg = obj.get("Config", {})
    labels = cfg.get("Labels") or {}
    identity = " ".join([name, cfg.get("Image", ""), str(labels.get("com.docker.compose.project", "")),
                         str(labels.get("com.docker.compose.service", ""))])
    if FORBIDDEN.search(identity) or labels.get(LABEL) or obj.get("HostConfig", {}).get("NetworkMode", "").startswith(("host", "container:")):
        raise Refused("Dieses Ziel ist für die Freigabe gesperrt.")
    if not obj.get("State", {}).get("Running"):
        raise Refused("Der ausgewählte Dienst läuft nicht.")
    return obj


def names(id_):
    return "hncm-ts-" + id_, "hncm-relay-" + id_, "hncm-net-" + id_


def owned(kind, name, id_):
    obj = inspect(kind, name, optional=True)
    if obj is None:
        return False
    labels = (obj.get("Config", {}).get("Labels") if kind == "container" else obj.get("Labels")) or {}
    if labels.get(LABEL) != id_:
        raise Refused("Namenskonflikt mit einer fremden Docker-Ressource.")
    return True


def node_status(id_):
    node, relay, net = names(id_)
    if not owned("container", node, id_):
        return {"backend": "Missing"}
    obj = inspect("container", node)
    if not obj.get("State", {}).get("Running"):
        return {"backend": "Stopped"}
    raw = docker("exec", node, "tailscale", "status", "--json", optional=True, timeout=12)
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return {}
    self_ = data.get("Self") or {}
    dns = (self_.get("DNSName") or "").rstrip(".").lower()
    auth = data.get("AuthURL") or ""
    if not re.fullmatch(r"https://login\.tailscale\.com/[A-Za-z0-9/_?=&%-]+", auth):
        auth = ""
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ts\.net", dns):
        dns = ""
    node_id = self_.get("ID") or ""
    if not isinstance(node_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", node_id):
        node_id = ""
    return {"backend": data.get("BackendState", "Unknown"), "dns": dns, "auth_url": auth, "node_id": node_id}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def oauth_config():
    config = secure_json(OAUTH, {}, private=True)
    if not config:
        return None
    if not isinstance(config, dict) or not all(isinstance(config.get(k), str) and config[k]
            for k in ("client_id", "client_secret", "tailnet")):
        raise Refused("Tailscale-OAuth-Konfiguration ist unvollständig.")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", config["tailnet"]):
        raise Refused("Tailscale-Tailnet ist ungültig.")
    return config


def api_request(path, token=None, data=None, method="GET"):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(data).encode()
    request = urllib.request.Request("https://api.tailscale.com/api/v2/" + path,
                                     data=data, headers=headers, method=method)
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise Refused("Tailscale-Antwort zu groß.")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise Refused("Tailscale-API meldet HTTP " + str(e.code) + ". Zugang und Berechtigungen prüfen.") from None
    except (OSError, ValueError):
        raise Refused("Tailscale-API nicht erreichbar oder Antwort ungültig. Löschung erneut versuchen.") from None


def remove_remote(r):
    config = oauth_config()
    if not config:
        raise Refused("Für die Tailscale-Löschung muss der OAuth-Zugang auf dem Host eingerichtet werden.")
    current = node_status(r["id"])
    if current.get("dns") and current["dns"].split(".")[0] != r["name"]:
        raise Refused("Tailscale-Gerätename stimmt nicht überein.")
    node_id = r.get("node_id", "")
    if current.get("node_id"):
        if node_id and node_id != current["node_id"]:
            raise Refused("Tailscale-Geräteidentität hat sich geändert. Löschung abgebrochen.")
        node_id = current["node_id"]
    if not node_id:
        raise Refused("Geräteidentität fehlt. Gerät zuerst starten und Status aktualisieren.")
    token = api_request("oauth/token", data={"grant_type": "client_credentials",
        "client_id": config["client_id"], "client_secret": config["client_secret"]}, method="POST").get("access_token")
    if not isinstance(token, str) or not token:
        raise Refused("Tailscale-OAuth lieferte keinen Zugriff.")
    devices = api_request("tailnet/" + urllib.parse.quote(config["tailnet"], safe="") + "/devices", token).get("devices", [])
    matches = [d for d in devices if isinstance(d, dict) and d.get("nodeId") == node_id
               and d.get("hostname") == r["name"]]
    if len(matches) != 1:
        raise Refused("Tailscale-Gerät nicht eindeutig zuordenbar. Lokale Daten bleiben erhalten.")
    api_request("device/" + urllib.parse.quote(node_id, safe=""), token, method="DELETE")


def public_record(r):
    try:
        s = node_status(r["id"])
    except Refused:
        return {**r, "status": "Unavailable", "url": "", "auth_url": ""}
    dns = s.get("dns", "")
    if dns and dns.split(".")[0] != r["name"]:
        return {**r, "status": "name_conflict", "url": "", "auth_url": ""}
    return {**r, "_node_id": s.get("node_id", "") if dns and dns.split(".")[0] == r["name"] else "",
            "status": s.get("backend", "Unavailable"), "auth_url": s.get("auth_url", ""),
            "tailnet": dns.split(".", 1)[1] if dns and "." in dns else "",
            "url": "https://" + dns if dns and r["mode"] in ("serve", "funnel") else ""}


def overview_summary(state):
    """Read managed modes and node state without discovering targets or changing anything."""
    services = list(state["services"].values())
    enabled = state["enabled"] is True
    active = issues = 0
    if enabled:
        for service in services:
            record = public_record(service)
            mode = service.get("mode")
            running = mode in ("serve", "funnel") and record.get("status") == "Running" and bool(record.get("url"))
            active += int(running)
            if (mode in ("unknown", "blocked") or
                (mode in ("serve", "funnel") and not running) or
                record.get("status") in ("Unavailable", "Missing", "name_conflict")):
                issues += 1
    return {"enabled": enabled, "total": len(services), "active": active,
            "inactive": len(services) - active, "serve": sum(s.get("mode") == "serve" for s in services),
            "funnel": sum(s.get("mode") == "funnel" for s in services), "issues": issues}


def cleanup(r):
    id_ = r["id"]
    node, relay, net = names(id_)
    for name in (relay, node):
        if owned("container", name, id_):
            docker("rm", "-f", name)
    if owned("network", net, id_):
        target = inspect("container", r["container_id"], optional=True)
        if target and net in (target.get("NetworkSettings", {}).get("Networks") or {}):
            docker("network", "disconnect", "-f", net, r["container_id"])
        docker("network", "rm", net)


def container_namespace(name, id_):
    if not owned("container", name, id_):
        return None
    obj = inspect("container", name)
    state = obj.get("State", {})
    pid = state.get("Pid", 0)
    if not state.get("Running") or type(pid) is not int or pid <= 0:
        return None
    try:
        return os.stat(f"/proc/{pid}/ns/net").st_ino
    except FileNotFoundError:
        return None


def repair_relay_namespace(r):
    node, relay, _ = names(r["id"])
    node_ns = container_namespace(node, r["id"])
    relay_ns = container_namespace(relay, r["id"])
    if node_ns is None or relay_ns is None:
        return False
    if node_ns != relay_ns:
        docker("restart", relay)
        node_ns = container_namespace(node, r["id"])
        if node_ns is None or node_ns != container_namespace(relay, r["id"]):
            raise Refused("Relay-Netzwerk konnte nicht wiederhergestellt werden.")
        return True
    return False


def reconcile():
    if not BASE.exists():
        return
    if BASE.is_symlink() or BASE.stat().st_uid != 0 or BASE.stat().st_mode & 0o077:
        raise Refused("Unsicherer Zustandsordner.")
    with open(BASE / "lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = secure_json(BASE / "state.json", {"enabled": False, "services": {}})
        if not state.get("enabled"):
            return
        p = effective_policy(policy(), state)
        for r in state["services"].values():
            if tailscale_updates.pending(globals(), r["id"]):
                continue
            if r.get("mode") not in ("serve", "funnel"):
                continue
            try:
                validate_record_target(p, r)
            except Refused as e:
                logging.warning("Tailscale target no longer valid: %s", e)
                try:
                    apply_mode(r, "off")
                    r["mode"] = "off"
                except Refused:
                    node = names(r["id"])[0]
                    if owned("container", node, r["id"]):
                        docker("stop", node)
                    r["mode"] = "blocked"
                save(BASE / "state.json", state)
                continue
            try:
                if repair_relay_namespace(r):
                    logging.warning("Tailscale relay namespace restored.")
            except Refused as e:
                logging.warning("Tailscale namespace check: %s", e)


def apply_mode(r, mode):
    node, relay, net = names(r["id"])
    if mode not in ("off", "serve", "funnel"):
        raise Refused("Unbekannte Betriebsart.")
    if not owned("container", node, r["id"]) or not owned("container", relay, r["id"]):
        raise Refused("Freigabe ist unvollständig. Bitte entfernen und neu anlegen.")
    if mode != "off":
        repair_relay_namespace(r)
        s = node_status(r["id"])
        if s.get("backend") != "Running" or not s.get("dns") or s["dns"].split(".")[0] != r["name"]:
            raise Refused("Tailscale-Anmeldung oder eindeutiger Gerätename fehlt.")
    # Clear previous public settings before any change, including disabling.
    docker("exec", node, "tailscale", "serve", "reset")
    if mode == "off":
        return
    command = "serve" if mode == "serve" else "funnel"
    docker("exec", node, "tailscale", command, "--bg", "--https=443",
           "http://127.0.0.1:18080", timeout=45)


def check_https(host):
    def connection():
        return http.client.HTTPSConnection(host, timeout=8, context=ssl.create_default_context())

    conn = connection()
    try:
        conn.connect()
        cert = conn.sock.getpeercert()
        conn.request("HEAD", "/")
        response = conn.getresponse()
        if response.status in (405, 501):
            # Some web applications support GET but do not implement HEAD.
            conn.close()
            conn = connection()
            conn.connect()
            cert = conn.sock.getpeercert()
            conn.request("GET", "/")
            response = conn.getresponse()
        return {"reachable": True, "http_status": response.status, "expires": cert.get("notAfter", "")}
    except socket.gaierror:
        return {"reachable": False, "reason": "dns"}
    except ssl.SSLError:
        return {"reachable": False, "reason": "tls"}
    except (OSError, http.client.HTTPException):
        return {"reachable": False, "reason": "connection"}
    finally:
        conn.close()


def provision(r, obj, image):
    id_ = r["id"]
    node, relay, net = names(id_)
    folder = BASE / id_
    label = LABEL + "=" + id_
    network = r.get("kind") == "network"
    if not network:
        docker("network", "create", "--internal", "--label", label, net)
        docker("network", "connect", "--alias", "hnc-target", net, obj["Id"])
    start_containers(r, image, IMAGE)


def start_containers(r, image, node_image):
    id_ = r["id"]
    node, relay, net = names(id_)
    folder = BASE / id_
    label = LABEL + "=" + id_
    network = r.get("kind") == "network"
    docker("run", "-d", "--pull=never", "--name", node, "--label", label,
           "--restart", "unless-stopped", "--log-driver", "none", "--cap-drop", "ALL",
           "-e", "TS_USERSPACE=true", "-e", "TS_AUTH_ONCE=true", "-e", "TS_BOOT_TIMEOUT=10m",
           "-e", "TS_HOSTNAME=" + r["name"], "-e", "TS_STATE_DIR=/var/lib/tailscale",
           "--mount", "type=bind,src=" + str(folder) + ",dst=/var/lib/tailscale", node_image)
    if not network:
        docker("network", "connect", net, node)
    if network:
        target = r["network_target"]
        relay_args = ("network", target["address"], str(target["port"]), target["scheme"], target["tls_name"])
    else:
        relay_args = (str(r["port"]),)
    docker("run", "-d", "--pull=never", "--name", relay, "--label", label,
           "--restart", "unless-stopped", "--log-driver", "none", "--network", "container:" + node,
           "--user", "65534:65534", "--group-add", str(grp.getgrnam("cert-manager").gr_gid),
           "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--mount",
           "type=bind,src=" + str(RELAY) + ",dst=/relay.py,readonly",
           "--entrypoint", "python3", image, "-B", "/relay.py", *relay_args)


def handle(req, snapshot=None):
    if not isinstance(req, dict):
        raise Refused("Ungültige Anfrage.")
    action = req.get("action")
    statepath = BASE / "state.json"
    state = snapshot if snapshot is not None else secure_json(statepath, {"enabled": False, "services": {}})
    if action == "summary":
        return overview_summary(state)
    configured_policy = policy()
    p = effective_policy(configured_policy, state)
    services = state["services"]
    if action == "npm_targets":
        if not state["enabled"] or not npm_suggestions_enabled(p):
            raise Refused("NPM-Zielvorschläge sind auf dem Host nicht aktiviert.")
        try:
            from npm_proxy_targets import load
            rows = load()
            allowed = []
            for row in rows:
                try:
                    validate_enrollment(p, {"name": "npm-suggestion", "address": row["address"],
                        "ports": [row["port"]], "scheme": row["scheme"]})
                    allowed.append(row)
                except Refused:
                    continue
            return {"targets": allowed}
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            raise Refused("NPM-Ziele konnten nicht gelesen werden. Host-Konfiguration und NPM-Zugang prüfen.") from None
    if action in ("version_info", "version_check"):
        return tailscale_updates.version_info(globals(), state, check=action == "version_check")
    if action in ("update_node", "recover_node"):
        if not state["enabled"] or req.get("confirmed") is not True:
            raise Refused("Aktive Integration und Bestätigung erforderlich.")
        id_ = req.get("id")
        if not isinstance(id_, str) or not ID.fullmatch(id_) or id_ not in services:
            raise Refused("Unbekannte Freigabe.")
        return tailscale_updates.update(globals(), services[id_], p) if action == "update_node" else tailscale_updates.recover(globals(), services[id_])
    if action == "settings":
        return settings_view(p, state)
    if action == "diagnostics":
        return diagnostics(state, p)
    if action == "save_preferences":
        mode, prefix = req.get("default_mode"), req.get("name_prefix")
        if req.get("confirmed") is not True or mode != "serve" or not valid_prefix(prefix):
            raise Refused("Ungültige Einstellungen oder Bestätigung fehlt.")
        state["preferences"] = {"default_mode": mode, "name_prefix": prefix}
        save(statepath, state)
        return {"ok": True}
    if action in ("configure_oauth", "verify_oauth", "remove_oauth"):
        return manage_oauth(req, p)
    if action == "status":
        networks = [{k: t[k] for k in ("name", "address", "ports", "scheme") if k in t}
                    for t in p.get("network_targets", []) if isinstance(t, dict)]
        discovered = discover_containers() if p.get("docker_discovery") is True else []
        records = []
        changed = False
        for r in services.values():
            record = public_record(r)
            record["removable_network_target"] = removable_network_target(state, r)
            node_id = record.pop("_node_id", "")
            if node_id and not r.get("node_id"):
                r["node_id"] = node_id
                changed = True
            records.append(record)
        if changed:
            save(statepath, state)
        try:
            remote_delete_configured = bool(oauth_config())
        except Refused:
            remote_delete_configured = False
        return {"enabled": state["enabled"], "image_ready": bool(inspect("image", IMAGE, True)),
                "preferences": preferences(state),
                "dashboard_private_network_targets": private_networks_enabled(p),
                "npm_proxy_suggestions": npm_suggestions_enabled(p),
                "remote_delete_configured": remote_delete_configured,
                "targets": p["targets"], "network_targets": networks,
                "discovered_targets": discovered, "network_enrollment": enrollment_rules(p),
                "configured_names": [t["name"] for t in configured_policy.get("network_targets", [])
                                     if isinstance(t, dict) and isinstance(t.get("name"), str)
                                     and t["name"] not in state.get("removed_configured_targets", [])],
                "enrolled_names": [t["name"] for t in state.get("enrolled_targets", [])
                                   if isinstance(t, dict) and isinstance(t.get("name"), str)],
                "services": records}
    if action == "enable":
        state["enabled"] = True
        save(statepath, state)
        return {"ok": True}
    if action == "disable":
        if any(tailscale_updates.pending(globals(), r["id"]) for r in services.values()):
            raise Refused("Bitte zuerst ein unterbrochenes Knoten-Update wiederherstellen.")
        for r in services.values():
            node, relay, _ = names(r["id"])
            if r["mode"] not in ("off",):
                r["mode"] = "unknown"
                save(statepath, state)
                try:
                    apply_mode(r, "off")
                except Refused:
                    if owned("container", node, r["id"]):
                        docker("stop", node)
                    r["mode"] = "blocked"
                    save(statepath, state)
                    raise Refused("Freigabe konnte nicht zurückgesetzt werden. Gerät wurde nach Möglichkeit gestoppt.") from None
                r["mode"] = "off"
                save(statepath, state)
            for resource in (node, relay):
                if owned("container", resource, r["id"]):
                    docker("stop", resource)
        state["enabled"] = False
        save(statepath, state)
        return {"ok": True}
    if not state["enabled"]:
        raise Refused("Integration ist deaktiviert.")
    if action == "pull":
        docker("pull", IMAGE, timeout=300)
        return {"ok": True}
    if action == "enroll":
        if req.get("confirmed") is not True:
            raise Refused("Bestätigung erforderlich.")
        name, address, port = req.get("name"), req.get("address"), req.get("port")
        target = validate_enrollment(p, {"name": name, "address": address, "ports": [port],
            "scheme": req.get("scheme"), "tls_name": req.get("tls_name") or address})
        if any(isinstance(t, dict) and t.get("name") == name for t in p.get("network_targets", [])):
            raise Refused("Dieser Gerätename ist bereits eingetragen.")
        enrolled = state.setdefault("enrolled_targets", [])
        if len(enrolled) >= 100:
            raise Refused("Maximale Anzahl Netzwerkziele erreicht.")
        enrolled.append(target)
        save(statepath, state)
        return {"ok": True}
    if action == "remove_target":
        name = req.get("name")
        if req.get("confirmed") is not True or not isinstance(name, str):
            raise Refused("Bestätigung erforderlich.")
        if any(r.get("kind") == "network" and r.get("container") == name for r in services.values()):
            raise Refused("Das Netzwerkziel wird noch verwendet.")
        enrolled = state.get("enrolled_targets", [])
        remaining = [t for t in enrolled if isinstance(t, dict) and t.get("name") != name]
        if len(remaining) == len(enrolled):
            if not any(isinstance(t, dict) and t.get("name") == name for t in p.get("network_targets", [])):
                raise Refused("Netzwerkziel nicht gefunden.")
            removed = state.setdefault("removed_configured_targets", [])
            if name not in removed:
                removed.append(name)
        state["enrolled_targets"] = remaining
        save(statepath, state)
        return {"ok": True}
    if action == "create":
        name, container, port = req.get("name"), req.get("container"), req.get("port")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise Refused("Name muss aus Kleinbuchstaben, Zahlen und Bindestrichen bestehen.")
        if any(r["name"] == name for r in services.values()):
            raise Refused("Dieser Gerätename wird bereits verwaltet.")
        remote = req.get("network_target")
        new_target = None
        if remote is not None:
            if container is not None:
                raise Refused("Nur ein Zieltyp ist erlaubt.")
            if req.get("address") is not None:
                if req.get("confirmed") is not True:
                    raise Refused("Bestätigung der Dienstadresse erforderlich.")
                new_target = validate_enrollment(p, {"name": remote, "address": req["address"], "ports": [port],
                    "scheme": req.get("scheme"), "tls_name": req.get("tls_name") or req["address"]})
                if any(isinstance(t, dict) and t.get("name") == remote for t in p.get("network_targets", [])):
                    raise Refused("Dieser Gerätename ist bereits eingetragen.")
                if len(state.get("enrolled_targets", [])) >= 100:
                    raise Refused("Maximale Anzahl Netzwerkziele erreicht.")
                p = {**p, "network_targets": [*p.get("network_targets", []), new_target]}
            container = remote
            obj = network_target(p, container, port)
            if any(r.get("kind") == "network" and r.get("network_target") == obj for r in services.values()):
                raise Refused("Dieser Dienst wird bereits verwaltet.")
        else:
            if req.get("address") is not None:
                raise Refused("Dienstadresse nur für Netzwerkziele erlaubt.")
            obj = target_for(p, container, port)
            if any(r.get("container_id") == obj["Id"] and r["port"] == port for r in services.values()):
                raise Refused("Dieser Dienst wird bereits verwaltet.")
        image = resolve_relay_image(p)
        if not inspect("image", image, True):
            raise Refused("Relay-Image fehlt auf dem Host.")
        if not inspect("image", IMAGE, True):
            raise Refused("Tailscale-Image fehlt. Bitte zuerst herunterladen.")
        id_ = secrets.token_hex(16)
        node, relay, net = names(id_)
        r = {"id": id_, "name": name, "container": container, "port": port, "mode": "off"}
        if remote is not None:
            r.update(kind="network", network_target=obj)
        else:
            r["container_id"] = obj["Id"]
        if new_target is not None:
            state.setdefault("enrolled_targets", []).append({**new_target, "auto_created": True})
        services[id_] = r
        save(statepath, state)
        folder = BASE / id_
        try:
            folder.mkdir(mode=0o700)
            provision(r, obj, image)
        except Refused:
            try:
                cleanup(r)
                services.pop(id_)
                if new_target is not None:
                    state["enrolled_targets"] = [t for t in state["enrolled_targets"] if t.get("name") != remote]
                save(statepath, state)
            except Refused:
                pass  # Keep journal for explicit removal.
            raise
        return {"ok": True, "id": id_}
    id_ = req.get("id")
    if not isinstance(id_, str) or not ID.fullmatch(id_) or id_ not in services:
        raise Refused("Unbekannte Freigabe.")
    r = services[id_]
    if tailscale_updates.pending(globals(), id_):
        raise Refused("Bitte zuerst das unterbrochene Knoten-Update wiederherstellen.")
    if action == "disconnect":
        if req.get("confirmed") is not True:
            raise Refused("Bestätigung erforderlich.")
        node, relay, _ = names(id_)
        r["mode"] = "unknown"
        save(statepath, state)
        try:
            apply_mode(r, "off")
        except Refused:
            for resource in (node, relay):
                if owned("container", resource, id_):
                    docker("stop", resource)
            r["mode"] = "blocked"
            save(statepath, state)
            raise Refused("Knoten gestoppt. Freigabestatus konnte nicht zurückgesetzt werden.") from None
        r["mode"] = "off"
        save(statepath, state)
        for resource in (node, relay):
            if owned("container", resource, id_):
                docker("stop", resource)
        return {"ok": True}
    if action == "resume":
        if r["mode"] != "off" or req.get("confirmed") is not True:
            raise Refused("Nur zurückgesetzte Geräte können gestartet werden.")
        node, relay, _ = names(id_)
        obj = validate_record_target(p, r)
        node_exists = owned("container", node, id_)
        relay_exists = owned("container", relay, id_)
        if not node_exists and not relay_exists and not owned("network", names(id_)[2]):
            image = resolve_relay_image(p)
            if not inspect("image", image, True) or not inspect("image", IMAGE, True):
                raise Refused("Benötigte Images fehlen.")
            folder = BASE / id_
            if not folder.is_dir() or folder.is_symlink():
                raise Refused("Gesicherte Geräteidentität fehlt.")
            if r.get("kind") != "network":
                r["container_id"] = obj["Id"]
            save(statepath, state)
            try:
                provision(r, obj, image)
            except Refused:
                cleanup(r)
                raise
            return {"ok": True}
        if not node_exists or not relay_exists:
            raise Refused("Gerät unvollständig. Bitte entfernen und neu anlegen.")
        docker("start", node)
        docker("start", relay)
        repair_relay_namespace(r)
        return {"ok": True}
    if action == "remove":
        if req.get("confirmed") is not True:
            raise Refused("Bestätigung erforderlich.")
        if req.get("local_only") is not True and not r.get("remote_deleted"):
            current = node_status(id_)
            if current.get("node_id") and current.get("dns", "").split(".")[0] == r["name"]:
                if r.get("node_id") and r["node_id"] != current["node_id"]:
                    raise Refused("Tailscale-Geräteidentität hat sich geändert.")
                r["node_id"] = current["node_id"]
                save(statepath, state)
            # Do not stop or remove the identity before the remote deletion succeeds.
            if r.get("node_id") or current.get("backend") not in ("NeedsLogin", "NoState"):
                remove_remote(r)
                r["remote_deleted"] = True
                save(statepath, state)
            else:
                raise Refused("Tailscale-Geräteidentität nicht bestätigt. Anmeldung abschließen oder ausdrücklich nur lokal entfernen. Ein möglicher Tailscale-Eintrag muss dann manuell geprüft werden.")
        cleanup(r)
        # Keep identity data protected until removal explicitly requested.
        import shutil
        folder = BASE / id_
        if folder.is_symlink():
            raise Refused("Unsicherer Zustandsordner.")
        if folder.exists():
            shutil.rmtree(folder)
        target_to_remove = removable_network_target(state, r)
        services.pop(id_)
        if target_to_remove:
            state["enrolled_targets"] = [t for t in state.get("enrolled_targets", [])
                                         if not isinstance(t, dict) or t.get("name") != target_to_remove]
        save(statepath, state)
        return {"ok": True, **({"removed_network_target": target_to_remove} if target_to_remove else {})}
    if action == "mode":
        mode = req.get("mode")
        if r["mode"] in ("unknown", "blocked"):
            raise Refused("Gerätezustand ungeklärt. Bitte die Freigabe entfernen und neu anlegen.")
        if mode not in ("off", "serve", "funnel") or req.get("confirmed") is not True:
            raise Refused("Bestätigung erforderlich.")
        if mode != "off":
            obj = validate_record_target(p, r)
            if r.get("kind") != "network" and names(id_)[2] not in (obj.get("NetworkSettings", {}).get("Networks") or {}):
                raise Refused("Zieldienst wurde geändert. Freigabe entfernen und neu anlegen.")
            if mode == "funnel" and req.get("public_confirmed") is not True:
                raise Refused("Öffentliche Freigabe muss gesondert bestätigt werden.")
        # Persist an uncertain state before touching the node. Never advertise success on failure.
        r["mode"] = "unknown"
        save(statepath, state)
        try:
            apply_mode(r, mode)
        except Refused:
            node = names(id_)[0]
            if owned("container", node, id_):
                try:
                    docker("exec", node, "tailscale", "serve", "reset")
                    r["mode"] = "off"
                except Refused:
                    docker("stop", node)
                    r["mode"] = "blocked"
                save(statepath, state)
            raise Refused("Umstellung fehlgeschlagen. Tailscale-Berechtigungen prüfen. Die Freigabe wurde zurückgesetzt oder das Gerät gestoppt.") from None
        r["mode"] = mode
        save(statepath, state)
        return {"ok": True}
    if action == "check":
        rec = public_record(r)
        if not rec.get("url"):
            raise Refused("Keine aktive HTTPS-Adresse.")
        host = rec["url"][8:]
        return check_https(host)
    raise Refused("Unbekannte Aktion.")


def main():
    if sys.argv[1:] == ["--reconcile"]:
        reconcile()
        return
    try:
        raw = sys.stdin.buffer.readline(8193)
        if len(raw) > 8192 or not raw.endswith(b"\n"):
            raise Refused("Anfrage zu groß oder unvollständig.")
        req = json.loads(raw)
        BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if BASE.is_symlink() or BASE.stat().st_uid != 0 or BASE.stat().st_mode & 0o077:
            raise Refused("Unsicherer Zustandsordner.")
        with open(BASE / "lock", "a") as lock:
            if isinstance(req, dict) and req.get("action") in ("summary", "settings", "diagnostics", "npm_targets", "version_info", "version_check"):
                fcntl.flock(lock, fcntl.LOCK_SH)
                snapshot = secure_json(BASE / "state.json", {"enabled": False, "services": {}})
            else:
                fcntl.flock(lock, fcntl.LOCK_EX)
                result = handle(req)
        if isinstance(req, dict) and req.get("action") in ("summary", "settings", "diagnostics", "npm_targets", "version_info", "version_check"):
            result = handle(req, snapshot)
        if req.get("action") not in ("status", "summary", "settings", "diagnostics"):
            logging.warning("Tailscale action=%s result=ok", req.get("action") if req.get("action") in
                            ("enable", "disable", "pull", "create", "mode", "remove", "check", "resume", "enroll", "remove_target", "save_preferences", "version_info", "version_check", "update_node", "recover_node") else "unknown")
    except Refused as e:
        result = {"error": str(e)}
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        result = {"error": "Geschützte Aktion fehlgeschlagen. Host-Konfiguration prüfen."}
    if "error" in result:
        action = req.get("action") if isinstance(locals().get("req"), dict) else "invalid"
        logging.warning("Tailscale action=%s result=failed", action if action in
                            ("status", "summary", "settings", "diagnostics", "save_preferences", "enable", "disable", "pull", "create", "mode", "remove", "check", "resume", "enroll", "remove_target", "version_info", "version_check", "update_node", "recover_node") else "unknown")
    sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
