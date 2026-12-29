#!/usr/bin/env python3
"""Read-only checks for an explicitly selected Step-CA container."""
import argparse
import http.client
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import ssl
import subprocess
import sys
from urllib.parse import urlsplit


SPEC = importlib.util.spec_from_file_location(
    "transition", Path(__file__).with_name("prepare-pki-transition.py"))
transition = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(transition)


def inspect_container(name):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name):
        raise ValueError("Ungültiger Containername.")
    result = subprocess.run(["docker", "inspect", "--type", "container", name],
                            capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("Container konnte nicht geprüft werden.")
    objects = json.loads(result.stdout)
    if len(objects) != 1 or objects[0].get("Name", "").lstrip("/") != name:
        raise ValueError("Container nicht eindeutig.")
    return objects[0]


def mounted_path(base, value):
    if not isinstance(value, str):
        raise ValueError("CA-Dateipfad fehlt.")
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or path.parts[:3] != ("/", "home", "step"):
        raise ValueError("CA-Dateipfad liegt außerhalb des erwarteten Mounts.")
    target = base.joinpath(*path.parts[3:])
    if target.resolve() != target or not target.is_file():
        raise ValueError("CA-Datei fehlt oder enthält einen symbolischen Pfad.")
    return target


def check_mount(info, base):
    mounts = info.get("Mounts", [])
    matches = [m for m in mounts if m.get("Destination") == "/home/step"]
    if (len(matches) != 1 or not matches[0].get("Source") or
            Path(matches[0]["Source"]).resolve() != base):
        raise ValueError("Der Mount /home/step entspricht nicht dem angegebenen Verzeichnis.")
    if any(m.get("Destination", "").startswith("/home/step/") for m in mounts):
        raise ValueError("Zusätzliche Mounts unter /home/step benötigen eine gesonderte Prüfung.")


def endpoint(url, root):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or
            parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("HTTPS-Basisadresse ohne Zugangsdaten erforderlich.")
    context = ssl.create_default_context(cafile=str(root))
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                       context=context, timeout=10)
    try:
        conn.request("GET", "/health")
        response = conn.getresponse()
        if response.status != 200 or json.loads(response.read(65537)).get("status") != "ok":
            raise ValueError("HTTPS-Healthcheck fehlgeschlagen.")
    finally:
        conn.close()
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                       context=context, timeout=10)
    try:
        conn.request("GET", "/acme/acme/directory")
        response = conn.getresponse()
        data = json.loads(response.read(65537))
        if response.status != 200 or not all(
                isinstance(data.get(key), str) and urlsplit(data[key]).scheme == "https"
                and urlsplit(data[key]).hostname for key in ("newNonce", "newAccount", "newOrder")):
            raise ValueError("ACME-Verzeichnis konnte nicht bestätigt werden.")
    finally:
        conn.close()


def preflight(container, directory, url, expected=None):
    info = inspect_container(container)
    if not info.get("State", {}).get("Running"):
        raise ValueError("CA-Container läuft nicht.")
    base = directory.absolute()
    if base != base.resolve() or not base.is_dir():
        raise ValueError("CA-Verzeichnis fehlt oder ist ein symbolischer Pfad.")
    check_mount(info, base)
    config_path = mounted_path(base, "/home/step/config/ca.json")
    command = (info.get("Config", {}).get("Entrypoint") or []) + (info.get("Config", {}).get("Cmd") or [])
    if "/home/step/config/ca.json" not in command:
        raise ValueError("Aktive CA-Konfigurationsdatei ist aus dem Containerstart nicht eindeutig.")
    config = json.loads(config_path.read_bytes())
    if not all(isinstance(config.get(key), str) and config[key].startswith("/home/step/certs/")
               for key in ("root", "crt")):
        raise ValueError("CA-Zertifikatspfade benötigen eine gesonderte Prüfung.")
    if not isinstance(config.get("key"), str) or not config["key"].startswith("/home/step/secrets/"):
        raise ValueError("CA-Schlüsselpfad benötigt eine gesonderte Prüfung.")
    root = mounted_path(base, config.get("root"))
    intermediate = mounted_path(base, config.get("crt"))
    mounted_path(base, config.get("key"))  # Check existence only. Never read the private key.
    root_pem = transition.public_ca(root)
    transition.public_ca(intermediate)
    transition.openssl("verify", "-check_ss_sig", "-CAfile", root, root)
    transition.openssl("verify", "-CAfile", root, intermediate)
    fingerprint = transition.fingerprint(root_pem)
    if expected:
        normalized = expected.replace(":", "").upper()
        if not re.fullmatch(r"[0-9A-F]{64}", normalized) or normalized != fingerprint:
            raise ValueError("Root-Fingerabdruck entspricht nicht dem erwarteten Wert.")
    endpoint(url, root)
    return fingerprint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--step-directory", type=Path, required=True)
    parser.add_argument("--ca-url", required=True)
    parser.add_argument("--expected-root-sha256")
    args = parser.parse_args()
    try:
        fingerprint = preflight(args.container, args.step_directory, args.ca_url, args.expected_root_sha256)
        print("Root SHA-256:", fingerprint)
        print("PKI_HOST_VORPRUEFUNG_OK: Mount, CA-Kette, HTTPS und ACME geprüft. Keine Dienste geändert.")
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
            http.client.HTTPException) as error:
        detail = str(error) if isinstance(error, ValueError) else type(error).__name__
        print("Host-Vorprüfung fehlgeschlagen:", detail, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
