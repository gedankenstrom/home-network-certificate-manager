#!/usr/bin/env python3
"""Opt in to Docker discovery without publishing any service."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

POLICY = Path("/etc/cert-manager/tailscale-targets.json")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


def docker(*args):
    try:
        return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Docker nicht erreichbar oder Anfrage fehlgeschlagen.") from None


def relay_image():
    ids = docker("ps", "-q", "--filter", "label=com.docker.compose.service=backend").split()
    objects = json.loads(docker("container", "inspect", *ids)) if ids else []
    matches = [obj for obj in objects if re.search(r"home-network-certificate-manager-backend|cert-manager.*backend",
               (obj.get("Name") or "") + " " + str(obj.get("Config", {}).get("Image", "")), re.I)]
    if len(matches) != 1 or not IMAGE_ID.fullmatch(str(matches[0].get("Image", ""))):
        raise ValueError("Manager-Backend und dessen Image-ID sind nicht eindeutig.")
    docker("exec", matches[0]["Id"], "python3", "-c", "import ssl, http.server")
    return matches[0]["Image"]


def read_policy(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {"targets": [], "relay_image": ""}
    with os.fdopen(fd) as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Unsichere Zielkonfiguration.")
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
        raise ValueError("Ungültige Zielkonfiguration.")
    return data


def updated_policy(data, enabled, image=None):
    result = {**data, "docker_discovery": enabled}
    if enabled and not IMAGE_ID.fullmatch(str(result.get("relay_image", ""))):
        if not image or not IMAGE_ID.fullmatch(image):
            raise ValueError("Gültige Relay-Image-ID fehlt.")
        result["relay_image"] = image
    return result


def write_policy(path, data):
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
        raise ValueError("Unsicherer Konfigurationsordner.")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tailscale-targets-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        d = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--enable", action="store_true", help="Erkennung erlauben")
    group.add_argument("--disable", action="store_true", help="Erkennung deaktivieren")
    group.add_argument("--status", action="store_true", help="Status lesen")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "Bitte mit sudo starten.\n")
    try:
        data = read_policy(POLICY)
        if args.status:
            print("Docker-Erkennung:", "aktiviert" if data.get("docker_discovery") is True else "deaktiviert")
            return
        image = None
        if args.enable and not IMAGE_ID.fullmatch(str(data.get("relay_image", ""))):
            image = relay_image()
        write_policy(POLICY, updated_policy(data, args.enable, image))
        print("Docker-Erkennung:", "aktiviert" if args.enable else "deaktiviert")
        print("Es wurden keine HTTPS-Freigaben erstellt.")
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, "Einrichtung fehlgeschlagen: " + str(error) + "\n")


if __name__ == "__main__":
    main()
