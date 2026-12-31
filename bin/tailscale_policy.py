"""Protected host policy storage for Tailscale configuration tools."""
import json
import os
import re
import subprocess
from pathlib import Path
import stat
import tempfile

POLICY = Path("/etc/cert-manager/tailscale-targets.json")

def private_networks_enabled(policy):
    # Keep explicitly configured legacy restrictions in force.
    return policy.get("dashboard_private_network_targets", not bool(policy.get("network_enrollment"))) is True


def npm_suggestions_enabled(policy):
    return policy.get("npm_proxy_suggestions", True) is True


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
