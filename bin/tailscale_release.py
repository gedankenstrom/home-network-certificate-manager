"""Reviewed Tailscale container release. Change only after checking the official image and advisories."""
import re
import urllib.request
import json

VERSION = "1.106.6"
DIGEST = "sha256:b6f00ab1c0a8423591e587847c58ac21f64c043fc644a161a7f85791dbd94f45"
IMAGE = f"tailscale/tailscale:v{VERSION}@{DIGEST}"
SECURITY_FLOOR = "1.104.4"
STABLE_URL = "https://pkgs.tailscale.com/stable/?mode=json"


def version_tuple(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,4}\.[0-9]{1,4}", value):
        return None
    return tuple(map(int, value.split(".")))


def stable_version():
    with urllib.request.urlopen(STABLE_URL, timeout=12) as response:
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError("Versionsantwort zu groß.")
    data = json.loads(raw)
    value = data.get("ContainersVersion")
    if not version_tuple(value):
        raise ValueError("Ungültige Container-Version.")
    return value
