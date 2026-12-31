"""Read eligible upstreams from Nginx Proxy Manager without exposing credentials."""
import ipaddress
import os
from pathlib import Path
import pwd
import re
import stat

from npm_readonly import endpoint, get_json, read_token

CONFIG = Path("/etc/cert-manager/npm-deploy.env")
DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def suggestions(hosts):
    if not isinstance(hosts, list) or len(hosts) > 5000:
        raise ValueError("Ungültige NPM-Antwort.")
    result = []
    for host in hosts:
        if not isinstance(host, dict) or host.get("enabled") not in (True, 1, "1"):
            continue
        if not isinstance(host.get("forward_host"), str):
            continue
        try:
            address = ipaddress.IPv4Address(host.get("forward_host"))
        except (ValueError, TypeError, ipaddress.AddressValueError):
            continue
        port, scheme = host.get("forward_port"), host.get("forward_scheme")
        if (not any(address in net for net in PRIVATE) or type(port) is not int
                or not 1 <= port <= 65535 or scheme not in ("http", "https")):
            continue
        names = host.get("domain_names")
        if not isinstance(names, list):
            continue
        for name in names:
            if isinstance(name, str) and DOMAIN.fullmatch(name) and not re.search(r"\.\d+$", name):
                result.append({"domain": name, "address": str(address), "port": port, "scheme": scheme})
    rows = sorted({(x["domain"], x["address"], x["port"], x["scheme"]) for x in result})
    if len(rows) > 1000:
        raise ValueError("Zu viele NPM-Ziele.")
    return rows


def load():
    if CONFIG != CONFIG.resolve():
        raise ValueError("Ungültige NPM-Konfiguration.")
    for parent in CONFIG.parents:
        info = parent.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Ungeschützte NPM-Konfiguration.")
    fd = os.open(CONFIG, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Ungeschützte NPM-Konfiguration.")
        values = {k.strip(): v.strip().strip("\"'") for line in file
                  if line.strip() and not line.lstrip().startswith("#") and "=" in line
                  for k, v in [line.split("=", 1)]}
    uid = pwd.getpwnam("cert-manager").pw_uid
    url = endpoint(values["NPM_URL"])
    token = read_token(Path(values["NPM_TOKEN_FILE"]), uid)
    rows = suggestions(get_json(url, token, "/api/nginx/proxy-hosts"))
    return [dict(zip(("domain", "address", "port", "scheme"), row)) for row in rows]
