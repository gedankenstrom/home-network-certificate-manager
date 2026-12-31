"""Bounded read-only access to the configured Nginx Proxy Manager API."""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit


def endpoint(value):
    url = urlsplit(value)
    if (url.scheme not in ("http", "https") or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("NPM-Basisadresse ungültig.")
    if url.scheme == "http":
        try:
            loopback = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            loopback = url.hostname == "localhost"
        if not loopback:
            raise ValueError("NPM über HTTP erfordert eine Loopback-Adresse.")
    return url


def get_json(url, token, path):
    if not re.fullmatch(r"/api/nginx/(proxy-hosts|certificates|redirection-hosts|dead-hosts|streams)", path):
        raise ValueError("NPM-Endpunkt nicht zulässig.")
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,8192}=*", token):
        raise ValueError("NPM-Token ungültig.")
    cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    options = {"context": ssl.create_default_context()} if url.scheme == "https" else {}
    connection = cls(url.hostname, url.port, timeout=15, **options)
    try:
        connection.request("GET", path, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("NPM-Lesezugriff fehlgeschlagen (HTTP " + str(response.status) + ").")
        data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise ValueError("NPM-Antwort zu groß.")
        return json.loads(data)
    finally:
        connection.close()


def read_token(path, uid):
    # Accept a service-owned token without granting access to other users.
    if not path.is_absolute() or path != path.resolve():
        raise ValueError("NPM-Tokenpfad ungültig.")
    for parent in path.parents:
        info = parent.stat()
        if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not info.st_mode & 0o1000):
            raise ValueError("NPM-Tokenverzeichnis nicht geschützt.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        import stat
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, uid)
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("NPM-Token nicht geschützt.")
        data = file.read(8193)
    if len(data) > 8192:
        raise ValueError("NPM-Token zu lang.")
    return data.decode().strip()
