"""Read a short-lived, root-published production readiness report."""
import json
import os
from pathlib import Path
import re
import stat
import time

REPORT = Path("/etc/cert-manager/pki-status/status.json")


def trusted(path, uid, directory=False):
    if path != path.resolve():
        raise ValueError("Symbolischer Berichtspfad.")
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not kind or info.st_uid != uid or info.st_mode & 0o022:
        raise ValueError("Berichtspfad ist nicht geschützt.")
    return info


def read_report(path=REPORT, uid=0, now=None):
    now = int(time.time()) if now is None else now
    for parent in path.parents:
        info = parent.stat()
        sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not sticky):
            raise ValueError("Übergeordnetes Verzeichnis ist nicht geschützt.")
    trusted(path.parent, uid, directory=True)
    trusted(path, uid)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022 or info.st_size > 4096:
            raise ValueError("Ungültige Berichtsdatei.")
        data = json.loads(file.read(4097))
    if (set(data) != {"version", "plan_sha256", "current_root_sha256", "new_root_sha256",
                      "new_intermediate_sha256", "checked_at", "expires_at", "root_changed"}
            or type(data["version"]) is not int or data["version"] != 2 or
            not re.fullmatch(r"[0-9a-f]{64}", data["plan_sha256"]) or
            not all(re.fullmatch(r"[0-9A-F]{64}", data[key]) for key in
                    ("current_root_sha256", "new_root_sha256", "new_intermediate_sha256")) or
            type(data["root_changed"]) is not bool or
            data["root_changed"] != (data["current_root_sha256"] != data["new_root_sha256"]) or
            type(data["checked_at"]) is not int or type(data["expires_at"]) is not int or
            not 0 < data["expires_at"] - data["checked_at"] <= 300):
        raise ValueError("Ungültiger Bericht.")
    if not data["checked_at"] <= now < data["expires_at"]:
        return {"available": False, "reason": "Prüfbericht abgelaufen."}
    return {"available": True, **data}


def public_status():
    try:
        return read_report()
    except FileNotFoundError:
        return {"available": False, "reason": "Kein freigegebener Host-Prüfbericht vorhanden."}
    except (OSError, ValueError, TypeError, KeyError):
        return {"available": False, "reason": "Host-Prüfbericht konnte nicht validiert werden."}
