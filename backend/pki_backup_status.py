"""Read the public backup journal without depending on the host agent."""
import json
import os
from pathlib import Path
import re
import stat

FOLDER = Path("/run/hnc-backup-status")
PHASES = ("idle", "queued", "checking", "stopping", "copying", "restarting",
          "encrypting", "verifying", "ready", "failed")


def read_status(folder=FOLDER):
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Unsicherer Statusordner.")
    try:
        fd = os.open(folder / "state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {"phase": "idle"}
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or info.st_nlink != 1 or info.st_size > 4096):
            raise ValueError("Unsicherer Status.")
        data = json.loads(stream.read(4097))
    if data.get("phase") not in PHASES:
        raise ValueError("Ungültiger Status.")
    result = {"phase": data["phase"]}
    if type(data.get("updated")) is int:
        result["updated"] = data["updated"]
    if re.fullmatch(r"[0-9a-f]{32}", str(data.get("request_id", ""))):
        result["request_id"] = data["request_id"]
    if isinstance(data.get("services_restored"), bool):
        result["services_restored"] = data["services_restored"]
    if data["phase"] == "failed" and data.get("detail") in ("start", "backup", "recovery", "interrupted"):
        result["detail"] = data["detail"]
    if data["phase"] == "ready":
        if re.fullmatch(r"age1[a-z0-9]{58}", str(data.get("recipient", ""))):
            result["recipient"] = data["recipient"]
        if re.fullmatch(r"[0-9a-f]{64}", str(data.get("archive_sha256", ""))):
            result["archive_sha256"] = data["archive_sha256"]
    return result
