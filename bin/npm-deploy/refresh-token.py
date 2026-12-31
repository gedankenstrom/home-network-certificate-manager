#!/usr/bin/env python3

import json
import os
import tempfile
import urllib.request
import urllib.error
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from secure_http import open_no_redirect, require_secure_service_url

BASE_URL = os.environ.get("NPM_API_BASE_URL", "http://127.0.0.1:81/api").rstrip("/")

CONFIG = Path(os.environ.get("NPM_DEPLOY_CONFIG_DIR", Path.home() / ".config" / "npm-deploy"))
TOKEN_FILE = Path(os.environ.get("NPM_TOKEN_FILE", CONFIG / "token"))
CREDENTIALS = Path(os.environ.get("NPM_CREDENTIALS_FILE", CONFIG / "credentials"))


def load_credentials():
    values = {}

    for line in CREDENTIALS.read_text().splitlines():
        line = line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()

    if not values.get("NPM_IDENTITY") or not values.get("NPM_SECRET"):
        raise RuntimeError("NPM-Zugangsdaten fehlen.")

    return values


def api_request(path, method="GET", token=None, payload=None):
    require_secure_service_url(BASE_URL)
    headers = {"Accept": "application/json"}

    if token:
        headers["Authorization"] = f"Bearer {token}"

    data = None

    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        BASE_URL + path,
        data=data,
        headers=headers,
        method=method
    )

    with open_no_redirect(request, timeout=15, use_proxy=False) as response:
        return json.loads(response.read())


def save_token(token):
    fd, temporary = tempfile.mkstemp(dir=CONFIG)

    try:
        os.fchmod(fd, 0o600)

        with os.fdopen(fd, "w") as file:
            file.write(token + "\n")
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary, TOKEN_FILE)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    credentials = load_credentials()
    token = None

    if TOKEN_FILE.exists():
        try:
            old_token = TOKEN_FILE.read_text().strip()
            result = api_request("/tokens", token=old_token)
            token = result["token"]
            print("Vorhandenes Token erfolgreich erneuert.")

        except Exception:
            print("Vorhandenes Token nicht erneuerbar. Neuer Login.")

    if not token:
        result = api_request(
            "/tokens",
            method="POST",
            payload={
                "identity": credentials["NPM_IDENTITY"],
                "secret": credentials["NPM_SECRET"],
                "scope": "user"
            }
        )

        token = result["token"]
        print("Neues NPM-Token erfolgreich angefordert.")

    if not isinstance(token, str) or token.count(".") != 2:
        raise RuntimeError("NPM hat kein gültiges JWT geliefert.")

    save_token(token)
    print("Token sicher gespeichert.")
    print("Ablaufdatum:", result["expires"])


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FEHLER:", error)
        raise SystemExit(1)
