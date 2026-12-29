"""Optional client for the isolated lab controller. No Docker access."""
import json
import os
import socket

SOCKET = os.environ.get("PKI_LAB_SOCKET", "")


def request(action, **values):
    if not SOCKET:
        raise RuntimeError("Laborsteuerung ist deaktiviert.")
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(190 if action in ("approval-preview", "approve") else 20)
        connection.connect(SOCKET)
        connection.sendall(json.dumps({"action": action, **values}).encode() + b"\n")
        with connection.makefile("rb") as stream:
            raw = stream.readline(8193)
    if len(raw) > 8192 or not raw.endswith(b"\n"):
        raise RuntimeError("Ungültige Laborantwort.")
    data = json.loads(raw)
    if not isinstance(data, dict) or "error" in data:
        raise RuntimeError("Laboranfrage fehlgeschlagen.")
    return data
