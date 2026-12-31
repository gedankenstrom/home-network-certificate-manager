"""Forward only the optional HTTPS integration's fixed JSON protocol."""
import json
import socket

SOCKET = "/run/cert-manager-tailscale.sock"
ACTIONS = {"status", "summary", "enable", "disable", "pull", "create", "mode", "remove", "check", "resume", "enroll", "remove_target", "npm_targets",
           "settings", "diagnostics", "save_preferences", "configure_oauth", "verify_oauth", "remove_oauth", "disconnect", "version_info", "version_check", "update_node", "recover_node"}


def request(payload):
    if not isinstance(payload, dict) or payload.get("action") not in ACTIONS:
        raise ValueError("Unbekannte Aktion.")
    data = json.dumps(payload).encode() + b"\n"
    if len(data) > 8192:
        raise ValueError("Anfrage zu groß.")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(330)
        s.connect(SOCKET)
        s.sendall(data)
        with s.makefile("rb") as stream:
            raw = stream.readline(1048577)
    if len(raw) > 1048576 or not raw.endswith(b"\n"):
        raise ValueError("Ungültige Antwort.")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("Ungültige Antwort.")
    return result
