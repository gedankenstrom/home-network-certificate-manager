"""Forward fixed PKI approval and execution operations to the local service."""
import json
import re
import socket

SOCKET = "/run/cert-manager-pki-approval.sock"

ISSUE_ERRORS = {
    "issue_backup": "Die geprüfte Sicherung oder der Erneuerungsplan fehlt oder ist veraltet. Bitte zuerst eine aktuelle Sicherung prüfen lassen.",
    "issue_signer": "Der konfigurierte Root-Schlüssel passt nicht zur aktuellen Root. Bitte den Signierer prüfen lassen.",
    "issue_lifetime": "Die konfigurierte Laufzeit reicht nicht aus. Bitte die Root- und Intermediate-Laufzeiten prüfen lassen.",
    "issue_escrow": "Die verschlüsselte Root-Sicherung ist nicht verfügbar. Bitte das getrennte Sicherungsziel und den age-Empfänger prüfen lassen.",
    "issue_openssl": "Die Signatur konnte nicht erstellt werden. Bitte Schlüssel, Passwortdatei und CA-Profil prüfen lassen.",
    "issue_config": "Die geschützte Ausstellungskonfiguration ist unvollständig oder ungültig. Bitte die Host-Konfiguration prüfen lassen.",
}

class IssuanceFailure(ValueError):
    pass

PREPARATION_ERRORS = {"prepare_busy", "prepare_key", "prepare_backup", "prepare_chain",
                      "prepare_inventory", "prepare_host"}


class PreparationFailure(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def request(action, confirmation="", trust_confirmation="", root="", intermediate="", issuance_id=None, mode="", confirmed=False, receipt="", public_key=""):
    if action not in ("preview", "approve", "execution-status", "progress", "execute", "prepare", "csr-create", "csr-status", "baseline-refresh", "renewal-preflight"):
        raise ValueError()
    payload = {"action": action}
    if action == "baseline-refresh":
        if (confirmed is not True or not isinstance(receipt, str) or not isinstance(public_key, str)
                or not 1 <= len(receipt) <= 4096 or not 1 <= len(public_key) <= 4096):
            raise ValueError()
        payload.update(receipt=receipt, public_key=public_key, confirmed=True)
    if action == "prepare":
        if (confirmation or trust_confirmation or not isinstance(root, str) or
                not isinstance(intermediate, str) or not 1 <= len(root) <= 16384 or
                not 1 <= len(intermediate) <= 16384):
            raise ValueError()
        payload.update(root=root, intermediate=intermediate)
        if issuance_id is not None:
            if not isinstance(issuance_id, str) or not re.fullmatch(r"[0-9a-f]{32}", issuance_id):
                raise ValueError()
            payload["issuance_id"] = issuance_id
    if action == "csr-create":
        if confirmed is not True:
            raise ValueError()
        payload["confirmed"] = True
    if action == "execute":
        if not re.fullmatch(r"EXECUTE [0-9a-f]{64}", confirmation) or trust_confirmation:
            raise ValueError()
        payload["confirmation"] = confirmation
    if action == "approve":
        if (not re.fullmatch(r"APPROVE [0-9a-f]{64}", confirmation) or
                not re.fullmatch(r"(?:TRUST [0-9A-F]{64})?", trust_confirmation)):
            raise ValueError()
        payload.update(confirmation=confirmation, trust_confirmation=trust_confirmation)
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(185)
        connection.connect(SOCKET)
        connection.sendall(json.dumps(payload).encode() + b"\n")
        with connection.makefile("rb") as stream:
            raw = stream.readline(40001)
    if len(raw) > 40000 or not raw.endswith(b"\n"):
        raise ValueError()
    result = json.loads(raw)
    if action == "prepare" and isinstance(result, dict) and result.get("error") in PREPARATION_ERRORS:
        raise PreparationFailure(result["error"])
    if action == "issue" and isinstance(result, dict) and result.get("error") in ISSUE_ERRORS:
        raise IssuanceFailure(ISSUE_ERRORS[result["error"]])
    if not isinstance(result, dict) or "error" in result:
        raise ValueError()
    return result
