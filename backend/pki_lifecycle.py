"""Validate public CA certificates. No private keys are accepted or read."""
import re
from datetime import datetime, timezone
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pki_policy import lifecycle

PEM = re.compile(rb"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*")


def parse_ca(data):
    if len(data) > 16384 or not PEM.fullmatch(data):
        raise ValueError("Genau ein öffentliches PEM-Zertifikat erforderlich.")
    cert = x509.load_pem_x509_certificate(data)
    if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Zertifikat ist keine CA.")
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            raise ValueError("CA darf keine Zertifikate signieren.")
    except x509.ExtensionNotFound:
        pass
    return cert


def describe(cert):
    key = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key)
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
            "public_key_sha256": digest.finalize().hex().upper(),
            "not_before": cert.not_valid_before_utc, "not_after": cert.not_valid_after_utc}


def chain_valid(root, intermediate):
    try:
        constraints = root.extensions.get_extension_for_class(x509.BasicConstraints).value
        if constraints.path_length is not None and constraints.path_length < 1:
            return False
        root.verify_directly_issued_by(root)
        intermediate.verify_directly_issued_by(root)
        return root != intermediate
    except (ValueError, TypeError, x509.ExtensionNotFound, InvalidSignature, UnsupportedAlgorithm):
        return False


def inspect_pair(root_bytes, intermediate_bytes, now=None):
    root = parse_ca(root_bytes)
    intermediate = parse_ca(intermediate_bytes)
    return lifecycle(describe(root), describe(intermediate), chain_valid(root, intermediate), now)


def migration_plan(current, root_bytes, intermediate_bytes):
    proposed = inspect_pair(root_bytes, intermediate_bytes)
    if not proposed["chain_valid"]:
        raise ValueError("Die vorgeschlagene CA-Kette ist ungültig.")
    if any(proposed[k]["status"] in ("expired", "not_yet_valid") for k in ("root", "intermediate")):
        raise ValueError("Die vorgeschlagenen Zertifikate sind derzeit nicht gültig.")
    root_changed = (current.get("root") or {}).get("fingerprint") != proposed["root"]["fingerprint"]
    old_key = (current.get("root") or {}).get("public_key_sha256")
    new_key = proposed["root"]["public_key_sha256"]
    root_change_type = ("unchanged" if not root_changed else "unknown" if not old_key
                        else "same_key" if old_key == new_key else "new_key")
    intermediate_changed = ((current.get("intermediate") or {}).get("fingerprint")
                            != proposed["intermediate"]["fingerprint"])
    return {"root_changed": root_changed, "root_change_type": root_change_type,
            "intermediate_changed": intermediate_changed,
            "proposed": proposed, "steps": [
                {"name": "Öffentliche CA-Kette prüfen", "status": "done"},
                {"name": "Sicherung und Rückweg vorbereiten", "status": "pending"},
                {"name": "Neuen Vertrauensanker auf Geräten verteilen" if root_changed
                 else "Vertrauensanker bleibt unverändert", "status": "pending" if root_changed else "not_needed"},
                {"name": "CA umstellen und HTTPS prüfen", "status": "pending"},
                {"name": "Zertifikate gezielt erneuern und prüfen", "status": "pending"}],
            "automatic_production_migration": False}
