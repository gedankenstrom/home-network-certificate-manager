#!/usr/bin/env python3
"""Stage an encrypted Intermediate key and public CSR. Never loads a Root key."""
import importlib.util
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import json
import re


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def create(base, host, approval):
    if os.geteuid() != 0:
        raise ValueError("Geschützter Host-Dienst erforderlich.")
    config = host.settings(base, require_candidate=False)
    step = Path(config["step_directory"])
    ca = json.loads(approval.protected(step / "config/ca.json", 0).read_bytes())
    name = ca.get("crt", "")
    if not re.fullmatch(r"/home/step/certs/[A-Za-z0-9_-]+\.crt", name):
        raise ValueError("Nicht unterstützter Intermediate-Pfad.")
    current = approval.protected(step / name.removeprefix("/home/step/"), 0)
    password = approval.protected(Path(config["password_file"]), 0, private=True)
    offline = module("pki-offline-issue.py")
    folder = base / ("issuance-" + secrets.token_hex(16))
    folder.mkdir(mode=0o700)
    try:
        key, csr = folder / "intermediate.key", folder / "request.csr"
        def openssl(*args):
            result = subprocess.run(["openssl", *map(str, args)], capture_output=True,
                                    timeout=90, umask=0o077)
            if result.returncode:
                raise ValueError("Intermediate-Anforderung konnte nicht erstellt werden.")
            return result.stdout
        subject = openssl("x509", "-in", current, "-noout", "-subject", "-nameopt", "compat").decode().strip()
        if not subject.startswith("subject=") or not subject.split("=", 1)[1].strip().startswith("/"):
            raise ValueError("CA-Name wird nicht unterstützt.")
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                "-aes-256-cbc", "-pass", "file:" + str(password), "-out", key)
        openssl("req", "-new", "-key", key, "-passin", "file:" + str(password),
                "-subj", subject.split("=", 1)[1].strip(), "-out", csr)
        if offline.subject(csr, csr=True) != offline.subject(current):
            raise ValueError("CA-Name konnte nicht übernommen werden.")
        offline.csr_key(csr)
        for path in folder.iterdir():
            path.chmod(0o600)
        return {"issuance_id": folder.name.removeprefix("issuance-"),
                "csr": (folder / "request.csr").read_text()}
    except BaseException:
        shutil.rmtree(folder)
        raise


def candidate(base, identifier, intermediate, approval):
    if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier):
        raise ValueError("Ungültige Anforderungskennung.")
    folder = approval.protected(base / ("issuance-" + identifier), 0, directory=True, private=True)
    csr = approval.protected(folder / "request.csr", 0, private=True)
    key = approval.protected(folder / "intermediate.key", 0, private=True)
    offline = module("pki-offline-issue.py")
    details = offline.openssl("x509", "-in", intermediate, "-text", "-noout")
    if (not re.search(rb"CA:TRUE,\s*pathlen:0(?:\D|$)", details)
            or b"X509v3 Key Usage:" not in details or b"Certificate Sign" not in details):
        raise ValueError("Zwischenstelle benötigt CA:TRUE, pathlen:0 und Zertifikatssignatur als Schlüsselverwendung.")
    if offline.csr_key(csr) != offline.cert_key(intermediate):
        raise ValueError("Das Zertifikat passt nicht zur angeforderten Zwischenstelle.")
    if offline.subject(csr, csr=True) != offline.subject(intermediate):
        raise ValueError("Der Name der Zwischenstelle stimmt nicht mit der Anforderung überein.")
    return key


def matching_candidate(base, intermediate, approval):
    """Resolve a missing browser request ID only through a unique verified CSR."""
    matches = []
    for folder in sorted(base.glob("issuance-*")):
        identifier = folder.name.removeprefix("issuance-")
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            continue
        try:
            key = candidate(base, identifier, intermediate, approval)
        except (OSError, ValueError):
            continue
        matches.append((identifier, key))
    if len(matches) > 1:
        raise ValueError("Mehrere passende Anforderungen gefunden. Bitte die ursprüngliche Anforderung auswählen.")
    return matches[0] if matches else None


def resolve_candidate(base, identifier, intermediate, approval):
    """Treat a stale browser ID as a hint only after verifying the certificate."""
    if identifier is None:
        return matching_candidate(base, intermediate, approval)
    if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier):
        raise ValueError("Ungültige Anforderungskennung.")
    try:
        return identifier, candidate(base, identifier, intermediate, approval)
    except (OSError, ValueError):
        match = matching_candidate(base, intermediate, approval)
        if match is None:
            raise
        return match
