#!/usr/bin/env python3
"""Keep a newly initialized Step intermediate within its root's lifetime."""
import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile


def openssl(*args):
    result = subprocess.run(["openssl", *map(str, args)], capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError("OpenSSL-Prüfung fehlgeschlagen.")
    return result.stdout


def expires(path):
    value = openssl("x509", "-in", path, "-noout", "-enddate").decode().strip()
    return parsedate_to_datetime(value.split("=", 1)[1])


def normalize(step, password):
    root = step / "certs/root_ca.crt"
    intermediate = step / "certs/intermediate_ca.crt"
    if expires(intermediate) <= expires(root):
        return False
    root_key = step / "secrets/root_ca_key"
    intermediate_key = step / "secrets/intermediate_ca_key"
    if not root_key.is_file():
        raise ValueError("Root-Schlüssel fehlt. Zwischenstelle offline mit kürzerer Laufzeit signieren.")
    days = min(1825, (expires(root) - datetime.now(timezone.utc)).days - 1)
    if days < 1:
        raise ValueError("Root-Laufzeit reicht nicht aus.")
    passin = "file:" + str(password)
    for cert, key in ((root, root_key), (intermediate, intermediate_key)):
        if openssl("x509", "-in", cert, "-pubkey", "-noout") != openssl(
                "pkey", "-in", key, "-passin", passin, "-pubout"):
            raise ValueError("CA-Schlüssel passt nicht zum Zertifikat.")
    original = intermediate.stat()
    if not stat.S_ISREG(original.st_mode) or original.st_nlink != 1 or intermediate.is_symlink():
        raise ValueError("Intermediate-Datei ist nicht eindeutig.")
    with tempfile.TemporaryDirectory(dir=intermediate.parent) as tmp:
        folder = Path(tmp)
        csr, ext, cert = (folder / name for name in ("request.csr", "extensions", "signed.crt"))
        ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                       "keyUsage=critical,keyCertSign,cRLSign\n"
                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
        openssl("x509", "-x509toreq", "-in", intermediate, "-signkey", intermediate_key,
                "-passin", passin, "-out", csr)
        openssl("x509", "-req", "-in", csr, "-CA", root, "-CAkey", root_key,
                "-passin", passin, "-set_serial", "0x" + secrets.token_hex(16),
                "-days", days, "-extfile", ext, "-out", cert)
        openssl("verify", "-CAfile", root, cert)
        if expires(cert) > expires(root):
            raise ValueError("Zwischenstelle überschreitet die Root-Laufzeit.")
        os.chown(cert, original.st_uid, original.st_gid)
        os.chmod(cert, stat.S_IMODE(original.st_mode))
        with cert.open("rb") as file:
            os.fsync(file.fileno())
        os.replace(cert, intermediate)
        fd = os.open(intermediate.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--step-directory", type=Path, required=True)
    parser.add_argument("--password-file", type=Path, required=True)
    args = parser.parse_args()
    try:
        changed = normalize(args.step_directory, args.password_file)
        print("Initiale Zwischenstellen-Laufzeit angepasst." if changed else "CA-Laufzeiten geprüft.")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, "CA-Laufzeitprüfung fehlgeschlagen: " + type(error).__name__ + "\n")
