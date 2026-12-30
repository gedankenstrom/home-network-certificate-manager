#!/usr/bin/env python3
"""Prepare public CA transition artifacts without changing any service."""
import argparse
import email.utils
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

PEM = re.compile(rb"\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*")
FILES = ("current-root.crt", "new-root.crt", "new-intermediate.crt", "trust-bundle.pem")


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *map(str, args)], input=data,
                            capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("OpenSSL-Prüfung fehlgeschlagen.")
    return result.stdout


def public_ca(path):
    with path.open("rb") as file:
        data = file.read(16385)
    if len(data) > 16384 or not PEM.fullmatch(data):
        raise ValueError("Genau ein öffentliches PEM-Zertifikat erforderlich.")
    details = openssl("x509", "-noout", "-text", data=data)
    if b"CA:TRUE" not in details or (b"X509v3 Key Usage:" in details
                                      and b"Certificate Sign" not in details):
        raise ValueError("Zertifikat ist keine signierende CA.")
    return openssl("x509", "-outform", "PEM", data=data)


def fingerprint(pem):
    return hashlib.sha256(openssl("x509", "-outform", "DER", data=pem)).hexdigest().upper()


def validate(current, new, intermediate):
    # Temporary files contain public certificates only.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        paths = [Path(tmp) / name for name in FILES[:3]]
        for path, data in zip(paths, (current, new, intermediate)):
            path.write_bytes(data)
        old_path, new_path, inter_path = paths
        for root in (old_path, new_path):
            names = openssl("x509", "-in", root, "-noout", "-subject", "-issuer",
                            "-nameopt", "RFC2253").decode().splitlines()
            if len(names) != 2 or names[0].split("=", 1)[-1] != names[1].split("=", 1)[-1]:
                raise ValueError("Root CA muss selbstsigniert sein.")
            openssl("verify", "-check_ss_sig", "-CAfile", root, root)
        openssl("verify", "-CAfile", new_path, inter_path)
        def expiry(path):
            value = openssl("x509", "-in", path, "-noout", "-enddate").decode().strip().split("=", 1)[1]
            return email.utils.parsedate_to_datetime(value)
        root_expiry, intermediate_expiry = expiry(new_path), expiry(inter_path)
        if intermediate_expiry > root_expiry:
            # Existing chains can be issued one second apart. Only tolerate
            # that rounding difference for an unchanged root. Trust still
            # expires at the root's notAfter.
            import datetime
            same_root = fingerprint(current) == fingerprint(new)
            if not same_root or intermediate_expiry - root_expiry > datetime.timedelta(seconds=1):
                raise ValueError("Intermediate darf nicht länger als die Root gelten.")
        if fingerprint(new) == fingerprint(intermediate):
            raise ValueError("Root und Intermediate müssen verschieden sein.")


def artifacts(current, new, intermediate):
    validate(current, new, intermediate)
    bundle = current if fingerprint(current) == fingerprint(new) else current + new
    return dict(zip(FILES, (current, new, intermediate, bundle)))


def manifest(files):
    return {"version": 1, "current_root_sha256": fingerprint(files["current-root.crt"]),
            "new_root_sha256": fingerprint(files["new-root.crt"]),
            "new_intermediate_sha256": fingerprint(files["new-intermediate.crt"]),
            "files_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}


def prepare(current, new, intermediate, output):
    files = artifacts(*(public_ca(path) for path in (current, new, intermediate)))
    record = manifest(files)
    output.mkdir(mode=0o700)  # Never overwrite an existing transition.
    for name, data in files.items():
        with (output / name).open("xb") as file:
            file.write(data)
    with (output / "manifest.json").open("x", encoding="utf-8") as file:
        json.dump(record, file, indent=2)
        file.write("\n")
    return record


def verify(directory):
    record = json.loads((directory / "manifest.json").read_text())
    files = artifacts(*(public_ca(directory / name) for name in FILES[:3]))
    if (directory / "trust-bundle.pem").read_bytes() != files["trust-bundle.pem"] or record != manifest(files):
        raise ValueError("Übergangsdateien stimmen nicht mit dem Manifest überein.")
    # Detect byte changes even if the PEM decoder would normalize them.
    if any((directory / name).read_bytes() != data for name, data in files.items()):
        raise ValueError("Übergangsdateien wurden verändert.")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("prepare")
    for name in ("current-root", "new-root", "new-intermediate", "output"):
        create.add_argument("--" + name, type=Path, required=True)
    check = sub.add_parser("verify")
    check.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        record = (prepare(args.current_root, args.new_root, args.new_intermediate, args.output)
                  if args.action == "prepare" else verify(args.directory))
        print("Root bisher:", record["current_root_sha256"])
        print("Root neu:", record["new_root_sha256"])
        print("Öffentliche Übergangsdateien geprüft. Keine Dienste geändert.")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("Vorbereitung fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
