#!/usr/bin/env python3
"""Prepare CA variants only inside a freshly created, marked integration lab."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile


def prepare(work, mode, lab):
    work = Path(work)
    if (os.geteuid() != 0 or work != work.resolve() or work.parent != Path("/root")
            or not re.fullmatch(r"hnc-pki-lab-integration-[0-9a-f]{32}", work.name)
            or work.stat().st_uid != 0 or work.stat().st_mode & 0o077
            or json.loads((work / "lab.json").read_text()) != {"id": work.name.rsplit("-", 1)[1]}
            or mode not in ("intermediate", "renew-root")):
        raise ValueError("Nur ein eindeutig markiertes, geschütztes Integrationslabor ist zulässig.")
    original = work / "step"
    candidate = work / "candidate"
    password = "file:" + str(work / "password")
    root = original / "certs/root_ca.crt"
    root_key = original / "secrets/root_ca_key"
    run = lab.command
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        temp = Path(temporary)
        new_root = temp / "root.crt"
        if mode == "renew-root":
            run("openssl", "x509", "-in", root, "-x509toreq", "-signkey", root_key,
                "-passin", password, "-out", temp / "root.csr")
            ext = temp / "root.ext"
            ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:1\n"
                           "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
            run("openssl", "x509", "-req", "-in", temp / "root.csr", "-signkey", root_key,
                "-passin", password, "-set_serial", "0x" + secrets.token_hex(16),
                "-days", "3650", "-sha256", "-extfile", ext, "-out", new_root)
        else:
            shutil.copyfile(root, new_root)
        key, csr, intermediate = temp / "intermediate.key", temp / "intermediate.csr", temp / "intermediate.crt"
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-aes-256-cbc", "-pass", password, "-out", key)
        run("openssl", "req", "-new", "-key", key, "-passin", password,
            "-subj", "/CN=HNC Integration Intermediate", "-out", csr)
        ext = temp / "intermediate.ext"
        ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                       "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
                       "authorityKeyIdentifier=keyid:always\n")
        run("openssl", "x509", "-req", "-in", csr, "-CA", new_root, "-CAkey", root_key,
            "-passin", password, "-set_serial", "0x" + secrets.token_hex(16),
            "-days", "30", "-sha256", "-extfile", ext, "-out", intermediate)
        run("openssl", "verify", "-check_ss_sig", "-CAfile", new_root, new_root)
        run("openssl", "verify", "-CAfile", new_root, intermediate)
        old_pub = run("openssl", "x509", "-in", root, "-pubkey", "-noout").stdout
        new_pub = run("openssl", "x509", "-in", new_root, "-pubkey", "-noout").stdout
        if old_pub != new_pub or (mode == "renew-root" and root.read_bytes() == new_root.read_bytes()):
            raise ValueError("Root-Szenario stimmt nicht.")
        for src, dst in ((new_root, candidate / "certs/root_ca.crt"),
                         (intermediate, candidate / "certs/intermediate_ca.crt"),
                         (key, candidate / "secrets/intermediate_ca_key"),
                         (root_key, candidate / "secrets/root_ca_key")):
            lab.atomic_write(dst, src.read_bytes())
    lab.validate_candidate(work)
