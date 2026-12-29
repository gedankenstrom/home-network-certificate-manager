#!/usr/bin/env python3
"""Prepare and explicitly execute a bounded, sequential certificate renewal."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "backend"))
from domain_policy import allowed_domain, parse_zones, valid_name

spec = importlib.util.spec_from_file_location("transition", PROJECT / "bin/prepare-pki-transition.py")
transition = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transition)
ACME_HOME = Path("/var/lib/cert-manager/acme")
NPM_ENV = Path("/etc/cert-manager/npm-deploy.env")
AGENT_ENV = Path("/etc/cert-manager/host-agent.env")


def settings(path):
    return {key.strip(): value.strip().strip("\"'") for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#") and "=" in line
            for key, value in [line.split("=", 1)]}


def owned_cert(home, domain, filename, uid=None):
    if not valid_name(domain) or filename not in (domain + ".cer", "fullchain.cer"):
        raise ValueError("Ungültiger Zertifikatspfad.")
    folder = os.open(home / (domain + "_ecc"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or (uid is not None and info.st_uid != uid)):
                raise ValueError("Unsichere Zertifikatsdatei.")
            data = file.read(65537)
            if not data or len(data) > 65536 or b"PRIVATE KEY" in data:
                raise ValueError("Ungültige Zertifikatsdatei.")
            return data
    finally:
        os.close(folder)


def leaf_hash(data):
    return hashlib.sha256(transition.openssl("x509", "-outform", "DER", data=data)).hexdigest()


def plan_data(directory, domains, home, agent, uid=None):
    record = transition.verify(directory)
    if not agent or not valid_name(agent):
        raise ValueError("Gültiger Host-Agent-Name erforderlich.")
    if not domains or len(domains) > 100 or len(set(domains)) != len(domains):
        raise ValueError("1 bis 100 eindeutige Domains erforderlich.")
    entries = []
    for domain in domains:
        if not valid_name(domain) or domain == agent:
            raise ValueError("Ungültige Domain oder Host-Agent. Agent separat erneuern.")
        previous = verify_leaf(home, domain, directory / "current-root.crt", uid)
        entries.append({"domain": domain, "previous_sha256": previous})
    return {"version": 1, "transition": record, "agent_excluded": agent, "entries": entries}


def managed_domains(home, agent, uid=None):
    """Enumerate the complete ACME scope, excluding the separately managed agent."""
    if not valid_name(agent) or home.is_symlink() or not home.is_dir():
        raise ValueError("ACME-Verzeichnis oder Agent-Name ungültig.")
    domains = []
    for folder in sorted(home.glob("*_ecc")):
        domain = folder.name[:-4]
        info = folder.lstat()
        if (not stat.S_ISDIR(info.st_mode) or not valid_name(domain)
                or (uid is not None and info.st_uid != uid)):
            raise ValueError("Unsicherer ACME-Eintrag.")
        config = (folder / (domain + ".conf")).lstat()
        if (not stat.S_ISREG(config.st_mode) or config.st_nlink != 1
                or (uid is not None and config.st_uid != uid)):
            raise ValueError("Unsichere ACME-Konfiguration.")
        if domain != agent:
            domains.append(domain)
    if not domains:
        raise ValueError("Keine verwalteten Domain-Zertifikate gefunden.")
    return domains


def all_plan_data(directory, home, agent, uid=None):
    domains = managed_domains(home, agent, uid)
    return {**plan_data(directory, domains, home, agent, uid), "scope": "all"}


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def trusted_path(path):
    absolute = path.absolute()
    if absolute != absolute.resolve():
        raise ValueError("Symbolische Pfade sind für die Ausführung gesperrt.")
    for item in (absolute, *absolute.parents):
        info = item.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Plan und Übergangsdateien müssen root-geschützt sein.")
    return absolute


def encode(plan):
    return (json.dumps(plan, sort_keys=True, indent=2) + "\n").encode()


def verify_leaf(home, domain, root, uid):
    leaf = owned_cert(home, domain, domain + ".cer", uid)
    chain = owned_cert(home, domain, "fullchain.cer", uid)
    with tempfile.TemporaryDirectory() as temp:
        leaf_file, chain_file = Path(temp) / "leaf", Path(temp) / "chain"
        leaf_file.write_bytes(leaf)
        chain_file.write_bytes(chain)
        transition.openssl("verify", "-purpose", "sslserver", "-verify_hostname", domain,
                           "-CAfile", root, "-untrusted", chain_file, leaf_file)
    return leaf_hash(leaf)


def verify_https(domain, root, expected_hash, connect_host=None):
    """Verify the certificate actually served to clients after NPM deployment."""
    context = ssl.create_default_context(cafile=str(root))
    with socket.create_connection((connect_host or domain, 443), timeout=15) as connection:
        with context.wrap_socket(connection, server_hostname=domain) as tls:
            served = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
    if served != expected_hash:
        raise ValueError("HTTPS liefert nicht das erneuerte Zertifikat.")


def run_entries(entries, home, current_root, new_root, uid, renew, deploy, check, log):
    """Run the same sequential checks in production and the isolated integration lab."""
    def record(data):
        log.write(json.dumps(data) + "\n")
        log.flush()
        os.fsync(log.fileno())

    for entry in entries:
        domain = entry["domain"]
        print("Erneuere:", domain, flush=True)
        record({"domain": domain, "status": "started"})
        try:
            if verify_leaf(home, domain, current_root, uid) != entry["previous_sha256"]:
                raise ValueError("Zertifikat hat sich seit der Planung geändert.")
            renew(domain)
            new_hash = verify_leaf(home, domain, new_root, uid)
            if new_hash == entry["previous_sha256"]:
                raise ValueError("Zertifikat ist unverändert.")
            deploy(domain)
            check(domain, new_root, new_hash)
            outcome = {"domain": domain, "status": "verified", "sha256": new_hash}
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            outcome = {"domain": domain, "status": "failed_or_unverified"}
        record(outcome)
        if outcome["status"] != "verified":
            raise ValueError("Batch gestoppt. Zustand und NPM-Zuordnung prüfen.")


def execute(plan_path, directory):
    if os.geteuid() != 0:
        raise ValueError("Ausführung erfordert root.")
    uid = pwd.getpwnam("cert-manager").pw_uid
    plan_path = trusted_path(plan_path)
    directory = trusted_path(directory)
    for filename in (*transition.FILES, "manifest.json"):
        trusted_path(directory / filename)
    trusted_path(NPM_ENV)
    trusted_path(AGENT_ENV)
    raw = plan_path.read_bytes()
    plan = json.loads(raw)
    digest = hashlib.sha256(raw).hexdigest()
    env = settings(NPM_ENV)
    agent = settings(AGENT_ENV).get("HOST_AGENT_TLS_NAME")
    if (env.get("ACME_HOME") != str(ACME_HOME) or not env.get("CA_BUNDLE")
            or Path(env["CA_BUNDLE"]).read_bytes() != (directory / "trust-bundle.pem").read_bytes()):
        raise ValueError("ACME-Verzeichnis oder Vertrauensbundle stimmt nicht überein.")
    transition.verify(directory)
    domains = [entry["domain"] for entry in plan["entries"]]
    zones = parse_zones(env.get("MANAGED_DOMAIN_SUFFIXES") or env.get("MANAGED_DOMAIN_SUFFIX", ""))
    if not all(allowed_domain(domain, zones) for domain in domains):
        raise ValueError("Domain außerhalb der konfigurierten DNS-Zonen.")
    expected = (all_plan_data(directory, ACME_HOME, agent, uid) if plan.get("scope") == "all"
                else plan_data(directory, domains, ACME_HOME, agent, uid))
    if plan != expected:
        raise ValueError("Plan oder Zertifikate haben sich geändert. Neuen Plan erstellen.")
    print("Geplante Erneuerungen:", ", ".join(domains))
    print("Plan SHA-256:", digest)
    if not sys.stdin.isatty() or input("Bestätigung RENEW und SHA-256: ").strip() != "RENEW " + digest:
        raise ValueError("Erneuerung nicht bestätigt.")
    # A new journal prevents an accidental second execution of this plan.
    journal = plan_path.with_name(plan_path.name + ".results.jsonl")
    fd = os.open(journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as log:
        def renew(domain):
            command = ["systemd-run", "--quiet", "--wait", "--collect",
                       "--property=User=cert-manager", "--property=EnvironmentFile=" + str(NPM_ENV),
                       "--property=TimeoutStartSec=660", "/usr/bin/python3",
                       str(PROJECT / "bin/renew-certificates.py"), "--worker", "--domain", domain]
            result = subprocess.run(command, capture_output=True, timeout=700)
            if result.returncode:
                raise ValueError("Erneuerung fehlgeschlagen.")
        # The existing worker already deploys to NPM.
        run_entries(plan["entries"], ACME_HOME, directory / "current-root.crt",
                    directory / "new-root.crt", uid, renew, lambda domain: None, verify_https, log)
    print("Alle geplanten Zertifikate unter der neuen Root CA geprüft.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    plan = sub.add_parser("plan")
    plan.add_argument("--transition", type=Path, required=True)
    plan.add_argument("--output", type=Path, required=True)
    plan.add_argument("--domain", action="append", required=True)
    plan.add_argument("--acme-home", type=Path, default=ACME_HOME)
    plan.add_argument("--agent-name", required=True)
    all_plan = sub.add_parser("plan-all", help="Alle verwalteten Domain-Zertifikate planen")
    all_plan.add_argument("--transition", type=Path, required=True)
    all_plan.add_argument("--output", type=Path, required=True)
    all_plan.add_argument("--acme-home", type=Path, default=ACME_HOME)
    all_plan.add_argument("--agent-name", required=True)
    run = sub.add_parser("run")
    run.add_argument("--transition", type=Path, required=True)
    run.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action in ("plan", "plan-all"):
            record = (all_plan_data(args.transition, args.acme_home, args.agent_name)
                      if args.action == "plan-all" else
                      plan_data(args.transition, args.domain, args.acme_home, args.agent_name))
            data = encode(record)
            write_new(args.output, data)
            print("Geplante Domain-Zertifikate:", len(record["entries"]))
            print("Plan erstellt. SHA-256:", hashlib.sha256(data).hexdigest())
        else:
            execute(args.plan, args.transition)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("Batch-Vorgang fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
