#!/usr/bin/env python3
"""Read-only host checks for the approved CA migration certificate batch."""
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import ssl
import subprocess
import sys
from urllib.parse import urlsplit


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


host = module("pki-host-migration.py")
batch = module("pki-renew-batch.py")
npm = module("pki-npm-bindings.py")


readonly = module("npm_readonly.py")
endpoint = readonly.endpoint
get_json = readonly.get_json
read_token = readonly.read_token


def local_https_target(env):
    """Optionally verify a local proxy address while retaining the domain as TLS SNI."""
    value = env.get("PKI_HTTPS_CONNECT_IP", "").strip()
    if not value:
        return None
    address = ipaddress.ip_address(value)
    result = subprocess.run(["ip", "-j", "address", "show"], capture_output=True,
                            text=True, timeout=15, check=True)
    local = {item["local"] for interface in json.loads(result.stdout)
             for item in interface.get("addr_info", []) if "local" in item}
    if str(address) not in local:
        raise ValueError("HTTPS-Prüfadresse muss eine lokale Host-Adresse sein.")
    return str(address)


def inspect_batch(base, require_approval=True):
    config, plan, plan_hash, _, _, _, _ = host.check(base, require_approval=require_approval)
    uid = pwd.getpwnam("cert-manager").pw_uid
    host.approval.protected(batch.NPM_ENV, 0)
    host.approval.protected(batch.AGENT_ENV, 0)
    env = batch.settings(batch.NPM_ENV)
    agent = batch.settings(batch.AGENT_ENV).get("HOST_AGENT_TLS_NAME")
    directory = Path(plan["paths"]["transition"])
    domains = plan["domains"]
    if (env.get("ACME_HOME") != str(batch.ACME_HOME) or not env.get("CA_BUNDLE")
            or Path(env["CA_BUNDLE"]).read_bytes() not in ((directory / "trust-bundle.pem").read_bytes(),
                                                           (directory / "current-root.crt").read_bytes())):
        raise ValueError("ACME-Verzeichnis oder Vertrauensbundle stimmt nicht überein.")
    zones = batch.parse_zones(env.get("MANAGED_DOMAIN_SUFFIXES") or env.get("MANAGED_DOMAIN_SUFFIX", ""))
    if not all(batch.allowed_domain(domain, zones) for domain in domains):
        raise ValueError("Domain außerhalb der verwalteten Zonen.")
    expected = batch.all_plan_data(directory, batch.ACME_HOME, agent, uid)
    if expected != json.loads(Path(plan["paths"]["batch"]).read_bytes()):
        raise ValueError("Zertifikatsbestand stimmt nicht mit dem freigegebenen Gesamtplan überein.")
    url = endpoint(env["NPM_URL"])
    token = read_token(Path(env["NPM_TOKEN_FILE"]), uid)
    mapping = npm.read_bindings(domains, lambda path: get_json(url, token, path),
                                lambda domain: batch.allowed_domain(domain, zones))
    target = local_https_target(env)
    for entry in expected["entries"]:
        batch.verify_https(entry["domain"], directory / "current-root.crt", entry["previous_sha256"], target)
    return {"plan_sha256": plan_hash, "npm_bindings": mapping}


def main():
    if len(sys.argv) != 2 or sys.argv[1] != "check" or os.geteuid() != 0:
        print("Verwendung als root: pki-host-batch-preflight.py check", file=sys.stderr)
        return 1
    try:
        result = inspect_batch(host.BASE)
        print("Geprüfte NPM-Zuordnungen:", len(result["npm_bindings"]))
        print("Plan SHA-256:", result["plan_sha256"])
        print("PKI_HOST_BATCH_VORPRUEFUNG_OK: Nur gelesen. Keine Dienste geändert.")
        return 0
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException, subprocess.SubprocessError) as error:
        print("Batch-Vorprüfung fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
