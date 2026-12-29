#!/usr/bin/env python3
"""Rehearse CA rotation, Technitium DNS-01 and NPM deployment in disposable containers."""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

PROJECT = Path(__file__).resolve().parents[1]
LABEL = "org.home-network-certificate-manager.pki-integration"
ZONE = "hnc-pki.test"
DOMAINS = ("one." + ZONE, "two." + ZONE)
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def failure_phase(stage):
    for prefix, code in (
        ("Testnetz", "DNS"), ("NPM initialisieren", "NPM_SETUP"),
        ("Labor-CA", "CA_START"), ("DNS-01-Ausstellung", "ISSUE"),
        ("NPM-Deployment", "DEPLOY"), ("Zertifikatssicherung", "BACKUP"),
        ("CA-Wechsel", "ROTATE"), ("Erneuerung", "RENEW"),
        ("Snapshot", "BACKUP"), ("Wiederherstellung", "RESTORE"),
    ):
        if stage.startswith(prefix):
            return code
    return "PREFLIGHT"


def module(filename):
    spec = importlib.util.spec_from_file_location(filename, PROJECT / "bin" / filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def check_approved_source(source, plan, grant):
    """Bind the disposable integration run to the reviewed lab inputs."""
    approval = module("pki-production-approval.py")
    record = approval.check_approval(plan, grant, 0)
    paths = record["paths"]
    if (Path(paths["ca_config"]) != source / "step/config/ca.json" or
            Path(paths["current_root"]) != source / "step/certs/root_ca.crt"):
        raise ValueError("Freigabe gehört nicht zur Labor-CA.")
    candidate, intermediate, _ = lab.validate_candidate(source)
    fingerprint = lambda path: approval.transition.fingerprint(approval.transition.public_ca(path))
    transition_record = record["transition"]
    if (fingerprint(candidate) != transition_record["new_root_sha256"] or
            fingerprint(intermediate) != transition_record["new_intermediate_sha256"]):
        raise ValueError("Labor-Kandidaten stimmen nicht mit der Freigabe überein.")
    return record


lab = module("pki-lab.py")
transition = module("prepare-pki-transition.py")
batch = module("pki-renew-batch.py")
vault = module("pki-snapshot-backup.py")
certificate_store = module("pki-certificate-store.py")
npm_bindings = module("pki-npm-bindings.py")
maintenance_gate = module("pki-maintenance-gate.py")
agent_certificate = module("pki-agent-certificate.py")
host_batch = module("pki-host-batch-preflight.py")
migration_journal = module("pki-migration-journal.py")
coordinator = module("pki-migration-coordinator.py")


def docker(*args, check=True, timeout=180, env=None):
    result = subprocess.run(["docker", *map(str, args)], capture_output=True,
                            timeout=timeout, env=env)
    if check and result.returncode:
        raise RuntimeError("Docker-Vorgang fehlgeschlagen (Exit " + str(result.returncode) + ").")
    return result


def request(base, path, payload=None, token=None, form=False, method=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if payload is not None:
        headers["Content-Type"] = ("application/x-www-form-urlencoded" if form
                                   else "application/json")
        data = (urllib.parse.urlencode(payload) if form else json.dumps(payload)).encode()
    with OPENER.open(urllib.request.Request(base + path, data=data, headers=headers,
                                           method=method), timeout=15) as response:
        return json.load(response)


def dns_api(base, path, **params):
    result = request(base, "/api/" + path, params, form=True)
    if result.get("status") != "ok":
        raise RuntimeError("Technitium-Anfrage fehlgeschlagen.")
    return result


def wait(check):
    for _ in range(90):
        try:
            return check()
        except (OSError, ValueError, RuntimeError, urllib.error.URLError):
            time.sleep(2)
    raise RuntimeError("Testdienst wurde nicht rechtzeitig bereit.")


def inspect(name):
    return json.loads(docker("inspect", name).stdout)[0]


def port(name, number):
    return int(docker("port", name, str(number) + "/tcp").stdout.decode().strip().split(":")[-1])


def address(name, network):
    return inspect(name)["NetworkSettings"]["Networks"][network]["IPAddress"]


def tls_leaf(port_number, domain, root):
    context = ssl.create_default_context(cafile=str(root))
    with socket.create_connection(("127.0.0.1", port_number), timeout=8) as raw:
        with context.wrap_socket(raw, server_hostname=domain) as tls:
            der = tls.getpeercert(binary_form=True)
            tls.sendall(("GET /health HTTP/1.1\r\nHost: " + domain
                         + "\r\nConnection: close\r\n\r\n").encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            if response.status != 200:
                raise RuntimeError("HTTPS-Weiterleitung fehlgeschlagen.")
            import hashlib
            return hashlib.sha256(der).hexdigest()


def check_tls(port_number, domain, root, expected):
    for _ in range(30):
        try:
            if tls_leaf(port_number, domain, root) == expected:
                return
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            pass
        time.sleep(2)
    raise ValueError("NPM liefert das erwartete Zertifikat nicht per HTTPS.")


def protect_copy(root):
    """Restrict the offline test copy without changing the original service files."""
    for parent, directories, files in os.walk(root, followlinks=False):
        for path in [Path(parent), *(Path(parent) / n for n in directories + files)]:
            info = path.lstat()
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise ValueError("Snapshot enthält einen Link oder Sonderdatei.")
            path.chmod(0o700 if stat.S_ISDIR(info.st_mode) else 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    drills = parser.add_mutually_exclusive_group()
    drills.add_argument("--restore-drill", action="store_true",
                        help="Isolierte Wiederherstellung von CA, NPM, DNS und ACME testen")
    drills.add_argument("--rollback-drill", action="store_true",
                        help="Fehler nach dem ersten Batch-Zertifikat und Labor-Rückweg testen")
    parser.add_argument("--systemd-agent", action="store_true", help="Labor-Agent als temporären Systemd-Dienst prüfen")
    parser.add_argument("--coordinator-drill", action="store_true", help="Neuen Host-Koordinator im Labor prüfen")
    parser.add_argument("--host-adapter-drill", action="store_true",
                        help="Host-Wechsellogik mit isolierten Systemd-Laborarbeitern prüfen")
    parser.add_argument("--ca-scenario", choices=("rotation", "intermediate", "renew-root"), default="rotation",
                        help="Isoliertes CA-Szenario für den Host-Rückwegtest")
    parser.add_argument("--confirm-lab", help="SHA-256-Fingerabdruck der Labor-Root-CA")
    parser.add_argument("--approval-plan", type=Path)
    parser.add_argument("--approval", type=Path)
    args = parser.parse_args()
    if args.systemd_agent and not args.rollback_drill:
        parser.error("--systemd-agent erfordert --rollback-drill.")
    if args.coordinator_drill and not args.rollback_drill:
        parser.error("--coordinator-drill erfordert --rollback-drill.")
    if args.host_adapter_drill and (not args.rollback_drill or args.coordinator_drill):
        parser.error("--host-adapter-drill erfordert --rollback-drill ohne --coordinator-drill.")
    if args.ca_scenario != "rotation" and (not args.host_adapter_drill or not args.apply):
        parser.error("--ca-scenario erfordert --apply --rollback-drill --host-adapter-drill.")
    if bool(args.approval_plan) != bool(args.approval):
        raise ValueError("Plan und Freigabe müssen gemeinsam angegeben werden.")
    if os.geteuid() != 0 or (not args.confirm_lab and not sys.stdin.isatty()):
        raise ValueError("Root und interaktives Terminal oder Laborbestätigung erforderlich.")
    for executable in ("docker", "openssl", "curl", "jq", "bash"):
        if not shutil.which(executable):
            raise ValueError("Voraussetzung fehlt: " + executable)
    if args.restore_drill:
        for executable in ("age", "age-keygen"):
            if not shutil.which(executable):
                raise ValueError("Voraussetzung fehlt: " + executable)
    docker("info", "--format", "{{.ServerVersion}}")
    source = lab.lab_path("/root/hnc-pki-lab")
    source_data = lab.load_lab(source)
    lab.container_info(source, source_data)
    if json.loads((source / "step/config/ca.json").read_text()).get("root") != "/home/step/certs/root_ca.crt":
        raise ValueError("Labor muss zuerst zurückgestellt werden.")
    candidate, _, _ = lab.validate_candidate(source)
    if args.approval_plan:
        check_approved_source(source, args.approval_plan, args.approval)
    if not args.apply:
        print("Erstellt getrennte Testcontainer für Step-CA, Technitium und NPM.")
        print("Prüft Ausstellung, NPM-HTTPS, CA-Wechsel und erneutes Deployment.")
        print("Mit --apply starten.")
        return 0
    fingerprint = lab.command("openssl", "x509", "-in", candidate, "-noout",
                              "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
    if args.confirm_lab:
        if args.confirm_lab != fingerprint:
            raise ValueError("Labor-Fingerabdruck stimmt nicht überein.")
    elif input("Isolierten Integrationstest mit TEST bestätigen: ").strip() != "TEST":
        raise ValueError("Test nicht bestätigt.")

    ident = uuid.uuid4().hex
    work = Path("/root") / ("hnc-pki-lab-integration-" + ident)
    network = "hnc-pki-integration-" + ident
    names = {key: "hnc-pki-" + key + "-" + ident for key in ("dns", "npm", "ca", "client")}
    created = []
    network_created = False
    backup = None
    snapshot = None
    domain_snapshot_digest = None
    saved_bindings = None
    agent_process = None
    agent_unit = None
    success = False
    recovery_failed = False
    stage = "Labor vorbereiten"
    work.mkdir(mode=0o700)

    def start(key, *options):
        name = names[key]
        docker("run", "-d", "--name", name, "--label", LABEL + "=" + ident, *options)
        created.append(name)
        return name

    try:
        with lab.lab_lock(source):
            if args.approval_plan:
                check_approved_source(source, args.approval_plan, args.approval)
            source_config = json.loads((source / "step/config/ca.json").read_text())
            if (source_config.get("root"), source_config.get("crt"), source_config.get("key")) != (
                    "/home/step/certs/root_ca.crt", "/home/step/certs/intermediate_ca.crt",
                    "/home/step/secrets/intermediate_ca_key"):
                raise ValueError("Laborstand wurde verändert.")
            for name in ("config", "certs", "secrets", "templates"):
                folder = source / "step" / name
                if folder.exists():
                    # The source can retain inactive files from earlier lab rotations.
                    # Its active configuration was checked above to use the standard paths.
                    ignore = (shutil.ignore_patterns("hnc-lab-new-root.crt", "hnc-lab-new-intermediate.crt",
                                                    "hnc-lab-new-intermediate-key")
                              if name in ("certs", "secrets") else None)
                    shutil.copytree(folder, work / "step" / name, symlinks=True, ignore=ignore)
            shutil.copytree(source / "candidate", work / "candidate", symlinks=True)
            shutil.copy2(source / "password", work / "password")
        lab.private_write(work / "lab.json", json.dumps({"id": ident}).encode())
        if args.ca_scenario != "rotation":
            module("pki-lab-ca-scenario.py").prepare(work, args.ca_scenario, lab)
        transition.prepare(work / "step/certs/root_ca.crt", work / "candidate/certs/root_ca.crt",
                           work / "candidate/certs/intermediate_ca.crt", work / "transition")
        if args.ca_scenario == "intermediate":
            if (work / "step/certs/root_ca.crt").read_bytes() != (work / "candidate/certs/root_ca.crt").read_bytes():
                raise ValueError("Root wurde beim Zwischenstellen-Test verändert.")
            if (work / "step/certs/intermediate_ca.crt").read_bytes() == (work / "candidate/certs/intermediate_ca.crt").read_bytes():
                raise ValueError("Zwischenstelle wurde nicht erneuert.")
            print("Zwischenstellen-Szenario: Root bytegleich, neue Zwischenstelle geprüft.", flush=True)
        elif args.ca_scenario == "renew-root":
            print("Root-Verlängerung: neuer Root-Nachweis mit gleichem Schlüssel geprüft.", flush=True)
        (work / "acme").mkdir(mode=0o700)
        (work / "export").mkdir(mode=0o700)
        (work / "npm-data").mkdir(mode=0o700)
        (work / "npm-le").mkdir(mode=0o700)
        (work / "dns-data").mkdir(mode=0o700)
        stage = "Testnetz und DNS starten"
        docker("network", "create", "--label", LABEL + "=" + ident, network)
        network_created = True
        dns = start("dns", "--network", network, "-p", "127.0.0.1::5380",
                    "-v", str(work / "dns-data") + ":/etc/dns",
                    "technitium/dns-server:latest")
        dns_base = "http://127.0.0.1:" + str(port(dns, 5380))
        dns_password = secrets.token_hex(24)
        def dns_login():
            return dns_api(dns_base, "user/login", user="admin", **{"pass": "admin"})["token"]
        dns_token = wait(dns_login)
        dns_api(dns_base, "user/changePassword", token=dns_token, newPass=dns_password,
                **{"pass": "admin"})
        dns_token = dns_api(dns_base, "user/login", user="admin", **{"pass": dns_password})["token"]
        dns_api(dns_base, "zones/create", token=dns_token, zone=ZONE, type="Primary")
        for domain in DOMAINS:
            dns_api(dns_base, "zones/records/add", token=dns_token, zone=ZONE, domain=domain,
                    type="A", ipAddress="127.0.0.1")
        stage = "NPM initialisieren"
        npm = start("npm", "--network", network, "-p", "127.0.0.1::81", "-p", "127.0.0.1::443",
                    "-v", str(work / "npm-data") + ":/data", "-v",
                    str(work / "npm-le") + ":/etc/letsencrypt", "jc21/nginx-proxy-manager:2.17.1")
        npm_base = "http://127.0.0.1:" + str(port(npm, 81))
        status = wait(lambda: request(npm_base, "/api/"))
        identity, password = "admin@hnc-pki.test", secrets.token_hex(24)
        if status.get("setup"):
            raise RuntimeError("NPM-Testinstanz ist bereits eingerichtet.")
        request(npm_base, "/api/users", {"name": "HNC Lab", "nickname": "HNC",
                "email": identity, "auth": {"type": "password", "secret": password}})
        token = request(npm_base, "/api/tokens", {"identity": identity, "secret": password,
                                                "scope": "user"})["token"]
        lab.private_write(work / "npm-token", token.encode())
        stage = "Labor-CA starten"
        dns_ip = address(dns, network)
        ca_name = "hnc-pki-lab-" + ident
        # The migration helper validates the lab identity and mounted directory.
        docker("run", "-d", "--name", ca_name, "--label", lab.LABEL + "=" + ident,
               "--label", LABEL + "=" + ident, "--network", network, "--user", "0:0",
               "-p", "127.0.0.1::9000", "-v", str(work / "step") + ":/home/step",
               "-v", str(work / "password") + ":/run/hnc-password:ro", "--entrypoint",
               "/usr/local/bin/step-ca", "smallstep/step-ca:latest", "--password-file=/run/hnc-password",
               "--resolver=" + dns_ip + ":53", "/home/step/config/ca.json")
        created.append(ca_name)
        ca = ca_name
        lab.health(work, ca, work / "step/certs/root_ca.crt")
        ca_ip = address(ca, network)
        https_port = port(npm, 443)
        for domain in DOMAINS:
            request(npm_base, "/api/nginx/proxy-hosts", {
                "domain_names": [domain], "forward_scheme": "https", "forward_host": ca_ip,
                "forward_port": 9000, "access_list_id": 0, "certificate_id": 0,
                "ssl_forced": False, "caching_enabled": False, "block_exploits": True,
                "advanced_config": "", "allow_websocket_upgrade": False, "http2_support": False,
                "hsts_enabled": False, "hsts_subdomains": False, "locations": []}, token)

        def acme(*options):
            result = docker("run", "--rm", "--network", "container:" + ca, "--user", "0:0",
                            "-e", "AUTO_UPGRADE=0", "-e", "Technitium_Server=http://" + dns_ip + ":5380",
                            "-e", "Technitium_Token", "-v", str(work / "acme") + ":/acme.sh",
                            "-v", str(work / "transition/trust-bundle.pem") + ":/run/trust.pem:ro",
                            "--entrypoint", "acme.sh", "neilpang/acme.sh:latest",
                            "--home", "/acmebin", "--config-home", "/acme.sh",
                            "--ca-bundle", "/run/trust.pem", *options,
                            env=dict(os.environ, Technitium_Token=dns_token), timeout=600, check=False)
            if result.returncode:
                raise RuntimeError("ACME fehlgeschlagen (Exit " + str(result.returncode) + ").")

        def read_bindings(domains):
            url = host_batch.endpoint(npm_base)
            return npm_bindings.read_bindings(domains, lambda path: host_batch.get_json(url, token, path))

        def deploy(domain, acme_home=None, expected_id=None):
            certs = request(npm_base, "/api/nginx/certificates", token=token)
            matches = [c for c in certs if domain in (c.get("domain_names") or [])]
            if expected_id is not None and (len(matches) != 1 or matches[0]["id"] != expected_id):
                raise ValueError("NPM-Zertifikat hat sich geändert.")
            cert_id = (matches[0]["id"] if len(matches) == 1 else
                       request(npm_base, "/api/nginx/certificates",
                               {"provider": "other", "nice_name": domain, "domain_names": [domain]}, token)["id"])
            result = subprocess.run(["bash", str(PROJECT / "bin/npm-deploy/deploy.sh"), domain, str(cert_id)],
                                    capture_output=True, timeout=90, env=dict(os.environ,
                                    NPM_URL=npm_base, NPM_TOKEN_FILE=str(work / "npm-token"),
                                    MANAGED_DOMAIN_SUFFIXES=ZONE,
                                    ACME_HOME=str(acme_home or work / "acme"),
                                    CERT_EXPORT_DIR=str(work / "export")))
            if result.returncode:
                lab.private_write(work / ("deploy-" + domain + ".log"), result.stdout + result.stderr)
                raise RuntimeError("NPM-Deployment fehlgeschlagen.")

        old = {}
        for domain in DOMAINS:
            stage = "DNS-01-Ausstellung " + domain
            print(stage, flush=True)
            acme("--issue", "--dns", "dns_technitium", "--dnssleep", "5", "--keylength", "ec-384",
                 "--server", "https://localhost:9000/acme/acme/directory", "-d", domain)
            stage = "NPM-Deployment " + domain
            print(stage, flush=True)
            deploy(domain)
            old[domain] = batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", None)
            check_tls(https_port, domain, work / "transition/current-root.crt", old[domain])
        if args.host_adapter_drill:
            stage = "Host-Anbindung im isolierten Labor prüfen"
            print(stage, flush=True)
            try:
                module("pki-host-adapter-drill.py").exercise(
                    work, ca, dns_ip, dns_token, npm_base, DOMAINS, acme,
                    read_bindings, check_tls, https_port)
            except Exception:
                # Preserve the isolated containers and journals if recovery is uncertain.
                recovery_failed = True
                raise
        elif args.restore_drill:
            stage = "Wiederherstellung vorbereiten"
            print(stage, flush=True)
            for name in (npm, dns, ca):
                docker("stop", "-t", "60", name)
            stack = work / "stack-snapshot"
            stack.mkdir(mode=0o700)
            for src, dst in (("step", "step"), ("acme", "acme"), ("npm-data", "npm"),
                             ("npm-le", "npm-letsencrypt"), ("dns-data", "manager/technitium"),
                             ("export", "manager/export")):
                stage = "Snapshot kopieren " + src
                shutil.copytree(work / src, stack / dst, symlinks=True)
            stage = "Snapshot-Zugangsdaten sichern"
            (stack / "manager/step-password").write_bytes((work / "password").read_bytes())
            (stack / "manager/accounts.json").write_text(json.dumps({
                "dns_password": dns_password, "npm_identity": identity, "npm_password": password
            }))
            protect_copy(stack)
            stage = "Snapshot verschlüsseln"
            age_identity, recipients = work / "age-identity", work / "age-recipients"
            subprocess.run(["age-keygen", "-o", str(age_identity)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            age_identity.chmod(0o600)
            recipients.write_bytes(subprocess.check_output(["age-keygen", "-y", str(age_identity)]))
            recipients.chmod(0o600)
            encrypted = work / "stack.tar.age"
            vault.create(stack, recipients, encrypted, 0)
            stage = "Snapshot entschlüsseln"
            restored = work / "restored"
            restored.mkdir(mode=0o700)
            vault.verify(encrypted, age_identity, restored)
            accounts = json.loads((restored / "manager/accounts.json").read_text())
            for name in (npm, dns, ca):
                info = inspect(name)
                if (info["Config"].get("Labels") or {}).get(LABEL) != ident:
                    raise ValueError("Container gehört nicht zum Test.")
                docker("rm", "-v", name)
                created.remove(name)
            for live, restored_part in (("step", "step"), ("acme", "acme"), ("npm-data", "npm"),
                                        ("npm-le", "npm-letsencrypt"), ("dns-data", "manager/technitium"),
                                        ("export", "manager/export")):
                (work / live).rename(work / ("pre-restore-" + live))
                (restored / restored_part).rename(work / live)
            lab.atomic_write(work / "password", (restored / "manager/step-password").read_bytes())
            stage = "Wiederherstellung der Testdienste"
            print(stage, flush=True)
            dns = start("dns", "--network", network, "--ip", dns_ip, "-p", "127.0.0.1::5380",
                        "-v", str(work / "dns-data") + ":/etc/dns", "technitium/dns-server:latest")
            dns_base = "http://127.0.0.1:" + str(port(dns, 5380))
            dns_password = accounts["dns_password"]
            dns_token = wait(lambda: dns_api(dns_base, "user/login", user="admin",
                                              **{"pass": dns_password})["token"])
            for domain in DOMAINS:
                records = dns_api(dns_base, "zones/records/get", token=dns_token,
                                  zone=ZONE, domain=domain)["response"]["records"]
                if not any(r.get("type") == "A" and not r.get("disabled") for r in records):
                    raise ValueError("DNS-Eintrag fehlt nach Wiederherstellung.")
            docker("run", "-d", "--name", ca, "--label", lab.LABEL + "=" + ident,
                   "--label", LABEL + "=" + ident, "--network", network, "--ip", ca_ip,
                   "--user", "0:0", "-p", "127.0.0.1::9000", "-v", str(work / "step") + ":/home/step",
                   "-v", str(work / "password") + ":/run/hnc-password:ro", "--entrypoint",
                   "/usr/local/bin/step-ca", "smallstep/step-ca:latest",
                   "--password-file=/run/hnc-password", "--resolver=" + dns_ip + ":53",
                   "/home/step/config/ca.json")
            created.append(ca)
            lab.health(work, ca, work / "transition/current-root.crt")
            npm = start("npm", "--network", network, "-p", "127.0.0.1::81", "-p", "127.0.0.1::443",
                        "-v", str(work / "npm-data") + ":/data", "-v",
                        str(work / "npm-le") + ":/etc/letsencrypt", "jc21/nginx-proxy-manager:2.17.1")
            npm_base = "http://127.0.0.1:" + str(port(npm, 81))
            wait(lambda: request(npm_base, "/api/"))
            token = request(npm_base, "/api/tokens", {"identity": accounts["npm_identity"],
                            "secret": accounts["npm_password"], "scope": "user"})["token"]
            lab.atomic_write(work / "npm-token", token.encode())
            https_port = port(npm, 443)
            for domain in DOMAINS:
                check_tls(https_port, domain, work / "transition/current-root.crt", old[domain])
                if batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", None) != old[domain]:
                    raise ValueError("ACME-Zustand wurde nicht korrekt wiederhergestellt.")
            stage = "Erneuerung nach Wiederherstellung"
            print(stage, flush=True)
            for domain in DOMAINS:
                acme("--renew", "--force", "--ecc", "-d", domain)
                new = batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", None)
                if new == old[domain]:
                    raise ValueError("Zertifikat wurde nicht erneuert.")
                deploy(domain)
                check_tls(https_port, domain, work / "transition/current-root.crt", new)
        else:
            stage = "Zertifikatsbestand für Batch prüfen"
            print(stage, flush=True)
            batch_plan = batch.all_plan_data(work / "transition", work / "acme", "agent.hnc-pki.test")
            entries = batch_plan["entries"]
            if {entry["domain"] for entry in entries} != set(DOMAINS):
                raise ValueError("Labor-Zertifikatsbestand stimmt nicht überein.")
            if any(entry["previous_sha256"] != old[entry["domain"]] for entry in entries):
                raise ValueError("Labor-Zertifikate haben sich seit der Ausstellung geändert.")
            stage = "Zertifikatssicherung vorbereiten"
            print(stage, flush=True)
            snapshot = work / "certificate-backup"
            shutil.copytree(work / "acme", snapshot, symlinks=True)
            if args.rollback_drill:
                saved_bindings = read_bindings([entry["domain"] for entry in entries])
                domain_snapshot_digest = certificate_store.capture(
                    work / "acme", ident, entries, work / "transition/current-root.crt", "agent.hnc-pki.test")
            lab.private_write(work / "integration-state.json", json.dumps({
                "containers": created, "network": network, "backup": "siehe backups/",
                "certificate_backup": str(snapshot), "domain_snapshot_sha256": domain_snapshot_digest,
                "npm_bindings": saved_bindings
            }).encode())
            if args.rollback_drill:
                stage = "Migrationsjournal und Teilfehler"
                original_config = (work / "step/config/ca.json").read_bytes()
                agent_dir = work / "agent-fixture"
                agent_dir.mkdir(mode=0o700)
                agent_domain = DOMAINS[0]
                agent_cert, agent_key = agent_dir / "agent.crt", agent_dir / "agent.key"
                agent_source = work / "acme" / (agent_domain + "_ecc")
                agent_cert.write_bytes((agent_source / "fullchain.cer").read_bytes())
                agent_key.write_bytes((agent_source / (agent_domain + ".key")).read_bytes())
                agent_cert.chmod(0o600)
                agent_key.chmod(0o600)
                token_file = agent_dir / "token"
                agent_token = secrets.token_hex(32)
                lab.private_write(token_file, agent_token.encode())
                with socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    agent_port = reservation.getsockname()[1]
                agent_journal = agent_dir / "journal"
                agent_record = agent_certificate.prepare(agent_journal, agent_cert, agent_key, agent_domain,
                    "127.0.0.1", agent_port, work / "transition/current-root.crt", os.geteuid())

                def stop_agent():
                    nonlocal agent_process
                    if agent_process is not None:
                        agent_process.terminate()
                        try:
                            agent_process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            agent_process.kill()
                            agent_process.wait(timeout=10)
                        agent_process = None

                def restart_agent():
                    nonlocal agent_process, agent_unit
                    stop_agent()
                    environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "CERT_MANAGER_DIR": str(PROJECT), "HOST_AGENT_HOST": "127.0.0.1",
                        "HOST_AGENT_PORT": str(agent_port), "HOST_AGENT_TOKEN_FILE": str(token_file),
                        "HOST_AGENT_TLS_CERT_FILE": str(agent_cert), "HOST_AGENT_TLS_KEY_FILE": str(agent_key),
                        "MANAGED_DOMAIN_SUFFIXES": ZONE, "ACME_HOME": str(work / "acme")}
                    command = [sys.executable, "-B", str(PROJECT / "host-agent/agent.py")]
                    if args.systemd_agent:
                        if agent_unit:
                            subprocess.run(["systemctl", "restart", agent_unit], check=True, capture_output=True, timeout=60)
                        else:
                            unit = "hnc-pki-agent-lab-" + ident + ".service"
                            subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + unit,
                                "--property=Type=exec", "--property=RuntimeMaxSec=1800",
                                *["--setenv=" + key + "=" + value for key, value in environment.items()], *command],
                                check=True, capture_output=True, timeout=60)
                            agent_unit = unit
                    else:
                        agent_process = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL,
                                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                def agent_fixture_check(address, port_number, name, root, expected):
                    agent_certificate.tls_check(address, port_number, name, root, expected)
                    context = ssl.create_default_context(cafile=str(root))
                    with socket.create_connection((address, port_number), timeout=10) as connection:
                        with context.wrap_socket(connection, server_hostname=name) as tls:
                            tls.sendall(("GET /jobs/" + "a" * 24 + " HTTP/1.1\r\nHost: " + name +
                                "\r\nAuthorization: Bearer " + agent_token + "\r\nConnection: close\r\n\r\n").encode())
                            response = http.client.HTTPResponse(tls)
                            response.begin()
                            if response.status != 404 or json.loads(response.read(4096)).get("error") != "Auftrag nicht gefunden":
                                raise ValueError("Agent-API-Prüfung fehlgeschlagen.")

                restart_agent()
                agent_fixture_check("127.0.0.1", agent_port, agent_domain, work / "transition/current-root.crt",
                                    agent_record["old_sha256"])

                state_dir = work / "migration-state"
                state_dir.mkdir(mode=0o700)
                state_file = state_dir / "journal.json"
                plan_hash = hashlib.sha256(batch.encode({"batch": batch_plan, "npm_bindings": saved_bindings,
                    "snapshot": domain_snapshot_digest, "agent": agent_record})).hexdigest()
                injected = False
                verified = []

                def switch_ca():
                    nonlocal backup
                    fingerprint = lab.command("openssl", "x509", "-in", work / "candidate/certs/root_ca.crt",
                                            "-noout", "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
                    backup = lab.migrate(work, True, fingerprint)

                def restore_ca():
                    nonlocal backup
                    if (work / "step/config/ca.json").read_bytes() != original_config:
                        if not backup:
                            raise ValueError("Labor-Sicherung für Rückweg fehlt.")
                        lab.rollback(work, backup, "ROLLBACK " + backup)
                    if (work / "step/config/ca.json").read_bytes() != original_config:
                        raise ValueError("Labor-CA wurde nicht wiederhergestellt.")
                    agent_certificate.recover(agent_journal, work / "transition/current-root.crt", os.geteuid(),
                                              restart_service=restart_agent, check=agent_fixture_check)
                    backup = None

                def renew_domain(domain):
                    nonlocal injected
                    npm_bindings.check(saved_bindings, read_bindings(list(saved_bindings)))
                    if verified:
                        injected = True
                        raise RuntimeError("Simulierter Batch-Fehler.")
                    if batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", None) != old[domain]:
                        raise ValueError("Zertifikat weicht vom Plan ab.")
                    acme("--renew", "--force", "--ecc", "-d", domain)

                def verify_domain(domain):
                    new = batch.verify_leaf(work / "acme", domain, work / "transition/new-root.crt", None)
                    if new == old[domain]:
                        raise ValueError("Zertifikat wurde nicht erneuert.")
                    check_tls(https_port, domain, work / "transition/new-root.crt", new)
                    if domain == agent_domain:
                        agent_certificate.apply(agent_journal, (agent_source / "fullchain.cer").read_bytes(),
                            (agent_source / (agent_domain + ".key")).read_bytes(), work / "transition/current-root.crt",
                            work / "transition/new-root.crt", os.geteuid(), restart_service=restart_agent,
                            check=agent_fixture_check)
                    verified.append(domain)

                def restore_domains(started):
                    npm_bindings.check(saved_bindings, read_bindings(list(saved_bindings)))
                    certificate_store.restore(work / "acme", ident, domain_snapshot_digest, entries, started,
                                              work / "transition/current-root.crt")
                    for domain in started:
                        deploy(domain, expected_id=saved_bindings[domain]["certificate_id"])

                def verify_restored(started):
                    npm_bindings.check(saved_bindings, read_bindings(list(saved_bindings)))
                    for domain in DOMAINS:
                        if batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", None) != old[domain]:
                            raise ValueError("ACME-Rückweg nicht bestätigt.")
                        check_tls(https_port, domain, work / "transition/current-root.crt", old[domain])

                def deploy_bound(domain):
                    npm_bindings.check(saved_bindings, read_bindings(list(saved_bindings)))
                    deploy(domain, expected_id=saved_bindings[domain]["certificate_id"])

                gate_path = work / "maintenance.json"
                gate_id = maintenance_gate.begin(work / "acme", os.geteuid(), os.getegid(), plan_hash,
                                                 [entry["domain"] for entry in entries], gate_path, os.geteuid())
                try:
                    try:
                        maintenance_gate.permit(path=gate_path, owner=os.geteuid())
                    except ValueError:
                        pass
                    else:
                        raise ValueError("Normale Erneuerung wurde nicht gesperrt.")
                    maintenance_gate.permit(entries[0]["domain"], gate_id, gate_path, os.geteuid())
                    domains = [entry["domain"] for entry in entries]
                    if args.coordinator_drill:
                        class LabAdapter:
                            def begin(self, state):
                                maintenance_gate.permit(domains[0], gate_id, gate_path, os.geteuid())

                            def prepare(self, state):
                                return domain_snapshot_digest

                            def switch(self, state):
                                switch_ca()

                            def renew(self, state, domain):
                                renew_domain(domain)
                                deploy_bound(domain)
                                return batch.verify_leaf(work / "acme", domain, work / "transition/new-root.crt", None)

                            def verify_domain(self, state, domain, fingerprint):
                                verify_domain(domain)

                            def restore_ca(self, state):
                                restore_ca()

                            def restore_certificates(self, state):
                                restore_domains(state["started"])

                            def verify_old(self, state):
                                verify_restored(state["started"])

                            def finish_recovery(self, state):
                                pass

                        coordinator.run(state_file, {"id": gate_id, "plan_sha256": plan_hash, "domains": domains}, LabAdapter())
                    else:
                        migration_journal.run(state_file, plan_hash, domains, switch_ca, renew_domain, deploy_bound,
                                              verify_domain, restore_ca, restore_domains, verify_restored)
                except RuntimeError:
                    final_state = coordinator.load(state_file) if args.coordinator_drill else migration_journal.load(state_file, plan_hash)
                    if not injected or final_state["phase"] != "recovered":
                        recovery_failed = True
                        raise
                    maintenance_gate.finish(gate_id, plan_hash, gate_path, os.geteuid())
                    print("Simulierter Batch-Fehler und Journal-Rückweg geprüft.", flush=True)
                except Exception:
                    recovery_failed = True
                    raise
                else:
                    recovery_failed = True
                    raise ValueError("Simulierter Batch-Fehler wurde nicht erreicht.")
            else:
                stage = "CA-Wechsel"
                print(stage, flush=True)
                fingerprint = lab.command("openssl", "x509", "-in", work / "candidate/certs/root_ca.crt",
                                          "-noout", "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
                backup = lab.migrate(work, True, fingerprint)
                stage = "Erneuerung und NPM-Deployment für gesamten Laborbestand"
                print(stage, flush=True)
                journal = work / "batch-results.jsonl"
                batch.write_new(journal, b"")
                def verify_entry(domain, root, digest):
                    check_tls(https_port, domain, root, digest)
                with journal.open("a") as log:
                    batch.run_entries(entries, work / "acme", work / "transition/current-root.crt",
                                      work / "transition/new-root.crt", None,
                                      lambda domain: acme("--renew", "--force", "--ecc", "-d", domain),
                                      deploy, verify_entry, log)
        success = True
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Test fehlgeschlagen in Phase:", stage, "(" + type(error).__name__ + ")", file=sys.stderr)
        print("INTEGRATION_FEHLER", failure_phase(stage), flush=True)
    finally:
        if agent_unit is not None:
            try:
                result = subprocess.run(["systemctl", "stop", agent_unit], capture_output=True, timeout=60)
                stopped = result.returncode == 0
            except (OSError, subprocess.SubprocessError):
                stopped = False
            if not stopped:
                success = False
                recovery_failed = True
                print("Labor-Agent-Dienst prüfen:", agent_unit, file=sys.stderr)
        if agent_process is not None:
            agent_process.terminate()
            try:
                agent_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                agent_process.kill()
                agent_process.wait(timeout=10)
        if backup:
            try:
                print("Labor-Rückweg", flush=True)
                lab.rollback(work, backup, "ROLLBACK " + backup)
                if snapshot:
                    if args.rollback_drill:
                        # The lab owns this directory and no ACME client is running.
                        npm_bindings.check(saved_bindings, read_bindings(list(saved_bindings)))
                        certificate_store.restore(work / "acme", ident, domain_snapshot_digest, entries, list(DOMAINS),
                                                  work / "transition/current-root.crt")
                    for domain in DOMAINS:
                        deploy(domain, work / "acme" if args.rollback_drill else snapshot,
                               saved_bindings[domain]["certificate_id"] if args.rollback_drill else None)
                        if args.rollback_drill and batch.verify_leaf(
                                work / "acme", domain, work / "transition/current-root.crt", None) != old[domain]:
                            raise ValueError("ACME-Rückweg nicht bestätigt.")
                        check_tls(https_port, domain, work / "transition/current-root.crt", old[domain])
                    print("NPM-Rückweg geprüft", flush=True)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                success = False
                recovery_failed = True
                print("Labor-Rückweg prüfen:", work, file=sys.stderr)
        config = work / "step/config/ca.json"
        if config.exists() and json.loads(config.read_text()).get("root") != "/home/step/certs/root_ca.crt":
            recovery_failed = True
            success = False
        for name in reversed(created) if not recovery_failed else ():
            try:
                info = inspect(name)
                if (info["Config"].get("Labels") or {}).get(LABEL) == ident:
                    docker("rm", "-f", "-v", name)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                success = False
                print("Testcontainer prüfen:", name, file=sys.stderr)
        if network_created and not recovery_failed:
            result = docker("network", "inspect", network, check=False)
            if result.returncode == 0 and (json.loads(result.stdout)[0].get("Labels") or {}).get(LABEL) == ident:
                if docker("network", "rm", network, check=False).returncode:
                    success = False
                    print("Testnetz prüfen:", network, file=sys.stderr)
        if success:
            shutil.rmtree(work)
        else:
            print("Geschützte Testdateien:", work, file=sys.stderr)
    if success:
        if args.host_adapter_drill:
            print("PKI_HOST_ADAPTER_LABOR_OK: Host-Wechsel, Agent, NPM und Rückweg geprüft.")
        elif args.rollback_drill:
            print("PKI_BATCH_RUECKWEG_LABOR_OK: Teilfehler, ACME- und NPM-Rückweg sowie HTTPS geprüft.")
            if args.coordinator_drill:
                print("PKI_KOORDINATOR_LABOR_OK: Journal, Teilfehler und Rückweg geprüft.")
        elif args.restore_drill:
            print("PKI_STACK_RESTORE_OK: CA, NPM, DNS, ACME und Erneuerung wiederhergestellt und geprüft.")
        else:
            print("NPM_DNS_PKI_INTEGRATION_OK: Ausstellung, Wechsel, Erneuerung, HTTPS und Rückweg geprüft.")
        return 0
    if recovery_failed:
        print("INTEGRATION_FEHLER ROLLBACK", flush=True)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("Integrationstest abgebrochen:", type(error).__name__, file=sys.stderr)
        print("INTEGRATION_FEHLER PREFLIGHT", flush=True)
        sys.exit(1)
