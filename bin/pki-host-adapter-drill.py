#!/usr/bin/env python3
"""Internal, isolated host-adapter rehearsal. Never selects a production host."""
import hashlib
import contextlib
import io
import ipaddress
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
LABEL = "org.home-network-certificate-manager.pki-integration"
ZONE = "hnc-pki.test"
AGENT = "agent." + ZONE
STAGE = "LAB_MARKER"


def module(name):
    spec = importlib.util.spec_from_file_location(name, PROJECT / "bin" / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def acme_test_sources(directory):
    """Only the two public program files may be mounted into the lab container."""
    root = Path(directory)
    if not root.is_absolute() or root != root.resolve() or ":" in str(root):
        raise ValueError("Ungültiges ACME-Testverzeichnis.")
    files = (root / "acme.sh", root / "dnsapi/dns_technitium.sh")
    if any(p != p.resolve() or not p.is_file() for p in files):
        raise ValueError("ACME-Testprogramm fehlt oder ist verlinkt.")
    return files


def checked_work(work):
    if (work.parent != Path("/root") or not re.fullmatch(r"hnc-pki-lab-integration-[0-9a-f]{32}", work.name)
            or work != work.resolve() or work.stat().st_uid != 0 or work.stat().st_mode & 0o077):
        raise ValueError("Ungültiges Laborverzeichnis.")
    ident = work.name.rsplit("-", 1)[1]
    if json.loads((work / "lab.json").read_text()) != {"id": ident}:
        raise ValueError("Labor-Markierung stimmt nicht.")
    lab = module("pki-lab.py")
    name, info = lab.container_info(work, {"id": ident})
    if (info["Config"].get("Labels") or {}).get(LABEL) != ident:
        raise ValueError("Labor-CA ist nicht eindeutig markiert.")
    return ident, name, lab


def worker(work):
    global STAGE
    STAGE = "LAB_MARKER"
    ident, ca, lab = checked_work(work)
    STAGE = "CONTAINER"
    config = json.loads((work / "host-state/worker.json").read_text())
    if config["ca"] != ca or not ipaddress.ip_address(config["dns_ip"]).is_private:
        raise ValueError("Labor-Arbeiter nicht eindeutig.")
    for kind, field in (("dns", "dns"), ("npm", "npm")):
        expected = "hnc-pki-" + kind + "-" + ident
        if config[field] != expected:
            raise ValueError("Laborcontainer nicht eindeutig.")
        info = json.loads(subprocess.check_output(["docker", "inspect", expected]))[0]
        if (info["Config"].get("Labels") or {}).get(LABEL) != ident:
            raise ValueError("Laborcontainer nicht markiert.")
        if kind == "dns" and config["dns_ip"] not in {
                n["IPAddress"] for n in info["NetworkSettings"]["Networks"].values()}:
            raise ValueError("DNS-Adresse gehört nicht zum Labor.")
        if kind == "npm":
            # Docker records the assigned port in NetworkSettings. HostConfig
            # can retain an empty HostPort for an automatically assigned port.
            if not matches_npm_port(info, config["npm_url"]):
                raise ValueError("NPM-Adresse gehört nicht zum Labor.")
    STAGE = "INPUT"
    payload = json.loads(sys.stdin.buffer.read(256 * 1024))
    action = payload["action"]
    store = module("pki-certificate-store.py")
    batch = module("pki-renew-batch.py")
    home = work / "acme"
    allowed = set(config["domains"]) | {AGENT}
    if not all(batch.valid_name(d) and d in allowed for d in config["domains"]):
        raise ValueError("Ungültiger Laborbestand.")
    if action in ("capture", "restore"):
        STAGE = action.upper()
        entries = payload["entries"]
        if not all(e["domain"] in allowed for e in entries):
            raise ValueError("Domain außerhalb des Labors.")
        root = work / "transition/current-root.crt"
        if action == "capture":
            digest = store.capture(home, payload["id"], entries, root, AGENT, include_agent=True)
            print(json.dumps({"snapshot_sha256": digest}))
        else:
            store.restore(home, payload["id"], payload["snapshot_sha256"], entries, payload["selected"], root)
            print(json.dumps({"restored": payload["selected"]}))
    elif action in ("renew", "auto"):
        STAGE = "RENEW"
        domain = payload["domain"]
        if domain not in allowed:
            raise ValueError("Domain außerhalb des Labors.")
        migration_id = payload["id"] if action == "renew" else None
        lab_bundle = None
        if action == "renew":
            if not isinstance(migration_id, str) or not re.fullmatch(r"[0-9a-f]{32}", migration_id):
                raise ValueError("Ungültige Labor-Migrationskennung.")
            lab_bundle = work / "host-state/ca" / ("pki-transition-" + migration_id + ".pem")
            if lab_bundle.is_symlink() or not lab_bundle.is_file():
                raise ValueError("Labor-Übergangsbundle fehlt.")
        # Mount the isolated bundle at the worker's canonical path inside
        # the ACME container only. No host configuration is changed.
        container_bundle = "/etc/cert-manager/ca/" + lab_bundle.name if lab_bundle else "/run/trust.pem"
        # Exercise the real renewal worker. Only the ACME process is redirected
        # into the isolated CA network, and the gate points at the lab journal.
        renew = module("renew-certificates.py")
        permit, run = renew.gate.permit, subprocess.run
        def lab_permit(target, migration_id):
            return permit(target, migration_id, work / "host-state/maintenance.json", 0)
        def lab_run(command, **kwargs):
            if command[0] != "hnc-lab-acme":
                return run(command, **kwargs)
            options = command[command.index("--renew"):]
            env = dict(kwargs["env"], Technitium_Token=(work / "dns-token").read_text())
            docker_command = ["docker", "run", "--rm", "--network", "container:" + ca, "--user", "0:0",
                "-e", "AUTO_UPGRADE=0", "-e", "Technitium_Server=http://" + config["dns_ip"] + ":5380",
                "-e", "Technitium_Token", "-v", str(home) + ":/acme.sh",
                "-v", str(work / "transition/trust-bundle.pem") + ":/run/trust.pem:ro",
                "--entrypoint", "acme.sh", "neilpang/acme.sh:latest", "--home", "/acmebin",
                "--config-home", "/acme.sh", "--ca-bundle", "/run/trust.pem", *options]
            if lab_bundle:
                index = docker_command.index("--entrypoint")
                docker_command[index:index] = ["-v", str(lab_bundle) + ":" + container_bundle + ":ro"]
            if config.get("acme_source"):
                client, hook = acme_test_sources(config["acme_source"])
                index = docker_command.index("--entrypoint")
                docker_command[index:] = [
                    "-v", str(client) + ":/run/hnc-acme.sh:ro",
                    "-v", str(hook) + ":/acmebin/dnsapi/dns_technitium.sh:ro",
                    "--entrypoint", "/bin/sh", "neilpang/acme.sh:latest",
                    "/run/hnc-acme.sh", "--home", "/acmebin", "--config-home",
                    "/acme.sh", "--ca-bundle", "/run/trust.pem", *options]
            return run(docker_command, **dict(kwargs, env=env))
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.dict(os.environ, {"ACME_HOME": str(home), "ACME_BIN": "hnc-lab-acme",
                                     "CA_BUNDLE": container_bundle}), \
             patch.object(renew.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.geteuid())), \
             patch.object(renew.gate, "permit", lab_permit), patch.object(subprocess, "run", lab_run):
            result = renew.worker(domain, migration_id) if migration_id else renew.worker()
        if result:
            for line in output.getvalue().splitlines():
                if re.fullmatch(r"ACME-(Fehlerkategorie|Diagnose): [a-z_]+(?: Exit: [0-9]+)?", line):
                    print(line, flush=True)
            raise RuntimeError("Labor-Erneuerung fehlgeschlagen.")
    elif action == "deploy":
        STAGE = "DEPLOY"
        domain = payload["domain"]
        if domain not in config["domains"]:
            raise ValueError("Domain außerhalb des NPM-Labors.")
        url = config["npm_url"]
        if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", url):
            raise ValueError("NPM muss auf Loopback liegen.")
        npm = module("pki-npm-bindings.py")
        pre = module("pki-host-batch-preflight.py")
        token = (work / "npm-token").read_text().strip()
        bindings = npm.read_bindings(config["domains"], lambda path: pre.get_json(pre.endpoint(url), token, path),
                                     lambda domain: domain == ZONE or domain.endswith("." + ZONE))
        cert_id = bindings[domain]["certificate_id"]
        result = subprocess.run(["bash", str(PROJECT / "bin/npm-deploy/deploy.sh"), domain, str(cert_id)],
            env=dict(os.environ, NPM_URL=url, NPM_TOKEN_FILE=str(work / "npm-token"), ACME_HOME=str(home),
                     CERT_EXPORT_DIR=str(work / "export"), MANAGED_DOMAIN_SUFFIXES=ZONE),
            capture_output=True, timeout=90)
        if result.returncode:
            raise RuntimeError("Labor-NPM-Deployment fehlgeschlagen.")
    else:
        raise ValueError("Unbekannte Laboraktion.")


def matches_npm_port(info, url):
    """Docker assigns ephemeral ports in NetworkSettings, not HostConfig."""
    ports = (info.get("NetworkSettings", {}).get("Ports") or {}).get("81/tcp") or []
    return (len(ports) == 1 and ports[0].get("HostIp") == "127.0.0.1" and
            str(ports[0].get("HostPort", "")).isdigit() and
            url == "http://127.0.0.1:" + str(ports[0]["HostPort"]))


def ca_url_from_inspect(info):
    """Resolve the current loopback mapping after each Docker start."""
    ports = (info.get("NetworkSettings", {}).get("Ports") or {}).get("9000/tcp") or []
    if (len(ports) != 1 or ports[0].get("HostIp") != "127.0.0.1" or
            not str(ports[0].get("HostPort", "")).isdigit()):
        raise ValueError("Keine eindeutige Labor-CA-Portzuordnung.")
    port = int(ports[0]["HostPort"])
    if not 1 <= port <= 65535:
        raise ValueError("Ungültiger Labor-CA-Port.")
    return "https://localhost:" + str(port)


def diagnose(work):
    """Read only, and never print container logs or secret values."""
    _, ca, lab = checked_work(work)
    _, info = lab.container_info(work, {"id": work.name.rsplit("-", 1)[1]})
    state = info.get("State", {})
    print("Labor-CA:", state.get("Status"), "Exit:", state.get("ExitCode"))
    try:
        url = ca_url_from_inspect(info)
        print("Aktuelle Labor-Adresse:", url)
    except ValueError:
        url = None
        print("Aktuelle Labor-Adresse: nicht verfügbar")
    if url and state.get("Running"):
        config = json.loads((work / "step/config/ca.json").read_text())
        root_name = config.get("root", "")
        if not re.fullmatch(r"/home/step/certs/(root_ca|hnc-[0-9a-f]{32}-root)\.crt", root_name):
            raise ValueError("Unerwarteter Labor-Root-Pfad.")
        root = work / "step/certs" / Path(root_name).name
        try:
            module("pki-production-preflight.py").endpoint(url, root)
            print("HTTPS und ACME: erreichbar und geprüft")
        except Exception as error:
            print("HTTPS/ACME-Prüfung:", type(error).__name__)
    result = subprocess.run(["docker", "logs", "--tail", "100", ca], capture_output=True, timeout=15)
    logs = (result.stdout + result.stderr).decode(errors="replace").lower()
    patterns = {
        "Schlüssel/Passwort": ("decrypt", "password", "passphrase"),
        "Datei fehlt": ("no such file", "file not found"),
        "Dateirechte": ("permission denied",),
        "Port/Netz": ("address already in use", "connection refused"),
        "Konfiguration": ("error parsing", "invalid configuration", "invalid config"),
    }
    found = [label for label, words in patterns.items() if any(word in logs for word in words)]
    print("Log-Merkmale:", ", ".join(found) if found else "keine bekannten")


def verify_archived_recovery(exe, adapter, base, state):
    """Recovery archives the journal before the final old-certificate check."""
    archived = base / ("recovered-full-" + state["id"])
    with patch.object(exe, "JOURNAL", archived):
        adapter.verify_old(dict(state, started=state["domains"]))


def exercise(work, ca, dns_ip, dns_token, npm_url, domains, acme, read_bindings, check_tls, https_port):
    ident, expected_ca, lab = checked_work(work)
    if ca != expected_ca or not re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", npm_url):
        raise ValueError("Nur isolierte Labordienste zulässig.")
    state_dir = work / "host-state"
    state_dir.mkdir(mode=0o700)
    public = state_dir / "ca"
    public.mkdir(mode=0o700)
    for name in ("root_ca.crt", "intermediate_ca.crt"):
        (public / name).write_bytes((work / "step/certs" / name).read_bytes())
        (public / name).chmod(0o644)
    # The agent has its own certificate and never shares an NPM certificate.
    acme("--issue", "--dns", "dns_technitium", "--dnssleep", "5", "--keylength", "ec-384",
         "--server", "https://localhost:9000/acme/acme/directory", "-d", AGENT)
    agent_source = work / "acme" / (AGENT + "_ecc")
    cert, key = state_dir / "agent.crt", state_dir / "agent.key"
    cert.write_bytes((agent_source / "fullchain.cer").read_bytes())
    key.write_bytes((agent_source / (AGENT + ".key")).read_bytes())
    cert.chmod(0o600)
    key.chmod(0o600)
    (work / "dns-token").write_text(dns_token)
    (work / "dns-token").chmod(0o600)
    ident_dns = "hnc-pki-dns-" + ident
    ident_npm = "hnc-pki-npm-" + ident
    worker_config = {
        "ca": ca, "dns": ident_dns, "npm": ident_npm, "dns_ip": dns_ip,
        "npm_url": npm_url, "domains": list(domains)}
    if os.environ.get("HNC_LAB_ACME_SOURCE"):
        source = os.environ["HNC_LAB_ACME_SOURCE"]
        acme_test_sources(source)
        worker_config["acme_source"] = source
    (state_dir / "worker.json").write_text(json.dumps(worker_config))
    (state_dir / "worker.json").chmod(0o600)
    exe = module("pki-host-execute.py")
    base = state_dir
    journal = base / "full-migration"
    marker = base / "maintenance.json"
    config = {"step_directory": str(work / "step"), "container": ca,
              "ca_url": "https://localhost:" + str(lab_port(ca, 9000)),
              "candidate_key": str(work / "candidate/secrets/intermediate_ca_key"),
              "password_file": str(work / "password")}
    batch = module("pki-renew-batch.py")
    entries = [{"domain": d, "previous_sha256": batch.verify_leaf(
        work / "acme", d, work / "transition/current-root.crt", 0)} for d in domains]
    plan = {"paths": {"transition": str(work / "transition"), "batch": str(base / "batch.json")},
            "domains": list(domains), "agent_excluded": AGENT,
            "transition": module("prepare-pki-transition.py").verify(work / "transition")}
    (base / "batch.json").write_text(json.dumps({"entries": entries}))
    (base / "production-plan.json").write_text(json.dumps(plan, sort_keys=True))
    (base / "batch.json").chmod(0o600)
    (base / "production-plan.json").chmod(0o600)
    plan_hash = hashlib.sha256((base / "production-plan.json").read_bytes()).hexdigest()
    token_file = base / "agent-token"
    token_file.write_text(secrets.token_hex(32))
    token_file.chmod(0o600)
    import socket
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        agent_port = reservation.getsockname()[1]
    unit = "hnc-pki-host-agent-lab-" + ident + ".service"
    agent_started = False

    def restart():
        nonlocal agent_started
        if agent_started:
            subprocess.run(["systemctl", "restart", unit], check=True, capture_output=True, timeout=60)
            return
        env = {"CERT_MANAGER_DIR": str(PROJECT), "HOST_AGENT_HOST": "127.0.0.1",
               "HOST_AGENT_PORT": str(agent_port), "HOST_AGENT_TOKEN_FILE": str(token_file),
               "HOST_AGENT_TLS_CERT_FILE": str(cert), "HOST_AGENT_TLS_KEY_FILE": str(key),
               "MANAGED_DOMAIN_SUFFIXES": ZONE, "ACME_HOME": str(work / "acme")}
        subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=" + unit,
                        "--property=Type=exec", "--property=RuntimeMaxSec=1800",
                        *["--setenv=" + k + "=" + v for k, v in env.items()],
                        sys.executable, "-B", str(PROJECT / "host-agent/agent.py")],
                       check=True, capture_output=True, timeout=60)
        agent_started = True

    original_docker = exe.host.docker
    original_health = exe.host.health
    original_begin, original_read, original_finish = exe.gate.begin, exe.gate.read, exe.gate.finish
    original_apply, original_recover = exe.agent.apply, exe.agent.recover

    def guarded_docker(*args):
        checked_work(work)
        if args not in (("stop", "-t", "60", ca), ("start", ca)):
            raise ValueError("Docker-Vorgang außerhalb der Labor-CA.")
        return original_docker(*args)

    def lab_health(url, root):
        if url != config["ca_url"]:
            raise ValueError("CA-Adresse außerhalb des Labors.")
        # Docker may assign a different ephemeral host port on restart.
        # Keep the normal certificate and ACME checks, using the live mapping.
        _, _, current_lab = checked_work(work)
        _, info = current_lab.container_info(work, {"id": ident})
        current_url = ca_url_from_inspect(info)
        if current_url != url:
            print("Labor-CA: aktualisierte Portzuordnung verwenden.", flush=True)
        original_health(current_url, root)

    def checked_plan(selected):
        if selected != base:
            raise ValueError("Hostpfad außerhalb des Labors.")
        _, info = lab.container_info(work, {"id": ident})
        module("pki-lab.py").validate_candidate(work)
        root = work / "transition/new-root.crt"
        intermediate = work / "transition/new-intermediate.crt"
        return config, plan, plan_hash, info["Id"], work / "step/config/ca.json", root, intermediate

    class LabHost(exe.HostAdapter):
        def __init__(self):
            self.uid, self.gid = os.geteuid(), os.getegid()
            self.home, self.agent_name = work / "acme", AGENT
            self.address, self.port, self.cert, self.key = "127.0.0.1", agent_port, cert, key
            self.env = {"MANAGED_DOMAIN_SUFFIXES": ZONE}
            self.https_target = None

        def bindings(self, state):
            npm = module("pki-npm-bindings.py")
            npm.check(state["npm_bindings"], read_bindings(list(domains)))

        def prepare(self, state):
            print("Host-Sicherung und Wartungssperre prüfen", flush=True)
            return super().prepare(state)

        def switch(self, state):
            print("Host-CA mit isoliertem Container umstellen", flush=True)
            return super().switch(state)

        def renew(self, state, domain):
            print("Host-Erneuerung:", domain, flush=True)
            return super().renew(state, domain)

        def restore_ca(self, state):
            print("Host-Rückweg und HTTPS prüfen", flush=True)
            return super().restore_ca(state)

        def worker(self, command, payload=None, bundle=None):
            if payload is not None:
                data = payload
            elif Path(command[1]).name == "pki-host-renew-worker.py":
                data = {"action": "renew", "domain": command[2], "id": command[3]}
            elif command[0] == "/bin/bash":
                data = {"action": "deploy", "domain": command[2]}
            else:
                raise ValueError("Unbekannter Labor-Arbeiter.")
            result = subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                "--property=RuntimeMaxSec=700", sys.executable, "-B", str(Path(__file__).resolve()),
                "worker", str(work)], input=json.dumps(data).encode(), capture_output=True, timeout=720)
            if result.returncode:
                for line in result.stdout.splitlines():
                    if re.fullmatch(rb"ACME-(Fehlerkategorie|Diagnose): [a-z_]+(?: Exit: [0-9]+)?", line):
                        print(line.decode("ascii"), flush=True)
                match = re.search(rb"Laborarbeiter fehlgeschlagen: ([A-Z_]+) ([A-Za-z]+)", result.stderr)
                if match:
                    print("Laborarbeiter:", match.group(1).decode(), match.group(2).decode(), flush=True)
                else:
                    print("Systemd-Laborarbeiter Exit:", result.returncode, flush=True)
                raise ValueError("Systemd-Laborarbeiter fehlgeschlagen.")
            return result.stdout

        def verify_new(self, state):
            super().verify_new(state)
            raise RuntimeError("Simulierter Abschlussfehler für den Labor-Rückweg.")

    def verify_https(domain, root, fingerprint, target=None):
        check_tls(https_port, domain, root, fingerprint)

    try:
        restart()
        with patch.object(exe, "BASE", base), patch.object(exe, "JOURNAL", journal), \
             patch.object(exe, "CA_DIR", public), patch.object(exe.host, "check", checked_plan), \
             patch.object(exe.host, "settings", lambda selected, recovery=False, require_candidate=True: config if selected == base else
                          (_ for _ in ()).throw(ValueError("Laborpfad ungültig."))), \
             patch.object(exe.host, "docker", guarded_docker), \
             patch.object(exe.host, "health", lab_health), \
             patch.object(exe.pre, "inspect_batch", lambda selected: {
                 "plan_sha256": plan_hash, "npm_bindings": read_bindings(list(domains))}
                 if selected == base else (_ for _ in ()).throw(ValueError("Laborpfad ungültig."))), \
             patch.object(exe.pre.batch, "verify_https", verify_https), \
             patch.object(exe.gate, "begin", lambda home, uid, gid, digest, names, migration_id=None:
                          original_begin(home, uid, gid, digest, names, marker, 0, migration_id)), \
             patch.object(exe.gate, "read", lambda path=marker, owner=0: original_read(path, owner)), \
             patch.object(exe.gate, "finish", lambda mid, digest: original_finish(mid, digest, marker, 0)), \
             patch.object(exe.agent, "apply", lambda j, c, k, old, new:
                          original_apply(j, c, k, old, new, 0, restart)), \
             patch.object(exe.agent, "recover", lambda j, old: original_recover(j, old, 0, restart)):
            adapter = LabHost()
            state = adapter.build()
            try:
                exe.coord.run(journal / "state.json", state, adapter)
            except RuntimeError as error:
                if str(error) != "Simulierter Abschlussfehler für den Labor-Rückweg.":
                    raise
            else:
                raise ValueError("Simulierter Fehler nicht erreicht.")
            result = json.loads((base / "execution-status.json").read_text())
            if result["phase"] != "recovered" or marker.exists() or journal.exists():
                raise ValueError("Host-Rückweg nicht bestätigt.")
            verify_archived_recovery(exe, adapter, base, state)
            # Run the scheduled worker without a target after recovery. A
            # pending marker exercises its retry path without waiting for expiry.
            domain = domains[0]
            old_hash = batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", 0)
            (work / "acme" / (".renew-pending-" + domain)).touch(mode=0o600)
            adapter.worker([], {"action": "auto", "domain": domain})
            new_hash = batch.verify_leaf(work / "acme", domain, work / "transition/current-root.crt", 0)
            if old_hash == new_hash or (work / "acme" / (".renew-pending-" + domain)).exists():
                raise ValueError("Automatische Labor-Erneuerung nicht bestätigt.")
            adapter.worker(["/bin/bash", PROJECT / "bin/npm-deploy/deploy.sh", domain])
            check_tls(https_port, domain, work / "transition/current-root.crt", new_hash)
            print("Automatische ACME-Erneuerung nach Rückweg und NPM-HTTPS geprüft.", flush=True)
    finally:
        if agent_started:
            subprocess.run(["systemctl", "stop", unit], capture_output=True, timeout=60)


def lab_port(name, number):
    return int(subprocess.check_output(["docker", "port", name, str(number) + "/tcp"]).decode().strip().split(":")[-1])


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3 or sys.argv[1] not in ("worker", "diagnose") or os.geteuid() != 0:
            raise ValueError("Nur interner Laborarbeiter.")
        if sys.argv[1] == "diagnose":
            diagnose(Path(sys.argv[2]))
        else:
            worker(Path(sys.argv[2]))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Laborarbeiter fehlgeschlagen:", STAGE, type(error).__name__, file=sys.stderr)
        sys.exit(1)
