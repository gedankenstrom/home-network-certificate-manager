#!/usr/bin/env python3
"""Root-only, approval-bound migration service and recovery entry point."""
import argparse
import grp
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]
CA_DIR = Path("/etc/cert-manager/ca")
RECOVERY_UNIT = "cert-manager-pki-recovery.service"
EXECUTE_UNIT = "cert-manager-pki-migrate.service"


def module(name):
    spec = importlib.util.spec_from_file_location(name, PROJECT / "bin" / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


host = module("pki-host-migration.py")
pre = module("pki-host-batch-preflight.py")
coord = module("pki-migration-coordinator.py")
gate = module("pki-maintenance-gate.py")
agent = module("pki-agent-certificate.py")
renew = module("renew-certificates.py")
BASE = host.BASE
JOURNAL = BASE / "full-migration"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ctl(*args):
    result = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise ValueError("Systemd-Voraussetzung nicht erfüllt.")
    return result.stdout.strip()


def prerequisites():
    if PROJECT != Path("/opt/cert-manager"):
        raise ValueError("Ausführung nur aus der installierten Host-Version.")
    for unit in (RECOVERY_UNIT, EXECUTE_UNIT):
        path = Path("/etc/systemd/system") / unit
        host.approval.protected(path, 0)
        if path.read_bytes() != (PROJECT / "systemd" / (unit + ".example")).read_bytes():
            raise ValueError("Systemd-Vorlage stimmt nicht mit dem Projekt überein.")
        if ctl("show", unit, "-p", "NeedDaemonReload", "--value") != "no":
            raise ValueError("Systemd-Konfiguration neu laden.")
    if ctl("is-enabled", RECOVERY_UNIT) != "enabled":
        raise ValueError("Wiederherstellungsdienst ist nicht aktiviert.")


class HostAdapter:
    def __init__(self):
        self.uid = pwd.getpwnam("cert-manager").pw_uid
        self.gid = grp.getgrnam("cert-manager").gr_gid
        host.approval.protected(pre.batch.NPM_ENV, 0)
        host.approval.protected(pre.batch.AGENT_ENV, 0)
        self.env = pre.batch.settings(pre.batch.NPM_ENV)
        self.https_target = pre.local_https_target(self.env)
        self.host_env = pre.batch.settings(pre.batch.AGENT_ENV)
        self.home = pre.batch.ACME_HOME
        self.agent_name = self.host_env["HOST_AGENT_TLS_NAME"]
        self.address = str(ipaddress.ip_address(self.host_env["HOST_AGENT_HOST"]))
        if ipaddress.ip_address(self.address).is_unspecified:
            self.address = "::1" if ":" in self.address else "127.0.0.1"
        self.port = int(self.host_env.get("HOST_AGENT_PORT", "8765"))
        self.cert = Path(self.host_env["HOST_AGENT_TLS_CERT_FILE"])
        self.key = Path(self.host_env["HOST_AGENT_TLS_KEY_FILE"])
        if (self.cert != Path("/etc/cert-manager/host-agent.crt") or
                self.key != Path("/etc/cert-manager/host-agent.key") or not 1 <= self.port <= 65535):
            raise ValueError("Agent-Konfiguration benötigt eine gesonderte Prüfung.")

    def worker(self, command, payload=None, bundle=None):
        args = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                "--property=User=cert-manager", "--property=Group=cert-manager",
                "--property=EnvironmentFile=" + str(pre.batch.NPM_ENV), "--property=RuntimeMaxSec=700",
                "--setenv=HOME=/var/lib/cert-manager", "--setenv=HOST_AGENT_TLS_NAME=" + self.agent_name,
                *map(str, command)]
        result = subprocess.run(args, input=json.dumps(payload).encode() if payload is not None else b"",
                                capture_output=True, timeout=720)
        if result.returncode:
            if len(command) > 1 and Path(command[1]).name == "pki-host-renew-worker.py":
                # The service account may emit arbitrary text. Forward only known labels.
                match = re.search(rb"^ACME-Fehlerkategorie: (tls|dns|deployment|connection|authorization|unknown) Exit: ([0-9]{1,3})$",
                                  result.stdout, re.MULTILINE)
                hint = re.search(rb"^ACME-Diagnose: (order|signing|account|authorization|dns|hook|key|file|unclassified)$",
                                 result.stdout, re.MULTILINE)
                if hint:
                    print("ACME-Diagnose:", hint[1].decode(), file=sys.stderr, flush=True)
                if match:
                    print("ACME-Fehlerkategorie:", match[1].decode(), "Exit:", match[2].decode(), file=sys.stderr, flush=True)
                    raise coord.PublicStepError("acme_" + match[1].decode())
            raise ValueError("Host-Arbeitsschritt fehlgeschlagen.")
        return result.stdout

    def inspect_local(self, config, plan):
        """Check the agent and public CA files without staging any changes."""
        entries = json.loads(Path(plan["paths"]["batch"]).read_bytes())["entries"]
        if len(entries) >= 100 or self.agent_name in plan["domains"] or self.agent_name != plan["agent_excluded"]:
            raise ValueError("Agent oder Zertifikatsbestand nicht eindeutig.")
        zones = pre.batch.parse_zones(self.env.get("MANAGED_DOMAIN_SUFFIXES") or self.env.get("MANAGED_DOMAIN_SUFFIX", ""))
        if not pre.batch.allowed_domain(self.agent_name, zones):
            raise ValueError("Agent außerhalb der verwalteten Zone.")
        old_root = Path(plan["paths"]["transition"]) / "current-root.crt"
        old_agent = pre.batch.verify_leaf(self.home, self.agent_name, old_root, self.uid)
        agent.tls_check(self.address, self.port, self.agent_name, old_root, old_agent)
        public = [CA_DIR / "root_ca.crt", CA_DIR / "intermediate_ca.crt"]
        transition = Path(plan["paths"]["transition"])
        originals = []
        for path in public:
            host.approval.protected(path, 0)
            originals.append(path.read_bytes())
        step = Path(config["step_directory"])
        ca = json.loads((step / "config/ca.json").read_bytes())
        active_root, active_intermediate, _ = host.active_ca_paths(ca, step)
        if (originals[0] != (transition / "current-root.crt").read_bytes() or
                originals[0] != active_root.read_bytes() or
                originals[1] != active_intermediate.read_bytes()):
            raise ValueError("Öffentliche CA-Dateien stimmen nicht mit der aktiven CA überein.")
        return entries, old_agent, public, originals, transition

    def build(self):
        if JOURNAL.exists() or JOURNAL.is_symlink() or (BASE / "migration-journal").exists():
            raise ValueError("Offene Migration zuerst wiederherstellen.")
        config, plan, plan_hash, _, ca_path, _, _ = host.check(BASE)
        result = pre.inspect_batch(BASE)
        if result["plan_sha256"] != plan_hash:
            raise ValueError("Plan wurde geändert.")
        entries, old_agent, public, originals, transition = self.inspect_local(config, plan)
        ident = secrets.token_hex(16)
        JOURNAL.mkdir(mode=0o700)
        host.sync_dir(BASE)
        assets = {"old-root.pem": originals[0], "old-intermediate.pem": originals[1],
                  "new-root.pem": (transition / "new-root.crt").read_bytes(),
                  "new-intermediate.pem": (transition / "new-intermediate.crt").read_bytes(),
                  "bundle.pem": (transition / "trust-bundle.pem").read_bytes()}
        for name, data in assets.items():
            host.approval.write_new(JOURNAL / name, data, 0)
        host.sync_dir(JOURNAL)
        meta = [[p.stat().st_uid, p.stat().st_gid, stat.S_IMODE(p.stat().st_mode)] for p in public]
        return {"id": ident, "plan_sha256": plan_hash, "domains": [e["domain"] for e in entries] + [self.agent_name],
                "entries": entries + [{"domain": self.agent_name, "previous_sha256": old_agent}],
                "npm_bindings": result["npm_bindings"], "agent": self.agent_name,
                "config_sha256": sha(ca_path.read_bytes()), "public_meta": meta,
                "assets": {name: sha(data) for name, data in assets.items()}}

    def validate(self, state):
        host.approval.protected(JOURNAL, 0, directory=True, private=True)
        names = {"old-root.pem", "old-intermediate.pem", "new-root.pem", "new-intermediate.pem", "bundle.pem"}
        if (set(state["assets"]) != names or state["agent"] != self.agent_name or
                state["domains"][-1] != self.agent_name or
                [e["domain"] for e in state["entries"]] != state["domains"] or
                set(state["npm_bindings"]) != set(state["domains"][:-1])):
            raise ValueError("Migrationsdaten stimmen nicht überein.")
        for name, digest in state["assets"].items():
            path = host.approval.protected(JOURNAL / name, 0, private=True)
            if sha(path.read_bytes()) != digest:
                raise ValueError("Migrationsdatei wurde verändert.")

    def bundle(self, state):
        return CA_DIR / ("pki-transition-" + state["id"] + ".pem")

    def begin(self, state):
        gate.begin(self.home, self.uid, self.gid, state["plan_sha256"], state["domains"], migration_id=state["id"])

    def store(self, action, state, selected=None):
        data = {"action": action, "id": state["id"], "entries": state["entries"], "include_agent": True,
                "root_pem": (JOURNAL / "old-root.pem").read_text()}
        if selected is not None:
            data.update(selected=selected, snapshot_sha256=state["snapshot_sha256"])
        raw = self.worker([sys.executable, PROJECT / "bin/pki-certificate-store.py", "--worker"], data)
        return json.loads(raw)

    def prepare(self, state):
        self.validate(state)
        bundle = self.bundle(state)
        if bundle.exists() or bundle.is_symlink():
            raise ValueError("Übergangsbundle besteht bereits.")
        host.replace_file(bundle, (JOURNAL / "bundle.pem").read_bytes(), 0o644, 0, 0)
        old = state["entries"][-1]["previous_sha256"]
        record = agent.prepare(JOURNAL / "agent", self.cert, self.key, self.agent_name, self.address,
                               self.port, JOURNAL / "old-root.pem")
        if record["old_sha256"] != old:
            raise ValueError("Agent und ACME-Zertifikat stimmen nicht überein.")
        digest = self.store("capture", state)["snapshot_sha256"]
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Ungültiger Sicherungsnachweis.")
        return digest

    def bindings(self, state):
        url = pre.endpoint(self.env["NPM_URL"])
        token = pre.read_token(Path(self.env["NPM_TOKEN_FILE"]), self.uid)
        zones = pre.batch.parse_zones(self.env.get("MANAGED_DOMAIN_SUFFIXES") or
                                      self.env.get("MANAGED_DOMAIN_SUFFIX", ""))
        actual = pre.npm.read_bindings(state["domains"][:-1], lambda path: pre.get_json(url, token, path),
                                       lambda domain: pre.batch.allowed_domain(domain, zones))
        pre.npm.check(state["npm_bindings"], actual)

    def switch(self, state):
        self.validate(state)
        self.bindings(state)
        host.switch(BASE, state["plan_sha256"])

    def leaf(self, domain, root):
        return pre.batch.verify_leaf(self.home, domain, root, self.uid)

    def agent_pair(self):
        fd = os.open(self.home / (self.agent_name + "_ecc"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            return (renew.read_owned_file(fd, "fullchain.cer", self.uid),
                    renew.read_owned_file(fd, self.agent_name + ".key", self.uid))
        finally:
            os.close(fd)

    def publish(self, state, new):
        self.validate(state)
        for index, (path, old_name, new_name) in enumerate((
                (CA_DIR / "root_ca.crt", "old-root.pem", "new-root.pem"),
                (CA_DIR / "intermediate_ca.crt", "old-intermediate.pem", "new-intermediate.pem"))):
            old, updated = (JOURNAL / old_name).read_bytes(), (JOURNAL / new_name).read_bytes()
            host.approval.protected(path, 0)
            if path.read_bytes() not in (old, updated):
                raise ValueError("Öffentliche CA-Datei wurde außerhalb der Migration geändert.")
            host.replace_file(path, updated if new else old, state["public_meta"][index][2],
                              *state["public_meta"][index][:2])

    def renew(self, state, domain):
        self.validate(state)
        self.bindings(state)
        entry = next(e for e in state["entries"] if e["domain"] == domain)
        if self.leaf(domain, JOURNAL / "old-root.pem") != entry["previous_sha256"]:
            raise ValueError("Zertifikat hat sich seit der Planung geändert.")
        self.worker([sys.executable, PROJECT / "bin/pki-host-renew-worker.py", domain, state["id"], self.bundle(state)])
        fingerprint = self.leaf(domain, JOURNAL / "new-root.pem")
        if fingerprint == entry["previous_sha256"]:
            raise ValueError("Zertifikat wurde nicht erneuert.")
        if domain == self.agent_name:
            agent.apply(JOURNAL / "agent", *self.agent_pair(), JOURNAL / "old-root.pem", JOURNAL / "new-root.pem")
            self.publish(state, True)
        else:
            self.bindings(state)
            # ACME normally invokes its saved deployment hook. If it did not
            # publish the new leaf, deploy explicitly to the verified NPM ID.
            try:
                pre.batch.verify_https(domain, JOURNAL / "new-root.pem", fingerprint, self.https_target)
            except (OSError, ValueError):
                cert_id = state["npm_bindings"][domain]["certificate_id"]
                self.worker(["/bin/bash", PROJECT / "bin/npm-deploy/deploy.sh", domain, str(cert_id)])
        return fingerprint

    def verify_domain(self, state, domain, fingerprint):
        if domain == self.agent_name:
            agent.tls_check(self.address, self.port, domain, JOURNAL / "new-root.pem", fingerprint)
        else:
            self.bindings(state)
            pre.batch.verify_https(domain, JOURNAL / "new-root.pem", fingerprint, self.https_target)

    def verify_new(self, state):
        self.validate(state)
        host.health(host.settings(BASE, recovery=True)["ca_url"], JOURNAL / "new-root.pem")
        for domain in state["domains"]:
            fingerprint = state["verified"][domain]
            if self.leaf(domain, JOURNAL / "new-root.pem") != fingerprint:
                raise ValueError("Erneuerung nicht bestätigt.")
            self.verify_domain(state, domain, fingerprint)
        for file, asset in (("root_ca.crt", "new-root.pem"), ("intermediate_ca.crt", "new-intermediate.pem")):
            if (CA_DIR / file).read_bytes() != (JOURNAL / asset).read_bytes():
                raise ValueError("CA-Veröffentlichung fehlt.")

    def restore_ca(self, state):
        self.validate(state)
        # A detached renewal worker may still be finishing after a coordinator crash.
        with gate.service_lock(self.home, self.uid, self.gid, ".management.lock", timeout=720):
            pass
        if (BASE / "migration-journal").exists():
            host.recover(BASE)
        config = host.settings(BASE, recovery=True)
        ca_path = Path(config["step_directory"]) / "config/ca.json"
        if sha(ca_path.read_bytes()) != state["config_sha256"]:
            raise ValueError("Ursprüngliche CA-Konfiguration fehlt.")
        host.health(config["ca_url"], JOURNAL / "old-root.pem")
        self.publish(state, False)

    def restore_certificates(self, state):
        self.bindings(state)
        self.store("restore", state, state["started"])
        for domain in state["started"]:
            if domain == self.agent_name:
                agent.recover(JOURNAL / "agent", JOURNAL / "old-root.pem")
            else:
                self.bindings(state)
                cert_id = state["npm_bindings"][domain]["certificate_id"]
                self.worker(["/bin/bash", PROJECT / "bin/npm-deploy/deploy.sh", domain, str(cert_id)])

    def verify_old(self, state):
        self.validate(state)
        for entry in state["entries"]:
            domain, fingerprint = entry["domain"], entry["previous_sha256"]
            if self.leaf(domain, JOURNAL / "old-root.pem") != fingerprint:
                raise ValueError("ACME-Rückweg nicht bestätigt.")
            if domain == self.agent_name:
                agent.tls_check(self.address, self.port, domain, JOURNAL / "old-root.pem", fingerprint)
            else:
                self.bindings(state)
                pre.batch.verify_https(domain, JOURNAL / "old-root.pem", fingerprint, self.https_target)

    def archive(self, state, outcome):
        bundle = self.bundle(state)
        if bundle.exists() or bundle.is_symlink():
            if bundle.is_symlink() or bundle.read_bytes() != (JOURNAL / "bundle.pem").read_bytes():
                raise ValueError("Übergangsbundle wurde verändert.")
            bundle.unlink()
            host.sync_dir(CA_DIR)
        marker = gate.read()
        if marker:
            gate.finish(state["id"], state["plan_sha256"])
        target = BASE / (outcome + "-full-" + state["id"])
        if target.exists():
            raise ValueError("Migrationsarchiv besteht bereits.")
        JOURNAL.rename(target)
        host.sync_dir(BASE)
        status = {
            "phase": outcome, "plan_sha256": state["plan_sha256"],
            "verified": len(state["verified"]), "total": len(state["domains"])}
        if outcome == "recovered" and state.get("failure_code") in coord.PUBLIC_FAILURES:
            status["failure_code"] = state["failure_code"]
        host.replace_file(BASE / "execution-status.json", host.approval.encode(status), 0o600, 0, 0)

    def finish(self, state):
        if (BASE / "migration-journal").exists():
            (BASE / "migration-journal").rename(BASE / ("committed-ca-" + state["id"]))
            host.sync_dir(BASE)
        self.archive(state, "completed")

    def finish_recovery(self, state):
        self.archive(state, "recovered")


def archive_unstarted():
    # build() only writes private staging files before state.json is durable.
    # Never discard a journal when any live operation might have started.
    host.approval.protected(JOURNAL, 0, directory=True, private=True)
    if (JOURNAL / "state.json").exists() or (BASE / "migration-journal").exists() or gate.read():
        raise ValueError("Unvollständiges Journal benötigt manuelle Prüfung.")
    allowed = {"old-root.pem", "old-intermediate.pem", "new-root.pem", "new-intermediate.pem", "bundle.pem"}
    for path in JOURNAL.iterdir():
        if path.name not in allowed:
            raise ValueError("Unbekannte Vorbereitungsdatei.")
        host.approval.protected(path, 0, private=True)
    JOURNAL.rename(BASE / ("abandoned-preparation-" + secrets.token_hex(16)))
    host.sync_dir(BASE)


def execution_status():
    """Return only non-secret progress. Never take the migration lock to poll."""
    if JOURNAL.exists() or JOURNAL.is_symlink():
        # build() creates the directory before the coordinator writes state.json.
        # During this window the durable request is still present.
        if not (JOURNAL / "state.json").exists() and (BASE / "execute-request.json").exists():
            request = json.loads(host.approval.protected(BASE / "execute-request.json", 0, private=True).read_bytes())
            if not re.fullmatch(r"[0-9a-f]{64}", request.get("plan_sha256", "")):
                raise ValueError("Ausführungsanforderung ungültig.")
            return {"phase": "preparing", "plan_sha256": request["plan_sha256"]}
        state = coord.load(JOURNAL / "state.json")
        result = {"phase": state["phase"], "plan_sha256": state["plan_sha256"],
                  "verified": len(state["verified"]), "total": len(state["domains"])}
        if state["phase"] == "renewing" and len(state["started"]) > len(state["verified"]):
            result["current_domain"] = state["started"][-1]
        return result
    pending = BASE / "execute-request.json"
    if pending.exists() or pending.is_symlink():
        request = json.loads(host.approval.protected(pending, 0, private=True).read_bytes())
        if not re.fullmatch(r"[0-9a-f]{64}", request.get("plan_sha256", "")):
            raise ValueError("Ausführungsanforderung ungültig.")
        return {"phase": "preparing", "plan_sha256": request["plan_sha256"]}
    path = BASE / "execution-status.json"
    if path.exists() or path.is_symlink():
        record = json.loads(host.approval.protected(path, 0, private=True).read_bytes())
        if (record.get("phase") not in ("completed", "recovered", "failed") or
                not re.fullmatch(r"[0-9a-f]{64}", record.get("plan_sha256", "")) or
                type(record.get("verified")) is not int or type(record.get("total")) is not int):
            raise ValueError("Ausführungsstatus ungültig.")
        result = {k: record[k] for k in ("phase", "plan_sha256", "verified", "total")}
        if record["phase"] == "recovered" and record.get("failure_code") in coord.PUBLIC_FAILURES:
            result["failure_code"] = record["failure_code"]
        return result
    return {"phase": "idle"}


def enqueue(digest):
    """Called only after explicit operator confirmation. Service rechecks the plan."""
    if os.geteuid() != 0 or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Ungültige Ausführungsanforderung.")
    host.approval.protected(BASE, 0, directory=True, private=True)
    with host.locked(BASE):
        prerequisites()
        previous = execution_status()
        if previous.get("plan_sha256") == digest:
            raise ValueError("Dieser Plan wurde bereits ausgeführt oder angefordert.")
        if (JOURNAL.exists() or JOURNAL.is_symlink() or (BASE / "migration-journal").exists()
                or gate.read() or host.check(BASE)[2] != digest):
            raise ValueError("Plan nicht freigegeben oder Migration bereits offen.")
        request = BASE / "execute-request.json"
        host.approval.write_new(request, host.approval.encode({"plan_sha256": digest}), 0)
        host.sync_dir(BASE)
    try:
        ctl("start", "--no-block", EXECUTE_UNIT)
    except Exception:
        with host.locked(BASE):
            request.unlink(missing_ok=True)
            host.sync_dir(BASE)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "request", "execute-request", "recover-if-pending"))
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("Root erforderlich.")
        host.approval.protected(BASE, 0, directory=True, private=True)
        with host.locked(BASE):
            if args.action == "recover-if-pending":
                if JOURNAL.exists() or JOURNAL.is_symlink():
                    if not (JOURNAL / "state.json").exists() and not (JOURNAL / "state.json").is_symlink():
                        archive_unstarted()
                    else:
                        state = coord.load(JOURNAL / "state.json")
                        adapter = HostAdapter()
                        adapter.validate(state)
                        coord.recover(JOURNAL / "state.json", adapter)
                pending = BASE / "execute-request.json"
                if pending.exists() or pending.is_symlink():
                    request = host.approval.protected(pending, 0, private=True)
                    digest = json.loads(request.read_bytes())["plan_sha256"]
                    if not re.fullmatch(r"[0-9a-f]{64}", digest):
                        raise ValueError("Ausführungsanforderung ungültig.")
                    host.replace_file(BASE / "execution-status.json", host.approval.encode({
                        "phase": "failed", "plan_sha256": digest, "verified": 0, "total": 0}), 0o600, 0, 0)
                    request.unlink()
                    host.sync_dir(BASE)
            elif args.action == "execute-request":
                prerequisites()
                request = host.approval.protected(BASE / "execute-request.json", 0, private=True)
                digest = json.loads(request.read_bytes())["plan_sha256"]
                if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError("Ausführungsanforderung ungültig.")
                if host.check(BASE)[2] != digest:
                    raise ValueError("Ausführungsanforderung passt nicht zum Plan.")
                adapter = HostAdapter()
                state = adapter.build()
                if digest != state["plan_sha256"]:
                    raise ValueError("Ausführungsanforderung passt nicht zum Plan.")
                request.unlink()
                host.sync_dir(BASE)
                coord.run(JOURNAL / "state.json", state, adapter)
            else:
                prerequisites()
                adapter = HostAdapter()
                config, plan, _, _, _, _, _ = host.check(BASE)
                result = pre.inspect_batch(BASE)
                digest = result["plan_sha256"]
                if JOURNAL.exists() or (BASE / "migration-journal").exists() or gate.read():
                    raise ValueError("Offene Migration zuerst prüfen.")
                adapter.inspect_local(config, plan)
                print("Plan SHA-256:", digest, flush=True)
        if args.action == "request":
            if not sys.stdin.isatty() or input("Mit EXECUTE und Plan-SHA-256 bestätigen: ").strip() != "EXECUTE " + digest:
                raise ValueError("Ausführung nicht bestätigt.")
            enqueue(digest)
            print("Migrationsdienst gestartet. Status mit systemctl und journalctl prüfen.")
        else:
            print("PKI_HOST_AUSFUEHRUNG_OK:", args.action)
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        print("Host-Ausführung fehlgeschlagen:", type(error).__name__, str(error), file=sys.stderr)
        print("Offenes Journal und Wartungssperre gegebenenfalls prüfen.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
