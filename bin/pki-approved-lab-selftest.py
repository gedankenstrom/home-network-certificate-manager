#!/usr/bin/env python3
"""Create a disposable lab and test approval-gated switching and rollback."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from types import SimpleNamespace


BIN = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("runner", BIN / "pki-approved-lab-run.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
spec = importlib.util.spec_from_file_location("flow", BIN / "pki-approval-flow-test.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)
spec = importlib.util.spec_from_file_location("journal", BIN / "pki-lab-recovery-journal.py")
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
spec = importlib.util.spec_from_file_location("rehearsal", BIN / "pki-boot-rehearsal.py")
rehearsal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearsal)
spec = importlib.util.spec_from_file_location("publisher", BIN / "pki-publish-production-status.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)
spec = importlib.util.spec_from_file_location("approval_service", BIN / "pki-approval-service.py")
approval_service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(approval_service)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-switch", action="store_true",
                        help="Host-Wechseladapter ausschließlich an einer neuen Labor-CA prüfen")
    parser.add_argument("--systemd", action="store_true", help="Installierte Labor-Systemd-Vorlage prüfen")
    parser.add_argument("--stage-reboot", action="store_true", help="Labor für einen echten VM-Neustart vorbereiten")
    parser.add_argument("--final-rehearsal", action="store_true", help="Host-Wechsel und Neustartvorbereitung bündeln")
    parser.add_argument("--confirmed-lab", action="store_true", help="Bestätigung durch den Labor-Gesamttest")
    args = parser.parse_args()
    if args.final_rehearsal:
        args.host_switch = args.stage_reboot = True
    if os.geteuid() != 0 or (not args.confirmed_lab and not sys.stdin.isatty()):
        print("Interaktives Root-Terminal erforderlich.", file=sys.stderr)
        return 1
    if not all(shutil.which(name) for name in ("docker", "age", "age-keygen", "openssl")):
        print("Docker, age, age-keygen und OpenSSL werden benötigt.", file=sys.stderr)
        return 1
    if args.systemd or args.stage_reboot:
        template = "hnc-pki-final-recovery@.service" if args.final_rehearsal else "hnc-pki-lab-recovery@.service"
        unit = subprocess.run(["systemctl", "cat", template],
                              capture_output=True)
        if unit.returncode:
            print("Systemd-Laborvorlage ist nicht installiert.", file=sys.stderr)
            return 1
    print("Erstellt eine neue isolierte Labor-CA und prüft Wechsel und Rückweg.")
    if not args.confirmed_lab and input("Mit LABOR bestätigen: ").strip() != "LABOR":
        return 1
    os.umask(0o077)
    lab, approval = runner.lab, runner.approval
    path = lab.lab_path(str(Path.home() / ("hnc-pki-lab-execution-" + secrets.token_hex(16))))
    phase = "Labor erstellen"
    try:
        lab.init(path, "smallstep/step-ca:latest")
        name, _ = lab.container_info(path, lab.load_lab(path))
        original = (path / "step/config/ca.json").read_bytes()
        phase = "Sicherung vorbereiten"
        work = path / "test-input"
        work.mkdir(mode=0o700)
        snapshot = work / "snapshot"
        snapshot.mkdir(mode=0o700)
        lab.command("docker", "stop", name)
        try:
            shutil.copytree(path / "step", snapshot / "step", symlinks=True)
        finally:
            lab.command("docker", "start", name)
        lab.health(path, name, path / "step/certs/root_ca.crt")
        # Non-CA components are synthetic markers for this gate test.
        for item in ("acme/test", "npm/database.sqlite", "npm-letsencrypt/test", "manager/test"):
            target = snapshot / item
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"synthetic test data")
        for folder, dirs, files in os.walk(snapshot, followlinks=False):
            Path(folder).chmod(0o700)
            for entry in dirs + files:
                target = Path(folder) / entry
                if target.is_symlink():
                    raise ValueError("Symbolischer Link im Laborsnapshot.")
                target.chmod(0o700 if target.is_dir() else 0o600)
        identity, recipients = work / "identity", work / "recipients"
        flow.run("age-keygen", "-o", identity)
        recipients.write_bytes(flow.run("age-keygen", "-y", identity))
        archive, receipt = work / "snapshot.age", work / "receipt.json"
        approval.vault.create(snapshot, recipients, archive, 0)
        signing, public = work / "signing.key", work / "signing.pub"
        flow.run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                 "rsa_keygen_bits:2048", "-out", signing)
        flow.run("openssl", "pkey", "-in", signing, "-pubout", "-out", public)
        approval.write_new(receipt, approval.encode(approval.receipt(archive, identity, signing, 0)), 0)
        phase = "Freigabe vorbereiten"
        transition = work / "transition"
        record = approval.transition.prepare(path / "step/certs/root_ca.crt",
            path / "candidate/certs/root_ca.crt", path / "candidate/certs/intermediate_ca.crt", transition)
        # The batch is a synthetic plan. No production certificates are renewed.
        batch, plan, grant = work / "batch.json", work / "plan.json", work / "approval.json"
        batch.write_text(json.dumps({"version": 1, "transition": record,
            "agent_excluded": "agent.example.internal",
            "entries": [{"domain": "app.example.internal", "previous_sha256": "a" * 64}]}))
        paths = {"transition": transition, "ca_config": path / "step/config/ca.json",
                 "current_root": path / "step/certs/root_ca.crt", "batch": batch,
                 "archive": archive, "receipt": receipt, "public_key": public}
        approval.write_new(plan, approval.encode(approval.plan_data(paths, 0)), 0)
        flow.approve_interactively(plan, grant, record["new_root_sha256"])
        phase = "Produktivstatus im Labor prüfen"
        status_dir = work / "status"
        status_dir.mkdir(mode=0o700)
        publisher.REPORT = status_dir / "status.json"
        port = lab.command("docker", "port", name, "9000/tcp").stdout.decode().strip().split(":")[-1]
        publisher.publish(SimpleNamespace(plan=plan, approval=grant, step_directory=path / "step",
                          container=name, ca_url="https://localhost:" + port))
        report = publisher.read_report(publisher.REPORT)
        if not report["available"] or report["current_root_sha256"] != record["current_root_sha256"]:
            raise ValueError("Host-Prüfbericht stimmt nicht mit dem Labor überein.")
        phase = "Freigabedienst im Labor prüfen"
        service_dir = work / "approval-service"
        service_dir.mkdir(mode=0o700)
        approval_service.BASE = service_dir
        approval_service.publisher.REPORT = status_dir / "service-status.json"
        (service_dir / "config.json").write_text(json.dumps({
            "step_directory": str(path / "step"), "container": name,
            "ca_url": "https://localhost:" + port}))
        shutil.copyfile(plan, service_dir / "production-plan.json")
        preview = approval_service.handle({"action": "preview"})
        if not preview["available"] or preview["plan_sha256"] != report["plan_sha256"]:
            raise ValueError("Freigabevorschau stimmt nicht überein.")
        result = approval_service.handle({"action": "approve",
            "confirmation": "APPROVE " + preview["plan_sha256"],
            "trust_confirmation": "TRUST " + preview["new_root_sha256"] if preview["root_changed"] else ""})
        if not result["approved"]:
            raise ValueError("Laborfreigabe fehlgeschlagen.")
        print("PKI_FREIGABEDIENST_LABOR_OK: Vorschau, Freigabe und Prüfbericht geprüft.")
        if args.host_switch:
            phase = "Host-Wechseladapter im Labor"
            spec = importlib.util.spec_from_file_location("host_migration", BIN / "pki-host-migration.py")
            host = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(host)
            base = work / "host-migration"
            base.mkdir(mode=0o700)
            shutil.copyfile(plan, base / "production-plan.json")
            shutil.copyfile(grant, base / "approval.json")
            (base / "migration.json").write_text(json.dumps({
                "step_directory": str(path / "step"), "container": name,
                "ca_url": "https://localhost:" + port,
                "candidate_key": str(path / "candidate/secrets/intermediate_ca_key"),
                "password_file": str(path / "password")}))
            for file in base.iterdir():
                file.chmod(0o600)
            # Docker may allocate a different ephemeral host port on restart.
            # Resolve only the verified lab container's loopback binding.
            real_health = host.health
            def lab_url():
                checked_name, _ = lab.container_info(path, lab.load_lab(path))
                binding = lab.command("docker", "port", checked_name, "9000/tcp").stdout.decode().strip()
                if not binding.startswith("127.0.0.1:") or not binding.rsplit(":", 1)[-1].isdigit():
                    raise ValueError("Labor-Port ist nicht eindeutig.")
                return "https://localhost:" + binding.rsplit(":", 1)[-1]
            def lab_health(_url, root):
                real_health(lab_url(), root)
            def refresh_lab_url():
                settings = json.loads((base / "migration.json").read_bytes())
                settings["ca_url"] = lab_url()
                lab.atomic_write(base / "migration.json", json.dumps(settings).encode())
            host.health = lab_health
            plan_hash = approval.sha(base / "production-plan.json")
            with host.locked(base):
                phase = "Host-Wechsel und HTTPS"
                host.switch(base, plan_hash)
                phase = "Host-Rückweg und HTTPS"
                host.recover(base)
            refresh_lab_url()
            if (path / "step/config/ca.json").read_bytes() != original:
                raise ValueError("Host-Rückweg nicht bestätigt.")
            phase = "Host-Fehlerfall"
            lab_health_check = host.health
            def failing_health(url, root):
                if root.name == "new-root.crt":
                    raise RuntimeError("Simulierter HTTPS-Fehler.")
                return lab_health_check(url, root)
            host.health = failing_health
            try:
                with host.locked(base):
                    try:
                        host.switch(base, plan_hash)
                    except RuntimeError as error:
                        if str(error) != "Simulierter HTTPS-Fehler.":
                            raise
                    else:
                        raise ValueError("Simulierter Fehler blieb aus.")
            finally:
                host.health = lab_health_check
            if (path / "step/config/ca.json").read_bytes() != original or (base / "migration-journal").exists():
                raise ValueError("Automatischer Host-Rückweg nicht bestätigt.")
            refresh_lab_url()
            phase = "Host-Prozessabbruch"
            child = os.fork()
            if child == 0:
                try:
                    with host.locked(base):
                        host.switch(base, plan_hash)
                        os._exit(99)
                except BaseException:
                    os._exit(98)
            _, status = os.waitpid(child, 0)
            if os.waitstatus_to_exitcode(status) != 99:
                raise ValueError("Host-Prozessabbruch wurde nicht erreicht.")
            with host.locked(base):
                host.recover(base)
            if (path / "step/config/ca.json").read_bytes() != original:
                raise ValueError("Host-Rückweg nach Prozessabbruch nicht bestätigt.")
            print("PKI_HOST_WECHSEL_LABOR_OK: CA-Wechsel und HTTPS-Fehler mit Rückweg geprüft.")
            if not args.final_rehearsal:
                phase = "Labor entfernen"
                name, _ = lab.container_info(path, lab.load_lab(path))
                lab.command("docker", "rm", "-f", "-v", name)
                shutil.rmtree(path)
                return 0
        phase = "Wechsel und Rückweg"
        runner.execute(path, plan, grant)
        if (path / "step/config/ca.json").read_bytes() != original:
            raise ValueError("Konfiguration wurde nicht zurückgestellt.")
        phase = "Simulierter Fehler"
        try:
            runner.execute(path, plan, grant, simulate=True)
        except runner.SimulatedFailure:
            pass
        else:
            raise ValueError("Fehler wurde nicht ausgelöst.")
        if (path / "step/config/ca.json").read_bytes() != original:
            raise ValueError("Konfiguration wurde nicht zurückgestellt.")
        if args.stage_reboot:
            phase = "Neustartdienst aktivieren"
            rehearsal.stage(path, "hnc-pki-final-recovery" if args.final_rehearsal else "hnc-pki-lab-recovery")
        phase = "Abrupter Prozessabbruch"
        child = os.fork()
        if child == 0:
            try:
                migrate = journal.lab.migrate
                def crash_after_switch(*args, **kwargs):
                    migrate(*args, **kwargs)
                    os._exit(99)
                journal.lab.migrate = crash_after_switch
                journal.run(path, plan, grant)
            except BaseException:
                os._exit(98)
            os._exit(97)
        _, status = os.waitpid(child, 0)
        if os.waitstatus_to_exitcode(status) != 99:
            raise ValueError("Abbruch nach dem Wechsel wurde nicht erreicht.")
        if (path / "step/config/ca.json").read_bytes() == original:
            raise ValueError("Geänderter Laborstand fehlt.")
        instance = path.name.removeprefix("hnc-pki-lab-execution-")
        if journal.boot_path(instance) != path:
            raise ValueError("Boot-Laborpfad stimmt nicht überein.")
        if args.stage_reboot:
            if not (path / "execution-journal/manifest.json").is_file():
                raise ValueError("Offenes Labor-Journal fehlt.")
            print("PKI_NEUSTART_BEREIT")
            print("Instanz-ID:", instance)
            print("Nach dem VM-Neustart im Projektverzeichnis ausführen")
            print("sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-boot-rehearsal.py finish --instance " + instance)
            print("Vorzeitiger Abbruch")
            print("sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-boot-rehearsal.py abort --instance " + instance)
            return 0
        if args.systemd:
            subprocess.run(["systemctl", "start", "hnc-pki-lab-recovery@" + instance + ".service"],
                           check=True, capture_output=True, timeout=360)
            if (path / "execution-journal").exists():
                raise ValueError("Systemd hat das Journal nicht wiederhergestellt.")
        else:
            boot = flow.run(sys.executable, BIN / "pki-lab-recovery-journal.py",
                            "recover-boot", "--instance", instance)
            if b"PKI_BOOT_RUECKWEG_OK" not in boot:
                raise ValueError("Boot-Rückweg nicht bestätigt.")
        noop = flow.run(sys.executable, BIN / "pki-lab-recovery-journal.py",
                        "recover-boot", "--instance", instance)
        if b"Kein offenes Labor-Journal." not in noop:
            raise ValueError("Wiederholter Start nicht leer.")
        if (path / "step/config/ca.json").read_bytes() != original:
            raise ValueError("Journal-Rückweg nicht bestätigt.")
        lab.health(path, name, path / "step/certs/root_ca.crt")
        phase = "Labor entfernen"
        name, _ = lab.container_info(path, lab.load_lab(path))
        lab.command("docker", "rm", "-f", "-v", name)
        shutil.rmtree(path)
        print("PKI_BOOT_TEST_OK: Wechsel, Prozessabbruch und nicht interaktiver Rückweg geprüft.")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print("Labor-Ausführungstest fehlgeschlagen:", phase, type(error).__name__, file=sys.stderr)
        print("Geschützten Laborstand prüfen:", path, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
