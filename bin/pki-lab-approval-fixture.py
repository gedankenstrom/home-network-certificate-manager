"""Prepare synthetic approval inputs exclusively for the UI lab."""
import importlib.util
import json
import os
from pathlib import Path


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


service = module("pki-approval-service.py")
flow = module("pki-approval-flow-test.py")
lab = module("pki-lab.py")
approval = service.approval
LAB = Path("/root/hnc-pki-lab")
WORK = Path("/root/hnc-pki-ui-test")
BASE = WORK / "approval"
service.BASE = BASE
service.publisher.REPORT = BASE / "status/status.json"
journal = module("pki-lab-recovery-journal.py")


def prepare():
    if os.geteuid() != 0:
        raise ValueError()
    lab.lab_path(str(LAB))
    data = lab.load_lab(LAB)
    name, info = lab.container_info(LAB, data)
    if not info["State"]["Running"]:
        raise ValueError()
    config = json.loads((LAB / "step/config/ca.json").read_bytes())
    if config["root"] != "/home/step/certs/root_ca.crt":
        raise ValueError("Labor muss auf ursprünglicher CA stehen.")
    if BASE.exists():
        approval.protected(BASE, 0, directory=True, private=True)
        settings = json.loads((BASE / "config.json").read_bytes())
        if settings["container"] != name or settings["step_directory"] != str(LAB / "step"):
            raise ValueError()
        return
    BASE.mkdir(mode=0o700)
    (BASE / "status").mkdir(mode=0o700)
    snapshot = BASE / "snapshot"
    snapshot.mkdir(mode=0o700)
    for part in approval.vault.PARTS:
        (snapshot / part).mkdir(mode=0o700)
    for relative in approval.vault.REQUIRED:
        target = snapshot / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"synthetic UI lab data")
    (snapshot / "step/db").mkdir(exist_ok=True)
    (snapshot / "step/db/test").write_bytes(b"synthetic database")
    (snapshot / "step/config/ca.json").write_text(json.dumps(approval.vault.INITIAL_CA))
    (snapshot / "step/certs/root_ca.crt").write_bytes((LAB / "step/certs/root_ca.crt").read_bytes())
    for part in approval.vault.PARTS:
        if part != "npm-letsencrypt" and not any(p.is_file() for p in (snapshot / part).rglob("*")):
            (snapshot / part / "test").write_bytes(b"synthetic UI lab data")
    for directory, _, files in os.walk(snapshot):
        Path(directory).chmod(0o700)
        for file in files:
            (Path(directory) / file).chmod(0o600)
    identity, recipients = BASE / "identity", BASE / "recipients"
    flow.run("age-keygen", "-o", identity)
    recipients.write_bytes(flow.run("age-keygen", "-y", identity))
    archive, receipt = BASE / "snapshot.age", BASE / "receipt.json"
    approval.vault.create(snapshot, recipients, archive, 0)
    signing, public = BASE / "signing.key", BASE / "signing.pub"
    flow.run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", signing)
    flow.run("openssl", "pkey", "-in", signing, "-pubout", "-out", public)
    approval.write_new(receipt, approval.encode(approval.receipt(archive, identity, signing, 0)), 0)
    transition = BASE / "transition"
    record = approval.transition.prepare(LAB / "step/certs/root_ca.crt",
        LAB / "candidate/certs/root_ca.crt", LAB / "candidate/certs/intermediate_ca.crt", transition)
    batch = BASE / "batch.json"
    batch.write_bytes(approval.encode({"version": 1, "transition": record,
        "agent_excluded": "agent.example.internal",
        "entries": [{"domain": "app.example.internal", "previous_sha256": "a" * 64}]}))
    paths = {"transition": transition, "ca_config": LAB / "step/config/ca.json",
             "current_root": LAB / "step/certs/root_ca.crt", "batch": batch,
             "archive": archive, "receipt": receipt, "public_key": public}
    approval.write_new(BASE / "production-plan.json", approval.encode(approval.plan_data(paths, 0)), 0)
    port = lab.command("docker", "port", name, "9000/tcp").stdout.decode().strip().split(":")[-1]
    approval.write_new(BASE / "config.json", approval.encode({"step_directory": str(LAB / "step"),
        "container": name, "ca_url": "https://localhost:" + port}), 0)


def request(payload):
    prepare()
    return service.handle(payload)


def status():
    from pki_production_status import read_report
    try:
        return read_report(service.publisher.REPORT)
    except (OSError, ValueError, TypeError, KeyError):
        return {"available": False, "reason": "Kein gültiger Labor-Prüfbericht vorhanden."}


def approved_digest():
    report = status()
    if not report.get("available"):
        return None
    try:
        plan = BASE / "production-plan.json"
        approval.check_approval(plan, BASE / "approval.json", 0)
        digest = approval.sha(plan)
        return digest if digest == report["plan_sha256"] else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def migrate(confirmation, progress):
    digest = approved_digest()
    if not digest or confirmation != "LABOR " + digest:
        raise ValueError("Aktuelle Laborfreigabe erforderlich.")
    path = lab.lab_path(str(LAB))
    data = lab.load_lab(path)
    name, info = lab.container_info(path, data)
    if not info["State"]["Running"]:
        raise ValueError("Labor-CA läuft nicht.")
    marker = path / "ui-approval-marker.json"
    record = {"lab_id": data["id"], "plan_sha256": digest}
    if marker.exists() or marker.is_symlink():
        approval.protected(marker, 0, private=True)
        previous = json.loads(marker.read_bytes())
        if previous.get("lab_id") != data["id"] or (path / "execution-journal").exists():
            raise ValueError("Laborregistrierung ist nicht eindeutig.")
        if previous != record:
            lab.atomic_write(marker, approval.encode(record), 0o600)
    else:
        approval.write_new(marker, approval.encode(record), 0)
    plan, grant = BASE / "production-plan.json", BASE / "approval.json"
    progress("Freigabe und Rückweg prüfen")
    journal.prepare(path, plan, grant)
    try:
        with lab.lab_lock(path):
            approval.check_approval(plan, grant, 0)
            fingerprint = lab.command("openssl", "x509", "-in", path / "candidate/certs/root_ca.crt",
                                      "-noout", "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
            lab.migrate(path, True, fingerprint, progress)
    finally:
        progress("Ursprüngliche Labor-CA wiederherstellen")
        try:
            journal.recover(path)
        except Exception as error:
            raise RuntimeError("Labor-Rückweg fehlgeschlagen. Journal auf der Test-VM prüfen.") from error
    progress("Labor-Rückweg per HTTPS geprüft")


def recover_pending():
    if (LAB / "execution-journal").exists() or (LAB / "execution-journal").is_symlink():
        journal.recover(LAB)
