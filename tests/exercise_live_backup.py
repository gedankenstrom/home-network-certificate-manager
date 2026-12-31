#!/usr/bin/env python3
"""Exercise real backup/recovery only on the designated test VM, in isolated storage."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time

HERE = Path("/opt/cert-manager/bin")


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def main():
    helper = load("pki-test-host-backup.py")
    test_ip = os.environ["HNC_TEST_IP"]
    helper.test_host(test_ip, os.environ["HNC_PROTECTED_IP"])
    job = load("pki-wizard-backup.py")
    _, sources = helper.inspect()
    helper.check_space(sources)
    generated = subprocess.run(["age-keygen"], capture_output=True, check=True, timeout=30)
    match = re.search(rb"# public key: (age1[a-z0-9]{58})", generated.stdout)
    if not match:
        raise ValueError("Testempfänger konnte nicht erstellt werden.")
    recipient = match[1].decode()
    del generated
    root = Path(tempfile.mkdtemp(prefix="hnc-backup-exercise-", dir="/var/lib/cert-manager"))
    job.PRIVATE = root / "private"
    job.PUBLIC = root / "public"
    job.REQUEST = job.PRIVATE / "request.json"
    job.JOURNAL = job.PRIVATE / "resume.json"
    job.STATE = job.PUBLIC / "state.json"
    job.ARCHIVE = job.PUBLIC / "snapshot.tar.age"
    stop = threading.Event()
    samples = []
    def monitor():
        while not stop.is_set():
            try:
                result = subprocess.run(["curl", "-kfsS", "--max-time", "5", "--resolve",
                    "cert-manager.home.arpa:443:" + test_ip,
                    "https://cert-manager.home.arpa/health"], capture_output=True, timeout=7)
                samples.append(result.returncode == 0 and json.loads(result.stdout).get("status") == "ok")
            except (OSError, ValueError, subprocess.SubprocessError):
                samples.append(False)
            stop.wait(2)
    def prepare():
        job.directories()
        helper.write_private(job.REQUEST, json.dumps({"recipient": recipient, "request_id": os.urandom(16).hex()}).encode())
    def services_ok():
        objects, _ = helper.inspect()
        return all(obj["State"]["Running"] for obj in objects.values()) and helper.active(helper.AGENT)
    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    try:
        prepare()
        job.run()
        assert job.public_status()["phase"] == "ready" and job.ARCHIVE.is_file()
        assert services_ok()
        print("Sicherung und Dienstneustart: OK", flush=True)
        prepare()
        original = job.module
        def fail_copy(name):
            obj = original(name)
            if name == "pki-online-copy.py":
                def fail(*args, **kwargs):
                    raise ValueError("injected_test_failure")
                obj.copy_live = fail
            return obj
        job.module = fail_copy
        try:
            job.run()
            raise AssertionError("Fehlertest wurde nicht ausgelöst.")
        except ValueError as error:
            if str(error) != "injected_test_failure":
                raise
        finally:
            job.module = original
        status = job.public_status()
        assert status["phase"] == "failed" and status.get("services_restored") is True
        assert services_ok() and job.ARCHIVE.is_file()
        print("Fehler und Rückweg: OK", flush=True)
    finally:
        stop.set()
        thread.join(timeout=8)
        print("Dashboard-Gesundheitsprüfungen:", len(samples), "erfolgreich:", sum(samples), flush=True)
        if not job.JOURNAL.exists():
            shutil.rmtree(root)
        else:
            print("Wiederherstellungsjournal bleibt erhalten:", job.JOURNAL, flush=True)
    if not samples or not all(samples):
        raise ValueError("Dashboard war während des Tests zeitweise nicht erreichbar.")
    print("LIVE_BACKUP_TEST_OK", flush=True)


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("Root erforderlich.")
    main()
