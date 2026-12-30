#!/usr/bin/env python3
"""Exercise real plan preparation against private copies on the designated test VM."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--test-host", required=True)
parser.add_argument("--archive", type=Path, required=True)
parser.add_argument("--sha256", required=True)
parser.add_argument("--confirm-isolated-test", action="store_true", required=True)
args = parser.parse_args()
assert os.geteuid() == 0
assert os.uname().nodename == args.test_host
base = Path("/etc/cert-manager/pki-production")
status = Path("/etc/cert-manager/pki-status")
archive = args.archive.read_bytes()
assert hashlib.sha256(archive).hexdigest() == args.sha256
with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
    assert {m.name for m in tar.getmembers()} == {"root.crt", "intermediate.crt", "intermediate.csr"}
    values = {m.name: tar.extractfile(m).read().decode("ascii") for m in tar.getmembers() if m.isfile()}
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
def live_state():
    return [digest(base / "production-plan.json"), digest(base / "approval.json"), digest(status / "status.json")]
before = live_state()
matches = [p.name.removeprefix("issuance-") for p in base.glob("issuance-*")
           if (p / "request.csr").is_file() and (p / "request.csr").read_text().strip() == values["intermediate.csr"].strip()]
assert len(matches) == 1, "Anforderung nicht eindeutig"

with tempfile.TemporaryDirectory(prefix="hnc-plan-integration-", dir="/root") as temp:
    temp = Path(temp)
    clone = temp / "production"
    reports = temp / "status"
    subprocess.run(["cp", "-a", str(base), str(clone)], check=True)
    subprocess.run(["cp", "-a", str(status), str(reports)], check=True)
    props = ["NoNewPrivileges=true", "PrivateTmp=true", "ProtectSystem=strict",
             "ProtectHome=read-only", "ReadWritePaths=/etc/cert-manager/pki-production /etc/cert-manager/pki-status",
             f"BindPaths={clone}:{base} {reports}:{status}",
             "RuntimeMaxSec=180"]
    def invoke(payload, discard=False):
        cmd = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect"]
        for prop in props:
            cmd += ["--property=" + prop]
        cmd += ["/usr/bin/python3", "-B", "/opt/cert-manager/bin/pki-approval-service.py"]
        start = time.monotonic()
        result = subprocess.run(cmd, input=(json.dumps(payload) + "\n").encode(),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=200)
        try:
            answer = json.loads(result.stdout)
        except Exception:
            raise RuntimeError("Dienstantwort ungültig, Exit " + str(result.returncode))
        print("Dienstinstanz", payload["action"], "Dauer", round(time.monotonic()-start, 1), "s", flush=True)
        return {} if discard else answer
    request = {"action": "prepare", "root": values["root.crt"], "intermediate": values["intermediate.crt"]}
    # Start an independent service, then discard the client connection before
    # the result. The host must finish and expose the plan to a new instance.
    request_file = temp / "request.json"
    request_file.write_text(json.dumps({**request, "issuance_id": "0" * 32}) + "\n")
    request_file.chmod(0o600)
    unit = "hnc-plan-test-" + str(os.getpid())
    cmd = ["systemd-run", "--quiet", "--no-block", "--unit=" + unit,
           "--property=StandardInput=file:" + str(request_file),
           "--property=StandardOutput=null", "--property=StandardError=null"]
    for prop in props:
        cmd += ["--property=" + prop]
    cmd += ["/usr/bin/python3", "-B", "/opt/cert-manager/bin/pki-approval-service.py"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 200
    while time.monotonic() < deadline:
        state = subprocess.run(["systemctl", "show", unit, "-p", "ActiveState", "--value"],
                               capture_output=True, text=True).stdout.strip()
        if state in ("inactive", "failed", ""):
            break
        time.sleep(0.5)
    else:
        subprocess.run(["systemctl", "stop", unit], check=False)
        raise RuntimeError("Testdienst überschritt Zeitlimit")
    first = digest(clone / "production-plan.json")
    record = json.loads((clone / "production-plan.json").read_bytes())
    # Verify a real prepared key exists in the isolated copy.
    assert (Path(record["paths"]["transition"]).parent.name.startswith("prepared-"))
    stage = clone / Path(record["paths"]["transition"]).parent.name
    assert (stage / "intermediate.key").is_file(), "Fehlender zugeordneter Schlüssel"
    print("Veraltete Kennung und abgetrennte Verbindung: OK", flush=True)
    preview = invoke({"action": "preview"})
    assert preview.get("available") is True and preview.get("plan_sha256") == first
    print("Neuer Dienst und Planabgleich: OK", flush=True)
    result = invoke({**request, "issuance_id": matches[0]})
    assert result.get("prepared") is True and digest(clone / "production-plan.json") == first
    print("Wiederholung mit Kennung: OK", flush=True)
    missing = invoke(request)
    assert missing.get("prepared") is True and digest(clone / "production-plan.json") == first
    print("Fehlende Kennung: OK", flush=True)
    bad = invoke({**request, "issuance_id": "invalid"})
    assert bad.get("error") in {"prepare_key", "prepare_chain", "prepare_host"} and digest(clone / "production-plan.json") == first
    print("Falsche Kennung gesperrt: OK", flush=True)
    again = invoke({**request, "issuance_id": matches[0]})
    assert again.get("prepared") is True and digest(clone / "production-plan.json") == first
    print("Wiederholung mit Kennung: OK", flush=True)
assert live_state() == before, "Live-Stand hat sich während des Tests geändert"
print("PLAN_INTEGRATION_OK. Live-Plan und Freigabe unverändert.", flush=True)
