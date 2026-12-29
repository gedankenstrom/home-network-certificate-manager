#!/usr/bin/env python3
"""Exercise sequential ACME renewal against the isolated PKI lab only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, PROJECT / "bin" / filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


lab = module("pki_lab", "pki-lab.py")
batch = module("pki_batch", "pki-renew-batch.py")
LAB = Path("/root/hnc-pki-lab")
TRANSITION = Path("/root/hnc-pki-transition-test")
DOMAINS = ("one.hnc-pki.test", "two.hnc-pki.test")


def failure_category(output):
    # Never forward ACME output. It can contain challenge values or account data.
    output = output.decode(errors="replace").lower()
    patterns = (
            ("permission denied", "Dateirechte"),
            ("exec: ", "Programm im Client-Image"),
            ("invalid mount", "Docker-Mount"),
            ("error mounting", "Docker-Mount"),
            ("no such image", "Docker-Image fehlt"),
            ("cannot connect to the docker daemon", "Docker-Dienst"),
            ("certificate verify failed", "TLS-Vertrauensprüfung"),
            ("ssl certificate problem", "TLS-Vertrauensprüfung"),
            ("socat", "HTTP-01-Listener"),
            ("address already in use", "HTTP-01-Port belegt"),
            ("could not resolve", "DNS-Auflösung"),
            ("no such host", "DNS-Auflösung"),
            ("connection refused", "Verbindung zur CA oder HTTP-01"),
            ("invalid domain", "Domain abgelehnt"),
            ("unauthorized", "ACME-Validierung"),
            ("invalid response", "ACME-Validierung"),
            ("challenge", "ACME-Challenge"),
            ("error", "ACME- oder Docker-Fehler"),
    )
    return next((label for pattern, label in patterns if pattern in output), "Unbekannt")


def docker(*args, data=None, timeout=180, check=True):
    result = subprocess.run(["docker", *map(str, args)], input=data, capture_output=True, timeout=timeout)
    if check and result.returncode:
        category = failure_category(result.stdout + result.stderr)
        raise RuntimeError("Docker-Laborvorgang fehlgeschlagen (Exit " + str(result.returncode)
                           + ", Kategorie: " + category + ").")
    return result


def run(image):
    if os.geteuid() != 0 or not sys.stdin.isatty():
        raise ValueError("Interaktives Root-Terminal erforderlich.")
    lab.lab_path(str(LAB))
    data = lab.load_lab(LAB)
    ca, info = lab.container_info(LAB, data)
    if not info["State"]["Running"]:
        raise ValueError("Labor-CA läuft nicht.")
    transition = batch.transition.verify(TRANSITION)
    candidate, _, _ = lab.validate_candidate(LAB)
    if (batch.leaf_hash((LAB / "step/certs/root_ca.crt").read_bytes()).upper() !=
            transition["current_root_sha256"] or batch.leaf_hash(candidate.read_bytes()).upper() !=
            transition["new_root_sha256"]):
        raise ValueError("Übergangsdateien gehören nicht zu diesem Labor.")
    config = LAB / "step/config/ca.json"
    original = config.read_bytes()
    if json.loads(original).get("root") != "/home/step/certs/root_ca.crt":
        raise ValueError("Zuerst die ursprüngliche Labor-CA wiederherstellen.")
    fingerprint = lab.command("openssl", "x509", "-in", candidate, "-noout",
                              "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
    print("Neuer Labor-Root SHA-256:", fingerprint)
    print("Testet zwei ACME-Zertifikate und stellt die Labor-CA anschließend zurück.")
    if input("Bestätigung TEST " + fingerprint + ": ").strip() != "TEST " + fingerprint:
        raise ValueError("Test nicht bestätigt.")
    with lab.lab_lock(LAB):
        # Recheck after the interactive prompt and lock acquisition.
        if config.read_bytes() != original:
            raise ValueError("Laborstand wurde zwischenzeitlich geändert.")
        image_id = docker("image", "inspect", image, "--format", "{{.Id}}", check=False)
        if image_id.returncode:
            docker("pull", image, timeout=600)
            image_id = docker("image", "inspect", image, "--format", "{{.Id}}")
        image_id = image_id.stdout.decode().strip()
        work = Path(tempfile.mkdtemp(prefix="acme-smoke-", dir=LAB))
        client = "hnc-pki-acme-" + secrets.token_hex(8)
        marker = secrets.token_hex(16)
        hosts = None
        backup = None
        success = False

        def set_hosts():
            nonlocal hosts
            hosts = docker("exec", "-u", "0", ca, "cat", "/etc/hosts").stdout
            extra = "".join("127.0.0.1 " + domain + "\n" for domain in DOMAINS).encode()
            docker("exec", "-i", "-u", "0", ca, "sh", "-c", "cat > /etc/hosts",
                   data=hosts.rstrip(b"\n") + b"\n" + extra)

        def restore_hosts():
            nonlocal hosts
            if hosts is not None:
                docker("exec", "-i", "-u", "0", ca, "sh", "-c", "cat > /etc/hosts", data=hosts)
                hosts = None

        def acme(*args):
            try:
                docker("run", "--rm", "--name", client, "--label", "hnc.pki-smoke=" + marker,
                       "--network", "container:" + ca, "--user", "0:0", "-e", "AUTO_UPGRADE=0",
                       "-e", "NO_PROXY=localhost,127.0.0.1", "-e", "no_proxy=localhost,127.0.0.1",
                       "-v", str(work) + ":/acme.sh",
                       "-v", str(TRANSITION / "trust-bundle.pem") + ":/run/trust.pem:ro",
                       "--entrypoint", "acme.sh", image_id,
                       "--home", "/acmebin", "--config-home", "/acme.sh",
                       "--ca-bundle", "/run/trust.pem", *args, timeout=360)
            finally:
                # The Docker client may time out while the container is still running.
                result = docker("inspect", client, check=False)
                if result.returncode == 0:
                    obj = json.loads(result.stdout)[0]
                    if (obj["Name"].lstrip("/") == client and
                            (obj["Config"].get("Labels") or {}).get("hnc.pki-smoke") == marker):
                        docker("rm", "-f", client)

        try:
            set_hosts()
            for domain in DOMAINS:
                print("ACME-Ausstellung:", domain, flush=True)
                acme("--issue", "--standalone", "--server", "https://localhost:9000/acme/acme/directory",
                     "--keylength", "ec-384", "-d", domain)
            old = {d: batch.verify_leaf(work, d, TRANSITION / "current-root.crt", 0) for d in DOMAINS}
            restore_hosts()
            backup = lab.migrate(LAB, True, fingerprint)
            set_hosts()
            for domain in DOMAINS:
                print("ACME-Erneuerung:", domain, flush=True)
                acme("--renew", "--force", "--ecc", "--standalone", "-d", domain)
                new = batch.verify_leaf(work, domain, TRANSITION / "new-root.crt", 0)
                if new == old[domain]:
                    raise ValueError("Zertifikat wurde nicht erneuert.")
            success = True
        finally:
            try:
                restore_hosts()
            finally:
                if backup:
                    lab.rollback(LAB, backup, "ROLLBACK " + backup)
            if success and config.read_bytes() == original:
                shutil.rmtree(work)
            elif work.exists():
                print("Geschützte Labor-Testdateien verbleiben unter:", work, file=sys.stderr)
        if not success or config.read_bytes() != original:
            raise RuntimeError("Laborstand prüfen.")
        print("ACME_BATCH_LABOR_OK: Beide Zertifikate erneuert, neue Root geprüft, Labor zurückgestellt.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="neilpang/acme.sh:latest")
    args = parser.parse_args()
    try:
        run(args.image)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print("ACME-Labortest fehlgeschlagen:", detail,
              "Laborstatus und Sicherungen prüfen.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
