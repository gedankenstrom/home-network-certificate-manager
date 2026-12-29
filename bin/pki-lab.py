#!/usr/bin/env python3
"""Isolated Step-CA rotation rehearsal. Never operates on a production CA."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import uuid

LABEL = "org.home-network-certificate-manager.pki-lab"


def command(*args, check=True):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=180)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} fehlgeschlagen (Exit {result.returncode}).")
    return result


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def atomic_write(path, data, mode=0o600):
    temp = path.with_name("." + path.name + "-" + uuid.uuid4().hex)
    try:
        private_write(temp, data)
        temp.chmod(mode)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def lab_path(value):
    path = Path(value).expanduser().absolute()
    home = Path.home().resolve()
    if (path.parent.resolve() != home or not path.name.startswith("hnc-pki-lab")
            or path.is_symlink()):
        raise ValueError("Labor muss direkt im Home-Verzeichnis unter hnc-pki-lab* liegen.")
    return path


def load_lab(path):
    marker = path / "lab.json"
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("Labor-Markierung fehlt.")
    data = json.loads(marker.read_text())
    if not re.fullmatch(r"[0-9a-f]{32}", data.get("id", "")):
        raise ValueError("Ungültige Labor-Markierung.")
    return data


def container_info(path, lab):
    name = "hnc-pki-lab-" + lab["id"]
    info = json.loads(command("docker", "inspect", name).stdout)[0]
    mounts = info.get("Mounts", [])
    step_mounts = [m for m in mounts if m.get("Destination") == "/home/step"]
    ports = (info.get("HostConfig", {}).get("PortBindings") or {}).get("9000/tcp", [])
    if (info["Config"].get("Labels", {}).get(LABEL) != lab["id"] or len(step_mounts) != 1
            or Path(step_mounts[0]["Source"]).resolve() != (path / "step").resolve()
            or not ports or any(p.get("HostIp") != "127.0.0.1" for p in ports)):
        raise ValueError("Container ist nicht eindeutig diesem isolierten Labor zugeordnet.")
    return name, info


def health(path, name, root):
    for _ in range(30):
        try:
            port = command("docker", "port", name, "9000/tcp").stdout.decode().strip().split(":")[-1]
            context = ssl.create_default_context(cafile=str(root))
            connection = http.client.HTTPSConnection("localhost", int(port), context=context, timeout=3)
            try:
                connection.request("GET", "/health")
                response = connection.getresponse()
                if response.status == 200 and json.loads(response.read()).get("status") == "ok":
                    return
            finally:
                connection.close()
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            pass
        time.sleep(2)
    raise RuntimeError("HTTPS-Healthcheck mit erwarteter Root CA fehlgeschlagen.")


def init(path, image):
    path.mkdir(mode=0o700)  # Refuse to reuse or overwrite any directory.
    lab = {"id": uuid.uuid4().hex, "image": image}
    private_write(path / "lab.json", json.dumps(lab).encode())
    private_write(path / "password", (secrets.token_urlsafe(48) + "\n").encode())
    for directory in ("step", "candidate"):
        folder = path / directory
        folder.mkdir(mode=0o700)
        command("docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                "-e", "STEPPATH=/home/step", "-e", "HOME=/home/step",
                "-v", f"{folder}:/home/step",
                "-v", f"{path / 'password'}:/run/hnc-lab-password:ro",
                "--entrypoint", "step", image, "ca", "init", "--deployment-type", "standalone",
                "--name", "HNC PKI Lab " + directory, "--dns", "localhost",
                "--address", ":9000", "--provisioner", "lab", "--acme",
                "--password-file", "/run/hnc-lab-password",
                "--provisioner-password-file", "/run/hnc-lab-password")
    shorten_lab_intermediate(path)
    name = "hnc-pki-lab-" + lab["id"]
    command("docker", "run", "-d", "--name", name, "--label", LABEL + "=" + lab["id"],
            "--user", f"{os.getuid()}:{os.getgid()}", "-p", "127.0.0.1::9000",
            "-v", f"{path / 'step'}:/home/step",
            "-v", f"{path / 'password'}:/run/hnc-lab-password:ro",
            "--entrypoint", "/usr/local/bin/step-ca", image,
            "--password-file", "/run/hnc-lab-password", "/home/step/config/ca.json")
    container_info(path, lab)
    health(path, name, path / "step/certs/root_ca.crt")
    print("Labor gestartet. Keine produktive CA wurde geändert.")


def shorten_lab_intermediate(path):
    """Keep the isolated candidate's validity inside its Root's validity."""
    import email.utils
    import tempfile
    import datetime
    candidate = path / "candidate"
    root = candidate / "certs/root_ca.crt"
    intermediate = candidate / "certs/intermediate_ca.crt"
    password = "file:" + str(path / "password")
    def expiry(cert):
        value = command("openssl", "x509", "-in", cert, "-noout", "-enddate").stdout.decode()
        return email.utils.parsedate_to_datetime(value.strip().split("=", 1)[1])
    if expiry(intermediate) <= expiry(root):
        return
    days = min(1825, (expiry(root) - datetime.datetime.now(datetime.timezone.utc)).days - 1)
    if days < 1:
        raise ValueError("Labor-Root läuft zu früh ab.")
    with tempfile.TemporaryDirectory(dir=path) as temp:
        folder = Path(temp)
        csr, cert, ext = folder / "request.csr", folder / "intermediate.crt", folder / "extensions"
        ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                       "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
                       "authorityKeyIdentifier=keyid:always\n")
        command("openssl", "x509", "-in", intermediate, "-x509toreq", "-signkey",
                candidate / "secrets/intermediate_ca_key", "-passin", password, "-out", csr)
        command("openssl", "x509", "-req", "-in", csr, "-CA", root, "-CAkey",
                candidate / "secrets/root_ca_key", "-passin", password, "-set_serial",
                "0x" + secrets.token_hex(16), "-days", str(days), "-sha256", "-extfile", ext, "-out", cert)
        command("openssl", "verify", "-CAfile", root, cert)
        if expiry(cert) > expiry(root):
            raise ValueError("Labor-Intermediate gilt länger als die Root.")
        atomic_write(intermediate, cert.read_bytes(), 0o600)
    validate_candidate(path)


def validate_candidate(path):
    candidate = path / "candidate"
    root = candidate / "certs/root_ca.crt"
    intermediate = candidate / "certs/intermediate_ca.crt"
    key = candidate / "secrets/intermediate_ca_key"
    command("openssl", "verify", "-check_ss_sig", "-CAfile", root, root)
    command("openssl", "verify", "-CAfile", root, intermediate)
    public = command("openssl", "x509", "-in", intermediate, "-pubkey", "-noout").stdout
    key_public = command("openssl", "pkey", "-in", key, "-passin",
                         "file:" + str(path / "password"), "-pubout").stdout
    if public != key_public:
        raise ValueError("Intermediate und Schlüssel passen nicht zusammen.")
    return root, intermediate, key


def digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def lab_lock(path):
    fd = os.open(path / "operation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Ein Laborvorgang läuft bereits.") from None
        yield


def migrate(path, apply, confirmation=None, progress=lambda step: None, health_check=None):
    health_check = health_check or health
    lab = load_lab(path)
    name, info = container_info(path, lab)
    if not info["State"]["Running"]:
        raise ValueError("Labor-CA läuft nicht.")
    root, intermediate, key = validate_candidate(path)
    fingerprint = command("openssl", "x509", "-in", root, "-noout", "-fingerprint", "-sha256").stdout.decode().strip().split("=")[-1]
    print("Vorgeschlagene Root CA SHA-256:", fingerprint)
    print("Kette und Intermediate-Schlüssel geprüft. Root-Vertrauen auf Geräten separat verteilen.")
    if not apply:
        print("Vorschau. Für den Laborwechsel --apply verwenden.")
        return fingerprint
    if confirmation is None:
        if not sys.stdin.isatty():
            raise ValueError("Interaktive Bestätigung erforderlich.")
        confirmation = input("Zum Laborwechsel den vollständigen Fingerabdruck eingeben: ").strip()
    if confirmation != fingerprint:
        raise ValueError("Wechsel nicht bestätigt.")
    progress("Sicherung vorbereiten")
    config = path / "step/config/ca.json"
    original = config.read_bytes()
    data = json.loads(original)
    if data.get("root") != "/home/step/certs/root_ca.crt" or data.get("crt") != "/home/step/certs/intermediate_ca.crt" or data.get("key") != "/home/step/secrets/intermediate_ca_key":
        raise ValueError("Nur ein unverändertes Labor mit Standardpfaden kann umgestellt werden.")
    backup_id = uuid.uuid4().hex
    backup = path / "backups" / backup_id
    backup.mkdir(mode=0o700, parents=True)
    private_write(backup / "ca.json", original)
    files = [(root, path / "step/certs/hnc-lab-new-root.crt"),
             (intermediate, path / "step/certs/hnc-lab-new-intermediate.crt"),
             (key, path / "step/secrets/hnc-lab-new-intermediate-key")]
    for source, target in files:
        if target.is_symlink():
            raise ValueError("Labor-Zieldatei ist ein symbolischer Link.")
        if target.exists():
            if not target.is_file() or target.read_bytes() != source.read_bytes():
                raise ValueError("Labor-Zieldatei weicht ab. Neues Labor verwenden.")
        else:
            private_write(target, source.read_bytes())
    data.update(root="/home/step/certs/hnc-lab-new-root.crt",
                crt="/home/step/certs/hnc-lab-new-intermediate.crt",
                key="/home/step/secrets/hnc-lab-new-intermediate-key")
    updated = (json.dumps(data, indent=2) + "\n").encode()
    private_write(backup / "manifest.json", json.dumps({"original": digest(original),
                  "updated": digest(updated), "lab_id": lab["id"]}).encode())
    print("Sicherung:", backup_id, flush=True)
    progress("CA umstellen")
    command("docker", "stop", name)
    try:
        atomic_write(config, updated)
        command("docker", "start", name)
        progress("HTTPS-Vertrauen prüfen")
        health_check(path, name, root)
    except Exception:
        progress("Ursprüngliche Labor-CA wiederherstellen")
        command("docker", "stop", name, check=False)
        atomic_write(config, original)
        command("docker", "start", name)
        health_check(path, name, path / "step/certs/root_ca.crt")
        raise RuntimeError("Wechsel fehlgeschlagen. Ursprüngliche Labor-CA wiederhergestellt.") from None
    print("LABOR_MIGRATION_OK. Rückweg mit --backup", backup_id)
    return backup_id


def rollback(path, backup_id, confirmation=None, progress=lambda step: None):
    lab = load_lab(path)
    name, _ = container_info(path, lab)
    if not re.fullmatch(r"[0-9a-f]{32}", backup_id or ""):
        raise ValueError("Gültige Sicherungs-ID erforderlich.")
    backup = path / "backups" / backup_id
    manifest = json.loads((backup / "manifest.json").read_text())
    original = (backup / "ca.json").read_bytes()
    config = path / "step/config/ca.json"
    if (manifest["lab_id"] != lab["id"] or digest(original) != manifest["original"]
            or digest(config.read_bytes()) != manifest["updated"]):
        raise ValueError("Sicherung oder aktueller Konfigurationsstand stimmt nicht überein.")
    if confirmation is None:
        if not sys.stdin.isatty():
            raise ValueError("Interaktive Bestätigung erforderlich.")
        confirmation = input("ROLLBACK " + backup_id + ": ").strip()
    if confirmation != "ROLLBACK " + backup_id:
        raise ValueError("Rückweg nicht bestätigt.")
    current = config.read_bytes()
    progress("Gesicherte CA wiederherstellen")
    command("docker", "stop", name)
    try:
        atomic_write(config, original)
        command("docker", "start", name)
        progress("HTTPS-Vertrauen prüfen")
        health(path, name, path / "step/certs/root_ca.crt")
    except Exception:
        progress("Vorherigen Laborstand wiederherstellen")
        command("docker", "stop", name, check=False)
        atomic_write(config, current)
        command("docker", "start", name)
        health(path, name, path / "step/certs/hnc-lab-new-root.crt")
        raise RuntimeError("Rückweg fehlgeschlagen. Vorheriger Laborstand wiederhergestellt.") from None
    print("LABOR_ROLLBACK_OK")


def exercise_recovery(path):
    """Verify automatic recovery after a simulated post-switch failure."""
    lab = load_lab(path)
    container_info(path, lab)
    config = path / "step/config/ca.json"
    original = config.read_bytes()
    if json.loads(original).get("root") != "/home/step/certs/root_ca.crt":
        raise ValueError("Zuerst den ursprünglichen Laborstand wiederherstellen.")
    root, _, _ = validate_candidate(path)
    fingerprint = command("openssl", "x509", "-in", root, "-noout", "-fingerprint",
                          "-sha256").stdout.decode().strip().split("=")[-1]
    print("Fehlertest für Labor-Root SHA-256:", fingerprint)
    if not sys.stdin.isatty() or input("Zum Fehlertest TEST und Fingerabdruck eingeben: ").strip() != "TEST " + fingerprint:
        raise ValueError("Fehlertest nicht bestätigt.")
    injected = False
    def simulated_check(lab_path, name, ca):
        nonlocal injected
        health(lab_path, name, ca)
        if not injected:
            injected = True
            raise RuntimeError("Simulierter Fehler nach erfolgreicher HTTPS-Prüfung.")
    try:
        migrate(path, True, fingerprint, health_check=simulated_check)
    except RuntimeError as error:
        if not injected or config.read_bytes() != original or "wiederhergestellt" not in str(error):
            raise
    else:
        raise RuntimeError("Simulierter Fehler wurde nicht ausgelöst.")
    _, info = container_info(path, lab)
    if not info["State"]["Running"]:
        raise RuntimeError("Labor-CA läuft nach Wiederherstellung nicht.")
    health(path, info["Name"].lstrip("/"), path / "step/certs/root_ca.crt")
    print("LABOR_FEHLERTEST_OK: Ursprüngliche CA per HTTPS geprüft.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("init", "plan", "migrate", "rollback", "status", "down", "exercise-recovery"))
    parser.add_argument("--directory", default="~/hnc-pki-lab")
    parser.add_argument("--image", default="smallstep/step-ca:latest")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--backup")
    args = parser.parse_args()
    try:
        path = lab_path(args.directory)
        if args.action == "init":
            init(path, args.image)
        elif args.action in ("plan", "migrate", "rollback", "exercise-recovery"):
            load_lab(path)
            with lab_lock(path):
                if args.action == "rollback":
                    rollback(path, args.backup)
                elif args.action == "exercise-recovery":
                    exercise_recovery(path)
                else:
                    migrate(path, args.action == "migrate" and args.apply)
        else:
            lab = load_lab(path)
            name, _ = container_info(path, lab)
            if args.action == "down":
                with lab_lock(path):
                    if not sys.stdin.isatty() or input("Laborcontainer entfernen? [j/N]: ").lower() != "j":
                        raise ValueError("Abgebrochen.")
                    command("docker", "rm", "-f", name)
                print("Container entfernt. Labordateien bleiben erhalten.")
            else:
                config = json.loads((path / "step/config/ca.json").read_text())
                allowed = {"/home/step/certs/root_ca.crt": "root_ca.crt",
                           "/home/step/certs/hnc-lab-new-root.crt": "hnc-lab-new-root.crt"}
                if config.get("root") not in allowed:
                    raise ValueError("Unbekannte Labor-Root-CA.")
                health(path, name, path / "step/certs" / allowed[config["root"]])
                print("Labor-CA erreichbar.")
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        # Never print command output, which may contain sensitive material.
        detail = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
        print("Laborvorgang fehlgeschlagen:", detail, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
