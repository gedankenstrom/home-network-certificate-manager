#!/usr/bin/env python3
"""Start or stop a separate, loopback-only dashboard for the PKI lab."""
import argparse
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.request

PROJECT = Path(__file__).resolve().parents[1]
WORK = Path("/root/hnc-pki-ui-test")
LABEL = "org.home-network-certificate-manager.pki-ui-test"


def docker(*args, check=True, live=False):
    return subprocess.run(["docker", *map(str, args)], check=check,
                          capture_output=not live, text=True)


def lab_module():
    spec = importlib.util.spec_from_file_location("pki_lab", PROJECT / "bin/pki-lab.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def start():
    if WORK.exists() or WORK.is_symlink():
        raise ValueError("Testverzeichnis besteht bereits. Zuerst stop ausführen.")
    if Path("/root/hnc-pki-lab/execution-journal").exists() or Path("/root/hnc-pki-lab/execution-journal").is_symlink():
        spec = importlib.util.spec_from_file_location("approval_fixture", PROJECT / "bin/pki-lab-approval-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        fixture.recover_pending()
    if not sys.stdin.isatty():
        raise ValueError("Interaktives Terminal erforderlich.")
    lab = lab_module()
    path = lab.lab_path("/root/hnc-pki-lab")
    data = lab.load_lab(path)
    ca, info = lab.container_info(path, data)
    if not info["State"]["Running"]:
        raise ValueError("Labor-CA läuft nicht.")
    config = json.loads((path / "step/config/ca.json").read_text())
    allowed = {
        "/home/step/certs/root_ca.crt": ("root_ca.crt", "intermediate_ca.crt"),
        "/home/step/certs/hnc-lab-new-root.crt":
            ("hnc-lab-new-root.crt", "hnc-lab-new-intermediate.crt")}
    if config.get("root") not in allowed:
        raise ValueError("Unbekannte Labor-Konfiguration.")
    password = getpass.getpass("Neues Testpasswort für admin (mindestens 12 Zeichen): ")
    if len(password) < 12 or len(password.encode()) > 1024:
        raise ValueError("Passwortlänge ungültig.")
    if password != getpass.getpass("Passwort wiederholen: "):
        raise ValueError("Passwörter stimmen nicht überein.")
    salt = secrets.token_bytes(16)
    hashed = hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1,
                            maxmem=64 * 1024 * 1024, dklen=32)
    WORK.mkdir(mode=0o700)
    for folder in ("ca", "auth"):
        (WORK / folder).mkdir(mode=0o700)
    for source, target in zip(allowed[config["root"]], ("root_ca.crt", "intermediate_ca.crt")):
        shutil.copyfile(path / "step/certs" / source, WORK / "ca" / target)
    users = WORK / "auth/users.json"
    users.write_text(json.dumps({"version": 1, "users": {"admin": salt.hex() + ":" + hashed.hex()}}))
    users.chmod(0o600)
    ident = secrets.token_hex(8)
    name = "hnc-pki-ui-" + ident
    state = {"name": name, "ca": ca}
    (WORK / "state.json").write_text(json.dumps(state))
    try:
        for component in ("backend", "frontend"):
            print("Baue", component, "…", flush=True)
            docker("build", "-t", name + "-" + component, PROJECT / component, live=True)
        with (WORK / "controller.log").open("w") as log:
            subprocess.Popen([sys.executable, str(PROJECT / "bin/pki-lab-controller.py")],
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                             start_new_session=True)
        for _ in range(50):
            if (WORK / "control.sock").is_socket():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Laborkontrolle konnte nicht gestartet werden.")
        docker("network", "create", "--label", LABEL + "=" + ident, name)
        docker("network", "connect", "--alias", "hnc-pki-ui-ca", name, ca)
        docker("run", "-d", "--name", name + "-backend", "--label", LABEL + "=" + ident,
               "--network", name, "--network-alias", "backend",
               "-e", "CA_DOCKER_HOST=hnc-pki-ui-ca", "-e", "CA_TLS_HOST=localhost",
               "-e", "AUTH_COOKIE_SECURE=false", "-e", "DASHBOARD_HTTP_BOOTSTRAP=false",
               "-v", str(WORK / "ca") + ":/app/ca:ro",
               "-v", str(WORK / "auth") + ":/run/hnc-auth:ro",
               "-v", str(WORK / "control.sock") + ":/run/hnc-pki-lab.sock:ro",
               "-e", "PKI_LAB_SOCKET=/run/hnc-pki-lab.sock", name + "-backend")
        docker("run", "-d", "--name", name + "-frontend", "--label", LABEL + "=" + ident,
               "--network", name, "-p", "127.0.0.1:18088:80",
               "-v", str(PROJECT / "frontend/nginx.conf") + ":/etc/nginx/conf.d/default.conf:ro",
               name + "-frontend")
        for _ in range(30):
            try:
                with urllib.request.urlopen("http://127.0.0.1:18088/health", timeout=2) as response:
                    if response.status == 200:
                        print("Test-Dashboard bereit. Benutzer: admin. Zugriff über SSH-Tunnel.")
                        return
            except OSError:
                time.sleep(2)
        raise RuntimeError("Dashboard wurde nicht rechtzeitig bereit.")
    except Exception:
        print("Start fehlgeschlagen. Mit stop Labor-Testressourcen entfernen.", file=sys.stderr)
        raise


def stop():
    if (WORK / "control.sock").is_socket():
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(10)
            try:
                connection.connect(str(WORK / "control.sock"))
            except (ConnectionRefusedError, FileNotFoundError):
                print("Verwaister Labor-Kontrollsocket nach Neustart erkannt.")
            else:
                connection.sendall(b'{"action":"shutdown"}\n')
                response = json.loads(connection.makefile("rb").readline(4096))
                if not response.get("ok"):
                    raise ValueError("Laborauftrag läuft noch. Später stoppen.")
    state = json.loads((WORK / "state.json").read_text())
    name = state["name"]
    if not __import__("re").fullmatch(r"hnc-pki-ui-[0-9a-f]{16}", name):
        raise ValueError("Ungültige Testkennung.")
    ident = name.removeprefix("hnc-pki-ui-")
    for suffix in ("-frontend", "-backend"):
        result = docker("inspect", name + suffix, check=False)
        if result.returncode == 0:
            obj = json.loads(result.stdout)[0]
            if obj["Config"].get("Labels", {}).get(LABEL) != ident:
                raise ValueError("Container gehört nicht zum Test.")
            docker("rm", "-f", name + suffix)
    result = docker("network", "inspect", name, check=False)
    if result.returncode == 0:
        obj = json.loads(result.stdout)[0]
        if (obj.get("Labels") or {}).get(LABEL) != ident:
            raise ValueError("Netz gehört nicht zum Test.")
        if state["ca"] in (obj.get("Containers") or {}):
            docker("network", "disconnect", name, state["ca"])
        else:
            # Docker indexes network members by container ID.
            ca = docker("inspect", state["ca"], check=False)
            if ca.returncode == 0:
                networks = json.loads(ca.stdout)[0]["NetworkSettings"]["Networks"]
                if name in networks:
                    docker("network", "disconnect", name, state["ca"])
        docker("network", "rm", name)
    archive = WORK.with_name(WORK.name + "-archive-" + secrets.token_hex(4))
    WORK.rename(archive)
    print("Testcontainer und Testnetz entfernt. Geschützte Dateien:", archive, "· Images bleiben erhalten.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "stop"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Bitte mit sudo -H ausführen.")
    try:
        start() if args.action == "start" else stop()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        detail = str(error) if type(error) in (ValueError, RuntimeError) else type(error).__name__
        print("Test-Dashboard fehlgeschlagen:", detail, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
