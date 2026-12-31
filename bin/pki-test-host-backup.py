#!/usr/bin/env python3
"""Back up the selected test installation after an explicit downtime confirmation."""
import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time

CONTAINERS = ("technitium-dns-server", "step-ca", "nginx-proxy-manager",
              "cert-manager-backend-1", "cert-manager-frontend-1")
MANAGER_PAIRS = (
    ("cert-manager-backend-1", "cert-manager-frontend-1"),
    ("cert-manager-github-backend-1", "cert-manager-github-frontend-1"),
)
TIMERS = ("cert-manager-renew.timer", "npm-token-refresh.timer")
AGENT = "cert-manager-host-agent.service"
JOURNAL = Path("/root/hnc-pki-test-backup-resume.json")
ACME = Path("/var/lib/cert-manager/acme")
VOLUME_TARGETS = {"npm": ("nginx-proxy-manager", "/data"),
                  "npm-letsencrypt": ("nginx-proxy-manager", "/etc/letsencrypt"),
                  "dns": ("technitium-dns-server", "/etc/dns")}


def run(*args, check=True):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    if check and result.returncode:
        raise ValueError("Befehl fehlgeschlagen: " + args[0])
    return result


def test_host(expected, forbidden):
    if os.geteuid() != 0:
        raise ValueError("Root erforderlich.")
    ip = str(ipaddress.IPv4Address(expected))
    protected = str(ipaddress.IPv4Address(forbidden))
    data = json.loads(run("ip", "-j", "-4", "address").stdout)
    addresses = {a["local"] for item in data for a in item.get("addr_info", [])}
    if ip == protected or ip not in addresses or protected in addresses:
        raise ValueError("Test-VM nicht eindeutig zugeordnet.")


def container_names():
    """Accept only a complete, unambiguous supported dashboard pair."""
    running = set(run("docker", "ps", "--format", "{{.Names}}").stdout.splitlines())
    pairs = [pair for pair in MANAGER_PAIRS if set(pair).issubset(running)]
    if len(pairs) != 1 or any(n in running for pair in MANAGER_PAIRS
                              if pair != pairs[0] for n in pair):
        raise ValueError("Dashboard-Container nicht eindeutig zugeordnet.")
    return CONTAINERS[:3] + pairs[0]


def mount_source(info, target, directory=True):
    matches = [m for m in info.get("Mounts", []) if m.get("Destination") == target]
    if len(matches) != 1:
        raise ValueError("Mount fehlt oder ist mehrdeutig.")
    path = Path(matches[0]["Source"])
    if (not path.is_absolute() or path != path.resolve()
            or not (path.is_dir() if directory else path.is_file())):
        raise ValueError("Mount-Pfad ungültig.")
    return path


def ca_password(objects):
    info = objects["step-ca"]
    mounts = info.get("Mounts", [])
    if any(m.get("Destination", "").startswith("/home/step/") for m in mounts):
        raise ValueError("Zusätzliche CA-Mounts benötigen eine gesonderte Prüfung.")
    # Some installations pass a file inside the CA mount to step-ca.
    # Never infer a password path or read a password from the container environment.
    args = info.get("Args") or []
    paths = []
    for i, arg in enumerate(args):
        if arg == "--password-file" and i + 1 < len(args):
            paths.append(args[i + 1])
        elif isinstance(arg, str) and arg.startswith("--password-file="):
            paths.append(arg.split("=", 1)[1])
    if not paths:
        return mount_source(info, "/run/secrets/step-password", directory=False)
    if len(paths) != 1 or not isinstance(paths[0], str):
        raise ValueError("CA-Passwortdatei nicht eindeutig zugeordnet.")
    if paths[0] == "/run/secrets/step-password":
        return mount_source(info, "/run/secrets/step-password", directory=False)
    path = Path(paths[0])
    if not path.is_absolute() or ".." in path.parts or not path.is_relative_to("/home/step"):
        raise ValueError("CA-Passwortdatei liegt außerhalb des CA-Mounts.")
    step = mount_source(info, "/home/step")
    target = step / path.relative_to("/home/step")
    if target != target.resolve() or not target.is_file():
        raise ValueError("CA-Passwortdatei fehlt oder enthält einen symbolischen Pfad.")
    return target


def inspect():
    names = container_names()
    objects = json.loads(run("docker", "inspect", *names).stdout)
    by_name = {obj["Name"].lstrip("/"): obj for obj in objects}
    if set(by_name) != set(names) or not all(o["State"]["Running"] for o in objects):
        raise ValueError("Alle ausgewählten Container müssen laufen.")
    if any(m.get("Destination", "").startswith("/home/step/")
           for m in by_name["step-ca"].get("Mounts", [])):
        raise ValueError("Zusätzliche CA-Mounts benötigen eine gesonderte Prüfung.")
    step = mount_source(by_name["step-ca"], "/home/step")
    ca_password(by_name)
    if (step / "secrets/root_ca_key").exists() or (step / "secrets/root_ca_key").is_symlink():
        raise ValueError("Privater Root-Schlüssel auf dem Host. Offline sichern und getrennt prüfen.")
    def mount(name, target):
        return mount_source(by_name[name], target)
    sources = {"step": step, "acme": ACME}
    for label, (name, target) in VOLUME_TARGETS.items():
        sources["manager/technitium" if label == "dns" else label] = mount(name, target)
    config = json.loads((step / "config/ca.json").read_text())
    db = config.get("db") or {}
    db_path = str(db.get("dataSource", ""))
    if (db.get("type") != "badgerv2" or db_path != "/home/step/db"
            or ".." in Path(db_path).parts or not (step / Path(db_path).relative_to("/home/step")).is_dir()):
        raise ValueError("CA-Datenbank benötigt ein gesondertes Sicherungsverfahren.")
    env = by_name["nginx-proxy-manager"]["Config"].get("Env") or []
    if any(v.startswith(("DB_MYSQL_HOST=", "DB_POSTGRES_HOST=")) and v.split("=", 1)[1] for v in env):
        raise ValueError("Externe NPM-Datenbank benötigt eine gesonderte Sicherung.")
    if not (sources["npm"] / "database.sqlite").is_file():
        raise ValueError("Lokale NPM-Datenbank fehlt.")
    if not ACME.is_dir() or not all((step / p).is_file() for p in (
            "config/ca.json", "certs/root_ca.crt", "certs/intermediate_ca.crt",
            "secrets/intermediate_ca_key")):
        raise ValueError("Erforderliche Sicherungsdaten fehlen.")
    return by_name, sources


def active(unit):
    return run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def check_space(sources):
    size = 0
    for source in sources.values():
        if not source.is_dir() or source.is_symlink():
            raise ValueError("Sicherungsquelle ungültig.")
        for parent, _, files in os.walk(source, followlinks=False):
            for name in files:
                info = (Path(parent) / name).lstat()
                if stat.S_ISREG(info.st_mode):
                    size += info.st_size
    if shutil.disk_usage("/root").free < 2 * size + 256 * 1024 * 1024:
        raise ValueError("Zu wenig freier Platz für Sicherung und Verschlüsselung.")


def copy_tree(source, destination, logical, metadata):
    """Copy regular files without following links; record original metadata."""
    info = source.lstat()
    record = {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
              "mtime_ns": info.st_mtime_ns, "device": info.st_dev, "inode": info.st_ino}
    metadata[logical] = record
    if stat.S_ISLNK(info.st_mode):
        record["link"] = os.readlink(source)
    elif stat.S_ISDIR(info.st_mode):
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        for child in sorted(source.iterdir()):
            copy_tree(child, destination / child.name, logical + "/" + child.name, metadata)
    elif stat.S_ISREG(info.st_mode):
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src:
            opened = os.fstat(src.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
                raise ValueError("Quelldatei wurde verändert.")
            out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(out, "wb") as target:
                shutil.copyfileobj(src, target, 1024 * 1024)
            after = os.fstat(src.fileno())
            if (after.st_size, after.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
                raise ValueError("Quelldatei wurde während der Kopie verändert.")
    else:
        raise ValueError("Sonderdatei in Sicherungsquelle.")


def resume(record):
    names = set(record.get("containers", {}))
    pairs = [pair for pair in MANAGER_PAIRS if names == set(CONTAINERS[:3] + pair)]
    if (len(pairs) != 1
            or not all(re.fullmatch(r"[0-9a-f]{64}", v) for v in record["containers"].values())
            or not isinstance(record.get("units"), list)
            or not set(record["units"]).issubset({AGENT, *TIMERS})):
        raise ValueError("Neustart-Journal ungültig.")
    failures = []
    for name in CONTAINERS[:3] + pairs[0]:
        if name == pairs[0][0] and AGENT in record["units"]:
            try:
                run("systemctl", "start", AGENT)
            except (ValueError, OSError, subprocess.SubprocessError):
                failures.append(AGENT)
        if name not in record["containers"]:
            continue
        try:
            info = json.loads(run("docker", "inspect", name).stdout)[0]
            if info["Id"] != record["containers"][name]:
                raise ValueError("Container wurde ausgetauscht.")
            if not info["State"]["Running"]:
                run("docker", "start", name)
            if name == "step-ca":
                for _ in range(60):
                    state = json.loads(run("docker", "inspect", name).stdout)[0]["State"]
                    if state.get("Running") and (state.get("Health") or {}).get("Status", "healthy") == "healthy":
                        break
                    time.sleep(1)
                else:
                    raise ValueError("Step-CA wurde nicht gesund.")
        except (ValueError, OSError, subprocess.SubprocessError):
            failures.append(name)
    for unit in TIMERS:
        if unit in record["units"]:
            try:
                run("systemctl", "start", unit)
            except (ValueError, OSError, subprocess.SubprocessError):
                failures.append(unit)
    if failures:
        raise ValueError("Neustart prüfen: " + ", ".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "resume"))
    parser.add_argument("--expected-ip", required=True)
    parser.add_argument("--forbidden-ip", required=True, help="Adresse des geschützten Produktionshosts")
    parser.add_argument("--recipients", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    test_host(args.expected_ip, args.forbidden_ip)
    spec = importlib.util.spec_from_file_location("vault", Path(__file__).with_name("pki-snapshot-backup.py"))
    vault = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vault)
    if args.action == "resume":
        if not JOURNAL.is_file() or JOURNAL.is_symlink() or JOURNAL.stat().st_uid != 0 or JOURNAL.stat().st_mode & 0o077:
            raise ValueError("Neustart-Journal nicht geschützt.")
        record = json.loads(JOURNAL.read_text())
        if not sys.stdin.isatty() or input("Mit STARTEN bestätigen: ") != "STARTEN":
            raise ValueError("Nicht bestätigt.")
        resume(record)
        JOURNAL.unlink()
        print("TESTDIENSTE_GESTARTET")
        return
    if not args.recipients or JOURNAL.exists() or JOURNAL.is_symlink():
        raise ValueError("Empfänger fehlt oder ein Neustart-Journal besteht bereits.")
    recipient = args.recipients.read_text().strip()
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        raise ValueError("Genau ein öffentlicher age-Empfänger ist erforderlich.")
    objects, sources = inspect()
    check_space(sources)
    for unit in ("cert-manager-renew.service", "npm-token-refresh.service"):
        if active(unit):
            raise ValueError("Ein Schreibdienst läuft noch: " + unit)
    units = [u for u in (AGENT, *TIMERS) if active(u)]
    names = tuple(objects)
    backend, frontend = next(pair for pair in MANAGER_PAIRS if set(pair).issubset(names))
    record = {"containers": {n: objects[n]["Id"] for n in names}, "units": units}
    print("Die Testcontainer und aktive Erneuerungs-/Agent-Dienste werden kurz angehalten.")
    print("Bei Unterbrechung kann der Neustart mit der Aktion resume erneut angefordert werden.", flush=True)
    if not sys.stdin.isatty() or input("Mit SICHERN bestätigen: ") != "SICHERN":
        raise ValueError("Sicherung nicht bestätigt.")
    out = Path("/root") / ("hnc-pki-test-backup-" + secrets.token_hex(8))
    out.mkdir(mode=0o700)
    snapshot = out / "snapshot"
    snapshot.mkdir(mode=0o700)
    for part in vault.PARTS:
        (snapshot / part).mkdir(mode=0o700)
    recipients = out / "recipient.txt"
    write_private(recipients, (recipient + "\n").encode())
    write_private(JOURNAL, json.dumps(record).encode())
    try:
        try:
            for unit in TIMERS:
                if unit in units:
                    run("systemctl", "stop", unit)
            for unit in ("cert-manager-renew.service", "npm-token-refresh.service"):
                if active(unit):
                    raise ValueError("Ein Schreibdienst läuft noch: " + unit)
            for name in (frontend, backend, "nginx-proxy-manager"):
                run("docker", "stop", "--time", "60", name)
            if AGENT in units:
                run("systemctl", "stop", AGENT)
            for name in ("step-ca", "technitium-dns-server"):
                run("docker", "stop", "--time", "60", name)
            if any(json.loads(run("docker", "inspect", n).stdout)[0]["State"]["Running"] for n in names):
                raise ValueError("Nicht alle Testcontainer sind gestoppt.")
            print("Testdienste gestoppt. Kopiere Daten geschützt.", flush=True)
            metadata = {}
            for target, source in sources.items():
                copy_tree(source, snapshot / target, target, metadata)
            extras = [Path("/etc/cert-manager"), Path("/opt/cert-manager/.env"),
                      ca_password(objects)]
            extras += sorted(Path("/etc/systemd/system").glob("cert-manager*"))
            extras += sorted(Path("/etc/systemd/system").glob("npm-token-refresh*"))
            for source in extras:
                if source.exists() and not source.is_symlink():
                    logical = "manager/host" + str(source)
                    copy_tree(source, snapshot / logical, logical, metadata)
            write_private(snapshot / "manager/docker-inspect.json", json.dumps(objects).encode())
            write_private(snapshot / "manager/restore-metadata.json", json.dumps(metadata).encode())
        finally:
            print("Starte die zuvor laufenden Testdienste wieder.", flush=True)
            resume(record)
            JOURNAL.unlink(missing_ok=True)
        count = vault.create(snapshot, recipients, out / "snapshot.tar.age", 0)
        print("PKI_TEST_SICHERUNG_VERSCHLUESSELT:", out / "snapshot.tar.age", "Dateien:", count)
        print("Entschlüsselungsprüfung auf dem Mac erforderlich.")
    finally:
        # Only the newly created private staging directory is removed.
        shutil.rmtree(snapshot)


if __name__ == "__main__":
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, KeyboardInterrupt, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, ValueError) else type(error).__name__
        print("Sicherung abgebrochen:", detail, file=sys.stderr)
        if JOURNAL.exists():
            print("Neustart-Journal vorhanden:", JOURNAL, file=sys.stderr)
        sys.exit(1)
