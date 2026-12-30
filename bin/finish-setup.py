#!/usr/bin/env python3
"""Verify the installation and display non-secret operator information."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

INSTALL = Path("/opt/cert-manager")
ENV = INSTALL / ".env"
NPM_ENV = Path("/etc/cert-manager/npm-deploy.env")
DNS_CREDENTIALS = Path("/etc/cert-manager/technitium-credentials")
UNITS = ("cert-manager-host-agent.service", "npm-token-refresh.timer", "cert-manager-renew.timer")
sys.path.insert(0, str(INSTALL / "backend"))
from service_links import LINKS, valid_public_url


def read_values(path):
    if not path.is_file():
        return {}
    values = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def usable(value):
    return bool(value and value not in ("CHANGE_ME", "CHANGE_ME_HOST_GATEWAY_ADDRESS"))


def check_installation():
    if os.geteuid() != 0:
        raise RuntimeError("Bitte als root ausführen.")
    result = subprocess.run(["docker", "compose", "ps", "--status", "running", "--services"],
                            cwd=INSTALL, capture_output=True, text=True, timeout=30)
    if result.returncode or not {"backend", "frontend"}.issubset(result.stdout.splitlines()):
        raise RuntimeError("Backend und Frontend müssen zuerst laufen.")
    for unit in UNITS:
        if subprocess.run(["systemctl", "is-active", "--quiet", unit], timeout=15).returncode:
            raise RuntimeError(f"{unit} ist noch nicht aktiv.")
    result = subprocess.run([str(INSTALL / "bin/doctor.sh")], cwd=INSTALL, timeout=120)
    if result.returncode:
        raise RuntimeError("Doctor meldet Fehler. Zugangsdaten werden noch nicht angezeigt.")


def render_summary(env, npm, dns, users=(), npm_credentials=Path("/etc/cert-manager/npm-credentials")):
    lines = ["", "Installation erfolgreich", "", "Dienstlinks"]
    for name, key in LINKS:
        url = env.get(key, "")
        if key == "DASHBOARD_PUBLIC_URL" and env.get("DASHBOARD_HTTP_BOOTSTRAP") == "true":
            url = "http://" + env["SERVICE_BIND_IP"] + ":" + env.get("DASHBOARD_PORT", "8080") + "/"
        lines.append(f"  {name}: {url if valid_public_url(url) else 'nicht konfiguriert'}")
    if env.get("DASHBOARD_HTTP_BOOTSTRAP") == "true":
        lines.append("  HTTPS später unter Einstellungen einrichten.")
    lines += ["", "Zugänge", "  Certificate Manager – Anmeldung mit dem im Setup angelegten Benutzerkonto.",
              "  Das Dashboard-Konto ist unabhängig von NPM und Technitium."]
    if users:
        lines.append("  Dashboard-Benutzer: " + ", ".join(sorted(users)))
        username = "admin" if "admin" in users else sorted(users)[0]
        lines += ["    Passwort: beim Setup selbst festgelegt, nicht auslesbar.",
                  "    Falls vergessen, im privaten Host-Terminal neu setzen:",
                  "    sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py passwd " + shlex.quote(username)]
    for name, identity, secret in (
        ("Nginx Proxy Manager", npm.get("NPM_IDENTITY"), npm.get("NPM_SECRET")),
        ("Technitium DNS", dns.get("TECHNITIUM_USERNAME"), dns.get("TECHNITIUM_PASSWORD")),
    ):
        if usable(identity) and usable(secret):
            path = npm_credentials if name == "Nginx Proxy Manager" else DNS_CREDENTIALS
            lines.extend([f"  {name}", f"    Benutzer: {identity}",
                          "    Passwort: geschützt auf dem Host gespeichert.",
                          "    Im privaten Host-Terminal anzeigen:",
                          "    sudo cat -- " + shlex.quote(str(path))])
        else:
            lines.append(f"  {name}: Zugangsdaten nicht hinterlegt")
    lines += ["", "Die Anzeige-Befehle nur in einem privaten Terminal verwenden.",
              "Die Passwörter erscheinen dabei auf dem Bildschirm. Nicht teilen oder protokollieren.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Nur Installation prüfen")
    args = parser.parse_args()
    if not args.check and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit("Zugangsanzeige nur in einem interaktiven Terminal möglich. --check prüft ohne Anzeige.")
    try:
        check_installation()
        if args.check:
            print("Abschlussprüfung erfolgreich. Keine Zugangsdaten ausgegeben.")
            return
        env = read_values(ENV)
        npm_env = read_values(NPM_ENV)
        npm_credentials = Path(npm_env.get("NPM_CREDENTIALS_FILE", "/etc/cert-manager/npm-credentials"))
        npm = read_values(npm_credentials)
        dns = read_values(DNS_CREDENTIALS)
        users = json.loads(Path("/etc/cert-manager/auth/users.json").read_text())["users"]
        with open("/dev/tty", "w") as terminal:
            terminal.write(render_summary(env, npm, dns, users, npm_credentials))
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
