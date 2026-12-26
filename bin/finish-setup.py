#!/usr/bin/env python3
"""Verify the installation and display operator credentials on the local TTY."""
import argparse
import os
from pathlib import Path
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


def render_summary(env, npm, dns, management, internal):
    lines = ["", "Installation erfolgreich", "", "Dienstlinks"]
    for name, key in LINKS:
        url = env.get(key, "")
        lines.append(f"  {name}: {url if valid_public_url(url) else 'nicht konfiguriert'}")
    lines += ["", "Zugänge", "  Certificate Manager – Verwaltungsschlüssel: " + (management or "nicht vorhanden")]
    for name, identity, secret in (
        ("Nginx Proxy Manager", npm.get("NPM_IDENTITY"), npm.get("NPM_SECRET")),
        ("Technitium DNS", dns.get("TECHNITIUM_USERNAME"), dns.get("TECHNITIUM_PASSWORD")),
    ):
        if usable(identity) and usable(secret):
            lines.extend([f"  {name}", f"    Benutzer: {identity}", f"    Passwort: {secret}"])
        else:
            lines.append(f"  {name}: Zugangsdaten nicht hinterlegt")
    lines += ["", "Interne API-Schlüssel"]
    for name, token in internal.items():
        lines.append(f"  {name}: {token or 'nicht vorhanden'}")
    lines += ["", "Diese Ausgabe enthält vertrauliche Daten. Terminalausgabe sicher behandeln.", ""]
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
        npm = read_values(Path(npm_env.get("NPM_CREDENTIALS_FILE", "/etc/cert-manager/npm-credentials")))
        dns = read_values(DNS_CREDENTIALS)
        def read_token(path):
            file = Path(path.strip().strip('"').strip("'"))
            return file.read_text().strip() if file.is_file() else ""
        management = read_token(env.get("MANAGEMENT_TOKEN_FILE", "/etc/cert-manager/management-token"))
        internal = {
            "Host-Agent": read_token(env.get("HOST_AGENT_TOKEN_FILE", "/etc/cert-manager/host-agent-token")),
            "NPM API-Token (wird regelmäßig erneuert)": read_token(
                npm_env.get("NPM_TOKEN_FILE", "/var/lib/cert-manager/npm-deploy/token")),
        }
        with open("/dev/tty", "w") as terminal:
            terminal.write(render_summary(env, npm, dns, management, internal))
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
