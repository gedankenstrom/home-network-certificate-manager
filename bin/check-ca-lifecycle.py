#!/usr/bin/env python3
"""Read-only CA expiry and chain check for systemd and local administration."""
import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from pki_policy import lifecycle


def openssl(*args, check=True):
    result = subprocess.run(["openssl", *map(str, args)], capture_output=True, text=True, timeout=15)
    if check and result.returncode:
        raise ValueError("OpenSSL-Prüfung fehlgeschlagen.")
    return result


def describe(path):
    result = openssl("x509", "-in", path, "-noout", "-startdate", "-enddate", "-fingerprint", "-sha256")
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    constraints = openssl("x509", "-in", path, "-noout", "-ext", "basicConstraints").stdout
    if "CA:TRUE" not in constraints:
        raise ValueError("Kein CA-Zertifikat.")
    return {"not_before": parsedate_to_datetime(values["notBefore"]).astimezone(timezone.utc),
            "not_after": parsedate_to_datetime(values["notAfter"]).astimezone(timezone.utc),
            "fingerprint": next(v for k, v in values.items() if "FINGERPRINT" in k.upper())}


def certificate_paths(config):
    """Read only the public CA path settings from the Compose environment file."""
    settings = {}
    if config.is_file():
        for line in config.read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip() in ("CA_CERT_DIR", "CA_ROOT_CERT_FILE", "CA_INTERMEDIATE_CERT_FILE"):
                settings[key.strip()] = value.strip().strip("\"'")
    directory = Path(settings.get("CA_CERT_DIR", "/etc/cert-manager/ca"))
    return (directory / settings.get("CA_ROOT_CERT_FILE", "root_ca.crt"),
            directory / settings.get("CA_INTERMEDIATE_CERT_FILE", "intermediate_ca.crt"))


def check_pair(root, intermediate):
    certs = []
    for path in (root, intermediate):
        try:
            certs.append(describe(path))
        except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError):
            certs.append(None)
    chain = False
    if all(certs):
        try:
            chain = (certs[0]["fingerprint"] != certs[1]["fingerprint"]
                     and openssl("verify", "-check_ss_sig", "-CAfile", root, root, check=False).returncode == 0
                     and openssl("verify", "-CAfile", root, intermediate, check=False).returncode == 0)
        except (OSError, subprocess.SubprocessError):
            pass
    return lifecycle(*certs, chain)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/opt/cert-manager/.env"))
    parser.add_argument("--root", type=Path)
    parser.add_argument("--intermediate", type=Path)
    args = parser.parse_args()
    root, intermediate = certificate_paths(args.config)
    report = check_pair(args.root or root, args.intermediate or intermediate)
    for role, name in (("root", "Root CA"), ("intermediate", "Intermediate CA")):
        cert = report[role]
        print(f"{name}: {cert['status']}, {cert['days_remaining']} Tage" if cert else f"{name}: nicht lesbar")
    for alert in report["alerts"]:
        print(f"{alert['level'].upper()} {alert['role']}: {alert['message']}")
    print("CA-Lebenszyklus:", report["status"])
    # Reserve exit 1 for unexpected program errors. systemd accepts 10 for warnings.
    return {"ok": 0, "warning": 10, "critical": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
