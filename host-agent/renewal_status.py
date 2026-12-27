"""Read-only status of managed ACME certificates and the systemd renewal timer."""
import email.utils
import os
from pathlib import Path
import subprocess
from datetime import datetime, timezone


def unit_properties(unit, properties):
    try:
        result = subprocess.run(
            ["systemctl", "show", unit, "--no-pager",
             *["--property=" + name for name in properties]],
            capture_output=True, text=True, timeout=5, check=True,
        )
        return {key: value for line in result.stdout.splitlines()
                if "=" in line for key, value in [line.split("=", 1)]}
    except (OSError, subprocess.SubprocessError):
        return {}


def renewal_status(allowed, now=None):
    now = now or datetime.now(timezone.utc)
    home = Path(os.environ.get("ACME_HOME", "/var/lib/cert-manager/acme"))
    exports = Path(os.environ.get("CERT_EXPORT_DIR", "/var/lib/cert-manager/certs"))
    timer = unit_properties("cert-manager-renew.timer",
                            ["ActiveState", "UnitFileState", "NextElapseUSecRealtime",
                             "LastTriggerUSec"])
    service = unit_properties("cert-manager-renew.service",
                              ["ActiveState", "Result", "ExecMainStatus",
                               "ExecMainExitTimestamp"])
    result = {"available": home.is_dir(), "checked_at": now.isoformat(),
              "timer": timer, "service": service, "certificates": []}
    if not home.is_dir():
        return result
    for directory in sorted(home.glob("*_ecc")):
        domain = directory.name[:-4]
        if (directory.is_symlink() or not allowed(domain)
                or not (directory / (domain + ".conf")).is_file()
                or not (exports / (domain + ".cer")).is_file()):
            continue
        item = {"domain": domain, "state": "error"}
        try:
            dates = subprocess.run(
                ["openssl", "x509", "-in", str(directory / (domain + ".cer")),
                 "-noout", "-startdate", "-enddate"],
                capture_output=True, text=True, timeout=5, check=True,
            ).stdout
            values = dict(line.split("=", 1) for line in dates.splitlines())
            start = email.utils.parsedate_to_datetime(values["notBefore"])
            end = email.utils.parsedate_to_datetime(values["notAfter"])
            if end <= start:
                raise ValueError("Invalid lifetime")
            renew_at = end - (end - start) / 3
            pending = (home / (".renew-pending-" + domain)).exists()
            item.update(not_before=start.isoformat(), not_after=end.isoformat(),
                        renew_at=renew_at.isoformat(),
                        state="pending" if pending else "due" if now >= renew_at else "scheduled")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            pass
        result["certificates"].append(item)
    return result
