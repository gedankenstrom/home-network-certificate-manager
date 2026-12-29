"""Shared, read-only policy for the two-tier CA lifecycle."""
from datetime import datetime, timedelta, timezone

POLICY = {"root": {"warning": 365, "critical": 90},
          "intermediate": {"warning": 365, "critical": 90}}
CHAIN_EXPIRY_TOLERANCE = timedelta(hours=24)


def assess(role, not_before, not_after, now=None):
    now = now or datetime.now(timezone.utc)
    remaining = (not_after - now).total_seconds() / 86400
    limits = POLICY[role]
    if now < not_before:
        status = "not_yet_valid"
    elif remaining <= 0:
        status = "expired"
    elif remaining <= limits["critical"]:
        status = "critical"
    elif remaining <= limits["warning"]:
        status = "warning"
    else:
        status = "valid"
    return {"status": status, "days_remaining": int(remaining // 1),
            "warning_days": limits["warning"], "critical_days": limits["critical"]}


def lifecycle(root, intermediate, chain_ok, now=None):
    now = now or datetime.now(timezone.utc)
    alerts = []
    for role, cert in (("root", root), ("intermediate", intermediate)):
        if not cert:
            alerts.append({"role": role, "level": "critical", "message": "CA-Zertifikat nicht lesbar."})
            continue
        cert.update(assess(role, cert["not_before"], cert["not_after"], now))
        if cert["status"] != "valid":
            alerts.append({"role": role, "level": "warning" if cert["status"] == "warning" else "critical",
                           "message": "Laufzeit prüfen und Migration vorbereiten." if cert["status"] == "warning"
                           else "Gültigkeit kritisch. Migration mit Vorrang planen."})
    if not chain_ok:
        alerts.append({"role": "chain", "level": "critical", "message": "CA-Vertrauenskette ist ungültig."})
    if (root and intermediate and
            intermediate["not_after"] - root["not_after"] >= CHAIN_EXPIRY_TOLERANCE):
        alerts.append({"role": "chain", "level": "warning", "message": "Intermediate läuft nach der Root CA ab."})
    status = "critical" if any(a["level"] == "critical" for a in alerts) else "warning" if alerts else "ok"
    def public(cert):
        return {k: v.isoformat() if isinstance(v, datetime) else v for k, v in cert.items()} if cert else None
    return {"status": status, "checked_at": now.isoformat(), "root": public(root),
            "intermediate": public(intermediate), "chain_valid": chain_ok, "alerts": alerts}
