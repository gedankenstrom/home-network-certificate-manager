"""Compare a dashboard proposal with a verified host approval snapshot."""
import time


def fingerprint(value):
    return value.replace(":", "").upper() if isinstance(value, str) else ""


def review(current, plan, report, now=None):
    now = int(time.time()) if now is None else now
    proposed = plan["proposed"]
    fresh = (report.get("available") is True and type(report.get("checked_at")) is int
             and type(report.get("expires_at")) is int
             and report["checked_at"] <= now < report["expires_at"])
    matches = bool(fresh and current.get("root") and
                   fingerprint(current["root"].get("fingerprint")) == report.get("current_root_sha256")
                   and fingerprint(proposed["root"].get("fingerprint")) == report.get("new_root_sha256")
                   and fingerprint(proposed["intermediate"].get("fingerprint")) == report.get("new_intermediate_sha256"))
    return {
        "matches": matches,
        "plan_sha256": report.get("plan_sha256") if matches else None,
        "expires_at": report.get("expires_at") if matches else None,
        "steps": [
            {"name": "Öffentliche CA-Kette", "status": "done"},
            {"name": "Passenden Host-Prüfbericht abgleichen", "status": "done" if matches else "pending"},
            {"name": "Vertrauensverteilung separat bestätigen", "status": "pending"
             if plan["root_changed"] else "not_needed"},
            {"name": "Umstellung und Rückweg separat bestätigen", "status": "pending" if matches else "locked"},
            {"name": "Zertifikate erneuern und prüfen", "status": "pending"},
        ],
        "execution_enabled": False,
    }
