"""Read-only readiness checks. A successful check never authorizes a CA switch."""
from datetime import datetime, timezone


def readiness(plan, current, ca, infrastructure):
    checks = [
        {"name": "Vorgeschlagene CA-Kette", "status": "ok"},
        {"name": "Konfigurierte aktuelle CA-Kette",
         "status": "ok" if current.get("chain_valid") else "error"},
        {"name": "Step-CA Health",
         "status": "ok" if ca.get("health", {}).get("reachable") else "error"},
        {"name": "ACME-Verzeichnis",
         "status": "ok" if ca.get("acme", {}).get("reachable") else "error"},
    ]
    for key, name in (("nginx_proxy_manager", "Nginx Proxy Manager erreichbar"),
                      ("technitium_dns", "Technitium DNS beantwortet Testabfrage"),
                      ("technitium_web", "Technitium Webinterface erreichbar")):
        checks.append({"name": name, "status": "ok" if infrastructure.get(key, {}).get("reachable") else "error"})
    checks.extend([
        {"name": "Verschlüsselte Sicherung und Wiederherstellung prüfen", "status": "manual"},
        {"name": "Vertrauen auf Geräten verteilen" if plan["root_changed"]
         else "Vertrauensanker bleibt unverändert", "status": "manual" if plan["root_changed"] else "not_needed"},
        {"name": "Erneuerungsplan und Rückweg freigeben", "status": "manual"},
    ])
    return {"checked_at": datetime.now(timezone.utc).isoformat(), "checks": checks,
            "automatic_production_migration": False}
