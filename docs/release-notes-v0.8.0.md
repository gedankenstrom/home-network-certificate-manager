# Home Network Certificate Manager v0.8.0

## Neu

- Optionales externes HTTPS für ausgewählte Docker- und Netzwerkdienste über Tailscale.
- Private Freigaben mit Serve und ausdrücklich bestätigte öffentliche Freigaben mit Funnel.
- Übersicht der registrierten Netzwerkziele und ihrer HTTPS-Zuordnungen.
- Geschützte Host-Steuerung, Prüfung nach Neustarts und separate verschlüsselte Sicherung der Tailscale-Identitäten.

## Aktualisierung

Vor dem Update laufende PKI-Aufträge abschließen und eine geprüfte Sicherung erstellen. Den neuen Release-Tag separat laden und den Host-Installer erneut ausführen. Bestehende Konfigurationen beibehalten. Backend und Frontend gemeinsam auf v0.8.0 aktualisieren. Die bestehende CA nicht neu einrichten.

Externes HTTPS ist optional und zunächst deaktiviert. Für die Einrichtung sind Tailscale mit MagicDNS und HTTPS sowie freigegebene Ziele auf dem Host erforderlich. Funnel ist öffentlich erreichbar. Automatisches Entfernen von Tailscale-Geräten erfordert einen gesonderten OAuth-Zugang. Siehe [Einrichtung und Sicherheitsgrenzen](tailscale-https.md).
