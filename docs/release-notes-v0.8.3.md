# Home Network Certificate Manager v0.8.3

## Neu

- Tailscale-Knoten einzeln verbinden, trennen und erneut starten.
- OAuth-Geräteverwaltung über einen geführten HTTPS-Dialog einrichten, prüfen, aktualisieren oder lokal entfernen. Zugangsdaten bleiben geschützt auf dem Host.
- Die optionale Docker-Erkennung mit einem geschützten Host-Werkzeug einrichten. Sie bietet geeignete laufende Container zur Auswahl an und veröffentlicht keine Dienste automatisch.

## Aktualisierung

Vor dem Update laufende PKI-Aufträge abschließen und eine geprüfte Sicherung erstellen. Den neuen Release-Tag separat laden und den Host-Installer erneut ausführen. Bestehende Host-Konfigurationen beibehalten. Backend und Frontend gemeinsam auf v0.8.3 aktualisieren. In Portainer `HNC_VERSION=v0.8.3` setzen und den Stack mit erneutem Image-Abruf bereitstellen. Die bestehende CA nicht neu einrichten.

Die OAuth-Verwaltung im Dashboard und die Docker-Erkennung bleiben ohne ausdrückliche Host-Freigabe deaktiviert. Die Einrichtung ist in der [Tailscale-Dokumentation](tailscale-https.md) beschrieben.
