# Home Network Certificate Manager v0.8.2

## Neu

- Ein Zahnrad öffnet die Tailscale-Einstellungen direkt in der HTTPS-Übersicht.
- Für neue Knotennamen lässt sich ein Präfix hinterlegen. Die bevorzugte Freigabeart hebt die passende Aktion hervor.
- Eine lesende Diagnose prüft Docker, das lokale Tailscale-Image, die Konfiguration und den Knotenstatus.
- Geschützte Host-Regeln und der OAuth-Einrichtungsstatus sind einsehbar. Zugangsdaten bleiben auf dem Host.

Öffentliche Freigaben erfordern weiterhin eine gesonderte Bestätigung. Bestehende Knoten und Freigaben bleiben bei Änderungen der Vorgaben unverändert.

## Aktualisierung

Vor dem Update laufende PKI-Aufträge abschließen und eine geprüfte Sicherung erstellen. Den neuen Release-Tag separat laden und den Host-Installer erneut ausführen. Bestehende Konfigurationen beibehalten und den Host-Agent neu starten. Backend und Frontend gemeinsam auf v0.8.2 aktualisieren. Bei Portainer `HNC_VERSION=v0.8.2` setzen und den Stack mit erneutem Image-Abruf bereitstellen. Die bestehende CA nicht neu einrichten.
