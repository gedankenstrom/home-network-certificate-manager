# Home Network Certificate Manager v0.8.1

## Neu

- Das Hauptdashboard zeigt eine kompakte Übersicht für externes HTTPS.
- Die Kachel zeigt Tailscale-Status, aktive und inaktive Freigaben sowie private Serve- und öffentliche Funnel-Freigaben.
- Ungeklärte Freigaben und Verbindungsprobleme werden angezeigt. Ein Klick öffnet die HTTPS-Verwaltung.

## Aktualisierung

Vor dem Update laufende PKI-Aufträge abschließen und eine geprüfte Sicherung erstellen. Den neuen Release-Tag separat laden und den Host-Installer erneut ausführen. Bestehende Konfigurationen beibehalten und den Host-Agent neu starten. Backend und Frontend gemeinsam auf v0.8.1 aktualisieren. Bei Portainer dafür `HNC_VERSION=v0.8.1` setzen und den Stack mit erneutem Image-Abruf bereitstellen. Die bestehende CA nicht neu einrichten.

Die aktive Anzeige beschreibt den laufenden Tailscale-Knoten mit konfigurierter Freigabe. Die tatsächliche HTTPS-Erreichbarkeit lässt sich in der HTTPS-Verwaltung prüfen.
