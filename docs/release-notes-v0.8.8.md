# Home Network Certificate Manager v0.8.8

## Tailscale-Updates

- Neue Knoten verwenden das geprüfte Tailscale-Image 1.106.6 mit festem Digest.
- Die Tailscale-Einstellungen zeigen installierte Versionen und bieten eine manuelle Abfrage des stabilen Containerstands.
- Laufende Knoten lassen sich einzeln aktualisieren. Der Manager sichert den lokalen Knotenzustand und prüft Identität, DNS-Name, Serve-/Funnel-Konfiguration und Relay-Netzwerk. Bei einem Fehler versucht er den Rückweg.
- Neue, noch nicht geprüfte Images werden nicht automatisch installiert.

## Aktualisierung

Vor dem Update laufende PKI-Aufträge abschließen und eine geprüfte Sicherung erstellen. Den Host-Installer aus diesem Release ausführen und bestehende Konfigurationen beibehalten. Danach den Host-Agent neu starten. In Portainer `HNC_VERSION=v0.8.8` setzen und Backend sowie Frontend mit erneutem Image-Abruf bereitstellen. Bestehende Tailscale-Knoten werden erst durch die bestätigte Einzelaktion aktualisiert.

Weitere Hinweise stehen in der [Update-Dokumentation](tailscale-updates.md). Die HTTPS-Erreichbarkeit nach dem Knoten-Update aus dem Tailnet beziehungsweise bei Funnel von außerhalb prüfen.
