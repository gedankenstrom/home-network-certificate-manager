# Home Network Certificate Manager v0.8.4

## Neu

- Aktive Nginx-Proxy-Manager-Hosts als Vorlage für Netzwerkziele auswählen. Adresse, Port und Protokoll werden übernommen.
- Die Host-Administration kann die direkte Eingabe privater IPv4-Ziele erlauben.
- Ohne NPM-Zielvorschläge können Namen aus vorhandenen Zertifikaten übernommen werden.

Die NPM-Abfrage ist lesend und muss auf dem Host ausdrücklich aktiviert werden. Bestehende Zielregeln gelten weiterhin. Es werden keine HTTPS-Freigaben automatisch aktiviert.

## Aktualisierung

Vor dem Update eine geprüfte Sicherung erstellen und laufende PKI-Aufträge abschließen. Den Host-Installer aus dem neuen Release ausführen und die bestehende Konfiguration beibehalten. In Portainer `HNC_VERSION=v0.8.4` setzen und Backend sowie Frontend mit erneutem Image-Abruf bereitstellen. Die CA bleibt bestehen.

Die optionalen Host-Einstellungen sind in der [Tailscale-Dokumentation](tailscale-https.md) beschrieben.
