# Home Network Certificate Manager v0.8.6

## Verbesserungen

- „Externes HTTPS“ verwendet die gemeinsamen Designwerte für Karten, Statusanzeigen und Bedienelemente.
- Tailscale-Anfragen und Fehlerbehandlung sind zentral zusammengeführt.
- Der Installationsassistent bietet die optionale OAuth-Geräteverwaltung an. Bestehende Host-Freigaben bleiben erhalten.

## Aktualisierung

Vor dem Update eine geprüfte Sicherung erstellen und laufende PKI-Aufträge abschließen. Den Host-Installer aus dem neuen Release ausführen und die bestehende Konfiguration beibehalten. In Portainer `HNC_VERSION=v0.8.6` setzen und Backend sowie Frontend mit erneutem Image-Abruf bereitstellen. Die CA bleibt bestehen.

Weitere Hinweise stehen in der [Tailscale-Dokumentation](tailscale-https.md).
