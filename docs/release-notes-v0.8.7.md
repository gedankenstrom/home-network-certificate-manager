# Home Network Certificate Manager v0.8.7

## Verbesserungen

- HTTPS-Freigaben lassen sich für lokale Netzwerkdienste oder vorhandene Nginx-Proxy-Manager-Hosts vorbereiten.
- Nur für Freigaben angelegte Netzwerkziele werden nach ihrer letzten Verwendung automatisch entfernt. Separat eingerichtete Ziele und NPM-Proxy-Hosts bleiben erhalten.
- Der Tailscale-Anmeldebutton hebt sich deutlicher von weiteren Aktionen ab.

## Aktualisierung

Vor dem Update eine geprüfte Sicherung erstellen und laufende PKI-Aufträge abschließen. Den Host-Installer aus diesem Release ausführen und bestehende Konfigurationen beibehalten. In Portainer `HNC_VERSION=v0.8.7` setzen und Backend sowie Frontend mit erneutem Image-Abruf bereitstellen. Die CA bleibt bestehen.

Weitere Hinweise stehen in der [Tailscale-Dokumentation](tailscale-https.md).
