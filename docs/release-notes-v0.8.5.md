# Home Network Certificate Manager v0.8.5

## Verbesserungen

- Nginx-Proxy-Manager-Ziele können direkt unter „Dienst hinzufügen → Netzwerkdienst“ ausgewählt werden.
- Private IPv4-Ziele und lesende NPM-Vorschläge sind standardmäßig verfügbar. Explizite Host-Regeln bleiben wirksam.
- Das Relay-Image wird bei fehlender Vorgabe automatisch ermittelt.

Es werden keine HTTPS-Freigaben automatisch aktiviert. Öffentliche Freigaben erfordern weiterhin eine gesonderte Bestätigung.

## Aktualisierung

Vor dem Update eine geprüfte Sicherung erstellen und laufende PKI-Aufträge abschließen. Den Host-Installer aus dem neuen Release ausführen und die bestehende Konfiguration beibehalten. In Portainer `HNC_VERSION=v0.8.5` setzen und Backend sowie Frontend mit erneutem Image-Abruf bereitstellen. Die CA bleibt bestehen.

Details stehen in der [Tailscale-Dokumentation](tailscale-https.md).
