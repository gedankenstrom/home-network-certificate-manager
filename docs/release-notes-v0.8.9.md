# Home Network Certificate Manager v0.8.9

## Sicherheit und Stabilität

- Dashboard-HTTPS akzeptiert weitergeleitete Protokollinformationen nur von vertrauenswürdigen Reverse-Proxys.
- Host- und Dienstaufrufe folgen keinen Weiterleitungen mit Zugangsdaten. Entfernte NPM- und DNS-Dienste benötigen HTTPS.
- Neue Tailscale-Freigaben bevorzugen privates Serve. Das Zeitfenster für die Anmeldung beträgt zehn Minuten.
- Bei unbestätigter Geräteidentität wird die automatische Löschung abgebrochen, damit kein Tailnet-Eintrag still zurückbleibt.

## Update

Vorher CA-, Konfigurations- und Laufzeitdaten sichern und laufende PKI-Aufträge abschließen. Den Host-Installer aus diesem Release ausführen und bestehende Konfigurationen beibehalten. Host-Agent neu starten. In Portainer Backend und Frontend gemeinsam auf `HNC_VERSION=v0.8.9` aktualisieren und die zugehörige `nginx.conf` verwenden.

Bei einem abweichenden Reverse-Proxy die konkreten Proxy-Adressen in `HNC_TRUSTED_PROXY_CIDRS` eintragen. Keine pauschalen LAN- oder Docker-Netze freigeben. Anschließend Dashboard, CA, NPM und private HTTPS-Freigaben prüfen. Bestehende Tailscale-Knoten werden nicht automatisch neu erstellt.

Siehe [Portainer-Anleitung](portainer-github.md) für die Vertrauenskonfiguration und den Rückweg.
