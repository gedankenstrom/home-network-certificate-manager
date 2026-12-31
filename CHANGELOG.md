# Änderungsverlauf

## v0.8.9 – Sicherheitsupdate

- HTTPS-Vertrauensgrenze für Dashboard und Reverse-Proxy absichern.
- Weiterleitungen und Zugangsdaten bei Host- und Dienstaufrufen absichern.
- Neue Tailscale-Freigaben standardmäßig privat halten und die Anmeldung robuster gestalten.
- Löschung bei ungeklärter Tailscale-Geräteidentität absichern.

Siehe [Release Notes](docs/release-notes-v0.8.9.md).

## v0.8.8 – Stabil

- Tailscale-Container auf die geprüfte Version 1.106.6 mit festem Image-Digest umstellen.
- Versionsprüfung und kontrollierte Einzelupdates mit geschütztem Rückweg in den Tailscale-Einstellungen ergänzen.
- Bestehende Knotenidentitäten und Serve-/Funnel-Konfigurationen beim Update prüfen.

Siehe [Release Notes](docs/release-notes-v0.8.8.md).

## v0.8.7 – Stabil

- Die Dienstauswahl für externe HTTPS-Freigaben auf lokale Netzwerkdienste und Nginx Proxy Manager vereinfachen.
- Nur für Freigaben angelegte Netzwerkziele nach ihrer letzten Verwendung automatisch entfernen. Separat angelegte Ziele und ursprüngliche NPM-Hosts bleiben erhalten.
- Die Tailscale-Anmeldung als deutlich erkennbare Schaltfläche gestalten.

Siehe [Release Notes](docs/release-notes-v0.8.7.md).

## v0.8.6 – Stabil

- Externes HTTPS an die zentralen Farben und Komponenten des Dashboards angleichen.
- Tailscale-Anfragen über eine gemeinsame Frontend-Anbindung führen.
- Die optionale OAuth-Geräteverwaltung bei der Installation zur Einrichtung anbieten.

Siehe [Release Notes](docs/release-notes-v0.8.6.md).

## v0.8.5 – Stabil

- NPM-Ziele direkt beim Vorbereiten einer HTTPS-Freigabe auswählen.
- Private Netzwerkziele und NPM-Vorschläge standardmäßig anbieten. Bestehende explizite Host-Regeln bleiben erhalten.
- Relay-Image bei fehlender Vorgabe automatisch aus dem Manager ermitteln.

Siehe [Release Notes](docs/release-notes-v0.8.5.md).

## v0.8.4 – Stabil

- NPM-Proxy-Hosts als Ziel für externe HTTPS-Freigaben auswählen und Adresse, Port sowie Protokoll übernehmen.
- Private IPv4-Netzwerkziele nach ausdrücklicher Host-Freigabe direkt im Dashboard eintragen.
- Zertifikatsnamen als optionale Namensvorschläge anbieten.
- Bestehende Host-Regeln und die gesonderte Bestätigung öffentlicher Freigaben bleiben erhalten.

Siehe [Release Notes](docs/release-notes-v0.8.4.md).

## v0.8.3 – Stabil

- Geführte Tailscale-OAuth-Verwaltung mit geschützter Eingabe und Prüfung ergänzen.
- Verbindung und Trennung einzelner Tailscale-Knoten in den Einstellungen anbieten.
- Die optionale Docker-Erkennung über ein geschütztes Host-Werkzeug einrichten und prüfen.

Siehe [Release Notes](docs/release-notes-v0.8.3.md).

## v0.8.2 – Stabil

- Tailscale-Einstellungen direkt aus der HTTPS-Übersicht öffnen.
- Namenspräfix und bevorzugte Freigabeart für neue Dienste hinterlegen.
- Geschützte Host-Regeln einsehen und Docker sowie Tailscale-Knoten diagnostizieren.

Siehe [Release Notes](docs/release-notes-v0.8.2.md).

## v0.8.1 – Stabil

- Kompakte Übersicht für externes HTTPS im Hauptdashboard mit Freigabe- und Verbindungsstatus.
- Direkter Zugang zur HTTPS-Verwaltung und Hinweise auf ungeklärte Freigaben.

Siehe [Release Notes](docs/release-notes-v0.8.1.md).

## v0.8.0 – Vorgesehen

- Optionale HTTPS-Freigaben über Tailscale Serve und Funnel mit getrennter Bestätigung für öffentlichen Zugriff.
- Docker- und Netzwerkziele verwalten, Zuordnungen anzeigen und Freigaben gezielt entfernen.
- Geschützte Host-Steuerung, Wiederanlaufprüfung und separate verschlüsselte Tailscale-Sicherung.

Siehe [Release Notes](docs/release-notes-v0.8.0.md).

## v0.7.2 – Stabil

- Der CA-Assistent setzt eine Ausführung nach dem Neuladen nur bei einem passenden, vom Host bestätigten Auftrag fort.
- Unbestätigte Starts und nicht erreichbare Host-Status werden getrennt angezeigt.

Siehe [Release Notes](docs/release-notes-v0.7.2.md).

## v0.7.1 – Stabil

- Korrigiert Sicherung und geschützte Einrichtung für bestehende Portainer-Installationen.
- Berücksichtigt das interne CA-Dienstpasswort im Rechteplan und beim Rückweg.
- Behandelt eine Sekunde Laufzeitabweichung bei unveränderter Root.

Siehe [Release Notes](docs/release-notes-v0.7.1.md).

## v0.7.0 – Stabil

- Stabile Veröffentlichung der geführten CA-Verwaltung nach dem
  erfolgreichen Neuinstallationstest von rc.3.
- Versionsangaben und Portainer-Vorgaben auf v0.7.0 gesetzt.

Siehe [Release Notes](docs/release-notes-v0.7.0.md).

## v0.7.0-rc.3 – Release Candidate

- CA-Wizard behält den gespeicherten Schritt bei vorübergehend fehlgeschlagener
  Planprüfung und prüft die Verbindung automatisch erneut.
- Öffentliche Root- und Zwischenstellen-Zertifikate werden einzeln ausgewählt.
- Eingeklappte CA-Karten sind gleich hoch. Geöffnete Details vergrößern nur
  die ausgewählte Karte.
- Das Offline-Prüfwerkzeug erkennt den Schlüsselordner `~/HNC_BK/HNC-Schluessel`.

Siehe [Release Notes](docs/release-notes-v0.7.0-rc.3.md).

## v0.7.0-rc.2 – Release Candidate

- Geführte Einrichtung und Prüfung verschlüsselter Sicherungen verbessert.
- Sicherungsdownload und CA-Planprüfung nach Unterbrechungen fortsetzbar.
- Öffentliche Sicherungsschlüssel werden bei der Einrichtung bewusst ausgewählt.
- Offline-Prüfwerkzeug und Installationspaket aktualisiert.

Siehe [Release Notes](docs/release-notes-v0.7.0-rc.2.md).

## v0.7.0-rc.1 – Release Candidate

- Geführte Verwaltung der Zertifizierungsstellen mit einheitlichen Karten,
  öffentlichen Downloads, Fingerabdrücken und verständlicher Fehlerhilfe.
- Getrennte Erneuerung der Zwischenstelle, Verlängerung der Root mit
  bestehendem Schlüssel und Rotation mit neuem Root-Schlüssel.
- Offline-Signierung mit Intermediate-CSR und plattformspezifischen Anleitungen.
- Prüfung des verwalteten Zertifikatsbestands, erneute ACME-Ausstellung und
  Bereitstellung im Nginx Proxy Manager mit Wiederherstellungsjournal.
- Verschlüsselte Sicherungen, signierte Nachweise und isolierte
  Wiederherstellungs- und Migrationstests.
- Verbesserte Einrichtung, Statusanzeige und Prüfung verknüpfter Dienste.

Der Release Candidate ist für die Erprobung vorgesehen. Hinweise zu
Einschränkungen stehen in den [Release Notes](docs/release-notes-v0.7.0-rc.1.md).
