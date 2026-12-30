# Home Network Certificate Manager v0.7.0-rc.3

Dritter Release Candidate für die geführte Zertifikatsverwaltung. Vorgesehen
für die Erprobung auf Debian 13 mit systemd und Docker Compose.

## Änderungen seit rc.2

- Der Wizard behält den gespeicherten Schritt, wenn die erneute Planprüfung
  nach einem Neustart vorübergehend scheitert. Er prüft die Verbindung automatisch
  erneut.
- Root-Zertifikat und signierte Zwischenstelle werden einzeln mit ihren
  Dateinamen ausgewählt. Private Schlüssel bleiben auf dem Signierrechner.
- Die eingeklappten CA-Karten sind gleich hoch. Beim Öffnen der Details bleibt
  die andere Karte kompakt.
- Das Offline-Prüfwerkzeug erkennt `~/HNC_BK/HNC-Schluessel` und bietet bei
  fehlender Zuordnung die Auswahl des ursprünglichen Schlüsselordners an.

## Prüfung und Grenzen

Gezielte Browserprüfungen auf der Test-VM deckten die Fortsetzung nach einem
Verbindungsausfall, die Zertifikatsauswahl und die Kartengrößen ab. Die
17 auf dem Mac übersprungenen Backend-, Kryptografie- und Linux-Rechtetests
bestanden zusätzlich in einem isolierten Linux-Container.

Der lokale Gesamtlauf meldete 268 Tests mit 17 übersprungenen Tests. Ein neuer
vollständiger produktiver CA-Wechsel wurde für diesen Release nicht durchgeführt.
Windows und Linux wurden als Offline-Prüfrechner noch nicht auf ihren jeweiligen
Desktop-Plattformen abgenommen.

## Installation und Aktualisierung

Siehe [README](../README.md) und die
[Migrationshinweise](pki-betrieb-und-migration.md). Vor einem Upgrade Daten und
Konfiguration verschlüsselt sichern. Private Root-Schlüssel getrennt aufbewahren.
Bei einem Root-Wechsel benötigen betroffene Geräte Vertrauen in die neue Root.
