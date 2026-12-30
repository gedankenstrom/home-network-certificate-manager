# Home Network Certificate Manager v0.7.0

Erste stabile Version der geführten CA-Verwaltung. Die Installation ist für
Debian mit systemd und Docker Compose vorgesehen. Der Neuaufbau auf einer
frischen Test-VM wurde vom Anwender erfolgreich durchlaufen.

## Umfang

- Geführte Einrichtung und Erneuerung von Root und Zwischenstelle mit
  getrennter Offline-Signierung.
- Verschlüsselte Sicherungen, signierte Prüfnachweise und kontrollierte
  Freigabe mit Rückweg.
- Fortschrittsanzeige und Wiederaufnahme nach Verbindungsunterbrechungen.
- Übersichtliche CA-Karten und getrennte Auswahl öffentlicher Zertifikate.
- Das Offline-Prüfwerkzeug erkennt auch den Ordner `~/HNC_BK/HNC-Schluessel`.

## Prüfung

Für rc.3 bestanden die gezielten Wizard-Browserprüfungen und alle 17 zuvor
auf dem Mac übersprungenen Tests in einem isolierten Linux-Container.
Die veröffentlichten rc.3-Images wurden auf der Test-VM geprüft. Die stabile
Version übernimmt diese Funktionen mit aktualisierten Versionsangaben.

Windows und Linux wurden als Offline-Prüfrechner noch nicht auf ihren
jeweiligen Desktop-Plattformen abgenommen.

## Installation und Aktualisierung

Siehe [README](../README.md) und die
[Migrationshinweise](pki-betrieb-und-migration.md). Vor einem Upgrade Daten und
Konfiguration verschlüsselt sichern. Private Root-Schlüssel getrennt aufbewahren.
Bei einem Root-Wechsel benötigen betroffene Geräte Vertrauen in die neue Root.
