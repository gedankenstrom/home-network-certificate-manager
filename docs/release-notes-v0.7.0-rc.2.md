# Home Network Certificate Manager v0.7.0-rc.2

Zweiter Release Candidate für die geführte Zertifikatsverwaltung. Der Kandidat
ist für die Erprobung auf Debian 13 mit systemd und Docker Compose vorgesehen.

## Änderungen seit rc.1

- Geführte Einrichtung der geschützten CA-Verwaltung mit verschlüsselter
  Sicherung und signiertem Prüfnachweis.
- Das Dashboard zeigt Sicherungsphasen und verbindet sich nach Unterbrechungen
  erneut mit dem laufenden Auftrag.
- Öffentliche Sicherungsschlüssel werden bei der Einrichtung bewusst gewählt.
  Der private Schlüssel verbleibt auf dem Prüfrechner.
- Der Assistent öffnet gespeicherte Entwürfe auf Wunsch und erkennt Entwürfe
  einer anderen Root-CA.
- Der Sicherungsdownload lässt sich nach dem Neuladen fortsetzen. Die
  Voraussetzungen für die Planvorbereitung werden erneut geprüft.
- Geführte Offline-Werkzeuge und Hinweise zur Ablage der Schlüssel und
  Prüfnachweise sind enthalten.

## Installation und Aktualisierung

Die [README](../README.md) beschreibt die Einrichtung. Vor einem Upgrade
Daten und Konfiguration verschlüsselt sichern und die
[Migrationshinweise](pki-betrieb-und-migration.md) lesen. Private Root-Schlüssel
gehören auf ein getrenntes System. Bei einer neuen Step-CA entsteht die Root
zunächst auf dem Host. Der Installer hält bis zur bestätigten Offline-Sicherung
an. Frühere VM-Snapshots können Kopien enthalten.

Bei einem Root-Wechsel müssen betroffene Geräte der neuen Root vertrauen.
Den Rückweg und die Vertrauensverteilung vor einer produktiven Umstellung prüfen.

## Prüfstand und Grenzen

Die bisherigen Prüfungen umfassen den geführten Neuaufbau und PKI-Labortests
auf einer Debian-Test-VM sowie gezielte Browserprüfungen der Einrichtung.
Siehe die [Prüfung zu rc.1](release-reife-v0.7.0-rc.1.md) für den damaligen
Prüfumfang. Die Änderungen nach rc.1 sind im [Änderungsverlauf](../CHANGELOG.md)
zusammengefasst. Ein vollständiger neuer End-to-End-Abnahmelauf für rc.2 ist
hier nicht dokumentiert. Windows und Linux wurden als Offline-Prüfrechner
noch nicht auf ihren jeweiligen Desktop-Plattformen abgenommen.
