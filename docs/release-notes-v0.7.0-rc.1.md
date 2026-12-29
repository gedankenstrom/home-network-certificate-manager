# Home Network Certificate Manager v0.7.0-rc.1

Erster Release Candidate für die erweiterte Zertifikatsverwaltung im Heimnetz.
Der Kandidat ist für Tests vorgesehen. Vor einer produktiven Migration müssen
Sicherung, Vertrauensverteilung und Rückweg für die jeweilige Installation
geprüft werden.

## Neu

- Übersichtliche CA-Karten mit Gültigkeit, öffentlichen Downloads und
  kopierbaren Fingerabdrücken.
- Geführte Erneuerung der Zwischenstelle bei unveränderter Root sowie
  Root-Verlängerung und Root-Rotation.
- Offline-Signierung der Zwischenstelle mit lokal erzeugter Anforderung.
- Automatische Neuausstellung verwalteter Domain-Zertifikate und
  Bereitstellung in Nginx Proxy Manager.
- Verschlüsselte Sicherung, signierter Nachweis und Rückweg mit Journal.
- Verständliche Hilfe bei Problemen und geprüfte Dashboard-Abläufe.

## Voraussetzungen und Upgrade

Debian 13 mit systemd und Docker Compose ist das Zielsystem. Die
[Installation](../README.md) beschreibt die Einrichtung. Vor einem Upgrade
Daten und Konfiguration verschlüsselt sichern und die
[Migrationshinweise](pki-betrieb-und-migration.md) lesen. Private Root-Schlüssel
gehören offline. Neue Root-Zertifikate müssen auf betroffenen Geräten als
vertrauenswürdig eingerichtet werden.

Bei der Ersteinrichtung eines neuen Dienst-Stacks erzeugt Step zunächst eine
Root auf dem Host. Der Installer stoppt vor dem Dienststart, bis die
Offline-Sicherung bestätigt und die Host-Kopie entfernt wurde. Frühere
Snapshots können Kopien enthalten. Für eine durchgehend getrennte Root
einen extern vorbereiteten CA-Dienst anbinden.

## Bekannte Grenzen

Der geführte Neuaufbau wurde auf einer frischen Debian-13-Test-VM mit Docker
und systemd geprüft. Auf der eingerichteten Test-VM wurden Zwischenstellen-
Erneuerung und Root-Rotation zusätzlich über das echte Dashboard ausgeführt.
Die öffentliche Zertifikatskette und die Downloads wurden geprüft.

Die geschützte CA-Ausführung benötigt nach der Neuinstallation eine gesonderte
administrative Einrichtung mit geprüftem Sicherungsnachweis und geschützter
Host-Konfiguration. Die Schritte stehen in
[Betrieb und Migration](pki-betrieb-und-migration.md).
Windows- und Linux-Offline-Anleitungen wurden nicht auf den jeweiligen
Desktop-Plattformen praktisch durchgespielt.

Die [Release-Prüfung](release-reife-v0.7.0-rc.1.md) enthält den Prüfstand und
die offenen Schritte vor der Veröffentlichung.
