# Home Network Certificate Manager v0.7.1

Diese Wartungsversion verbessert die geschützte CA-Einrichtung auf
bestehenden Debian- und Portainer-Installationen.

- Die Sicherung erkennt beide unterstützten Dashboard-Containerpaare und
  ermittelt CA-Mount und Dienstpasswort aus der laufenden CA.
- SQLite-Abfragedaten des DNS-Servers werden konsistent gesichert. Änderungen
  an übrigen Konfigurationsdateien bleiben weiterhin ein Abbruchgrund.
- Der geschützte Rechteplan berücksichtigt das interne CA-Dienstpasswort
  einschließlich Journal und Rückweg.
- Bei unveränderter Root wird eine bestehende Laufzeitabweichung des
  Zwischenzertifikats von höchstens einer Sekunde akzeptiert. Neue
  Root-Wechsel unterliegen weiterhin der strengen Laufzeitprüfung.

## Aktualisierung

Vorhandene CA, Daten, Zugangsdaten und geschützte Einrichtung bleiben erhalten.
Vor dem Update eine geprüfte Sicherung erstellen und laufende PKI-Aufträge
abschließen lassen. Den neuen Tag in ein separates Verzeichnis laden,
Host-Programme gemäß README aktualisieren und die vorhandenen systemd-Units
abgleichen. Anschließend die passenden v0.7.1-Images gemeinsam bereitstellen.
Die CA-Einrichtung auf bestehenden Hosts nicht erneut ausführen.
