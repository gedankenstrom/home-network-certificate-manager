# Sicherheitsinformationen

## Sicherheitsmodell

Der Manager ist für vertrauenswürdige private Netze vorgesehen. Dashboard,
Host-Agent und administrative Schnittstellen dürfen nicht ungeschützt im
Internet erreichbar sein. HTTPS, individuelle Konten mit starken Passwörtern
und eingeschränkte Netzfreigaben verwenden. Technitium und Nginx Proxy Manager
benötigen eigene geschützte Zugangsdaten.

Den privaten Root-Schlüssel vorzugsweise auf einem getrennten Offline-System
aufbewahren. Nur öffentliche Root-Zertifikate und signierte Intermediate-
Zertifikate übertragen. Der Intermediate-Schlüssel muss geschützt auf dem
CA-Host liegen. Niemals Schlüssel, Passphrasen, Tokens oder Sicherungsarchive
in Git oder Supportmeldungen aufnehmen. Fingerabdrücke vor dem Vertrauen über
einen unabhängigen Weg vergleichen.

Die Ersteinrichtung eines neuen Dienst-Stacks erzeugt vorübergehend einen
Root-Schlüssel auf dem Host. Der Start wird bis zur bestätigten
Offline-Aufbewahrung und Entfernung der Host-Kopie angehalten. Für eine
Root, deren Schlüssel nie den Host berührt, vorhandene extern eingerichtete
CA-Dienste anbinden. Vorherige Snapshots können den Schlüssel enthalten.

Eine Root-Rotation erfordert die Verteilung des neuen Vertrauensankers an
alle betroffenen Geräte. Den bisherigen Anker und eine geprüfte verschlüsselte
Sicherung bis zum erfolgreichen Abschluss und für den Rückweg behalten.
Snapshots, VM-Backups und SSDs können gelöschte Daten weiterhin enthalten.
Eine erfolgreiche Dateilöschung garantiert keine physische Löschung.

## Betrieb und Wiederherstellung

Berechtigungen auf das erforderliche Maß begrenzen. Docker-Zugriff und der
Host-Agent ermöglichen weitreichende Änderungen. Passwortloses sudo für
Entwicklungszwecke vor einem produktiven Betrieb entfernen. Sicherungen
getrennt und verschlüsselt aufbewahren und die Entschlüsselung regelmäßig
prüfen. Siehe [Betrieb und Migration](docs/pki-betrieb-und-migration.md).

## Schwachstellen melden

Bitte keine Geheimnisse oder ausnutzbaren Details in öffentliche Issues
stellen. Nutze nach Möglichkeit die private Sicherheitsmeldung des
GitHub-Repositorys. Falls diese nicht angeboten wird, bitte zunächst über
einen öffentlichen Issue ohne technische Details um einen privaten Kontaktweg.
