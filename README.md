# Home Network Certificate Manager

*Deine private, selbst gehostete Alternative zu Let's Encrypt – entwickelt für Homelabs und interne Netzwerke.*

Der Home Network Certificate Manager verwaltet HTTPS-Zertifikate für private Netze. Er beantragt Zertifikate über ACME bei Smallstep CA, führt die DNS-01-Prüfung mit Technitium DNS durch und stellt die Zertifikate in Nginx Proxy Manager bereit.

![Dashboard mit Übersicht der Dienstzertifikate, Vertrauensstelle und automatischen Erneuerung](docs/images/dashboard.png)

*Beispielansicht des Dashboards.*

## Funktionen

- Host-Zertifikate im Dashboard ausstellen, erneuern und entfernen
- Zertifikate vorhandenen Proxy-Hosts zuordnen und HTTPS aktivieren
- Fällige Zertifikate automatisch erneuern und bereitstellen
- Verfügbarkeit, Zertifikatslaufzeiten und CA-Vertrauenskette prüfen
- CA-Erneuerungen mit geprüfter Sicherung, ausdrücklicher Freigabe und Rückweg vorbereiten
- Ausgewählte Webdienste optional über Tailscale privat mit Serve oder öffentlich mit Funnel bereitstellen

## Voraussetzungen

- Debian mit systemd, Docker und Docker Compose
- Administrationsrechte und Internetzugang für die Installation
- Smallstep CA, Technitium DNS und Nginx Proxy Manager
- Eine verwaltete DNS-Zone mit API-Zugriff auf Technitium. Die CA muss die ACME-TXT-Einträge auflösen können.

Der Installer kann die benötigten Dienste neu einrichten oder vorhandene anbinden. Für neue Dienste müssen die benötigten Ports und Docker-Netze verfügbar sein. Die Installation ist für Debian 13 ausgelegt.

## Installation

Auf dem Debian-Host den gewünschten Release-Tag laden und den Installer starten. Der folgende Aufruf verwendet v0.8.3.

```bash
sudo apt update
sudo apt install -y git ca-certificates
git clone --branch v0.8.3 https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

Der Installer bietet bei einer Neuinstallation die geführte Einrichtung an. Falls sie noch nicht gestartet wurde, lässt sie sich so öffnen.

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Im Assistenten wählst du vorhandene oder neue Dienste, legst die erlaubten DNS-Zonen fest und richtest ein Dashboard-Konto ein. Bei einer neuen CA führt dich der Installer durch die gesicherte Aufbewahrung des Root-Schlüssels.

Bei einer neu angelegten CA entsteht der Root-Schlüssel vorübergehend auf dem Host. Für höhere Sicherheitsanforderungen verwende eine externe Offline-Root.

Für den regulären Zugriff richtet der Assistent HTTPS über Nginx Proxy Manager ein. Installiere das öffentliche Root-Zertifikat auf deinem Browser-Gerät erst nach einem unabhängigen Vergleich des SHA-256-Fingerabdrucks als vertrauenswürdig. Falls du die optionale HTTP-Erstanmeldung nutzt, verwende sie nur vorübergehend in einem geschützten Netz und aktiviere danach HTTPS verbindlich.

Öffne die beim Abschluss angezeigte Adresse und melde dich mit deinem Dashboard-Konto an. Den Installationszustand kannst du auf dem Host prüfen.

```bash
sudo /opt/cert-manager/bin/doctor.sh
```

Mehr zur Einrichtung und zu SSH-Zugängen steht in der [Einrichtungsanleitung](docs/ersteinrichtung-und-wartung.md).

## Verwendung

1. Lege in Technitium den DNS-Eintrag für den gewünschten Dienst und in Nginx Proxy Manager den zugehörigen Proxy-Host an.
2. Wähle im Dashboard unter **Zertifikate** den vollständigen DNS-Namen und starte die Ausstellung.
3. Prüfe den Auftrag und die Zertifikatszuordnung im Dashboard. Die DNS-01-TXT-Einträge verwaltet der Manager automatisch.

Unter **Automatische Erneuerung** findest du den Erneuerungsstatus. Unter **Vertrauensstelle (CA)** kannst du die CA-Kette prüfen und eine CA-Erneuerung geführt vorbereiten. Bei einem Root-Wechsel muss das neue Root-Zertifikat vor der Umstellung auf den betroffenen Geräten vertrauenswürdig installiert sein.

## Sicherheit und Sicherung

Der Host-Agent führt begrenzte Verwaltungsaufgaben auf dem Debian-Host aus. Das Dashboard verwendet eigene Benutzerkonten und HTTPS-Sitzungen. Private Root-Schlüssel und Passphrasen gehören auf ein getrenntes Signiersystem und werden nicht im Dashboard hochgeladen.

Erstelle im CA-Assistenten regelmäßig eine verschlüsselte Ausgangssicherung und prüfe sie mit dem getrennten Prüfwerkzeug. Bewahre die Sicherung und den privaten Entschlüsselungsschlüssel getrennt auf. Sichere die Offline-Root samt Passphrase separat und prüfe die Wiederherstellung auf einem getrennten System. Eine vollständige Host- oder VM-Sicherung ist als zusätzliche Absicherung sinnvoll.

Details stehen in den [Sicherheitsinformationen](SECURITY.md) und der [PKI-Sicherungsanleitung](docs/pki-snapshot-sicherung.md).

## Aktualisierung

Vor einem Update laufende PKI-Aufträge abschließen und eine geprüfte Sicherung erstellen. Den neuen Release-Tag in ein separates Verzeichnis laden und dort den Installer erneut ausführen. Bestehende Konfigurationen beibehalten, die systemd-Dienstvorlagen mit der Installation vergleichen und den Host-Agent nach der Aktualisierung neu starten.

Bei lokaler Compose-Installation den Stack aus `/opt/cert-manager` neu bauen und bereitstellen.

```bash
sudo systemctl restart cert-manager-host-agent.service
sudo docker compose --project-directory /opt/cert-manager up -d --build
```

Bei Portainer stattdessen den veröffentlichten Image-Tag in `HNC_VERSION` setzen und den Stack mit erneutem Image-Abruf bereitstellen. Die [Portainer-Anleitung](docs/portainer-github.md) beschreibt die Konfiguration. Anschließend den Installationszustand mit `doctor.sh` prüfen.

## Weitere Anleitungen

- [CA-Betrieb und Erneuerung](docs/pki-betrieb-und-migration.md)
- [Offline-Ausstellung der CA](docs/pki-offline-ausstellung.md)
- [Änderungsverlauf](CHANGELOG.md)

## Lizenz und Release

Das Projekt steht unter der [MIT-Lizenz](LICENSE). Veröffentlichte Versionen findest du unter [Releases](https://github.com/gedankenstrom/home-network-certificate-manager/releases).

## Optionales externes HTTPS

Unter **Externes HTTPS** kannst du freigegebene Docker- oder Netzwerkdienste auswählen. Serve ist nur im Tailnet erreichbar. Funnel öffnet den Dienst für das Internet und verlangt eine gesonderte Bestätigung. Die lokale Zertifikatsverwaltung funktioniert unabhängig davon.

Voraussetzungen sind ein Tailscale-Tailnet mit MagicDNS und HTTPS sowie freigegebene Ziele auf dem Host. Für automatisches Entfernen aus Tailscale ist ein gesonderter OAuth-Zugang nötig. Siehe [Einrichtung und Sicherheitsgrenzen](docs/tailscale-https.md).
