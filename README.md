# Home Network Certificate Manager

Ein selbst gehosteter Zertifikatsmanager für Homelabs und private Netzwerke. Er stellt HTTPS-Zertifikate über Smallstep CA und ACME aus, prüft DNS-01 über Technitium DNS und bindet Zertifikate in Nginx Proxy Manager ein.

Die lokale Zertifikatsverwaltung ist der Kern des Projekts. Sie funktioniert vollständig ohne Tailscale. Optional lassen sich ausgewählte Webdienste über **Externes HTTPS** mit Tailscale erreichbar machen.

![Dashboard mit Dienstzertifikaten, Vertrauensstelle, Erneuerung und externem HTTPS](docs/images/dashboard-aktuell.png)

*Dashboard mit Dienstzertifikaten, Vertrauensstelle, automatischer Erneuerung und optionalen HTTPS-Freigaben. Alle angezeigten Daten sind fiktiv.*

## Weitere Ansichten

### Zertifikate

![Zertifikatsübersicht](docs/images/zertifikate.png)

### Vertrauensstelle

![Root- und Intermediate-CA](docs/images/vertrauensstelle.png)

### Externes HTTPS

![Private und öffentliche HTTPS-Freigaben](docs/images/externes-https.png)

### Systemstatus

![Status der angeschlossenen Dienste](docs/images/systemstatus.png)

Alle Ansichten verwenden fiktive Beispieldaten.

## Funktionen

- Dienstzertifikate ausstellen, vorhandenen Proxy-Hosts zuordnen und entfernen
- Fällige Zertifikate automatisch erneuern und bereitstellen
- Zertifikatslaufzeiten, Dienstverfügbarkeit und CA-Vertrauenskette prüfen
- CA-Erneuerungen mit Sicherung, ausdrücklicher Freigabe und Rückweg vorbereiten
- Optional Webdienste über Tailscale Serve oder Funnel bereitstellen und verwalten

## Voraussetzungen

Für die lokale Verwaltung benötigst du

- Debian 13 mit systemd, Docker und Docker Compose
- Administrationsrechte und Internetzugang für die Installation
- Smallstep CA, Technitium DNS und Nginx Proxy Manager
- Eine verwaltete DNS-Zone mit API-Zugriff auf Technitium. Die CA muss die ACME-TXT-Einträge auflösen können.

Der Installer kann die benötigten Dienste neu einrichten oder vorhandene anbinden. Für neue Dienste müssen die benötigten Ports und Docker-Netze verfügbar sein. Zusätzliche Voraussetzungen für externes HTTPS stehen im entsprechenden Abschnitt.

## Installation

Auf dem Debian-Host den Release laden und den Installer starten.

```bash
sudo apt update
sudo apt install -y git ca-certificates
git clone --branch v0.8.9 https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

Der Assistent führt durch die Dienstauswahl, die erlaubten DNS-Zonen und die Einrichtung eines Dashboard-Kontos. Falls du die geführte Einrichtung später starten möchtest

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Bei einer neuen CA entsteht der Root-Schlüssel vorübergehend auf dem Host. Folge den Schritten zur gesicherten Aufbewahrung. Für höhere Sicherheitsanforderungen kannst du eine externe Offline-Root verwenden.

Für den regulären Zugriff richtet der Assistent HTTPS über Nginx Proxy Manager ein. Prüfe den SHA-256-Fingerabdruck des öffentlichen Root-Zertifikats unabhängig, bevor du es auf deinem Browser-Gerät als vertrauenswürdig installierst. Eine optionale HTTP-Erstanmeldung sollte nur vorübergehend in einem geschützten Netz genutzt werden.

Öffne die beim Abschluss angezeigte Adresse und melde dich mit deinem Dashboard-Konto an. Den Installationszustand prüfst du mit

```bash
sudo /opt/cert-manager/bin/doctor.sh
```

Die [Einrichtungsanleitung](docs/ersteinrichtung-und-wartung.md) enthält weitere Hinweise.

## Lokale Zertifikate verwenden

1. Lege in Technitium den DNS-Eintrag für den gewünschten Dienst und in Nginx Proxy Manager den zugehörigen Proxy-Host an.
2. Wähle im Dashboard unter **Zertifikate** den vollständigen DNS-Namen und starte die Ausstellung.
3. Prüfe den Auftrag und die Zertifikatszuordnung. Die DNS-01-TXT-Einträge verwaltet der Manager automatisch.

Unter **Automatische Erneuerung** findest du den Erneuerungsstatus. Unter **Vertrauensstelle (CA)** kannst du die CA-Kette prüfen und eine Erneuerung geführt vorbereiten. Bei einem Root-Wechsel muss das neue Root-Zertifikat vor der Umstellung auf den betroffenen Geräten vertrauenswürdig installiert sein.

## Externes HTTPS mit Tailscale (optional)

[Tailscale](https://tailscale.com/) verbindet Geräte über ein verschlüsseltes privates Netzwerk, das Tailnet. Die Integration stellt ausgewählte Webdienste unter eigenen Tailscale-HTTPS-Adressen bereit. Tailscale beschafft und erneuert dafür automatisch öffentlich vertrauenswürdige TLS-Zertifikate der jeweiligen `ts.net`-Adressen.

| Freigabe | Zugriff |
| --- | --- |
| [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) | Privat für berechtigte Geräte und Nutzer im Tailnet |
| [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) | Öffentlich über das Internet, auch ohne installierten oder verbundenen Tailscale-Client auf dem zugreifenden Gerät |

### Einrichtung

Du benötigst ein Tailnet mit aktiviertem MagicDNS und HTTPS-Zertifikaten. Für Funnel müssen zusätzlich die passenden Tailscale-Berechtigungen vorliegen. Der Host benötigt Docker und ausgehenden Netzwerkzugang. Beachte mögliche Tailscale-Geräte- und Kontolimits.

1. Öffne **Externes HTTPS** und aktiviere die Integration. Lade bei Bedarf das geprüfte Tailscale-Image herunter.
2. Wähle einen vorhandenen Nginx-Proxy-Manager-Host oder einen Dienst im lokalen Netzwerk. Netzwerkdienste kannst du mit privater IPv4-Adresse, Port und HTTP oder HTTPS eintragen. Der Host muss das Ziel erreichen dürfen.
3. Vergib einen eindeutigen Namen und melde den zugehörigen Tailscale-Knoten über den angezeigten Link an.
4. Aktiviere Serve oder bestätige Funnel ausdrücklich. Prüfe die angezeigte HTTPS-Adresse aus dem Tailnet beziehungsweise bei Funnel über einen Internetzugang.

NPM-Zielvorschläge übernehmen Adresse, Port und Protokoll aus vorhandenen Proxy-Hosts. Host-Regeln gelten weiterhin. Die Einrichtung erstellt keine öffentlichen Freigaben ohne deine Bestätigung.

**Sicherheit bei Funnel:** Jeder im Internet kann die Adresse erreichen. HTTPS schützt die Übertragung und ersetzt keine Anmeldung am Dienst. Prüfe vor der Freigabe dessen Zugriffsschutz und veröffentliche keine Verwaltungsoberflächen, Datenbanken oder CA-Dienste. Tailscale-Zertifikatsnamen können in öffentlichen Zertifikatstransparenz-Logs erscheinen. Bei HTTP-Zielen bleibt die Weiterleitung zum internen Dienst unverschlüsselt.

### Verwaltung und Updates

In den **Tailscale-Einstellungen** kannst du Vorgaben für neue Freigaben setzen, Verbindungen prüfen und die optionale OAuth-Geräteverwaltung einrichten. Jeder Knoten wird einzeln bei Tailscale angemeldet. OAuth ermöglicht das automatische Entfernen verwalteter Geräte aus dem Tailnet. Ohne OAuth kann eine Freigabe nur lokal entfernt werden; prüfe den Geräteeintrag anschließend bei Tailscale.

Die Versionsverwaltung zeigt installierte Versionen und fragt auf Wunsch den stabilen Tailscale-Containerstand ab. Das vom Projekt geprüfte Image lässt sich herunterladen und auf laufende Knoten einzeln anwenden. Der Manager prüft Identität, DNS-Name, Freigabekonfiguration und Relay-Netzwerk und versucht bei Fehlern den Rückweg. Prüfe die HTTPS-Adresse danach selbst. Neue, ungeprüfte Images werden nicht automatisch installiert.

Details zu Host-Regeln, OAuth, Sicherung und Wiederherstellung stehen in der [Tailscale-Anleitung](docs/tailscale-https.md) und der [Update-Dokumentation](docs/tailscale-updates.md).

## Sicherheit und Sicherung

Der Host-Agent führt begrenzte Verwaltungsaufgaben aus. Das Dashboard verwendet eigene Benutzerkonten und HTTPS-Sitzungen. Private Root-Schlüssel und Passphrasen gehören auf ein getrenntes Signiersystem und werden nicht im Dashboard hochgeladen.

Erstelle regelmäßig eine verschlüsselte Ausgangssicherung im CA-Assistenten und prüfe sie mit dem getrennten Prüfwerkzeug. Bewahre Sicherung und privaten Entschlüsselungsschlüssel getrennt auf. Sichere eine Offline-Root samt Passphrase separat und prüfe die Wiederherstellung auf einem getrennten System. Tailscale-Knoten benötigen eine eigene Zustandssicherung. Eine vollständige Host- oder VM-Sicherung ist als zusätzliche Absicherung sinnvoll.

Details stehen in den [Sicherheitsinformationen](SECURITY.md) und der [PKI-Sicherungsanleitung](docs/pki-snapshot-sicherung.md).

## Aktualisierung

Schließe laufende PKI-Aufträge ab und erstelle eine geprüfte Sicherung. Lade den neuen Release in ein separates Verzeichnis und führe dort den Installer erneut aus. Behalte bestehende Konfigurationen bei und starte den Host-Agent nach dem Update neu.

Bei lokaler Compose-Installation baust du den Stack neu

```bash
sudo systemctl restart cert-manager-host-agent.service
sudo docker compose --project-directory /opt/cert-manager up -d --build
```

Bei Portainer setzt du stattdessen den veröffentlichten Image-Tag in `HNC_VERSION` und stellst den Stack mit erneutem Image-Abruf bereit. Siehe die [Portainer-Anleitung](docs/portainer-github.md). Prüfe anschließend den Host mit `sudo /opt/cert-manager/bin/doctor.sh`.

## Weitere Anleitungen

- [CA-Betrieb und Erneuerung](docs/pki-betrieb-und-migration.md)
- [Offline-Ausstellung der CA](docs/pki-offline-ausstellung.md)
- [Änderungsverlauf](CHANGELOG.md)

## Lizenz und Release

Das Projekt steht unter der [MIT-Lizenz](LICENSE). Veröffentlichte Versionen findest du unter [Releases](https://github.com/gedankenstrom/home-network-certificate-manager/releases).
