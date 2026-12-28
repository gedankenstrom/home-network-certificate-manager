# Home Network Certificate Manager

Der Home Network Certificate Manager verwaltet TLS-Zertifikate für private
Netze. Er beantragt sie über ACME bei Smallstep CA, nutzt Technitium DNS für
die DNS-01-Prüfung und stellt sie in Nginx Proxy Manager (NPM) bereit.

## Funktionen

- Zertifikate für erlaubte DNS-Zonen über das Dashboard ausstellen, gezielt
  erneuern und löschen.
- Zertifikate einem vorhandenen NPM-Proxy-Host zuordnen und HTTPS aktivieren.
- Fällige Zertifikate automatisch erneuern und erneut an NPM übertragen.
- CA, ACME-Verzeichnis, DNS, NPM und Zertifikatsstatus im Dashboard prüfen.
- Lokale Dashboard-Konten mit Passwort und Sitzung verwenden.

## Voraussetzungen

- Debian mit systemd, Docker Engine und Docker Compose als Plugin. Die
  geführte Installation wurde mit Debian 13 eingesetzt.
- Administrationsrechte auf dem Docker-Host und Internetzugang für Git,
  Container-Images und die Installation von `acme.sh`.
- Smallstep CA mit ACME-Provisioner, Technitium DNS und Nginx Proxy Manager.
  Die Einrichtung kann diese Dienste auf einem freien Host installieren oder
  vorhandene Dienste anbinden.
- Erreichbare DNS-Zonen mit Schreibzugriff über die Technitium-API. Die CA
  muss die DNS-01-TXT-Einträge auflösen können.

Docker und Compose lassen sich nach der [Docker-Anleitung für Debian](https://docs.docker.com/engine/install/debian/)
installieren. Die folgenden Befehle setzen `sudo` voraus. Als root kann
`sudo` entfallen.

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 bash jq openssl \
  iproute2 util-linux tar passwd
sudo docker compose version
```

## Installation auf Debian

### 1. Projekt installieren

```bash
git clone --branch v0.6.1 https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

Der Installer legt die Programmdateien unter `/opt/cert-manager` ab und
richtet den Dienstbenutzer, Konfigurationsvorlagen und systemd-Units ein.
Bei einer neuen Installation bietet er das geführte Setup an. Falls es noch
nicht gestartet wurde

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

### 2. Dienste einrichten

Im Setup zwischen vorhandenen Diensten und einer Neuinstallation wählen.

- **Vorhandene Dienste:** Die erreichbaren Dienste und Docker-Netze auswählen,
  API-Adressen und Anmeldedaten angeben. Das Setup fragt vor dem Anlegen
  fehlender DNS-Zonen und Testeinträge sowie vor einer Änderung des
  Technitium-Servernamens nach.
- **Neue Dienste:** DNS-Zone und LAN-IPv4-Adresse angeben. Das Setup richtet
  einen getrennten Dienst-Stack unter `/opt/hnc-services` ein. Vor dem Start
  prüft es unter anderem Port- und Netzkonflikte. NPM- und Technitium-
  Verwaltungsoberflächen bleiben standardmäßig auf dem Host erreichbar.

Bei einer Neuinstallation werden auf der gewählten LAN-Adresse die Ports
53 (TCP/UDP), 80, 443 und 9000 (TCP) verwendet. Die Webverwaltung auf den
Ports 81 und 5380 kann optional im LAN freigegeben werden. Sie verwendet
dort standardmäßig HTTP. Für vertrauliche Netze und geschützten Zugriff
sorgen oder einen SSH-Tunnel verwenden.

Das Setup fragt nach den erlaubten DNS-Zonen, etwa `home.arpa` oder
`home.arpa,lab.example.org`, und richtet die Verbindung zum Host-Agent ein.
CA-Fingerabdrücke vor der Übernahme über einen vertrauenswürdigen Weg prüfen.
Bei Bedarf wird `acme.sh` aus einem festgelegten Git-Commit installiert.
Anschließend ein Dashboard-Konto mit einem Passwort ab 12 Zeichen anlegen.

Der Abschluss startet die systemd-Dienste und den lokalen Compose-Stack.
Für den Browserzugriff einen HTTPS-Reverse-Proxy zum Frontend einrichten.
Ein vorhandenes, vom Browser vertrauenswürdiges Zertifikat für den
Dashboard-Namen verwenden. In NPM liegt das lokale Frontend im gemeinsamen
Docker-Netz unter `frontend` auf Port 80, beim Git-Stack unter
`cert-manager-frontend` auf Port 80.
Die Stamm-CA muss auf den zugreifenden Geräten als vertrauenswürdig
installiert sein. DNS-Auflösung und gegebenenfalls DHCP und Firewall
separat einrichten.

### 3. Installation prüfen

```bash
sudo /opt/cert-manager/bin/doctor.sh
systemctl is-active cert-manager-host-agent.service cert-manager-renew.timer npm-token-refresh.timer
```

Die Abschlussanzeige gibt nach erfolgreicher Prüfung hinterlegte NPM- und
Technitium-Anmeldungen im interaktiven Terminal aus. Bei neu installierten
Diensten stehen sie auch in `/etc/cert-manager/npm-credentials` und
`/etc/cert-manager/technitium-credentials`. Bei vorhandenen Diensten sind
Technitium-Anmeldedaten nur vorhanden, wenn sie im Setup hinterlegt wurden.
Zugangsdaten nur in einem privaten Terminal anzeigen und keine Ausgabe in
Chats oder Protokolle übernehmen.

## Betrieb mit Portainer

Portainer verwaltet den Frontend-/Backend-Stack über veröffentlichte
GHCR-Images. Host-Agent, Erneuerung und die drei Infrastrukturdienste werden
separat eingerichtet. Die Debian-Einrichtung oben bereitet die Host-Dateien
und Dienste vor.

Nach erfolgreicher lokaler Einrichtung den lokalen Compose-Stack stoppen,
bevor der Git-Stack gestartet wird. Beide dürfen wegen gleicher
Netzwerk-Aliase nicht gleichzeitig laufen.

```bash
sudo docker compose --project-directory /opt/cert-manager \
  -f /opt/cert-manager/compose.yaml stop
```

In Portainer unter **Stacks → Add stack → Git repository** eintragen

| Feld | Wert |
| --- | --- |
| Repository URL | `https://github.com/gedankenstrom/home-network-certificate-manager.git` |
| Repository reference | `refs/heads/main` |
| Compose path | `portainer/stack.github.yaml` |

Unter **Environment variables** die Werte aus
[`portainer/stack.github.env.example`](portainer/stack.github.env.example)
an die eigene Installation anpassen. `HNC_VERSION` auf den gewünschten
veröffentlichten Image-Tag setzen. Die Git-Referenz und der Image-Tag werden
getrennt festgelegt. Bei privaten GHCR-Paketen benötigt Portainer eine
Registry-Anmeldung mit Leserechten.

Die angegebenen Hostpfade und externen Docker-Netze müssen bereits bestehen.
Die Portainer-Variablen sind unabhängig von `/opt/cert-manager/.env`.
Für eine direkte Portfreigabe kann `portainer/stack.github.lan.yaml` als
zusätzlicher Pfad verwendet werden. Standardmäßig bindet es an
`127.0.0.1:8080`. Bei einem HTTP-Zugriff funktioniert das standardmäßig
sichere Sitzungscookie nicht. Für den regulären Betrieb HTTPS verwenden.

Für eine feste Backend-IP lässt sich zusätzlich
`portainer/stack.github.static-ca.yaml` mit `HNC_BACKEND_CA_IPV4` verwenden.
Die Adresse muss zum vorhandenen Netz gehören und außerhalb des dynamischen
Vergabebereichs liegen. Auch die festen Adressen von CA und DNS müssen in
deren eigenen Stacks konfiguriert sein. Siehe
[Docker-Netzwerk-Migration](docs/docker-netzwerk-migration.md) und
[Portainer-Anleitung](docs/portainer-github.md).

## Konfiguration

| Datei oder Verzeichnis | Zweck |
| --- | --- |
| `/opt/cert-manager/.env` | Lokale Compose-Konfiguration, Dienstnamen, DNS-Zonen |
| `/etc/cert-manager/host-agent.env` | Adresse, TLS und Zonen des Host-Agenten |
| `/etc/cert-manager/npm-deploy.env` | NPM-, ACME- und Technitium-Verbindung |
| `/etc/cert-manager/auth/` | Lokale Dashboard-Konten |
| `/etc/cert-manager/ca/` | Öffentliche CA-Zertifikate |
| `/var/lib/cert-manager/` | ACME-Daten, Zertifikatsexporte und NPM-Token |

`MANAGED_DOMAIN_SUFFIXES` enthält die kommagetrennten erlaubten Zonen.
Die Einstellung muss in Compose, Host-Agent und NPM-/ACME-Konfiguration
übereinstimmen. Änderungen am Host-Agent erfordern einen Dienstneustart,
Änderungen am Backend ein erneutes Deployment. Wildcards und IP-Adressen
werden als Zertifikatsnamen abgewiesen.

Der Host-Agent nutzt HTTPS und einen internen Zugriffsschlüssel. Dieser
Schlüssel bleibt auch bei der Anmeldung mit Benutzername und Passwort
erforderlich. Passwörter, Token, private Schlüssel und Sicherungen geschützt
aufbewahren. Den Agent-Port nur für das benötigte Docker-Netz freigeben.
`AUTH_COOKIE_SECURE=true` für den HTTPS-Betrieb beibehalten.

### Dashboard-Konten verwalten

Die Konten werden auf dem Debian-Host im privaten Terminal verwaltet.
Passwörter werden interaktiv abgefragt.

```bash
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py list
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py add BENUTZER
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py passwd BENUTZER
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py remove BENUTZER
```

Das letzte Konto kann nicht entfernt werden. Bei Bedarf legt `init` das
erste Konto an.

## Verwendung

1. In Technitium die passende Zone und für den Dienst einen A- oder
   AAAA-Eintrag anlegen.
2. In NPM einen eindeutigen Proxy-Host für den vollständigen DNS-Namen
   einrichten.
3. Im Dashboard anmelden und unter **Zertifikate** den Namen ausstellen.
   Der Manager erstellt und entfernt den ACME-TXT-Eintrag automatisch.
4. Den Auftragsfortschritt und die Zertifikatszuordnung im Dashboard prüfen.

Unter **ACME & Erneuerung** lassen sich Zertifikate gezielt erneuern und
Timer-Informationen prüfen. Beim Löschen bleiben Proxy-Hosts erhalten.
Die betroffene Zertifikatszuordnung wird entfernt und HTTPS dafür
deaktiviert. Vor dem Löschen die Auswirkungen auf den Dienst prüfen.

Der systemd-Timer prüft alle 15 Minuten mit einer zufälligen Verzögerung
von bis zu 60 Sekunden. Eine automatische Erneuerung erfolgt im letzten
Drittel der tatsächlichen Zertifikatslaufzeit. Die CA bestimmt die
Gültigkeitsdauer. Der neu installierte Step-CA-Provisioner wird auf
180 Tage Standard- und Maximallaufzeit eingestellt.

## Aufbau und Fehlerbehebung

Frontend und Backend laufen in Containern. Der Host-Agent führt die
Zertifikatsaufträge auf Debian aus. systemd startet die automatische
Erneuerung und die regelmäßige Aktualisierung des NPM-Tokens.

Bei Verbindungsproblemen zuerst `doctor.sh`, die Netzbelegung und die
Dienstprotokolle prüfen

```bash
sudo docker network ls
sudo systemctl status cert-manager-host-agent.service --no-pager
sudo journalctl -u cert-manager-renew.service -u npm-token-refresh.service -n 50 --no-pager
```

Die Host-Prüfung kann bei laufendem lokalem Backend für die geschützten CA- und
Infrastruktur-APIs HTTP 401 melden, da sie sich dort nicht anmeldet. Dadurch
kann auch die Abschlussanzeige des Setups fehlschlagen, obwohl die Container
laufen. In diesem Fall die Dienstzustände und die Erreichbarkeit nach der
Anmeldung im Dashboard prüfen. Bei DNS-01-Fehlern die DNS-Auflösung aus Step-CA und die
IP-Belegung des gemeinsamen Docker-Netzes kontrollieren.

Vor Updates die Host-Konfiguration, CA-Daten und Laufzeitdaten sichern.
Bei Portainer den neuen Release-Tag in ein separates Verzeichnis klonen und
dort `sudo ./bin/install-debian.sh` ausführen. Bestehende systemd-Units werden
beibehalten und müssen bei Bedarf separat abgeglichen werden. Den Host-Agent
nach der Prüfung neu starten. Anschließend `HNC_VERSION` auf denselben
Release-Tag setzen und den Git-Stack mit **Pull and redeploy** aktualisieren.
Ein Stack-Update ändert weder die CA-Konfiguration noch die externen Docker-Netze.

## Lizenz

[MIT](LICENSE)
