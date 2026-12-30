# Home Network Certificate Manager

Der Home Network Certificate Manager verwaltet TLS-Zertifikate für private
Netze. Er beantragt sie über ACME bei Smallstep CA, nutzt Technitium DNS für
die DNS-01-Prüfung und stellt sie in Nginx Proxy Manager (NPM) bereit.

Der aktuelle Entwicklungskandidat ist **v0.7.0-rc.3**. Die
[Release Notes](docs/release-notes-v0.7.0-rc.3.md) beschreiben den Umfang und
die offenen Prüfungen. Weitere Änderungen stehen im [Änderungsverlauf](CHANGELOG.md).
Die [Release-Prüfung zu rc.1](docs/release-reife-v0.7.0-rc.1.md) enthält den
damaligen Prüfstand. Den Prüfstand für rc.3 beschreiben die Release Notes.
Bitte vor Einrichtung und Migration die [Sicherheitsinformationen](SECURITY.md)
lesen.

## Funktionen

Die CA-Ansicht prüft zusätzlich die Laufzeiten und Vertrauenskette der
Root und Intermediate CA. Eine Migrationsvorschau und ein isoliertes
Testlabor unterstützen die Vorbereitung. Details stehen im
[CA-Lebenszyklus](docs/pki-lebenszyklus.md).
Den geprüften Funktionsumfang und die offenen Arbeiten beschreibt die
[PKI-Funktionsprüfung](docs/pki-funktionspruefung.md).
Zur getrennten Signierung siehe [Offline-Ausstellung](docs/pki-offline-ausstellung.md).

- Zertifikate für erlaubte DNS-Zonen über das Dashboard ausstellen, gezielt
  erneuern und löschen.
- Zertifikate einem vorhandenen NPM-Proxy-Host zuordnen und HTTPS aktivieren.
- Fällige Zertifikate automatisch erneuern und erneut an NPM übertragen.
- CA, ACME-Verzeichnis, DNS, NPM und Zertifikatsstatus im Dashboard prüfen.
- Lokale Dashboard-Konten mit Passwort und Sitzung verwenden.

## Voraussetzungen

- Debian mit systemd. Die geführte Installation wurde mit Debian 13 eingesetzt.
- Administrationsrechte auf dem Docker-Host und Internetzugang für Git,
  Container-Images und die Installation von `acme.sh`.
- Smallstep CA mit ACME-Provisioner, Technitium DNS und Nginx Proxy Manager.
  Die Einrichtung kann diese Dienste auf einem freien Host installieren oder
  vorhandene Dienste anbinden.
- Erreichbare DNS-Zonen mit Schreibzugriff über die Technitium-API. Die CA
  muss die DNS-01-TXT-Einträge auflösen können.

Die folgenden Befehle setzen `sudo` voraus. Als root kann `sudo` entfallen.
Der Installer bietet bei fehlendem Docker oder Compose die Installation aus
dem [Docker-Repository](https://docs.docker.com/engine/install/debian/) an.
Vorhandene Docker-Pakete werden nicht automatisch entfernt.

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 bash jq openssl \
  iproute2 util-linux tar passwd
```

## Installation auf Debian

### 1. Projekt installieren

```bash
git clone --branch v0.7.0-rc.3 https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

Der Installer legt die Programmdateien unter `/opt/cert-manager` ab und
richtet den Dienstbenutzer, Konfigurationsvorlagen und systemd-Units ein.
Fehlendes Docker wird nach Bestätigung installiert und gestartet. Bei
konkurrierenden Docker-Paketen bricht die Installation ab, damit bestehende
Dienste nicht unbeabsichtigt verändert werden.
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

Bei einer neuen Step-CA bietet der Installer vor dem Dienststart einen lokalen
Browser-Assistenten zur verschlüsselten Root-Sicherung an. Bei SSH den vom
Installer angezeigten Tunnel öffnen. Erst nach geprüfter Sicherung und
ausdrücklicher Bestätigung wird die Root-Schlüsseldatei vom Host entfernt.
Bei Abbruch bleibt sie erhalten und der Dienststart gesperrt. Das Setup kann
mit `sudo /opt/cert-manager/bin/install-debian.sh --setup` fortgesetzt werden.
Die Root entsteht vorübergehend auf dem Host. Löschen garantiert auf SSDs
oder in VM-Snapshots keine sichere Vernichtung. Für höhere Anforderungen
eine externe Offline-Root verwenden. Siehe
[Ersteinrichtung und Wartung](docs/ersteinrichtung-und-wartung.md) und
[Sicherheitsentscheidung](docs/pki-root-sicherheitsentscheidung.md).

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
Der Benutzername, etwa `admin`, darf Buchstaben, Ziffern, Punkt,
Unterstrich und Bindestrich enthalten. Er ist unabhängig von den
Anmeldungen bei NPM und Technitium.

Das Setup fragt, ob die Erstanmeldung über HTTP erfolgen soll. HTTP überträgt
Passwort und Sitzung unverschlüsselt. Diese Option nur vorübergehend in einem
vertrauenswürdigen, abgeschotteten LAN verwenden. Der Installer gibt dafür
standardmäßig Port 8080 auf der gewählten LAN-IPv4-Adresse frei. Ohne diese
Option wird HTTPS direkt eingerichtet.

Für HTTPS fragt das Setup nach einem Dashboard-DNS-Namen in einer erlaubten Zone,
der erreichbaren IPv4-Adresse des NPM-Hosts und dessen HTTPS-Port
(standardmäßig 443). Bei direkter HTTPS-Einrichtung legt es bei Bedarf den
DNS-A-Eintrag und einen NPM-Proxy-Host an, beantragt das Zertifikat und prüft
HTTPS. Im HTTP-Modus geschieht das später im Dashboard. Bestehende
abweichende DNS-Einträge oder fremde Proxy-Hosts werden nicht überschrieben.
Der Abschluss startet die systemd-Dienste und den lokalen Compose-Stack.

Für die erste Anmeldung den im Abschluss angezeigten Link öffnen
und das zuvor angelegte Dashboard-Benutzerkonto verwenden. Das sichere
HTTPS-Sitzungscookie wird nach der verbindlichen HTTPS-Aktivierung verwendet.
Das Dashboard-Passwort wurde beim Setup selbst festgelegt und lässt sich nicht
auslesen. Bei Bedarf kann es auf dem Host neu gesetzt werden. Die beim
verwalteten Dienst-Stack erzeugten NPM- und Technitium-Zugangsdaten stehen
in geschützten Dateien. Die Abschlussanzeige nennt die passenden Befehle
zum Anzeigen im privaten Host-Terminal. Die Ausgabe enthält Passwörter und
gehört nicht in geteilte Terminals, Bildschirmaufnahmen oder Protokolle.
Wurden die Passwörter direkt in den Diensten geändert, können die gespeicherten
Werte veraltet sein.
Im HTTP-Modus unter **Einstellungen** zuerst **HTTPS einrichten** wählen.
Danach die HTTPS-Adresse öffnen, erneut anmelden und **HTTPS verbindlich
aktivieren** wählen. Bestehende Sitzungen werden dabei beendet.

Auf dem Browser-Gerät muss der Name über DNS zur NPM-Adresse aufgelöst werden.
Verwendest du einen anderen DNS-Server, dort den passenden A-Eintrag ergänzen.
Die öffentliche Root CA aus
`/etc/cert-manager/ca/root_ca.crt` muss dort als vertrauenswürdig installiert
sein. Den SHA-256-Fingerabdruck vor dem Import über einen vertrauenswürdigen
Weg vergleichen:

```bash
sudo openssl x509 -in /etc/cert-manager/ca/root_ca.crt -noout -fingerprint -sha256
```

Firewall und DNS-Auflösung auf dem Browser-Gerät gegebenenfalls separat
einrichten. Das Dashboard-Zertifikat und seinen Proxy-Host für den weiteren
Zugriff beibehalten. Nach der verbindlichen Aktivierung lehnt die API
HTTP-Anfragen ab und leitet das Dashboard zur HTTPS-Adresse. Die
HTTP-Portfreigabe bleibt im Compose-Stack bestehen und kann anschließend
durch Entfernen von `compose.lan.yaml` aus `COMPOSE_FILE` und erneutes
Deployment geschlossen werden. NPM- und Technitium-Verwaltungsports bei
Bedarf separat freigeben.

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

Bei abgebrochener HTTPS-Einrichtung das geschützte Protokoll
`/etc/cert-manager/dashboard-setup.log` nur im privaten Administratorterminal
prüfen. Nach Behebung kann `sudo /opt/cert-manager/bin/install-debian.sh --complete`
den Abschluss erneut ausführen. Bei DNS-01-Fehlern die DNS-Auflösung aus Step-CA und die
IP-Belegung des gemeinsamen Docker-Netzes kontrollieren.

Vor Updates die Host-Konfiguration, CA-Daten und Laufzeitdaten sichern.
Bei Portainer den neuen Release-Tag in ein separates Verzeichnis klonen und
dort `sudo ./bin/install-debian.sh` ausführen. Bestehende systemd-Units werden
beibehalten und müssen bei Bedarf separat abgeglichen werden. Den Host-Agent
nach der Prüfung neu starten. Anschließend `HNC_VERSION` auf denselben
Release-Tag setzen und den Git-Stack mit **Pull and redeploy** aktualisieren.
Ein Stack-Update ändert weder die CA-Konfiguration noch die externen Docker-Netze.

## PKI-Lebenszyklus

[PKI-Betrieb und Migration](docs/pki-betrieb-und-migration.md) beschreibt
CA-Erneuerung, Sicherung, Dashboard-Freigabe und Rückweg.

## Lizenz

[MIT](LICENSE)
