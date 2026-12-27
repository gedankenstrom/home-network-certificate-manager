# Home Network Certificate Manager

Für den Betrieb mit veröffentlichten GitHub-Images siehe
[Portainer mit GitHub und GHCR](docs/portainer-github.md).

Der Home Network Certificate Manager verwaltet Zertifikate einer privaten
Zertifizierungsstelle (CA) für ein Heimnetz. Über die Weboberfläche lassen sich
Zertifikate ausstellen und löschen sowie der Zustand der beteiligten Dienste
prüfen. Die Zertifikate werden über ACME mit DNS-01 bei Step-CA beantragt und
in Nginx Proxy Manager (NPM) bereitgestellt. Technitium DNS verwaltet die
temporären DNS-TXT-Einträge für die Prüfung.

## Bestandteile

| Bestandteil | Aufgabe |
| --- | --- |
| Weboberfläche | React-Oberfläche, über Nginx ausgeliefert |
| Serverteil | FastAPI-Schnittstelle für Zertifikatsübersicht, Dienstprüfungen und Verwaltungsaufträge |
| Host-Agent | Führt authentifizierte Aufträge auf dem Debian-Rechner aus |
| `acme.sh` | Beantragt und erneuert Zertifikate mit dem Technitium-DNS-Plugin |
| Nginx Proxy Manager | Übernimmt Zertifikate und ordnet sie Proxy-Hosts zu |
| Technitium DNS | Verwaltet DNS-Zonen und ACME-TXT-Einträge |
| Step-CA | Stellt die Zertifikate über einen ACME-Provisioner aus |

Weboberfläche und Serverteil laufen in Docker Compose. Beide nutzen das NPM-Netzwerk,
der Serverteil zusätzlich das Netzwerk für CA und DNS. Der Host-Agent und die Zeitgeber laufen
über systemd auf dem Host. Der Agent ist über HTTPS mit Zugriffsschlüssel geschützt.

## Voraussetzungen

Für den beschriebenen Installationsweg wird Debian 13 mit systemd empfohlen.
Erforderlich sind Docker Engine, das Compose-Plugin und die folgenden
Werkzeuge auf dem Rechner. Auf Debian können sie beispielsweise so installiert werden

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 bash jq openssl \
  iproute2 util-linux docker.io docker-compose docker-buildx
sudo systemctl enable --now docker
docker compose version
```

Der letzte Befehl benötigt Zugriff auf Docker. Falls dieser fehlt, mit
`sudo docker compose version` prüfen. Docker-Zugriff gewährt weitreichende
Rechte auf dem Rechner.

Für die Dienste gibt es zwei Wege

- **Vorhandene Dienste verwenden** – NPM, Technitium und Step-CA müssen bereits
  erreichbar und für die gewünschten DNS-Zonen eingerichtet sein. Die Einrichtung
  erkennt laufende Docker-Container mit den unterstützten Images und schlägt
  passende Netzwerke vor. Bei mehreren Treffern ist die Auswahl manuell nötig.
- **Neue Dienste installieren** – Die geführte Einrichtung richtet auf einem freien
  Rechner ein getrenntes Docker-Compose-Projekt mit NPM, Technitium und Step-CA ein.
  Dafür müssen die benötigten Ports frei sein. Die Installation prüft auch
  bestehende Container, Netzwerke, Volumes und lokale Routen.

Ein eigenständig installierter Nginx kann als Reverse Proxy dienen. Für die
automatische Zertifikatsverwaltung wird die API von Nginx Proxy Manager
benötigt. Technitium kann auch auf einem anderen Rechner laufen, sofern DNS und
Webschnittstelle erreichbar sind. Die CA muss die DNS-TXT-Einträge auflösen können.

## Installation auf Debian

### 1. Projekt installieren

```bash
git clone https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

Die Grundinstallation legt die Dateien unter `/opt/cert-manager`, den
Dienstbenutzer `cert-manager`, Laufzeitverzeichnisse und fehlende interne
Zugriffsschlüssel an. Vorhandene Konfigurationsdateien bleiben erhalten. Bei einer frischen
interaktiven Installation wird die geführte Einrichtung angeboten.

Das Repository auf `main` enthält die hier beschriebene optionale
Dienstinstallation. Der stabile Tag `v0.4.0` enthält diese Funktion noch nicht.
Für einen bestimmten veröffentlichten Stand den jeweiligen Tag verwenden.

### 2. Geführte Einrichtung starten

Falls die Einrichtung noch nicht gestartet wurde

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Bei **Dienste verwenden** die passende Auswahl treffen

1. **Vorhanden** – Die Einrichtung verwendet erreichbare Dienste und Netzwerke. Es
   fragt nach den API-Adressen und erforderlichen Zugangsdaten. Vor dem Anlegen
   fehlender DNS-Zonen oder Einträge sowie vor einer Änderung des
   Technitium-Servernamens wird nachgefragt.
2. **Neu installieren** – Die Einrichtung fragt nach DNS-Zone und LAN-IPv4-Adresse,
   beispielsweise `home.arpa` und die Adresse des Rechners. Vor dem Start werden
   Ports und mögliche Konflikte geprüft. Anschließend werden die Dienste
   initialisiert und ihre Verbindungen zum Certificate Manager eingerichtet.

Die Einrichtung übernimmt öffentliche CA-Zertifikate nach Bestätigung des angezeigten
Fingerabdrucks oder fragt nach ihren Dateipfaden. Den Fingerabdruck über einen
vertrauenswürdigen Weg prüfen. Bei Zustimmung installiert die Einrichtung bei Bedarf
`acme.sh` aus einem festgelegten Git-Commit und beantragt das erste
Host-Agent-Zertifikat per DNS-01.

### 3. Neue Dienste und Netzwerkfreigaben

Die neue Dienstinstallation liegt unter `/opt/hnc-services`. Sie verwendet die Docker-Netze
`nginx-proxy-manager_default` und `ca-dns`. Die Images werden beim ersten
Start heruntergeladen und danach mit ihrem ermittelten Digest referenziert.

| Dienst | Freigabe bei Neuinstallation |
| --- | --- |
| Technitium DNS | LAN-Adresse, TCP/UDP 53 |
| NPM-Proxy-Dienst | LAN-Adresse, TCP 80 und 443 |
| Step-CA | LAN-Adresse und `127.0.0.1`, TCP 9000 |
| NPM-Verwaltung | `127.0.0.1:81`, optional zusätzlich LAN-Adresse |
| Technitium-Weboberfläche | `127.0.0.1:5380`, optional zusätzlich LAN-Adresse |

#### Docker-Netzwerk und IP-Adressen

Im Netz `ca-dns` müssen Step-CA und Technitium dauerhaft über ihre jeweiligen
Adressen erreichbar sein. Sonst kann Docker beim Neustart eine für DNS oder
die CA vorgesehene Adresse einem anderen Container zuweisen. Die ACME-Prüfung
über DNS-01 kann dadurch fehlschlagen.

Bei einer geführten Neuinstallation legt die Einrichtung feste Adressen für
Step-CA und Technitium in der unteren Hälfte des Subnetzes fest. Docker vergibt
dynamische Adressen aus der oberen Hälfte. Step-CA wird mit der festen
Technitium-Adresse als DNS-Resolver konfiguriert.

**Bestehende Installation:** Ein Update des Certificate-Manager-Stacks ändert
das IPAM des vorhandenen Docker-Netzes und die Konfiguration der anderen
Dienste nicht. Prüfe die festen Adressen von Step-CA und Technitium sowie den
Resolver von Step-CA. Für das Backend kann in Portainer eine feste Adresse
über `portainer/stack.github.static-ca.yaml` gesetzt werden. Eine freie Adresse
allein schützt bei überlappenden dynamischen Bereichen noch nicht dauerhaft
vor Konflikten. Eine Änderung des bestehenden Netzes mit allen angeschlossenen
Diensten separat planen, da sie Unterbrechungen verursachen kann.

Die [Portainer-Anleitung](docs/portainer-github.md#feste-adressen-im-docker-netz)
erklärt die Prüfung der Netzbelegung und die optionale Backend-Konfiguration.
Für bestehende Netze beschreibt die
[Docker-Netzwerk-Migration](docs/docker-netzwerk-migration.md) die Vorbereitung,
Umstellung, Prüfung und den Rückweg.

Die Zone erhält A-Einträge für `ns.<zone>` und `step-ca.<zone>` auf die
gewählte LAN-Adresse. Für den lokalen ACME-Zugriff ergänzt die Einrichtung einen
markierten Eintrag in `/etc/hosts`. Die Clients müssen den Technitium-Server
als DNS-Server verwenden können und der neuen Stammzertifizierungsstelle vertrauen. DHCP,
Firewall und die Verteilung der Stammzertifizierungsstelle sind separat einzurichten.

Die unverschlüsselten Verwaltungsoberflächen bleiben standardmäßig lokal. Eine
LAN-Freigabe muss ausdrücklich bestätigt werden. HTTP überträgt
Zugangsdaten unverschlüsselt. Für den Zugriff von einem anderen Rechner eignet
sich beispielsweise ein SSH-Tunnel

```bash
ssh -N -L 18081:127.0.0.1:81 -L 15380:127.0.0.1:5380 BENUTZER@HOST
```

Danach sind die Oberflächen unter `http://127.0.0.1:18081/` und
`http://127.0.0.1:15380/` erreichbar. Der optionale LAN-Zugriff auf die
Weboberfläche wird im Konfigurationsdialog angeboten.

### 4. Abschluss und Zugangsdaten

Der Abschluss startet die Erneuerung des NPM-Zugriffsschlüssels, führt die Vorprüfung aus,
aktiviert die systemd-Dienste und startet Compose. Nach erfolgreicher Prüfung
zeigt das lokale interaktive Terminal die Dienstadressen, den
hinterlegte Anmeldedaten für NPM und Technitium an.
Private TLS- und CA-Schlüssel werden nicht angezeigt.

**Achtung:** Die Abschlussanzeige enthält Geheimnisse. Nicht in Chats,
Screenshots, Protokolle oder Bildschirmfreigaben übernehmen. Auch der
Terminal-Verlauf kann die Werte enthalten.

Die Prüfung lässt sich ohne Ausgabe von Zugangsdaten wiederholen

```bash
sudo /opt/cert-manager/bin/install-debian.sh --finish --check
sudo /opt/cert-manager/bin/doctor.sh
```

Für eine erneute Anzeige der Zugangsdaten ausschließlich im privaten,
interaktiven Terminal

```bash
sudo /opt/cert-manager/bin/install-debian.sh --finish
```

### 5. Unterbrochene Installation fortsetzen

Bei einem Abbruch der neuen Dienstinstallation bleiben bereits angelegte Daten
erhalten. Nach Behebung der Ursache kann eine eigene, markierte Dienstinstallation
fortgesetzt werden

```bash
sudo /opt/cert-manager/bin/provision-services.py --resume
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Beim zweiten Aufruf für die bereits eingerichtete Dienstinstallation **Vorhanden** wählen.
Bei unvollständigen CA-Daten bricht die Fortsetzung ab. Vor einer manuellen
Bereinigung die CA-Daten und Docker-Datenträger sichern. Das Verzeichnis
`/opt/hnc-services` enthält private CA-Schlüssel und geschützte Zugangsdaten.
Ein Verlust der CA-Schlüssel kann ausgestellte Zertifikate dauerhaft
unbrauchbar machen.

## DNS-Zonen und Zertifikate

Im Dialog können mehrere Zonen kommagetrennt angegeben werden, zum Beispiel

```dotenv
MANAGED_DOMAIN_SUFFIXES=home.arpa,example.org,lab.example.net
```

Die Liste muss in `/opt/cert-manager/.env`,
`/etc/cert-manager/host-agent.env` und
`/etc/cert-manager/npm-deploy.env` übereinstimmen. Die ältere Variable
`MANAGED_DOMAIN_SUFFIX` wird als Rückfall unterstützt. Eine gesetzte Liste hat
Vorrang und darf nicht leer sein.

Erlaubt sind die Zonen selbst und ihre Unterdomains. Wildcards, IP-Adressen und
Namen außerhalb der erlaubten Zonen werden abgewiesen. Die ACME-CA muss
DNS-01 für jede Zone prüfen können. Der konfigurierte DNS-Anbieter muss
TXT-Einträge in diesen Zonen verwalten können.

Für die Ausstellung muss bereits ein eindeutiger passender Proxy-Host in NPM
existieren. Für den Zugriff auf einen Dienst den passenden A- oder AAAA-Eintrag
in Technitium anlegen. Den ACME-TXT-Eintrag erstellt und entfernt der
Certificate Manager automatisch. Beim Löschen kann die SSL-Zuordnung
betroffener Proxy-Hosts entfernt werden. Die Proxy-Hosts bleiben erhalten und
HTTPS für diese Zuordnung wird deaktiviert.

Nach Änderungen an einer laufenden Installation den Host-Agent neu starten
und den Serverteil neu erstellen. Anschließend die Vorprüfung ausführen

```bash
sudo systemctl restart cert-manager-host-agent.service
cd /opt/cert-manager
sudo docker compose up -d --force-recreate backend
sudo /opt/cert-manager/bin/doctor.sh
```

Für den Verzeichniswechsel kann je nach Berechtigung eine Shell mit Root-Rechten nötig
sein.

## Zertifikatslaufzeit und Erneuerung

Step-CA bestimmt die Gültigkeitsdauer neu ausgestellter Zertifikate. Die neue
Diensteinrichtung setzt für ihren lokalen ACME-Provisioner 180 Tage. Bei einer
bestehenden CA kann die Laufzeit für einen lokal verwalteten Provisioner mit
dem Hilfsprogramm geändert werden. Vorher prüfen, welche anderen Clients
diesen Provisioner verwenden.

```bash
sudo /opt/cert-manager/bin/configure-step-ca-lifetime.py \
  --ca-config /pfad/zur/step/config/ca.json --provisioner acme
sudo /opt/cert-manager/bin/configure-step-ca-lifetime.py \
  --ca-config /pfad/zur/step/config/ca.json --provisioner acme --apply
```

Der erste Aufruf zeigt die Vorschau. Der zweite sichert die Konfiguration
mit Modus `0600` und setzt `defaultTLSCertDuration` und
`maxTLSCertDuration` des Provisioners auf `4320h`. Eigentümer und Rechte der
Originaldatei bleiben erhalten. Step-CA anschließend über den eigenen
Dienstmanager neu starten oder, falls unterstützt, neu laden. Bei entfernter Verwaltung der Ausstellungsstelle
die Änderung über die CA-Verwaltung vornehmen.

Bestehende Zertifikate behalten ihre bisherige Laufzeit bis zur erneuten
Ausstellung. `ACME_CERT_DAYS` beeinflusst die Erneuerungsplanung des Clients
und überschreibt die CA-Richtlinie nicht.

Der Zeitgeber zur Erneuerung prüft registrierte ECC-Zertifikate alle 15 Minuten.
Er erneuert sie, sobald ein Drittel ihrer tatsächlichen Laufzeit verbleibt.
NPM-Skripte zur Zertifikatsübernahme laufen als `cert-manager`. Für das Agent-Zertifikat
prüft der Dienst mit Root-Rechten Kette, Hostname und Schlüsselübereinstimmung, bevor er
geänderte Dateien installiert und den Agent neu startet.

```bash
sudo systemctl start cert-manager-renew.service
sudo systemctl enable --now cert-manager-renew.timer
sudo systemctl show cert-manager-renew.service -p Result -p ExecMainStatus
sudo /opt/cert-manager/bin/doctor.sh
```

Nach einer fehlgeschlagenen Erneuerung versucht es der nächste Lauf des Zeitgebers
erneut. Keine zusätzliche regelmäßige ACME-Aufgabe einrichten.

## Vorhandene Dienste und manuelle Konfiguration

Bei vorhandenen Docker-Diensten schlägt die Erkennung eindeutige Netzwerke
und Container-Aliase vor. Sie verändert deren Container oder Netzwerke nicht.
Die externen Netzwerke müssen existieren. In `.env` lassen sich unter anderem
`NPM_NETWORK_NAME`, `CA_NETWORK_NAME`, `NPM_HOST`, `NPM_PORT`, `DNS_HOST`,
`DNS_PORT`, `DNS_WEB_PORT`, `CA_DOCKER_HOST`, `CA_TLS_HOST` und `CA_PORT`
anpassen. Die Adresse der Technitium-Webschnittstelle steht als `Technitium_Server` in
`/etc/cert-manager/npm-deploy.env`.

Der Konfigurationsdialog schlägt für neue Technitium-Instanzen
`ns.<erste DNS-Zone>` vor. Die separate Datei
`config/compose.technitium-init.yaml.example` kann den Servicenamen
`technitium-dns-server` um `DNS_SERVER_DOMAIN` ergänzen. Technitium wertet
diesen Wert beim ersten Start ohne vorhandene DNS-Konfiguration aus. Bei
bestehenden Instanzen Änderungen am Servernamen gesondert bestätigen und
NS-/SOA- sowie A-/AAAA-Einträge prüfen.

Für eine manuelle Einrichtung nach der Grundinstallation

1. `.env.example` als Vorlage für `/opt/cert-manager/.env` und die Dateien
   unter `config/` als Vorlagen für die beiden Dateien unter
   `/etc/cert-manager/` verwenden. Dieselbe Zonenliste in allen drei
   Umgebungsdateien setzen.
2. Öffentliche Stamm- und Zwischenzertifikate der CA unter
   `/etc/cert-manager/ca/` ablegen. Private CA-Schlüssel gehören weder in
   dieses Projekt noch in den Container des Serverteils.
3. Zwei unabhängige zufällige Zugriffsschlüssel für Serverteil–Agent und Verwaltung der Weboberfläche
   erzeugen, etwa mit `openssl rand -hex 32`. In getrennten geschützten
   Dateien ablegen. In `.env` stehen nur die Dateipfade.
4. In `/etc/cert-manager/npm-credentials` die Werte `NPM_IDENTITY` und
   `NPM_SECRET` eines dedizierten NPM-Kontos hinterlegen. Die Datei nur für
   den Systemverwalter und den Dienstbenutzer lesbar machen. Die Erneuerung des Zugriffsschlüssels schreibt den
   NPM-API-Zugriffsschlüssel in die konfigurierte Datei.
5. Für den Host-Agent ein TLS-Zertifikat samt Schlüssel per ACME und DNS-01
   als `cert-manager` beantragen. `ACME_HOME` muss dasselbe Verzeichnis wie
   für die NPM-Zertifikate sein. Zertifikat und Schlüssel an den in
   `host-agent.env` angegebenen Pfaden installieren, Eigentümer
   `root:cert-manager`, Modus `0640`. Der DNS-Name muss in der Erweiterung für alternative Namen (SAN) stehen und mit
   `HOST_AGENT_TLS_NAME` übereinstimmen. Der Container des Serverteils muss den
   Host-Agent über das in `HOST_AGENT_HOST` eingestellte Gateway des Rechners erreichen.
6. Den Abschluss starten oder die Dienste bei vollständig manueller
   Einrichtung einzeln aktivieren.

```bash
sudo /opt/cert-manager/bin/install-debian.sh --complete
```

Für manuell installierte systemd-Vorlagen die Dateien aus `systemd/` ohne
`.example`-Suffix unter `/etc/systemd/system/` installieren, dann
`systemctl daemon-reload` ausführen. Die Vorlagen verwenden
`ProtectSystem=strict`. Bei abweichenden ACME- oder Exportpfaden die
`ReadWritePaths` der betroffenen Einheiten anpassen. Die Dienste benötigen
passende Lese- und Schreibrechte.

## Weboberfläche, Docker Compose und Portainer

Nach vollständig konfigurierter Umgebung kann Compose vom Projektverzeichnis
gestartet werden

```bash
sudo -i
cd /opt/cert-manager
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Ohne zusätzliche Freigabe hat die Weboberfläche keinen Port auf dem Rechner. In NPM kann ein
Proxy-Host auf `frontend:80` im gemeinsamen NPM-Netz zeigen. Für den
Browserzugriff dort ein vertrauenswürdiges HTTPS-Zertifikat zuordnen.

Für die Bereitstellung in Portainer den GitHub-Stack
`portainer/stack.github.yaml` mit veröffentlichten GHCR-Images verwenden.
Der Host-Agent und die Erneuerung laufen weiterhin als systemd-Dienste.
Die [Portainer-Anleitung](docs/portainer-github.md) beschreibt die
Stack-Variablen, die optionale LAN-Freigabe, Updates und den Zugriff auf
NPM-, Technitium- und Dashboard-Zugangsdaten.

### Optionale LAN-Freigabe

Der Konfigurationsdialog kann die IPv4-Adresse der Standardroute ermitteln
und die Weboberfläche dort veröffentlichen. Die Adresse wird zum
Konfigurationszeitpunkt gespeichert. Für eine vorhandene Installation

```bash
sudo /opt/cert-manager/bin/configure.py --detect-ipv4
sudo /opt/cert-manager/bin/configure.py --enable-lan \
  --dashboard-port 8080 --npm-port 81 --dns-port 5380
sudo -i
cd /opt/cert-manager
docker compose up -d
```

Die Erkennung überspringt Docker-Brückennetzwerke. Ändert sich die DHCP-Adresse,
müssen die Portfreigaben und die DNS-Einträge angepasst und betroffene Container
neu erstellt werden. Bei der separat bereitgestellten Dienstinstallation deren
Compose-Konfiguration und veröffentlichte Ports ebenfalls prüfen. Für eigene
Compose-Projekte gibt es `config/compose.services.lan.yaml.example` als anpassbare
Ergänzung. Bestehende Portfreigaben auf `0.0.0.0` können mit zusätzlichen
LAN-Portfreigaben kollidieren. Die Einrichtung verändert keine Firewall-Regeln.

Browseradressen stehen in `DASHBOARD_PUBLIC_URL`, `NPM_PUBLIC_URL` und
`TECHNITIUM_PUBLIC_URL`. Der Konfigurationsdialog zeigt sie mit
`configure.py --show-links` an. Nur aus dem Browser erreichbare Adressen
eintragen.

## Sicherheit und Dashboard-Anmeldung

Die Weboberfläche verlangt ein lokales Benutzerkonto. Passwörter werden auf dem
Debian-Host als gesalzene scrypt-Hashes gespeichert. Die Sitzung verwendet ein
HttpOnly-Cookie mit SameSite=Strict, CSRF-Schutz und standardmäßig Secure.
Sie endet spätestens nach acht Stunden oder nach 30 Minuten ohne Anfragen.
Ein Neustart des Backends beendet bestehende Sitzungen.

```bash
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py init
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py list
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py add NAME
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py passwd NAME
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py remove NAME
```

Passwörter werden interaktiv abgefragt und können nicht ausgelesen werden.
Alle Konten haben Verwaltungsrechte. Änderungen am Passwort oder das Entfernen
eines Kontos machen dessen bestehende Sitzungen ungültig. Das letzte Konto kann
nicht entfernt werden. Bei einem Upgrade zuerst das Konto anlegen und danach
den neuen Stack mit dem schreibgeschützten Verzeichnis `AUTH_DIR` starten.
Der frühere Verwaltungsschlüssel wird vom Dashboard nicht mehr akzeptiert.

**HTTPS ist für den Betrieb erforderlich.** `AUTH_COOKIE_SECURE=true` ist
der Standard. Nur für eine lokale, per SSH getunnelte Testinstanz darf
`AUTH_COOKIE_SECURE=false` gesetzt werden. Der interne Host-Agent-Token bleibt
für die Dienstverbindung erforderlich.

- Den Port des Host-Agenten 8765 per Firewall auf das Netz des Serverteils begrenzen. Die
  Verbindung verwendet TLS mit CA- und Hostnamenprüfung.
- Zugriffsschlüssel, Passwörter und private Schlüssel nicht ins Repository übernehmen.
  CA-Schlüssel, Konfigurationssicherungen und Docker-Datenträger geschützt sichern.

Die Python-Abhängigkeiten sind in `backend/requirements.lock` mit Hashes
fixiert, die Abhängigkeiten der Weboberfläche in `frontend/package-lock.json`. Die
Docker-Basisabbilder für die Erstellung sind über unveränderliche Prüfsummen festgelegt.

## Prüfung und Fehlerbehebung

```bash
sudo /opt/cert-manager/bin/doctor.sh
sudo systemctl status cert-manager-host-agent.service --no-pager
sudo systemctl status npm-token-refresh.timer cert-manager-renew.timer --no-pager
sudo docker ps --format 'table {{.Names}}\t{{.Image}}'
sudo docker network ls
```

`doctor.sh` prüft unter anderem Werkzeuge, Compose-Konfiguration, Netzwerke,
Zertifikate, Schlüsselzuordnung, Dateirechte, systemd und Zugriff auf den NPM-Zugriffsschlüssel.
Bei laufendem Compose-Projekt prüft es auch Serverteil, CA und Infrastruktur. Alle
`[FEHLER]` vor dem Abschluss beheben. Ein fehlendes Netzwerk bedeutet, dass
die Dienste oder ihre Netzwerkzuordnung zuerst eingerichtet werden müssen.
Die Dienste nicht durch Eingabe eines beliebigen Netzwerknamens ersetzen.

Die Anwendung wurde auf einer Debian-13-Test-VM mit NPM, Technitium und
Step-CA geprüft. Getestet wurden die Einrichtung, Erreichbarkeit,
DNS-01-Ausstellung, NPM-Zuordnung, Erneuerung mit 180 Tagen Laufzeit und
Löschung. Die optionale Installation neuer Dienste wurde ebenfalls auf der
Test-VM durchlaufen.

## Entwicklung

Im Projektverzeichnis lassen sich die Python-Tests und die Erstellung der Weboberfläche
ausführen

```bash
python3 -m unittest discover -s tests -q
cd frontend
npm ci
npm run build
```

Die Tests ersetzen keinen vollständigen Integrationstest mit einer
vertrauenswürdigen CA und den beteiligten Diensten.

## Lizenz

Das Projekt steht unter der MIT-Lizenz. Siehe [LICENSE](LICENSE).
