# Home Network Certificate Manager

Der Home Network Certificate Manager verwaltet Zertifikate einer privaten
Zertifizierungsstelle (CA) für ein Heimnetz. Über ein Dashboard lassen sich
Zertifikate ausstellen und löschen sowie der Zustand der beteiligten Dienste
prüfen. Die Zertifikate werden über ACME mit DNS-01 bei Step-CA beantragt und
in Nginx Proxy Manager (NPM) bereitgestellt. Technitium DNS verwaltet die
temporären DNS-TXT-Einträge für die Prüfung.

## Bestandteile

| Bestandteil | Aufgabe |
| --- | --- |
| Dashboard | React-Oberfläche, über Nginx ausgeliefert |
| Backend | FastAPI-API für Zertifikatsübersicht, Dienstprüfungen und Verwaltungsaufträge |
| Host-Agent | Führt authentifizierte Aufträge auf dem Debian-Host aus |
| `acme.sh` | Beantragt und erneuert Zertifikate mit dem Technitium-DNS-Plugin |
| Nginx Proxy Manager | Übernimmt Zertifikate und ordnet sie Proxy-Hosts zu |
| Technitium DNS | Verwaltet DNS-Zonen und ACME-TXT-Einträge |
| Step-CA | Stellt die Zertifikate über einen ACME-Provisioner aus |

Frontend und Backend laufen in Docker Compose. Beide nutzen das NPM-Netzwerk,
das Backend zusätzlich das CA/DNS-Netzwerk. Der Host-Agent und die Timer laufen
über systemd auf dem Host. Der Agent ist über HTTPS mit Token geschützt.

## Voraussetzungen

Für den beschriebenen Installationsweg wird Debian 13 mit systemd empfohlen.
Erforderlich sind Docker Engine, das Compose-Plugin und die folgenden
Host-Werkzeuge. Auf Debian können sie beispielsweise so installiert werden

```bash
sudo apt update
sudo apt install -y ca-certificates curl git python3 bash jq openssl \
  iproute2 util-linux docker.io docker-compose docker-buildx
sudo systemctl enable --now docker
docker compose version
```

Der letzte Befehl benötigt Zugriff auf Docker. Falls dieser fehlt, mit
`sudo docker compose version` prüfen. Docker-Zugriff gewährt weitreichende
Rechte auf dem Host.

Für die Dienste gibt es zwei Wege

- **Vorhandene Dienste verwenden** – NPM, Technitium und Step-CA müssen bereits
  erreichbar und für die gewünschten DNS-Zonen eingerichtet sein. Das Setup
  erkennt laufende Docker-Container mit den unterstützten Images und schlägt
  passende Netzwerke vor. Bei mehreren Treffern ist die Auswahl manuell nötig.
- **Neue Dienste installieren** – Das geführte Setup richtet auf einem freien
  Host einen getrennten Docker-Stack mit NPM, Technitium und Step-CA ein.
  Dafür müssen die benötigten Ports frei sein. Die Installation prüft auch
  bestehende Container, Netzwerke, Volumes und lokale Routen.

Ein eigenständig installierter Nginx kann als Reverse Proxy dienen. Für die
automatische Zertifikatsverwaltung wird die API von Nginx Proxy Manager
benötigt. Technitium kann auch auf einem anderen Host laufen, sofern DNS und
Web-API erreichbar sind. Die CA muss die DNS-TXT-Einträge auflösen können.

## Installation auf Debian

### 1. Projekt installieren

```bash
git clone https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

Die Grundinstallation legt die Dateien unter `/opt/cert-manager`, den
Dienstbenutzer `cert-manager`, Laufzeitverzeichnisse und fehlende interne
Tokens an. Vorhandene Konfigurationsdateien bleiben erhalten. Bei einer frischen
interaktiven Installation wird das geführte Setup angeboten.

Das Repository auf `main` enthält die hier beschriebene optionale
Dienstinstallation. Der stabile Tag `v0.4.0` enthält diese Funktion noch nicht.
Für einen bestimmten veröffentlichten Stand den jeweiligen Tag verwenden.

### 2. Geführtes Setup starten

Falls das Setup noch nicht gestartet wurde

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Bei **Dienste verwenden** die passende Auswahl treffen

1. **Vorhanden** – Das Setup verwendet erreichbare Dienste und Netzwerke. Es
   fragt nach den API-Adressen und erforderlichen Zugangsdaten. Vor dem Anlegen
   fehlender DNS-Zonen oder Einträge sowie vor einer Änderung des
   Technitium-Servernamens wird nachgefragt.
2. **Neu installieren** – Das Setup fragt nach DNS-Zone und LAN-IPv4-Adresse,
   beispielsweise `home.arpa` und die Adresse des Hosts. Vor dem Start werden
   Ports und mögliche Konflikte geprüft. Anschließend werden die Dienste
   initialisiert und ihre Verbindungen zum Certificate Manager eingerichtet.

Das Setup übernimmt öffentliche CA-Zertifikate nach Bestätigung des angezeigten
Fingerabdrucks oder fragt nach ihren Dateipfaden. Den Fingerabdruck über einen
vertrauenswürdigen Weg prüfen. Bei Zustimmung installiert das Setup bei Bedarf
`acme.sh` aus einem festgelegten Git-Commit und beantragt das erste
Host-Agent-Zertifikat per DNS-01.

### 3. Neue Dienste und Netzwerkfreigaben

Der neue Stack liegt unter `/opt/hnc-services`. Er verwendet die Docker-Netze
`nginx-proxy-manager_default` und `ca-dns`. Die Images werden beim ersten
Start heruntergeladen und danach mit ihrem ermittelten Digest referenziert.

| Dienst | Freigabe bei Neuinstallation |
| --- | --- |
| Technitium DNS | LAN-Adresse, TCP/UDP 53 |
| NPM Proxy | LAN-Adresse, TCP 80 und 443 |
| Step-CA | LAN-Adresse und `127.0.0.1`, TCP 9000 |
| NPM-Verwaltung | `127.0.0.1:81`, optional zusätzlich LAN-Adresse |
| Technitium-Weboberfläche | `127.0.0.1:5380`, optional zusätzlich LAN-Adresse |

Die Zone erhält A-Einträge für `ns.<zone>` und `step-ca.<zone>` auf die
gewählte LAN-Adresse. Für den lokalen ACME-Zugriff ergänzt das Setup einen
markierten Eintrag in `/etc/hosts`. Die Clients müssen den Technitium-Server
als DNS-Server verwenden können und der neuen Root-CA vertrauen. DHCP,
Firewall und die Verteilung der Root-CA sind separat einzurichten.

Die HTTP-Verwaltungsoberflächen bleiben standardmäßig lokal. Eine
LAN-Freigabe muss ausdrücklich bestätigt werden. HTTP überträgt
Zugangsdaten unverschlüsselt. Für den Zugriff von einem anderen Rechner eignet
sich beispielsweise ein SSH-Tunnel

```bash
ssh -N -L 18081:127.0.0.1:81 -L 15380:127.0.0.1:5380 BENUTZER@HOST
```

Danach sind die Oberflächen unter `http://127.0.0.1:18081/` und
`http://127.0.0.1:15380/` erreichbar. Der optionale LAN-Zugriff auf das
Dashboard wird im Konfigurationsdialog angeboten.

### 4. Abschluss und Zugangsdaten

Der Abschluss startet den NPM-Token-Refresh, führt die Vorprüfung aus,
aktiviert die systemd-Dienste und startet Compose. Nach erfolgreicher Prüfung
zeigt das lokale interaktive Terminal die Dienstlinks, den
Verwaltungsschlüssel, hinterlegte Anmeldedaten und interne API-Token an.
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

Bei einem Abbruch des neuen Dienst-Stacks bleiben bereits angelegte Daten
erhalten. Nach Behebung der Ursache kann ein eigener, markierter Stack
fortgesetzt werden

```bash
sudo /opt/cert-manager/bin/provision-services.py --resume
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Beim zweiten Aufruf für den bereits eingerichteten Stack **Vorhanden** wählen.
Bei unvollständigen CA-Daten bricht die Fortsetzung ab. Vor einer manuellen
Bereinigung die CA-Daten und Docker-Volumes sichern. Das Verzeichnis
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
und das Backend neu erstellen. Anschließend die Vorprüfung ausführen

```bash
sudo systemctl restart cert-manager-host-agent.service
cd /opt/cert-manager
sudo docker compose up -d --force-recreate backend
sudo /opt/cert-manager/bin/doctor.sh
```

Für den Verzeichniswechsel kann je nach Berechtigung eine Root-Shell nötig
sein.

## Zertifikatslaufzeit und Erneuerung

Step-CA bestimmt die Gültigkeitsdauer neu ausgestellter Zertifikate. Das neue
Dienst-Setup setzt für seinen lokalen ACME-Provisioner 180 Tage. Bei einer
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
Dienstmanager neu starten oder, falls unterstützt, neu laden. Bei entfernter Provisioner-Verwaltung
die Änderung über die CA-Verwaltung vornehmen.

Bestehende Zertifikate behalten ihre bisherige Laufzeit bis zur erneuten
Ausstellung. `ACME_CERT_DAYS` beeinflusst die Erneuerungsplanung des Clients
und überschreibt die CA-Richtlinie nicht.

Der Erneuerungs-Timer prüft registrierte ECC-Zertifikate alle 15 Minuten.
Er erneuert sie, sobald ein Drittel ihrer tatsächlichen Laufzeit verbleibt.
NPM-Deployment-Hooks laufen als `cert-manager`. Für das Agent-Zertifikat
prüft der Root-Dienst Kette, Hostname und Schlüsselübereinstimmung, bevor er
geänderte Dateien installiert und den Agent neu startet.

```bash
sudo systemctl start cert-manager-renew.service
sudo systemctl enable --now cert-manager-renew.timer
sudo systemctl show cert-manager-renew.service -p Result -p ExecMainStatus
sudo /opt/cert-manager/bin/doctor.sh
```

Nach einer fehlgeschlagenen Erneuerung versucht es der nächste Timer-Lauf
erneut. Keine zusätzliche ACME-Cron-Aufgabe einrichten.

## Vorhandene Dienste und manuelle Konfiguration

Bei vorhandenen Docker-Diensten schlägt die Erkennung eindeutige Netzwerke
und Container-Aliase vor. Sie verändert deren Container oder Netzwerke nicht.
Die externen Netzwerke müssen existieren. In `.env` lassen sich unter anderem
`NPM_NETWORK_NAME`, `CA_NETWORK_NAME`, `NPM_HOST`, `NPM_PORT`, `DNS_HOST`,
`DNS_PORT`, `DNS_WEB_PORT`, `CA_DOCKER_HOST`, `CA_TLS_HOST` und `CA_PORT`
anpassen. Die Technitium-Web-API steht als `Technitium_Server` in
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
2. Öffentliche Root- und Intermediate-CA-Zertifikate unter
   `/etc/cert-manager/ca/` ablegen. Private CA-Schlüssel gehören weder in
   dieses Projekt noch in den Backend-Container.
3. Zwei unabhängige Zufallstokens für Backend–Agent und Dashboard-Verwaltung
   erzeugen, etwa mit `openssl rand -hex 32`. In getrennten geschützten
   Dateien ablegen. In `.env` stehen nur die Dateipfade.
4. In `/etc/cert-manager/npm-credentials` die Werte `NPM_IDENTITY` und
   `NPM_SECRET` eines dedizierten NPM-Kontos hinterlegen. Die Datei nur für
   Root und den Dienstbenutzer lesbar machen. Der Token-Refresh schreibt das
   NPM-API-Token in die konfigurierte Datei.
5. Für den Host-Agent ein TLS-Zertifikat samt Schlüssel per ACME und DNS-01
   als `cert-manager` beantragen. `ACME_HOME` muss dasselbe Verzeichnis wie
   für die NPM-Zertifikate sein. Zertifikat und Schlüssel an den in
   `host-agent.env` angegebenen Pfaden installieren, Eigentümer
   `root:cert-manager`, Modus `0640`. Der DNS-Name muss im SAN stehen und mit
   `HOST_AGENT_TLS_NAME` übereinstimmen. Der Backend-Container muss den
   Host-Agent über das in `HOST_AGENT_HOST` eingestellte Host-Gateway erreichen.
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

## Dashboard, Docker Compose und Portainer

Nach vollständig konfigurierter Umgebung kann Compose vom Projektverzeichnis
gestartet werden

```bash
sudo -i
cd /opt/cert-manager
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Ohne zusätzliche Freigabe hat das Frontend keinen Host-Port. In NPM kann ein
Proxy-Host auf `frontend:80` im gemeinsamen NPM-Netz zeigen. Für den
Browserzugriff dort ein vertrauenswürdiges HTTPS-Zertifikat zuordnen.

Portainer kann den Stack aus dem Git-Repository mit Compose-Pfad
`compose.yaml` laden. Die Build-Kontexte `backend/` und `frontend/` sowie
`frontend/nginx.conf` müssen für die Bereitstellung verfügbar sein. Der
Host-Agent bleibt ein separater systemd-Dienst. Die Werte aus `.env.example`
als Stack-Umgebung setzen. Tokenvariablen enthalten Dateipfade auf dem
Docker-Host, keine Tokenwerte. Externe Netzwerke und Bind-Mount-Dateien müssen
bereits existieren. Bei Portainer die Auflösung relativer Bind-Mount-Pfade
auf dem Docker-Host prüfen.

### Optionale LAN-Freigabe

Der Konfigurationsdialog kann die IPv4-Adresse der Standardroute ermitteln
und das Dashboard dort veröffentlichen. Die Adresse wird zum
Konfigurationszeitpunkt gespeichert. Für eine vorhandene Installation

```bash
sudo /opt/cert-manager/bin/configure.py --detect-ipv4
sudo /opt/cert-manager/bin/configure.py --enable-lan \
  --dashboard-port 8080 --npm-port 81 --dns-port 5380
sudo -i
cd /opt/cert-manager
docker compose up -d
```

Die Erkennung überspringt Docker-Bridges. Ändert sich die DHCP-Adresse,
müssen die Bindings und die DNS-Einträge angepasst und betroffene Container
neu erstellt werden. Beim separat bereitgestellten Dienst-Stack dessen
Compose-Konfiguration und veröffentlichte Ports ebenfalls prüfen. Für eigene
Stacks gibt es `config/compose.services.lan.yaml.example` als anpassbare
Ergänzung. Bestehende Bindings auf `0.0.0.0` können mit zusätzlichen
LAN-Bindings kollidieren. Das Setup verändert keine Firewall-Regeln.

Browserlinks stehen in `DASHBOARD_PUBLIC_URL`, `NPM_PUBLIC_URL` und
`TECHNITIUM_PUBLIC_URL`. Der Konfigurationsdialog zeigt sie mit
`configure.py --show-links` an. Nur aus dem Browser erreichbare Adressen
eintragen.

## Sicherheit

- **Dashboard nur über HTTPS verwalten.** Der Verwaltungsschlüssel wird im
  HTTP-Header übertragen. Bei unverschlüsseltem Zugriff kann er mitgelesen
  werden. Direkten HTTP-Zugriff per Firewall einschränken.
- Der Schlüssel wird im Browser nur im Arbeitsspeicher gehalten. Die
  Verwaltungsendpunkte `POST /api/manage/issue`, `POST /api/manage/delete` und
  `GET /api/manage/jobs/{job_id}` verlangen `Authorization: Bearer <Token>`.
- Es gibt einen gemeinsamen Verwaltungsschlüssel ohne Benutzerrollen,
  individuelle Zuordnung oder Ratenbegrenzung. Den Schlüssel lang und zufällig
  erzeugen und sicher weitergeben.
- Lesende Endpunkte sind ohne Anmeldung erreichbar und zeigen unter anderem
  Zertifikatsnamen, Laufzeiten und Dienststatus. Bei Bedarf den Zugriff über
  NPM oder die Firewall beschränken.
- Den Host-Agent-Port 8765 per Firewall auf das Backend-Netz begrenzen. Die
  Verbindung verwendet TLS mit CA- und Hostnamenprüfung.
- Tokens, Passwörter und private Schlüssel nicht ins Repository übernehmen.
  CA-Schlüssel, Konfigurationssicherungen und Docker-Volumes geschützt sichern.

Die Python-Abhängigkeiten sind in `backend/requirements.lock` mit Hashes
fixiert, die Frontend-Abhängigkeiten in `frontend/package-lock.json`. Die
Docker-Basisimages für den Build sind über Digests festgelegt.

## Prüfung und Fehlerbehebung

```bash
sudo /opt/cert-manager/bin/doctor.sh
sudo systemctl status cert-manager-host-agent.service --no-pager
sudo systemctl status npm-token-refresh.timer cert-manager-renew.timer --no-pager
sudo docker ps --format 'table {{.Names}}\t{{.Image}}'
sudo docker network ls
```

`doctor.sh` prüft unter anderem Werkzeuge, Compose-Konfiguration, Netzwerke,
Zertifikate, Schlüsselzuordnung, Dateirechte, systemd und NPM-Token-Zugriff.
Bei laufendem Stack prüft es auch Backend, CA und Infrastruktur. Alle
`[FEHLER]` vor dem Abschluss beheben. Ein fehlendes Netzwerk bedeutet, dass
die Dienste oder ihre Netzwerkzuordnung zuerst eingerichtet werden müssen.
Die Dienste nicht durch Eingabe eines beliebigen Netzwerknamens ersetzen.

Die Anwendung wurde auf einer Debian-13-Test-VM mit NPM, Technitium und
Step-CA geprüft. Getestet wurden die Einrichtung, Erreichbarkeit,
DNS-01-Ausstellung, NPM-Zuordnung, Erneuerung mit 180 Tagen Laufzeit und
Löschung. Die optionale Installation neuer Dienste wurde ebenfalls auf der
Test-VM durchlaufen.

## Entwicklung

Im Projektverzeichnis lassen sich die Python-Tests und der Frontend-Build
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
