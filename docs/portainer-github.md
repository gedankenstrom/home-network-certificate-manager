# Portainer mit GitHub und GHCR

Der GitHub-Stack verwendet veröffentlichte Container-Images für Backend und
Frontend. Der Host-Agent, die Erneuerung, Step-CA, Technitium und Nginx Proxy
Manager bleiben eigenständige Dienste. Ihre Daten und Zugangsdaten bleiben auf
dem Debian-Host.

## Images veröffentlichen

Der Workflow `Publish container images` baut bei einem neuen `v*`-Tag Images
für amd64 und arm64. Er veröffentlicht sie unter
`ghcr.io/gedankenstrom/home-network-certificate-manager-backend` und
`ghcr.io/gedankenstrom/home-network-certificate-manager-frontend` mit dem
Release-Tag. Die GitHub-Actions-Berechtigung `packages: write` muss erlaubt sein.

Für einen bereits vorhandenen Tag den Workflow unter **Actions** manuell auf
`main` starten und den vorhandenen Tag als `release_tag` eingeben. Der Workflow
verwendet den Quellcode dieses Tags. Beide Images müssen erfolgreich veröffentlicht
sein, bevor der Stack umgestellt wird. GHCR-Pakete können privat angelegt werden.
In diesem Fall in Portainer eine GHCR-Registry-Anmeldung mit Leserechten
einrichten. Öffentliche Sichtbarkeit gegebenenfalls in GitHub bewusst einstellen.

## Voraussetzungen

Docker Standalone und Portainer müssen auf den gleichen Docker-Host zugreifen.
Der geführte Debian-Installer richtet Host-Agent, Erneuerung und lokale
Konfiguration ein. Die vorhandenen Docker-Netze, CA-Zertifikate, Tokens und
NPM-/DNS-/CA-Dienste müssen erreichbar sein. Bei einer bestehenden Installation
die vorhandene Konfiguration beibehalten. Der Git-Stack legt diese Dienste und
Geheimnisse nicht an.

## Anmeldung und Zugangsdaten

Vor dem Deployment auf dem Debian-Host ein Dashboard-Konto einrichten

```bash
sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py init
```

Der Stack bindet `AUTH_DIR` (standardmäßig `/etc/cert-manager/auth`)
schreibgeschützt ein. Die Anmeldung erfolgt über Benutzername und Passwort.
Weitere Konten und Passwortänderungen verwaltet das Skript mit `add NAME`
beziehungsweise `passwd NAME`. Den alten Verwaltungsschlüssel braucht das
Dashboard nicht mehr. Die internen Host-Agent- und NPM-Token bleiben getrennt.

Bei einer bestehenden Installation zuerst die Host-Dateien auf den neuen
Quellstand aktualisieren und das Dashboard-Konto anlegen. Anschließend den
Stack mit Images dieses Quellstands aktualisieren. Die Images von `v0.5.0`
enthalten den neuen Login noch nicht. Einen passenden neueren Release-Tag
verwenden, sobald dessen Images veröffentlicht sind. Den alten Schlüssel erst
nach erfolgreicher Anmeldung und Funktionsprüfung entfernen.

Die hinterlegten Anmeldungen für die anderen Weboberflächen lassen sich im
privaten Terminal auf dem Host lesen

```bash
sudo cat /etc/cert-manager/npm-credentials
sudo cat /etc/cert-manager/technitium-credentials
```

Die Ausgabe enthält Passwörter. Nicht in Chats oder Protokolle kopieren.
Bei bestehenden Diensten ist nur die beim Setup hinterlegte Anmeldung verfügbar.

**HTTPS ist erforderlich.** `AUTH_COOKIE_SECURE=true` bleibt für Produktion
aktiv. `false` ist nur für eine lokale, per SSH getunnelte Testinstanz vorgesehen.

Das Frontend vertraut dem HTTPS-Header nur vom konfigurierten Reverse-Proxy.
Standardmäßig wird dessen IPv4-Adresse beim Start aus `NPM_HOST` ermittelt.
Wird der Proxy mit einer neuen Adresse erstellt, starte das Frontend neu.
Bei einem anderen Proxy oder einer abweichenden Quelladresse kann
`HNC_TRUSTED_PROXY_CIDRS` im Portainer-Stack auf die konkreten IPv4-Adressen
oder engen CIDR-Bereiche des Proxys gesetzt werden, durch Kommas getrennt.
Keine pauschalen Docker- oder LAN-Netze eintragen. Direkte HTTP-Zugriffe werden
außerhalb der ausdrücklich aktivierten Ersteinrichtung abgewiesen.
Frontend-Image, Backend-Image und die eingebundene `nginx.conf` gemeinsam aktualisieren.

NPM- und Technitium-Zugangsdaten werden nur über HTTPS oder lokale
Loopback-Adressen übertragen. Für entfernte Dienste mit privater CA muss deren
Zertifikat auf dem Host vertrauenswürdig sein. Eine ausdrücklich gesetzte
Host-Umgebungsvariable `HNC_ALLOW_INSECURE_SERVICE_HTTP=1` erlaubt als
Ausnahme unverschlüsseltes HTTP und sollte nur in einem vertrauenswürdigen
Netz verwendet werden.

## Git-Stack anlegen

In Portainer unter **Stacks → Add stack → Git repository** eintragen

| Feld | Wert |
|---|---|
| Repository URL | `https://github.com/gedankenstrom/home-network-certificate-manager.git` |
| Repository reference | `refs/heads/main` |
| Compose path | `portainer/stack.github.yaml` |

Die Datei nutzt absolute Hostpfade. Relative Pfad-Volumes werden nicht benötigt.
Vor dem Deployment unter **Environment variables** die Werte der bestehenden
Installation setzen. Die Vorlage `portainer/stack.github.env.example` enthält
alle unterstützten Variablen mit Beispielen und Standardwerten. Sie kann in
Portainer im erweiterten Eingabemodus eingefügt werden. Beispielwerte vorher
anpassen. Keine Token-Werte eintragen, nur die Dateipfade.

| Variable | Bedeutung |
|---|---|
| `HNC_VERSION` | Veröffentlichter Image-Tag, zum Beispiel `v0.6.3` |
| `CA_TLS_HOST` | DNS-Name im Step-CA-TLS-Zertifikat |
| `DNS_TEST_NAME` | Vorhandener DNS-Name für die DNS-Prüfung |
| `MANAGED_DOMAIN_SUFFIX` | Erste erlaubte Zone, zum Beispiel `home.arpa` |
| `MANAGED_DOMAIN_SUFFIXES` | Optional mehrere erlaubte Zonen |
| `HOST_AGENT_URL` | HTTPS-Adresse des Host-Agenten |
| `HOST_AGENT_TLS_NAME` | DNS-Name im TLS-Zertifikat des Agenten |
| `NPM_NETWORK_NAME` | NPM-Netz, standardmäßig `nginx-proxy-manager_default` |
| `CA_NETWORK_NAME` | CA-/DNS-Netz, standardmäßig `ca-dns` |
| `CA_DOCKER_HOST`, `CA_PORT` | Erreichbarer CA-Dienstname und Port |
| `CA_ROOT_CERT_FILE`, `CA_INTERMEDIATE_CERT_FILE` | Namen der öffentlichen CA-Zertifikate |
| `NPM_HOST`, `NPM_PORT` | NPM-Dienstname und interner Port |
| `HNC_TRUSTED_PROXY_CIDRS` | Optional genaue IPv4-Adressen oder CIDR-Bereiche vertrauenswürdiger Reverse-Proxys |
| `DNS_HOST`, `DNS_PORT`, `DNS_WEB_PORT` | Technitium-Dienstname und interne Ports |
| `CERT_EXPORT_DIR`, `CA_CERT_DIR` | Hostverzeichnisse für Zertifikate und öffentliche CA-Dateien |
| `HOST_AGENT_TOKEN_FILE`, `AUTH_DIR` | Hostpfade zum internen Agent-Token und zum Benutzerverzeichnis |
| `NGINX_CONFIG_FILE` | Hostpfad zur nginx-Konfiguration des Frontends |
| `DASHBOARD_PUBLIC_URL`, `NPM_PUBLIC_URL`, `TECHNITIUM_PUBLIC_URL` | Optionale Browser-Adressen für die Oberfläche |

Insbesondere müssen die Token-Dateien,
das CA-Verzeichnis und `NGINX_CONFIG_FILE` auf dem Docker-Host existieren.
Die Standardwerte entsprechen der Debian-Installation. Die Portainer-Variablen
werden unabhängig von `/opt/cert-manager/.env` verwaltet.

### Optionaler Dashboard-Port

Der Basis-Stack veröffentlicht keinen Host-Port. Für direkten Zugriff kann
unter **Additional paths** zusätzlich `portainer/stack.github.lan.yaml`
angegeben werden. Danach gelten `HNC_DASHBOARD_BIND` und
`HNC_DASHBOARD_PORT`. Standardmäßig bindet die Ergänzung nur an
`127.0.0.1:8080`. Für Zugriff im LAN die ermittelte IPv4-Adresse des
Docker-Hosts als Bind-Adresse eintragen. Sie lässt sich auf dem Host mit
`sudo /opt/cert-manager/bin/configure.py --detect-ipv4` ermitteln.
Den öffentlichen Link bei Bedarf passend in `DASHBOARD_PUBLIC_URL` setzen.
Portkonflikte und Firewall-Regeln vor der Freigabe prüfen.

### Feste Adressen im Docker-Netz

Bei einer geführten Neuinstallation liegen die festen Adressen von
Technitium und Step-CA in der unteren Hälfte des gewählten Subnetzes.
Docker vergibt dynamische Adressen nur aus der oberen Hälfte. Dadurch
kann ein neu gestartetes Backend keine für diese Dienste vorgesehene
Adresse erhalten.

Für einen bestehenden Git-Stack lässt sich die Backend-Adresse optional
festlegen. Unter **Additional paths** zusätzlich
`portainer/stack.github.static-ca.yaml` eintragen und
`HNC_BACKEND_CA_IPV4` auf eine freie Adresse im vorhandenen `ca-dns`-Subnetz
setzen. Die Adresse muss für das Backend vorgesehen sein. Vorher die
Belegung und die IPAM-Konfiguration prüfen

```bash
sudo docker network inspect ca-dns --format '{{json .IPAM.Config}}'
sudo docker network inspect ca-dns \
  --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{println}}{{end}}'
```

Die Ergänzung reserviert keine Adressen für Technitium oder Step-CA.
Diese festen Adressen müssen in deren eigener Compose-Konfiguration stehen.
Ein vorhandenes externes Netz erhält durch ein Stack-Update keinen neuen
IPAM-Bereich. Fehlt dort `IPRange`, muss die Umstellung des Netzes mit
allen angeschlossenen Diensten separat geplant und getestet werden.
Eine Änderung am Produktionsnetz kann eine Unterbrechung verursachen.
Die [Docker-Netzwerk-Migration](docker-netzwerk-migration.md) beschreibt die
Vorbereitung, den kontrollierten Wechsel und den Rückweg.

### Änderungen an einer bestehenden Installation

In Portainer die Stack-Einstellungen bearbeiten und den Stack neu deployen.
Geänderte Umgebungsvariablen wirken nach dem Redeployment auf das Backend.
Die erlaubten Zonen müssen zusätzlich zur Host-Agent-Konfiguration passen.
Der Agent prüft die Zonen unabhängig und muss nach seiner Konfigurationsänderung
neu gestartet werden. Zugangsdaten, TLS-Schlüssel, CA-Laufzeiten und
Erneuerungs-Timer werden auf dem Host beziehungsweise in den jeweiligen
Diensten verwaltet. Eine Änderung am Git-Stack aktualisiert diese Dienste nicht.

## Bestehenden Stack umstellen

Vorher die VM und die Dienstkonfiguration sichern. Zuerst auf einem Testhost
prüfen. Für die Produktion die aktuellen Stack-Einstellungen und Image-Tags
festhalten. Den bisherigen Stack in Portainer stoppen. Den Git-Stack mit einem
anderen Namen anlegen, damit der bisherige Stack als Rückweg erhalten bleibt.
Beide Stacks dürfen wegen gleicher Netzwerk-Aliase nicht gleichzeitig laufen.
Dashboard, CA-, DNS- und NPM-Verbindung prüfen. Bei Fehlern den neuen Stack
stoppen und den bisherigen wieder starten.

## Aktualisieren

Nach einem neuen Release zuerst den Image-Workflow erfolgreich abschließen
lassen. Die passende Host-Version separat installieren. Dazu den Release-Tag
in ein neues Verzeichnis klonen, die bestehende Konfiguration sichern und dort
`sudo ./bin/install-debian.sh` ausführen. Bei einer bestehenden Installation
kopiert der Installer Programmdateien nach `/opt/cert-manager` und bewahrt
vorhandene Konfigurationsdateien. Er ersetzt keine bestehenden systemd-Units.
Änderungen an Units müssen deshalb bei Bedarf gesondert geprüft werden.
Host-Agent nach der Prüfung neu starten. Step-CA und ihre Daten bleiben
unverändert.

Danach `HNC_VERSION` in Portainer auf denselben Release-Tag setzen und den
Git-Stack neu deployen. Mit `sudo /opt/cert-manager/bin/doctor.sh` prüfen.
Bei einem Fehler die vorherigen Images und die gesicherten Host-Dateien
wiederherstellen. Automatische GitOps-Updates erst nach einem erfolgreichen
Test und einem abgestimmten Verfahren für Host-Agent-Updates aktivieren.
