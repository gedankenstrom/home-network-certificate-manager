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

## Git-Stack anlegen

In Portainer unter **Stacks → Add stack → Git repository** eintragen

| Feld | Wert |
|---|---|
| Repository URL | `https://github.com/gedankenstrom/home-network-certificate-manager.git` |
| Repository reference | `refs/heads/main` |
| Compose path | `portainer/stack.github.yaml` |

Die Datei nutzt absolute Hostpfade. Relative Pfad-Volumes werden nicht benötigt.
Vor dem Deployment unter **Environment variables** die Werte der bestehenden
Installation setzen. Keine Token-Werte eintragen, nur die Dateipfade.

| Variable | Bedeutung |
|---|---|
| `HNC_VERSION` | Veröffentlichter Image-Tag, zum Beispiel `v0.5.0-rc.1` |
| `CA_TLS_HOST` | DNS-Name im Step-CA-TLS-Zertifikat |
| `DNS_TEST_NAME` | Vorhandener DNS-Name für die DNS-Prüfung |
| `MANAGED_DOMAIN_SUFFIX` | Erste erlaubte Zone, zum Beispiel `home.arpa` |
| `MANAGED_DOMAIN_SUFFIXES` | Optional mehrere erlaubte Zonen |
| `HOST_AGENT_URL` | HTTPS-Adresse des Host-Agenten |
| `HOST_AGENT_TLS_NAME` | DNS-Name im TLS-Zertifikat des Agenten |
| `NPM_NETWORK_NAME` | NPM-Netz, standardmäßig `nginx-proxy-manager_default` |
| `CA_NETWORK_NAME` | CA-/DNS-Netz, standardmäßig `ca-dns` |

Die Compose-Datei enthält weitere überschreibbare Werte für Dienstnamen,
Ports, öffentliche Links und Hostpfade. Insbesondere müssen die Token-Dateien,
das CA-Verzeichnis und `NGINX_CONFIG_FILE` auf dem Docker-Host existieren.
Die Standardwerte entsprechen der Debian-Installation. Die Portainer-Variablen
werden unabhängig von `/opt/cert-manager/.env` verwaltet.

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
