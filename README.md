# Home Network Certificate Manager

This is a release candidate for monitoring a private certificate authority and managing certificates through Nginx Proxy Manager. The application and certificate lifecycle have been exercised on a fresh Debian 13 test VM, but installation still requires manual configuration. Review the security notes and adapt every example to the target host before deploying it.

## Components

- A React dashboard served by Nginx.
- A FastAPI backend that reads public certificate files and checks the CA, NPM, and DNS services.
- A host agent that accepts authenticated certificate jobs and runs the supplied shell scripts.
- Host-side `acme.sh` scripts that issue, deploy, and remove certificates.

The dashboard reaches the backend through the frontend Nginx proxy. The backend and frontend join the NPM Docker network; the backend also joins the CA/DNS network. The host agent runs separately under systemd.

## Requirements

- Debian or another Linux host with Docker Engine and the Compose plugin.
- Existing Docker networks that can reach Nginx Proxy Manager and the CA/DNS services.
- Nginx Proxy Manager, Smallstep CA, and Technitium DNS configured for the allowed DNS zones.
- On the host: Python 3, Bash, `curl`, `jq`, `openssl`, Git, `iproute2`, and systemd. The guided setup can install `acme.sh` and its bundled Technitium plugin.
- A service account named `cert-manager` for the host agent and token refresh service, or adjusted systemd templates for another account.

## Debian bootstrap and preflight

On Debian, clone the repository and run the host bootstrap as root:

```bash
git clone https://github.com/gedankenstrom/home-network-certificate-manager.git
cd home-network-certificate-manager
sudo ./bin/install-debian.sh
```

The bootstrap installs the application files under `/opt/cert-manager`, creates the `cert-manager` service account and runtime directories, and generates missing tokens. Existing configuration is preserved. On a fresh interactive installation it offers the guided setup. Docker Engine, the Compose plugin, and the external CA, DNS and NPM services must already be installed and reachable.

## Geführtes Setup

Das Setup bei der Erstinstallation bestätigen oder später starten

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Der Dialog fragt nach DNS-Zonen, Dienstadressen und den benötigten
Zugangsdaten. Öffentliche CA-Zertifikate kann er aus einem lokalen
Step-CA-Container übernehmen, nachdem der angezeigte Fingerabdruck bestätigt
wurde. Ohne passenden Container wird nach den Zertifikatspfaden gefragt.
Vorhandene Zugangsdaten und gültige
Konfiguration werden wiederverwendet. NPM und Technitium müssen bereits
eingerichtet sein. Für den Technitium-API-Token werden Rechte zur Verwaltung
der Zonen und bei Änderung des Servernamens auch der DNS-Einstellungen benötigt.
Das Setup fragt vor dem Anlegen fehlender Zonen, DNS-Einträge oder dem Ändern
des Servernamens nach. Die IPv4 für einen fehlenden DNS-Testeintrag wird als
Vorschlag ermittelt und muss bestätigt werden.

Nach Zustimmung installiert der Abschluss bei Bedarf `acme.sh` aus einem
festgelegten Git-Commit und beantragt das erste Agent-Zertifikat per DNS-01.
Die CA muss den DNS-Server erreichen können. Der Host muss die ACME-Adresse
auflösen und der CA vertrauen können. Anschließend werden Token-Refresh,
Vorprüfung, Dienste und Compose gestartet. Die Abschlussanzeige enthält die
hinterlegten Zugangsdaten im lokalen Terminal. Bei einem Fehler kann der
Abschluss nach Behebung mit `--complete` erneut versucht werden.

Für eine rein manuelle Konfiguration bleiben die folgenden Schritte verfügbar.

Complete the generated configuration files, provide the public CA certificates and host-agent TLS certificate/key, then run the read-only preflight:

```bash
sudo /opt/cert-manager/bin/doctor.sh
```

The preflight checks required commands, Compose syntax, configured Docker networks, CA and agent certificate files, certificate/key matching, secret-file permissions, systemd state and NPM token access. If the stack is already running, it also checks the backend, CA and infrastructure endpoints. It never prints token or key contents. Fix all `[FEHLER]` results before enabling the systemd services or starting Compose.

## Vorhandene Nginx- und DNS-Dienste

Das Setup erkennt laufende Docker-Container mit den offiziellen Images für
Nginx Proxy Manager, Technitium und Step-CA. Es schlägt bei eindeutiger Zuordnung
deren vorhandene Docker-Netzwerke vor und verwendet passende Netzwerk-Aliase.
Die Erkennung selbst verändert keine Container oder Netzwerke. Änderungen an
Technitium-Zonen und DNS-Einträgen werden im Setup gesondert abgefragt.
Der vorhandene Technitium-Servername bleibt standardmäßig erhalten. Bei mehreren passenden Netzwerken ist die Auswahl
manuell erforderlich.

Der Certificate Manager benötigt die Nginx-Proxy-Manager-API für Zertifikats-
und Proxy-Host-Verwaltung. Ein eigenständig installierter Nginx ohne Proxy
Manager kann als normaler Reverse Proxy verwendet werden, erhält hierüber
jedoch keine automatischen Zertifikats-Deployments. Technitium auf dem Host
oder einem anderen Rechner kann über seine erreichbare DNS- und Web-API-Adresse
konfiguriert werden. Dafür müssen DNS, CA und die jeweilige API aus den
benötigten Netzen erreichbar sein. Die Werte `DNS_HOST`, `DNS_PORT`,
`DNS_WEB_PORT`, `NPM_HOST` und `NPM_PORT` lassen sich in `.env` anpassen.
Die Technitium-API-Adresse wird als `Technitium_Server` in
`/etc/cert-manager/npm-deploy.env` konfiguriert. Die externen Docker-Netzwerke
`NPM_NETWORK_NAME` und `CA_NETWORK_NAME` müssen existieren. Netzwerkverbindungen
bestehender Dienste werden vom Setup nicht eigenmächtig geändert.

## Configure host directories and secrets

Choose the allowed DNS zones and use the same list in `.env`, `/etc/cert-manager/host-agent.env`, and `/etc/cert-manager/npm-deploy.env`.

Create the directories used by the examples, adjusting ownership if you use another service account:

```bash
sudo useradd --system --home-dir /var/lib/cert-manager --create-home --shell /usr/sbin/nologin cert-manager
sudo install -d -o root -g cert-manager -m 0750 /etc/cert-manager /etc/cert-manager/ca
sudo install -d -o cert-manager -g cert-manager -m 0750 /var/lib/cert-manager/acme /var/lib/cert-manager/certs /var/lib/cert-manager/npm-deploy
```

Provide the Smallstep root and intermediate **public certificates** in `/etc/cert-manager/ca/`. Do not put CA private keys in this project or in the container.

Create two independent random secrets outside the checkout: one for backend-to-host-agent requests and one for dashboard management requests. For example, generate each value with `openssl rand -hex 32`, store it in its own file under `/etc/cert-manager/`, and set ownership and permissions so the host service can read the agent token while Docker can read both secret files. Keep the management token available to the intended operator; the UI asks for it on the certificate-management page. Never put either token in `.env`, source control, or logs.

Create `/etc/cert-manager/npm-credentials` with `NPM_IDENTITY` and `NPM_SECRET` from a dedicated NPM account. Restrict it to the service account and root. The token refresh service reads this file and writes its bearer token to the configured token path.

## Configure Docker services

Copy `.env.example` to `.env`. Set the Docker network names, CA TLS hostname, service names, domain suffix, CA certificate directory, certificate export directory, allowed DNS zones, and the two secret-file paths. Compose passes both secret files into the backend as read-only secrets. The host-side deployment script writes public service certificates into `CERT_EXPORT_DIR`, which is mounted read-only in the backend.

The NPM network and CA/DNS network must already exist. The frontend is not published on a host port; configure an NPM proxy host to forward to `frontend:80` on the shared NPM network. `frontend` is the Compose service name and network alias. Terminate browser HTTPS at NPM.

## Deploy as a Portainer stack

Use the root `compose.yaml` as the Portainer stack file; it is the same Compose definition used for command-line deployment. In Portainer, create a stack from the Git repository and set the Compose path to `compose.yaml`. Git deployment keeps the `backend/` and `frontend/` build contexts available to Portainer. The separate host agent remains a systemd service and is not part of this Docker stack.

Set the deployment values from `.env.example` in Portainer's stack environment variables, or load a local `.env` file there. The token variables must contain paths to secret files on the Docker host. Do not enter token contents in Portainer or commit a real `.env` file. Before deployment, create the external Docker networks and host directories, and make sure the CA files and both token files exist at the configured paths.

Portainer can also upload a Compose file, but this project uses local build contexts and a frontend configuration file. Use the Git repository deployment so those files are available to the stack.

The host agent requires a TLS certificate and private key on the host. Configure `HOST_AGENT_TLS_CERT_FILE` and `HOST_AGENT_TLS_KEY_FILE` in `/etc/cert-manager/host-agent.env`; keep the private key outside the checkout and readable only by root and the service account. The certificate SAN must match `HOST_AGENT_TLS_NAME` and chain to the CA certificate mounted for the backend. The backend URL uses that DNS name, and Compose maps it to the Docker host gateway. Set `HOST_AGENT_HOST` to the matching host-side gateway address. Restrict port 8765 with the host firewall so only the backend network can reach it.

Build and start the containers from this directory after configuring `.env` and creating the external networks and bind-mount directories:

```bash
cp .env.example .env
docker compose config --quiet
docker compose up -d --build
```

## Configure the host agent and renewal timers

Copy `config/host-agent.env.example` to `/etc/cert-manager/host-agent.env` and `config/npm-deploy.env.example` to `/etc/cert-manager/npm-deploy.env`. Set paths to the installed `acme.sh` executable, ACME home, certificate export directory, NPM URL, token file, NPM credentials file, ACME directory URL, and allowed DNS zones. Ensure the service account can read the token and credentials and can write the ACME and certificate export directories.

Install the systemd templates under the unit names without the `.example` suffix, then enable the services and timer:

```bash
sudo cp systemd/cert-manager-host-agent.service.example /etc/systemd/system/cert-manager-host-agent.service
sudo cp systemd/npm-token-refresh.service.example /etc/systemd/system/npm-token-refresh.service
sudo cp systemd/npm-token-refresh.timer.example /etc/systemd/system/npm-token-refresh.timer
sudo cp systemd/cert-manager-renew.service.example /etc/systemd/system/cert-manager-renew.service
sudo cp systemd/cert-manager-renew.timer.example /etc/systemd/system/cert-manager-renew.timer
sudo systemctl daemon-reload
sudo systemctl start npm-token-refresh.service
sudo systemctl enable --now cert-manager-host-agent.service npm-token-refresh.timer
```

The example host-agent unit uses `ProtectSystem=strict` and grants write access only to the example ACME and certificate export directories. Update `ReadWritePaths` if those directories differ.

## Certificate lifetime with Smallstep

The CA determines the validity period of newly issued certificates. To use
180 days (approximately six months), set the claims on the ACME provisioner
used by this installation. For a locally managed `ca.json`, merge the following
into that provisioner's existing `claims` object:

```json
{
  "defaultTLSCertDuration": "4320h",
  "maxTLSCertDuration": "4320h"
}
```

Preserve the other provisioner settings, back up the CA configuration securely,
and reload or restart `step-ca` after the change. If remote provisioner
management is enabled, update the provisioner through the CA administration
interface instead. This affects all clients using that provisioner.
Existing certificates retain their original expiry until reissued. The manager
renews managed certificates when one third of their actual lifetime remains.

`ACME_CERT_DAYS` controls the ACME client's renewal scheduling and does not
override the CA's certificate validity policy.

For a locally managed CA configuration file, the included helper previews
and applies the same change to one named ACME provisioner. Use the actual
host path to the CA configuration, and check which clients use the provisioner
before applying it.

```bash
sudo /opt/cert-manager/bin/configure-step-ca-lifetime.py --ca-config /path/to/step/config/ca.json --provisioner acme
sudo /opt/cert-manager/bin/configure-step-ca-lifetime.py --ca-config /path/to/step/config/ca.json --provisioner acme --apply
```

The helper saves a mode-0600 backup beside the file and preserves the original
file owner and permissions. It does not restart the CA. Reload or restart the
CA using its own service manager, then inspect the dates of a newly issued
certificate. For a CA managed by a separate team or through remote provisioner
management, make the change through its administration interface instead.

## Automatic certificate renewal

Set `HOST_AGENT_TLS_NAME` to the same DNS name in `.env` and
`/etc/cert-manager/host-agent.env`. Enrol that name with the configured ACME
server and DNS plugin as the `cert-manager` account, using `ACME_HOME` for both
the working and configuration directories. Install its full chain and key at
the paths in `host-agent.env`, owned by `root:cert-manager` with mode `0640`.
The agent certificate must be registered in the same ACME home used for NPM
certificates. Configure the DNS plugin credentials in the protected
`npm-deploy.env` or its ACME account configuration.

The renewal timer checks registered ECC certificates every 15 minutes. It
renews when one third of the actual certificate lifetime remains, including
short-lived Smallstep certificates. NPM deployment hooks run as `cert-manager`.
The root renewal service verifies the agent chain, hostname and key match before
installing changed files and restarting the agent. It requires the default
`/etc/cert-manager/ca/root_ca.crt` trust anchor and agent key/certificate paths
under `/etc/cert-manager`. Keep the unit's `ReadWritePaths` aligned with any
custom ACME and export directories. Do not configure a second ACME cron job.

After enrollment and a successful preflight, enable the timer and inspect the
first run:

```bash
sudo systemctl start cert-manager-renew.service
sudo systemctl enable --now cert-manager-renew.timer
sudo systemctl show cert-manager-renew.service -p Result -p ExecMainStatus
sudo /opt/cert-manager/bin/doctor.sh
```

The service logs certificate names and status only. Check the service status
and ACME configuration if renewal fails. An unsuccessful renewal is retried
on the next timer run. Existing installations must add the new
`HOST_AGENT_TLS_NAME` setting and install the new units before enabling it.

## Management API access

`POST /api/manage/issue`, `POST /api/manage/delete`, and `GET /api/manage/jobs/{job_id}` require `Authorization: Bearer <management-token>`. The expected token is read from `MANAGEMENT_TOKEN_FILE`. The browser keeps the entered token in memory only and sends it only to the same-origin API. Read-only monitoring endpoints remain unauthenticated and expose certificate names, issuer/expiry data, and service status; restrict access to the dashboard at NPM if that information should remain private.

The management credential is shared by operators and has no per-user roles or rate limiting. Use a long random token and deliver it through a secure channel.

**Security:** The dashboard sends the management token in an Authorization
header. Over plain HTTP, anyone able to observe the connection can read it.
Use HTTPS with a trusted certificate for all dashboard access, for example
through an Nginx Proxy Manager proxy host. Restrict direct LAN HTTP access
with a firewall. The optional LAN binding does not enable TLS or configure a
firewall. Do not enter the token on an HTTP dashboard.

## Release status and known limitations

- The files in this directory are a sanitized source snapshot. Real tokens, CA certificates, issued certificates, Python bytecode, historical backups, and the local `heimdall.sh` test script are excluded.
- The single bearer-token model is not a user or role system. No rate limiting or audit identity is implemented.
- The host-agent link uses TLS with CA and hostname verification. Firewall access to port 8765 should still be restricted to the backend network.
- Frontend dependencies are locked with `package-lock.json`, Python dependencies are locked with hashes in `backend/requirements.lock`, and the Docker base images are pinned to multi-platform digests.
- On a fresh Debian 13 test VM, the complete lifecycle was exercised: CA and DNS checks, host-agent TLS, ACME DNS-01 issuance, NPM import and proxy deployment, verified HTTPS responses, and certificate deletion. The updated delete script was integration-tested with a certificate attached in NPM: it removed the SSL association, preserved the proxy host, and deleted the NPM and ACME certificate data successfully.
- The Debian bootstrap and preflight were exercised on that VM with existing custom configuration. The installer preserved the existing `.env`, host-agent and NPM settings; after enabling the configured timer, `doctor.sh` reported zero errors and zero warnings. A separate clean Debian 13 VM was subsequently used to verify the guided
  installation with test instances of Step-CA, Technitium and NPM. Service
  discovery, dashboard health, 180-day issuance, renewal, NPM deployment and
  test-certificate cleanup succeeded. External services and their networks
  were prepared for the test; the installer does not provision them.
- The Debian bootstrap and guided setup automate account, directory, token and systemd-template setup and help configure the runtime. Docker networks and external CA, DNS and NPM services must already exist and be reachable.
- The MIT license identifies Björn as copyright holder. Confirm that this covers all code included in the release candidate before publication.

### Mehrere DNS-Zonen

Setze `MANAGED_DOMAIN_SUFFIXES` als kommagetrennte Liste in allen drei
Konfigurationsdateien. Verwende dieselbe Liste in `/opt/cert-manager/.env`,
`/etc/cert-manager/host-agent.env` und `/etc/cert-manager/npm-deploy.env`.

```dotenv
MANAGED_DOMAIN_SUFFIXES=home.arpa,example.org,lab.example.net
```

Erlaubt sind die Zonen selbst und ihre Unterdomains. Wildcards, IP-Adressen
und Namen außerhalb dieser Zonen werden abgewiesen. Die bisherige Variable
`MANAGED_DOMAIN_SUFFIX` bleibt als Rückfall für bestehende Installationen
unterstützt. Eine gesetzte Liste hat Vorrang. Leere Listen sind ungültig.

Die konfigurierte ACME-CA muss für jede Zone eine erfolgreiche DNS-01-Prüfung
durchführen können. Der DNS-Anbieter muss die TXT-Einträge in den betreffenden
Zonen verwalten können. Für die NPM-Bereitstellung muss ein passender
Proxy-Host existieren.

Nach einer Änderung den Host-Agent neu starten und das Compose-Backend
neu erstellen. Die Shell-Skripte erhalten ihre Einstellung aus der
NPM-/ACME-Umgebung. Prüfe anschließend die Installation mit
`sudo /opt/cert-manager/bin/doctor.sh`. Das Dashboard lädt die erlaubten
Zonen vom Backend zur Laufzeit.

### Interactive DNS and service-link setup

On a fresh interactive Debian installation, `bin/install-debian.sh` offers
to configure the allowed DNS zones and browser URLs. Existing installations
are preserved. Run the configuration separately at any time with

```bash
sudo /opt/cert-manager/bin/configure.py
sudo /opt/cert-manager/bin/configure.py --show-links
```

Enter comma-separated zones such as `home.arpa,example.org` and optional
browser URLs for the dashboard, Nginx Proxy Manager and Technitium DNS.
The installer prints configured links at the end. The dashboard displays
them under **Dienste öffnen**. URLs are stored in `/opt/cert-manager/.env`
as `DASHBOARD_PUBLIC_URL`, `NPM_PUBLIC_URL` and `TECHNITIUM_PUBLIC_URL`.

The configuration wizard writes the same zone list to the Compose,
host-agent and NPM environment files. Create the corresponding DNS zones
and proxy hosts in the external services. The wizard does not create them.
After changing a running installation, restart the host agent and recreate
the Compose backend to load the new settings, then run `doctor.sh`.
Use addresses reachable from the operator's browser.

### Optional LAN access

The setup wizard can detect the IPv4 address of the host's default route.
It offers to publish the dashboard on that address and generates the three
browser links. This requires Debian's `iproute2` package. On an existing
installation use

```bash
sudo /opt/cert-manager/bin/configure.py --detect-ipv4
sudo /opt/cert-manager/bin/configure.py --enable-lan \
  --dashboard-port 8080 --npm-port 81 --dns-port 5380
cd /opt/cert-manager
sudo docker compose up -d
```

The detection uses the default-route interface, excluding Docker bridges.
The address is saved in `.env` at configuration time. Rerun
`--enable-lan` and recreate the containers if DHCP changes the address.
Omitted port options retain the configured ports.
If the separate service project uses its own `.env`, synchronize the LAN
variables after a change with
`configure.py --enable-lan --services-env /path/to/services/.env`.
This updates only the three LAN variables in that file. Recreate the affected
containers in both projects afterwards.

NPM and Technitium are separate deployments. Their web ports must also be
published on the detected address. Adapt
`config/compose.services.lan.yaml.example` to their actual Compose service
names and existing port mappings. For example, with the adapted override:

```bash
sudo docker compose --env-file /opt/cert-manager/.env \
  -f /path/to/services/compose.yaml \
  -f /opt/cert-manager/config/compose.services.lan.yaml.example up -d
```

Preserve the other project's required environment settings when using
`--env-file`. Existing wildcard bindings on the same host ports conflict
with an additional LAN binding. Reuse an existing binding when appropriate.

These web interfaces provide administrative access. Restrict access to trusted
clients with a firewall and use HTTPS through a reverse proxy when available.
The wizard does not change firewall rules or publish DNS port 53.

### Abschluss und Zugangsdaten

Nach der Grundinstallation und der Einrichtung der externen Dienste,
CA-Zertifikate und Host-Agent-TLS-Dateien kann der Abschluss gestartet werden

```bash
sudo /opt/cert-manager/bin/install-debian.sh --complete
```

Der Abschluss startet den NPM-Token-Refresh, führt die Vorprüfung aus,
aktiviert die systemd-Dienste und startet Compose. Nach erfolgreicher
Laufzeitprüfung zeigt er im lokalen interaktiven Terminal die Dienstlinks,
den Verwaltungsschlüssel, die hinterlegten NPM- und Technitium-Anmeldedaten
sowie die internen API-Token an. Private TLS- und CA-Schlüssel werden nie
angezeigt. Der NPM-API-Token wird regelmäßig erneuert.

Der Konfigurationsdialog bietet optional an, NPM- und Technitium-Zugangsdaten
zu hinterlegen. Technitium-Zugangsdaten werden für die Token-Erstellung und
Abschlussanzeige in `/etc/cert-manager/technitium-credentials` gespeichert
(root, Modus 0600). Ohne Hinterlegung erscheint ein entsprechender Hinweis.
Bei extern verwalteten Konten können die Zugangsdaten ausgelassen werden.

Für eine erneute Anzeige nach erfolgreicher Installation

```bash
sudo /opt/cert-manager/bin/install-debian.sh --finish
```

Mit `--finish --check` wird ausschließlich geprüft. Die Anzeige mit
Geheimnissen erfordert ein interaktives Terminal und wird nicht in eine
umgeleitete Ausgabe geschrieben. Terminal-Scrollback und Bildschirmfreigaben
können die Werte dennoch offenlegen.

### Technitium-Servername bei Neuinstallationen

Der Konfigurationsdialog schlägt `ns.<erste DNS-Zone>` vor. Aus
`home.arpa` wird beispielsweise `ns.home.arpa`. Ein anderer vollständiger
DNS-Name kann eingegeben werden. Die Vorgabe steht in
`TECHNITIUM_SERVER_DOMAIN` in `/opt/cert-manager/.env`.

Für einen **neuen** Technitium-Container kann die separate Compose-Datei
`config/compose.technitium-init.yaml.example` verwendet werden. Den
Servicenamen an das eigene Technitium-Projekt anpassen und den Wert
`TECHNITIUM_SERVER_DOMAIN` in dessen Compose-Umgebung bereitstellen.
Die Datei setzt `DNS_SERVER_DOMAIN`. Technitium liest diese Variable nur
beim ersten Start ohne vorhandene DNS-Konfiguration.

Bestehende Technitium-Installationen werden vom Certificate Manager nicht
umbenannt. NS-/SOA-Einträge und den passenden A-/AAAA-Eintrag für den
Nameserver separat prüfen und bei Bedarf in Technitium anlegen.

Siehe [Technitium Docker-Umgebungsvariablen](https://github.com/TechnitiumSoftware/DnsServer/blob/master/DockerEnvironmentVariables.md).

## Optionale Installation der Dienste

Beim geführten Setup kann zwischen vorhandenen Diensten und einem neuen
Docker-Stack gewählt werden. Die Auswahl „vorhanden“ verwendet die bisherigen
Dienste und Netzwerke. Der neue Stack ist für einen freien Debian-Host gedacht.

Nach der Grundinstallation startet das Setup mit

```bash
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Wähle bei „Dienste verwenden“ die Option **2** für neue Dienste. Das Setup
fragt nach der DNS-Zone, zum Beispiel `home.arpa`, und der LAN-IPv4-Adresse.
Es prüft vorhandene Docker-Dienste, Netzwerke, lokale Routen und benötigte
Ports. Bei erkannten Konflikten wird abgebrochen. Es erstellt keine Ersatz-
Installation für bereits erkannte Dienste.

Der neue Stack unter `/opt/hnc-services` enthält Nginx Proxy Manager,
Technitium DNS und Step-CA. Die Images werden beim ersten Start heruntergeladen
und anschließend mit ihrem ermittelten Digest referenziert. Die Netze heißen
`nginx-proxy-manager_default` und `ca-dns`. Die DNS-Zone erhält Einträge für
`ns.<zone>` und `step-ca.<zone>` auf die gewählte LAN-Adresse. Für den
lokalen ACME-Zugriff ergänzt das Setup einen markierten Eintrag in
`/etc/hosts`. Der bestehende Certificate Manager wird mit Sicherung seiner
Konfigurationsdateien auf die neuen Dienste eingestellt.

Auf der gewählten LAN-Adresse werden DNS (TCP/UDP 53), Proxy (TCP 80/443) und
Step-CA (TCP 9000) veröffentlicht. Für NPM und Technitium bleiben die
Weboberflächen standardmäßig nur auf `127.0.0.1:81` und
`127.0.0.1:5380` erreichbar. Eine LAN-Freigabe dieser HTTP-Oberflächen muss
ausdrücklich bestätigt werden. HTTP überträgt Zugangsdaten ohne
Verschlüsselung. Für einen lokalen Zugriff von einem anderen Rechner eignet
sich beispielsweise ein SSH-Tunnel

```bash
ssh -N -L 18081:127.0.0.1:81 -L 15380:127.0.0.1:5380 BENUTZER@HOST
```

Danach sind die Oberflächen unter `http://127.0.0.1:18081/` und
`http://127.0.0.1:15380/` erreichbar. Firewall und DNS-Verteilung an die
Clients bleiben Aufgabe des Betreibers. Clients müssen der neuen Root-CA
vertrauen. Für den Zugriff auf das Dashboard mit Verwaltungsschlüssel HTTPS
einrichten.

Die erzeugten Zugangsdaten erscheinen nach erfolgreichem Abschluss im lokalen
Terminal. Das Verzeichnis `/opt/hnc-services` enthält auch private CA-Schlüssel
und geschützte Zugangsdaten. Es muss zusammen mit den Docker-Volumes sicher
gesichert werden. Die CA darf nach Verlust ihrer Schlüssel nicht stillschweigend
neu erzeugt werden.

Bei einem abgebrochenen Dienst-Setup bleiben bereits angelegte Daten erhalten.
Nach Behebung der Ursache kann ein eigener, markierter Stack fortgesetzt werden

```bash
sudo /opt/cert-manager/bin/provision-services.py --resume
sudo /opt/cert-manager/bin/install-debian.sh --setup
```

Beim zweiten Aufruf für den bereits eingerichteten Stack „vorhanden“ wählen.
Vor manueller Bereinigung die CA-Daten und Volumes sichern. Ein Löschen des
Stacks oder seiner Volumes kann die CA und ausgestellte Zertifikate dauerhaft
unbrauchbar machen.
