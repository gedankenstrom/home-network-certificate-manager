# Optionales externes HTTPS

Die lokale CA und ihre Erneuerung funktionieren weiterhin ohne Tailscale. Die Integration ist nach der Installation deaktiviert. Für jeden ausgewählten HTTP-Dienst wird ein eigener, dauerhaft gespeicherter Tailscale-Knoten angelegt. Serve ist im Tailnet erreichbar. Funnel macht den Dienst öffentlich im Internet erreichbar. HTTPS ersetzt keine Anmeldung am Dienst.

## Voraussetzungen

- Debian mit systemd und Docker sowie eine installierte HNCM-Host-Verwaltung.
- Ein Tailnet mit MagicDNS und HTTPS. Für Funnel müssen die entsprechenden Tailnet-Berechtigungen und Kontolimits passen.
- Ein vertrauenswürdiges lokales Python-Image für das kleine Weiterleitungsprogramm. Verwendbar ist beispielsweise das bereits installierte HNCM-Backend-Image anhand seiner unveränderlichen Image-ID.
- Ein einzeln freigegebener HTTP-Container oder ein erreichbares privates Netzwerkgerät. Verwaltung, CA, DNS und der gesamte Reverse-Proxy dürfen nicht freigegeben werden.

## Ziele vorbereiten

Die Administration legt `/etc/cert-manager/tailscale-targets.json` als root-eigene Datei mit Modus 0600 an. Es werden ausschließlich die hier aufgeführten Ziele und Ports akzeptiert. Die Image-ID lässt sich mit `docker inspect --format '{{.Image}}' <backend-container>` ermitteln. Die Beispielwerte müssen ersetzt werden.

```json
{
  "relay_image": "sha256:<64-stellige-image-id>",
  "targets": [
    {
      "container": "paperless-web",
      "ports": [8000],
      "local_url": "https://paperless.home.arpa"
    }
  ],
  "network_targets": [
    {
      "name": "raspberry-pi",
      "address": "192.168.1.42",
      "ports": [8080],
      "scheme": "http"
    }
  ]
}
```

Der ausgewählte Container muss laufen und ein eigenständiges Docker-Netzwerk unterstützen. Keine Host-Netzwerke oder gemeinsam genutzten Container-Netzwerk-Namensräume. Prüfe vor der Freigabe, ob der Port ausschließlich den gewünschten Dienst bedient und dessen Anmeldung eingerichtet ist. Nach einem Container-Neuaufbau muss die Freigabe entfernt und neu angelegt werden.

Für ein Gerät wie einen Raspberry Pi wird kein Agent auf dem Gerät benötigt. Der Manager muss dessen feste private IPv4-Adresse und den freigegebenen Port aus Docker erreichen können. Bei `scheme: "https"` prüft der Weiterleiter das Zertifikat mit den vertrauenswürdigen Systemzertifikaten des Relay-Images. Mit `tls_name` lässt sich der Zertifikatsname angeben, falls er von der IP-Adresse abweicht. Bei HTTP bleibt die Strecke zum Gerät unverschlüsselt. Nur den gewünschten Webdienst freigeben. Änderungen an einem bestehenden Ziel erfordern das Entfernen und erneute Anlegen der Freigabe.

## Optionale Erkennung und Aufnahme im Dashboard

Die geschützte Host-Konfiguration kann die automatische Docker-Erkennung mit `"docker_discovery": true` erlauben. Dann werden laufende, geeignete Container mit ihren in Docker deklarierten TCP-Ports angeboten. Ein deklarierter Port ist kein Nachweis für HTTP. Prüfe den Dienst vor der Freigabe. Die Erkennung ist standardmäßig deaktiviert und erlaubt Zugriff auf alle erkannten geeigneten Container. Für engere Kontrolle die einzelnen `targets` verwenden.

Die Host-Administration kann die Erkennung gezielt aktivieren. Der Befehl übernimmt vorhandene Einstellungen und ermittelt bei Bedarf die lokale Image-ID des Manager-Backends. Er erstellt keine HTTPS-Freigaben.

```bash
sudo python3 /opt/cert-manager/bin/configure-tailscale-discovery.py --enable
sudo python3 /opt/cert-manager/bin/configure-tailscale-discovery.py --status
```

Mit `--disable` lässt sich die automatische Erkennung abschalten. Freigaben, deren Ziele ausschließlich über die Erkennung erlaubt waren, werden bei der nächsten Host-Prüfung deaktiviert. Hinterlege benötigte Ziele vorher einzeln unter `targets`.

Für Netzwerkgeräte kann die Administration zusätzlich begrenzte Aufnahmebereiche hinterlegen. Beispiel für genau eine Adresse und einen Port

```json
"network_enrollment": [
  {"cidr": "192.168.1.42/32", "ports": [8080], "schemes": ["http"]}
]
```

Diese Einträge werden der bestehenden JSON-Konfiguration hinzugefügt. Danach kann ein Administrator passende Geräte im Dashboard eintragen und entfernen. Alternativ ist die freie Eingabe privater Ziele möglich. Die Aufnahme startet keine Freigabe. Es werden keine Netzwerkadressen oder Ports gescannt. Verwende möglichst einzelne Adressen und Ports. Insbesondere Verwaltungsoberflächen, Datenbanken und CA-Dienste dürfen nicht als Netzwerkziel freigegeben werden. Eingetragene Geräte werden mit der Tailscale-Zustandssicherung gesichert. Änderungen an den Host-Regeln gelten auch für bereits eingetragene Ziele bei weiteren Verwaltungsaktionen.

Die freie Eingabe privater IPv4-Ziele und lesende NPM-Zielvorschläge stehen standardmäßig im Dashboard bereit. Vorhandene explizite Einschränkungen bleiben erhalten. Bei bestehenden `network_enrollment`-Regeln gelten diese weiter, solange die Host-Administration die freie Eingabe nicht ausdrücklich erlaubt.

```bash
sudo python3 /opt/cert-manager/bin/configure-tailscale-network.py --allow-private
sudo python3 /opt/cert-manager/bin/configure-tailscale-network.py --status
```

Im freien Modus können Dashboard-Administratoren Adressen aus 10.0.0.0/8, 172.16.0.0/12 und 192.168.0.0/16 mit beliebigen HTTP(S)-Ports eintragen. Das umfasst auch interne Verwaltungsoberflächen. Prüfe jedes Ziel vor der Freigabe. Funnel erfordert weiterhin eine gesonderte Bestätigung. Es werden keine Dienste automatisch veröffentlicht. `--allow-private` ist nur bei einer bisher eingeschränkten Installation nötig, falls die Administration die Einschränkung aufheben möchte.

Beim Eintragen kann ein Name aus der vorhandenen Zertifikatsliste übernommen werden. IP-Adresse und Port müssen geprüft und angegeben werden, da sie nicht im Zertifikat stehen.

NPM-Zielvorschläge benötigen eine funktionierende NPM-Host-Konfiguration. Der lesende Zugriff wird bei Bedarf geprüft. Bei zuvor deaktivierten Vorschlägen kann die Administration sie wieder aktivieren

```bash
sudo python3 /opt/cert-manager/bin/configure-tailscale-network.py --enable-npm-suggestions
```

Die Auswahl übernimmt interne IPv4-Adresse, Port und Protokoll aus aktivierten NPM-Proxy-Hosts. Host-Regeln gelten weiterhin. DNS-Ziele und lokale Loopback-Adressen werden nicht vorgeschlagen. Die NPM-Zugangsdaten bleiben auf dem Host. Es wird keine Freigabe erstellt. Mit `--disable-npm-suggestions` lässt sich die Abfrage abschalten. Die Relay-Image-ID wird bei fehlender Vorgabe aus dem laufenden Manager-Backend ermittelt.

Mit `--restricted --confirm` gelten wieder die hinterlegten Aufnahmebereiche. Dabei können Freigaben deaktiviert werden, deren Ziele nur im freien Modus erlaubt waren. Prüfe und sichere die benötigten Regeln vorher.

Beim Update bestehender Installationen müssen die neuen Dateien und die beiden systemd-Einheiten installiert werden. Die Installation aktiviert nur den geschützten Steuerkanal, erstellt jedoch keine Tailscale-Knoten. Der Kanal kann mit `systemctl status cert-manager-tailscale.socket` geprüft werden.

## Verwendung

Das Zahnrad in der Tailscale-Übersicht öffnet die Einstellungen. Dort lassen
sich ein Namenspräfix hinterlegen. Neue Freigaben bevorzugen privates Serve.
Bestehende Knoten und öffentliche Freigaben bleiben unverändert. Funnel wird
für jede Freigabe einzeln bestätigt. Die Diagnose prüft Docker, das lokale Image,
die hinterlegte Konfiguration und den Status verwalteter Knoten.

Netzwerkbereiche, Ports, Docker-Erkennung und OAuth bleiben in der geschützten
Host-Konfiguration. Der Dialog zeigt die verfügbaren Regeln und den
Einrichtungsstatus ohne Zugangsdaten. Die Neustartregel wird durch Docker
verwaltet. Der Host-Timer prüft regelmäßig die Relay-Verbindung und Zielregeln.

1. Im Dashboard **Externes HTTPS** öffnen und die Integration aktivieren.
2. Das festgelegte Tailscale-Image bei Bedarf herunterladen. Hierfür ist Internetzugang nötig.
3. Ein freigegebenes Ziel auswählen und einen eindeutigen Gerätenamen vergeben.
4. Über den angezeigten Tailscale-Link anmelden. Die Anmeldung und Tailnet-Richtlinien werden bei Tailscale verwaltet. Der tatsächliche DNS-Name wird nach der Anmeldung ermittelt.
5. Serve auswählen oder Funnel nach ausdrücklicher Bestätigung aktivieren. Bei fehlenden Tailnet-Rechten die Tailscale-Verwaltung prüfen. HNCM ändert keine Tailnet-Richtlinien.
6. Öffentliche Funnel-Adressen prüft der Manager vom Host aus bis zu drei Minuten lang. Laut Tailscale kann die öffentliche DNS-Verteilung bis zu zehn Minuten dauern. Prüfe bei Bedarf später erneut. Private Serve-Adressen prüfst du über den angezeigten Link auf einem verbundenen Tailnet-Gerät.

Beim Deaktivieren werden verwaltete Freigaben zurückgesetzt und die zugehörigen Container gestoppt. Für das automatische Entfernen aus Tailscale ist ein OAuth-Zugang erforderlich. Der Manager gleicht Geräte-ID und Namen ab und löscht anschließend die lokale Identität. Bei einem API-Fehler bleiben die lokalen Daten für einen erneuten Versuch erhalten. Ohne OAuth kann ausdrücklich nur lokal entfernt werden. Der Tailscale-Eintrag muss dann gegebenenfalls manuell gelöscht werden.

### OAuth-Geräteverwaltung einrichten

Die Anmeldung erfolgt für jeden Tailscale-Knoten einzeln. Für das automatische Entfernen von Geräten kann die Host-Administration die OAuth-Verwaltung im Dashboard erlauben. Der Installationsassistent bietet diese Freigabe bei der Einrichtung an. Sie ist freiwillig und standardmäßig deaktiviert. Bei bestehenden Installationen kann die Host-Administration sie einmalig mit `sudo python3 /opt/cert-manager/bin/configure-tailscale-oauth-management.py` erlauben oder entziehen. Updates übernehmen die bestehende Freigabe. Ohne sie bleibt die Verwaltung auf dem Host. Zugangsdaten können nur über ein per HTTPS geöffnetes Dashboard eingegeben werden.

Unter „Tailscale-Einstellungen“ → „OAuth einrichten“ führt der Dialog zur Tailscale-Verwaltung. Erstelle dort einen OAuth-Client mit `devices:core` (Schreiben) und möglichst eingeschränkten Tags für die verwalteten Knoten. Der Manager prüft den Gerätezugriff vor dem Speichern. Die Berechtigung für das Löschen eines bestimmten Geräts lässt sich ohne Löschung nicht vollständig prüfen.

Alternativ können die Zugangsdaten auf dem Host in `/etc/cert-manager/tailscale-oauth.json` als root-eigene Datei mit Modus 0600 hinterlegt werden. Das Format lautet

```json
{
  "client_id": "DEINE_CLIENT_ID",
  "client_secret": "DEIN_CLIENT_SECRET",
  "tailnet": "-"
}
```

Der Zugang erlaubt Geräteverwaltung im Tailnet und ist entsprechend zu schützen. Zugangsdaten nicht in Git speichern. Das Entfernen im Dashboard löscht die lokale Konfiguration. Zum Widerrufen den OAuth-Client zusätzlich bei Tailscale löschen.

## Sicherung und Wiederherstellung

Die Tailscale-Identitäten enthalten private Schlüssel und sind in der normalen CA-Sicherung nicht enthalten. Die Integration zuerst im Dashboard deaktivieren. Anschließend mit einem öffentlichen age-Schlüssel separat verschlüsseln.

```sh
sudo python3 /opt/cert-manager/bin/tailscale-state-backup.py backup \
  --recipient 'age1…' --output /root/hncm-tailscale.tar.age
```

Den privaten age-Schlüssel getrennt aufbewahren. Die Sicherung und den Schlüssel geschützt kopieren. Die Host-Zielkonfiguration separat sichern. Eine Wiederherstellung verlangt ein leeres Ziel und den privaten age-Schlüssel auf dem wiederherstellenden Host. Bestehende Daten werden nicht überschrieben.

```sh
sudo python3 /opt/cert-manager/bin/tailscale-state-backup.py restore \
  --identity /geschuetzter/pfad/backup.key --input /geschuetzter/pfad/hncm-tailscale.tar.age \
  --confirm-restore
```

Vor der Wiederherstellung muss die frühere Instanz dauerhaft gestoppt sein. Dieselbe Knotenidentität darf nie gleichzeitig auf zwei Hosts laufen. Die Wiederherstellung startet keine Container und aktiviert keine Freigaben. Ziele und Image-ID prüfen, Integration aktivieren und das Gerät ausdrücklich starten. Danach die Betriebsart erneut auswählen. Den privaten Sicherungsschlüssel nach Gebrauch vom Host entfernen.

## Sicherheitsgrenzen

Der Backend-Container erhält keinen Docker-Socket. Ein eng begrenzter, root-seitiger Dienst verarbeitet nur festgelegte Aktionen. Jeder Knoten erhält ein eigenes internes Docker-Netz und einen lokalen, unprivilegierten TCP-Weiterleiter zum freigegebenen Ziel. Der Weiterleiter bindet nur an die Loopback-Adresse des Knotens. Die Tailscale-Container benötigen zusätzlich ausgehenden Netzwerkzugang. Docker und die geschützte Host-Konfiguration bleiben sicherheitskritisch.

Die Tailscale-Anmeldung kann einen freien Geräteslot benötigen. Öffentlich ausgestellte Zertifikatsnamen können in Certificate-Transparency-Protokollen erscheinen. Kontolimits, MagicDNS, HTTPS und Funnel-Berechtigungen werden von Tailscale bestimmt. Externe Zertifikate verwaltet Tailscale.

Weitere Informationen bieten die [Docker-Parameter](https://tailscale.com/docs/features/containers/docker/docker-params), [Serve](https://tailscale.com/docs/reference/tailscale-cli/serve) und [Funnel](https://tailscale.com/docs/features/tailscale-funnel).
