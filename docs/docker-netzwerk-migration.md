# Bestehendes Docker-Netz auf getrennte IP-Bereiche umstellen

Diese Anleitung betrifft bestehende Installationen mit einem gemeinsam genutzten
`ca-dns`-Netz. Die geführte Neuinstallation richtet den dynamischen Bereich
bereits ein. Ein Update des Certificate-Manager-Stacks verändert ein externes
Docker-Netz nicht.

## Ursache und Ziel

Docker kann freie Adressen aus dem dynamischen Bereich vergeben, während ein
Dienst mit fester IP gestoppt ist. Eine feste Adresse im Compose-Stack allein
schließt sie nicht aus der dynamischen Vergabe aus. Ein Konflikt kann die
DNS-01-Prüfung der Step-CA unterbrechen.

Plane ein freies Subnetz und einen dynamischen Teilbereich außerhalb der
festen Dienstadressen. Das folgende Beispiel dient nur zur Veranschaulichung.
Vor Ort müssen die bestehenden Adressen und Routen berücksichtigt werden.

| Einstellung | Beispiel |
| --- | --- |
| Subnetz | `172.30.0.0/16` |
| Gateway | `172.30.0.1` |
| Step-CA | `172.30.0.2` |
| Certificate-Manager-Backend | `172.30.0.3` |
| Technitium | `172.30.0.4` |
| Dynamischer Bereich (`IPRange`) | `172.30.128.0/17` |

Die drei Dienste benötigen passende feste IPs in ihren jeweiligen
Compose-Konfigurationen. Step-CA muss Technitium für die DNS-01-Prüfung
erreichen. Bei Step-CA die Resolver-Konfiguration und gegebenenfalls den
Docker-Eintrag `dns:` prüfen. Ein Containername als Resolver genügt nicht
für Optionen, die eine IP-Adresse erwarten.

## Vor der Umstellung

1. Wartungsfenster vereinbaren. Beim Austausch des Netzes können DNS,
   CA und Certificate Manager vorübergehend ausfallen. Auch Clients, die
   Technitium nutzen, können betroffen sein.
2. Docker-Netze, Host- und VPN-Routen auf Überschneidungen prüfen.
3. Alle angeschlossenen Container und ihre festen IPs, Aliase, zusätzlichen
   Netze und DNS-Einstellungen erfassen. Auch gestoppte Container auf
   Referenzen prüfen.
4. Portainer-Stack-Dateien, Stack-Variablen, Netzwerkkonfiguration und
   Dienst-Daten sichern. Sicherungen können Zugangsdaten enthalten und
   gehören in ein nur für Administratoren lesbares Verzeichnis.
5. Prüfen, dass die Stacks das Netz unter demselben Namen als extern
   verwenden oder die zuständige Netzdefinition gezielt angepasst werden kann.
   Den Rückweg vor Beginn festlegen.

Lesende Prüfungen auf dem Docker-Host

```bash
sudo docker network inspect ca-dns --format '{{json .IPAM.Config}}'
sudo docker network inspect ca-dns \
  --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{println}}{{end}}'
sudo docker inspect step-ca technitium-dns-server \
  --format '{{.Name}} DNS={{json .HostConfig.Dns}}'
ip route
```

Die Namen an die eigene Installation anpassen. Vollständige Compose-Dateien,
Container-Inspektionen und Umgebungsvariablen können Geheimnisse enthalten.
Solche Ausgaben nicht ungeprüft veröffentlichen.

## Kontrollierter Wechsel

Docker kann den IP-Bereich eines bestehenden Bridge-Netzes nicht in-place
ändern. Der Austausch erfordert eine geplante Unterbrechung der angeschlossenen
Dienste.

1. Änderungen und automatische Stack-Deployments während des Wartungsfensters
   pausieren. Die gesicherte Ausgangskonfiguration prüfen.
2. Die angeschlossenen Container kontrolliert vom alten Netz trennen.
   Nur wenn keine Endpunkte mehr verbunden sind, das Netz ersetzen.
3. Das Netz mit dem bisherigen Subnetz und Gateway sowie einem davon getrennten
   dynamischen Bereich neu anlegen. Beim Beispiel oben wäre das
   `--subnet 172.30.0.0/16 --gateway 172.30.0.1 --ip-range 172.30.128.0/17`.
   Bestehende Netzoptionen und gegebenenfalls Labels berücksichtigen.
4. Dienste mit ihren ursprünglichen festen IPs und Aliasen wieder verbinden.
   Zuerst Technitium, dann Step-CA und das Backend prüfen. Zusätzliche Netze
   und persistente Volumes beibehalten. In Portainer kontrollieren, dass die
   gespeicherten Stack-Definitionen dieselben IPs und Netzwerke verwenden.

Die Schritte müssen zur jeweiligen Stack-Verwaltung passen. Kein
`docker compose down -v` verwenden. Bei abweichenden Netzoptionen,
zusätzlichen Teilnehmern oder fehlenden Sicherungen die Umstellung pausieren.

## Prüfung danach

- `IPRange` und feste IPs mit den obigen Inspektionsbefehlen kontrollieren.
- Dashboard über HTTPS öffnen und im Dashboard CA, ACME, Technitium und
  Nginx Proxy Manager prüfen.
- Ein temporäres Testzertifikat per DNS-01 ausstellen, HTTPS prüfen, gezielt
  erneuern und den NPM-Upload prüfen. Anschließend die Testeinträge entfernen.
- Host-Agent und Erneuerungs-Timer kontrollieren.

```bash
systemctl is-active cert-manager-host-agent.service cert-manager-renew.timer
systemctl show cert-manager-renew.service -p Result -p ExecMainStatus
```

Der erfolgreiche Timer-Status belegt die geplante Prüfung. Eine tatsächliche
automatische Erneuerung ist erst nach einem fälligen Lauf nachgewiesen.

## Rückweg

Bei Fehlern weitere Deployments stoppen. Falls das neue Netz bereits erstellt
wurde, seine Endpunkte kontrolliert trennen und das Netz anhand der Sicherung
mit der ursprünglichen IPAM-Konfiguration wiederherstellen. Die Container mit
ihren ursprünglichen IPs, Aliasen und weiteren Netzanschlüssen verbinden oder
über die gesicherten Stack-Definitionen wiederherstellen. Danach DNS, CA,
Dashboard und NPM prüfen. Die ursprüngliche Konfiguration kann weiterhin das
IP-Konfliktrisiko enthalten. Bei unbekannten Endpunkten oder fehlgeschlagener
Wiederherstellung nicht weiter löschen und die Sicherung zur Diagnose nutzen.
