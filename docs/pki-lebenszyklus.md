# CA-Lebenszyklus und Migrationslabor

Die Anleitung [PKI-Betrieb und Migration](pki-betrieb-und-migration.md) beschreibt
Vorbereitung, Freigabe und Rückweg.

## Überwachung

Die CA-Ansicht zeigt Laufzeit, Signaturkette und Warnungen für Root und
Intermediate CA. Die Prüfung verwendet für beide Zertifikate 365 Tage als
Warnschwelle und 90 Tage als kritische Schwelle. Fehlende, abgelaufene oder
noch nicht gültige Zertifikate werden kritisch gemeldet.
Läuft die Intermediate CA mindestens 24 Stunden nach der Root CA ab, wird
zusätzlich gewarnt. Die effektive Vertrauensdauer endet spätestens mit der
Root CA, auch bei kleineren Abweichungen.

Der systemd-Timer prüft zusätzlich stündlich. Bei einer Neuinstallation mit
abgeschlossenem Setup wird er aktiviert. Bei einem bestehenden System nach
der Installation prüfen und gegebenenfalls aktivieren.

```bash
sudo systemctl enable --now cert-manager-pki-monitor.timer
sudo systemctl start cert-manager-pki-monitor.service
sudo journalctl -u cert-manager-pki-monitor.service --no-pager
```

Die Ergebnisse stehen im Journal. Es werden keine E-Mails oder externen
Benachrichtigungen versendet. Der Prüfprozess liest die öffentlichen
CA-Dateien aus der Konfiguration unter `/opt/cert-manager/.env`. Für abweichende
Installationspfade können `--config`, `--root` und `--intermediate` verwendet
werden. Ein systemd-Drop-in kann dazu `ExecStart` überschreiben.

## Migration vorbereiten

In der CA-Ansicht lassen sich die vorgeschlagenen öffentlichen Root- und
Intermediate-Zertifikate im PEM-Format auswählen. Die Prüfung kontrolliert
Signatur, Gültigkeit und CA-Eigenschaften und zeigt eine Checkliste. Ein
geänderter Root-Fingerabdruck erfordert die separate Verteilung des neuen
Vertrauensankers. Private Schlüssel dürfen nicht hochgeladen werden.

Die Vorschau verändert keine CA. Die Checkliste ist eine Planungshilfe und
führt keine Produktionsmigration aus.

## Isoliertes Migrationslabor

Das Labor erzeugt zwei neue Test-CAs in einem privaten Verzeichnis und startet
einen eigenen Step-CA-Container mit einem zufälligen, nur lokal gebundenen
Port. Es benötigt Docker, OpenSSL, Python 3 und ausreichend Platz für das
Smallstep-Image. Es ist für einen Testhost vorgesehen. Die bestehende CA und
deren Vertrauensspeicher werden nicht geändert.

Aus dem Projektverzeichnis mit einem Benutzer mit Docker-Zugriff ausführen
oder bei Bedarf `sudo -H` voranstellen. Ein vorhandenes Laborverzeichnis wird
nicht überschrieben.

```bash
sudo -H python3 bin/pki-lab.py init
sudo -H python3 bin/pki-lab.py plan
```

Die Vorschau zeigt den Fingerabdruck der neuen Root CA. Der Wechsel wird
erst nach Eingabe dieses vollständigen Fingerabdrucks ausgeführt.

```bash
sudo -H python3 bin/pki-lab.py migrate --apply
sudo -H python3 bin/pki-lab.py status
```

Bei fehlgeschlagener HTTPS-Prüfung versucht das Programm, die gesicherte
Laborkonfiguration wiederherzustellen. Ein bestätigter manueller Rückweg ist
mit der bei der Migration ausgegebenen Sicherungs-ID möglich.

```bash
sudo -H python3 bin/pki-lab.py rollback --backup SICHERUNGS_ID
sudo -H python3 bin/pki-lab.py down
```

`down` entfernt nur den zugeordneten Laborcontainer nach Bestätigung. Das
Laborverzeichnis samt privaten Testschlüsseln bleibt erhalten und muss nach
Abschluss bei Bedarf sicher entfernt werden. Mit `--directory` kann ein
anderes Verzeichnis direkt im Home-Verzeichnis mit Präfix `hnc-pki-lab`
gewählt werden.

## Grenzen und Vorbereitung für Produktion

Das Labor prüft den CA-Wechsel und den HTTPS-Rückweg. Es migriert keine
verwalteten Host-Zertifikate und verteilt keine Vertrauensanker. Ein
ein produktiver CA-Wechsel erfordert die separate Host-Einrichtung und Freigabe.

## Dashboard im Labor testen

Auf der Test-VM kann ein separates Dashboard an die Labor-CA angebunden werden.
Es ist ausschließlich auf `127.0.0.1:18088` erreichbar und verwendet ein eigenes
Testkonto. NPM und Technitium werden dabei nicht angebunden. Deren Status kann
deshalb als nicht erreichbar erscheinen.

```bash
sudo -H python3 bin/pki-ui-test.py start
```

Das Passwort wird interaktiv abgefragt. Für den Zugriff einen SSH-Tunnel zum
Testhost öffnen und den lokalen Port 18088 weiterleiten. Im Dashboard unter
„Certificate Authority“ die CA-Prüfung und die Migrationsvorschau testen.
Für die Vorschau können die öffentlichen Zertifikate auch über die
Download-Schaltflächen der CA-Ansicht bezogen werden.

Der Bereich „Laborwechsel“ steht nur in diesem Test-Dashboard zur Verfügung.
Er startet den Wechsel nach Eingabe des Root-Fingerabdrucks und zeigt den
Fortschritt. Der Rückweg erfordert die angezeigte Bestätigung mit Sicherungs-ID.
Der lokale Controller akzeptiert nur Aktionen für das feste Labor unter
`/root/hnc-pki-lab`. Er ist für den Test vorgesehen.

Bei einem Update eines bereits laufenden Test-Dashboards zuerst das neue Paket
entpacken, dann `stop` und anschließend `start` ausführen. Beim Stopp werden
die geschützten Dateien in ein neues Archivverzeichnis verschoben.

```bash
sudo -H python3 bin/pki-ui-test.py stop
```

Der Stopp entfernt die Testcontainer und das Testnetz und trennt die Labor-CA
von diesem Netz. Images und geschützte Testdateien bleiben erhalten.

Vor einem produktiven Root-Wechsel müssen neue und alte Vertrauensanker
überlappend auf den Geräten verfügbar sein. Root-Schlüssel geschützt und
möglichst offline halten. CA-Konfiguration, Schlüssel, Datenbank und
Erneuerungszustand sichern, Wiederherstellung testen und Zertifikate
schrittweise erneuern. Ein Root-Wechsel erfordert eine ausdrückliche
Freigabe und einen abgestimmten Rückweg.

Weitere Hinweise enthält die
[Smallstep-Dokumentation für den Produktionsbetrieb](https://smallstep.com/docs/step-ca/certificate-authority-server-production/).
