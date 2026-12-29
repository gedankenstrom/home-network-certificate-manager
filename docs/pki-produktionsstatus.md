# Produktivstatus der CA-Migration

Der Bereich „Produktivstatus“ zeigt einen kurzlebigen Prüfbericht des
Host-Agents. Ohne gültigen Bericht bleibt die Anzeige auf „nicht verfügbar“.
Die Anzeige startet keine Migration und erneuert keine Zertifikate.

## Bericht erstellen

Ein Administrator kann nach der dokumentierten
[Produktionsfreigabe](pki-produktionsfreigabe.md) einen Bericht erstellen.
Das Werkzeug prüft die Freigabe und den Plan erneut, vergleicht die bisherige
Root CA mit der angegebenen CA-Konfiguration und prüft Mount, HTTPS und ACME.
Die Zuordnung der HTTPS-Adresse zum Container muss unabhängig geprüft werden.
Eine erfolgreiche Prüfung ersetzt weder die Wiederherstellungsprobe noch die
Bestätigung der Vertrauensverteilung auf den Geräten.

Das Verzeichnis `/etc/cert-manager/pki-status` muss root gehören und für die
Gruppe des Host-Agents lesbar und durchsuchbar sein. Es darf für Gruppe und
andere nicht schreibbar sein. Die Berichtsdatei wird atomar mit Modus 0640
erstellt. Der Bericht ist höchstens fünf Minuten und längstens bis zum Ablauf
der Freigabe gültig.

```bash
sudo python3 bin/pki-publish-production-status.py \
  --plan /root/pki-input/production-plan.json \
  --approval /root/pki-input/approval.json \
  --step-directory /pfad/zur/step-konfiguration \
  --container step-ca \
  --ca-url https://step-ca.example.internal:9000
```

Die Pfade und die Adresse müssen zur eigenen Installation passen. Der
Host-Agent benötigt Lesezugriff auf den Bericht. Nach Ablauf muss er durch
erneute Prüfung neu erstellt werden. Ein CA-Wechsel und dessen Rückweg sind
wird über den getrennt bestätigten Host-Ausführungsdienst abgewickelt. Siehe
[PKI-Betrieb und Migration](pki-betrieb-und-migration.md).

## Freigabe über das Dashboard

Der optionale Freigabedienst verarbeitet ausschließlich eine Vorschau und die
Bestätigung eines bereits auf dem Host vorbereiteten Plans. Er führt keine
CA-Umstellung aus. Die Vorbereitung und Wiederherstellungsprobe erfolgen nach
der [Produktionsfreigabe](pki-produktionsfreigabe.md) auf getrennten Systemen.
Dashboard-Benutzer mit Zugriff auf diese Funktion dürfen die Freigabe
bestätigen. Der Host prüft den Plan und den Sicherungsnachweis erneut.

Für den Dienst werden folgende Dateien benötigt

- `/etc/cert-manager/pki-production/config.json` mit den Schlüsseln
  `step_directory`, `container` und `ca_url`
- `/etc/cert-manager/pki-production/production-plan.json` mit dem vorbereiteten Plan
- `/etc/cert-manager/pki-status` als root-eigenes Verzeichnis mit Lese- und
  Suchrecht für die Gruppe `cert-manager`

Das Verzeichnis `pki-production` muss root gehören und Modus 0700 haben.
Konfiguration und Plan müssen root gehören und Modus 0600 haben. Der Plan
verweist auf die geschützten Eingaben gemäß Produktionsfreigabe. Die
HTTPS-Adresse muss unabhängig dem angegebenen CA-Container zugeordnet sein.
Alle vom Root-Dienst ausgeführten Programmdateien müssen root gehören und
dürfen für den Dienstbenutzer nicht schreibbar sein.

Beispiel für die Host-Konfiguration mit installationsabhängigen Werten

```json
{
  "step_directory": "/pfad/zur/step-konfiguration",
  "container": "step-ca",
  "ca_url": "https://step-ca.example.internal:9000"
}
```

Nach Einrichtung der geschützten Dateien können Administratoren die Vorlagen
aus `systemd/` als `cert-manager-pki-approval.socket` und
`cert-manager-pki-approval@.service` unter `/etc/systemd/system/` installieren.
Die Vorlagen werden bewusst nicht automatisch aktiviert. Vor der Aktivierung
Pfade, Berechtigungen und die Zuordnung der HTTPS-Adresse prüfen.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cert-manager-pki-approval.socket
```

Im Dashboard unter „Certificate Authority“ den Host-Plan prüfen. Die
angezeigten Fingerabdrücke unabhängig vergleichen. Bei einem Root-Wechsel muss
die Verteilung des neuen Vertrauensankers zuvor erfolgt sein. Die eingegebenen
Bestätigungen dokumentieren die Freigabe für eine Stunde. Der anschließend
veröffentlichte Prüfbericht gilt höchstens fünf Minuten. Bei Ablauf kann
erneut geprüft und bestätigt werden. Der Fortschrittsabgleich zeigt keine
ausgeführte Umstellung an.

## Isolierter Dashboard-Test

Auf der Test-VM muss die Labor-CA unter `/root/hnc-pki-lab` laufen und auf
ihren ursprünglichen Root-Zertifikaten stehen. Das Test-Dashboard verwendet
einen synthetischen Sicherungsnachweis und den gleichen Freigabehandler.
Es prüft die Labor-CA per HTTPS und ACME. Es verwendet den lokalen
Laborkontrollsocket und prüft damit noch nicht die systemd-Socket-Aktivierung
des Produktionsdienstes.

```bash
sudo -H python3 bin/pki-lab.py status
sudo -H python3 bin/pki-ui-test.py start
```

Nach dem Test entfernt `sudo -H python3 bin/pki-ui-test.py stop` die
Dashboard-Container und das Testnetz. Geschützte Testdateien werden archiviert.
Die Labor-CA bleibt bestehen.
