# Geführte PKI-Umstellung

Der Host-Koordinator verbindet CA-Wechsel, gezielte ACME-Erneuerung,
NPM-Zuordnung, Host-Agent und Rückweg. Der normale Erneuerungsdienst wird
während der Migration gesperrt. Ein root-geschütztes Journal hält die
angefangenen Schritte fest. Nach einem Fehler oder Neustart wird der Rückweg
versucht. Bei einer fehlgeschlagenen Wiederherstellung bleiben Journal und
Wartungssperre zur Prüfung erhalten.

## Grenzen und Voraussetzungen

- Unterstützt werden die Standardpfade einer lokalen Step-CA und eindeutig
  zugeordnete NPM-Proxy-Hosts mit jeweils einem Domain-Zertifikat.
- Der freigegebene Plan muss den gesamten verwalteten ACME-Bestand umfassen.
  Der Host-Agent wird separat ergänzt. Maximal 100 Zertifikate einschließlich
  Agent werden verarbeitet.
- Der neue Intermediate-Schlüssel muss zum vorgeschlagenen Zertifikat passen
  und mit dem CA-Dienstpasswort entschlüsselbar sein. Schlüssel bleiben auf dem
  Host. Den Root-Schlüssel benötigt die Ausführung nicht.
- Verschlüsselte Sicherung und Wiederherstellung müssen zuvor unabhängig
  geprüft sein. Bei neuem Root-Vertrauen muss der neue Anker auf allen
  betroffenen Geräten installiert sein. Die Freigabe dokumentiert die
  Bestätigung des Bedieners und prüft die Geräte nicht selbst.
- Ein Wartungsfenster und ein unabhängiger Host-Zugang sind erforderlich.
  Der Wechsel kann CA, Proxy und Dashboard zeitweise unterbrechen.

## Einrichtung und Bedienung

Die Ausführung ist standardmäßig gesperrt. Die Vorlagen
`cert-manager-pki-migrate.service.example` und
`cert-manager-pki-recovery.service.example` unter `systemd/` müssen nach
Prüfung auf dem Host gesondert installiert werden. Der Recovery-Dienst muss
für den Systemstart aktiviert sein. Die Freigabeschnittstelle ist in
[Produktionsfreigabe](pki-produktionsfreigabe.md) beschrieben.

`/etc/cert-manager/pki-production/migration.json` muss ausschließlich root
gehören und Modus 0600 haben. Sie enthält `step_directory`, `container`,
`ca_url`, `candidate_key` und `password_file`. Die Werte müssen zur tatsächlich
laufenden CA passen. Die getrennte `config.json` der Freigabeschnittstelle
enthält dieselben Werte für `step_directory`, `container` und `ca_url`.
Kandidatschlüssel und Passwortdatei müssen ebenfalls root-geschützt sein.

Nach erfolgreicher Laborprüfung und gesonderter Einrichtung den Host-Plan
prüfen, die Vertrauensverteilung bestätigen und die Freigabe dokumentieren.
Im Produktivstatus zeigt „Ausführungsstatus prüfen“ den freigegebenen
Plan-Fingerabdruck, sofern die Host-Voraussetzungen erfüllt sind. Erst die
separate Eingabe `EXECUTE <Plan-SHA-256>` fordert die Ausführung an.
Alternativ kann ein root-Bediener auf dem installierten Host
`/opt/cert-manager/bin/pki-host-execute.py request` mit Python aufrufen.
Der Dienst prüft den Plan vor der Änderung erneut.

Bei einer Störung den Host-Zugang verwenden und die Dienste sowie das Journal
prüfen. Die Wiederherstellung kann mit
`sudo systemctl start cert-manager-pki-recovery.service` erneut angefordert
werden. Wartungssperre und Journal nicht manuell löschen. Ein erfolgreicher
Laborlauf ersetzt keine Prüfung der konkreten Host-Konfiguration.

## Isolierte Prüfung

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-integration-smoke.py \
  --apply --rollback-drill --coordinator-drill --systemd-agent
```

Mit `TEST` bestätigen. Der Test erstellt getrennte Laborcontainer und prüft
den Koordinator mit simuliertem Batch-Fehler, ACME-, NPM- und Agent-Rückweg.
Für Host-Pfade und Systemd-Dienste zusätzlich den Host-Adapter-Labortest mit
`--host-adapter-drill` verwenden. Die konkrete Host-Konfiguration muss
gesondert geprüft werden.
# Fehleranzeige bei einer zurückgesetzten Erneuerung

Der ACME-Client kann sensible Angaben ausgeben. Die Erneuerung erfasst seine
Ausgabe ausschließlich im Arbeitsspeicher und gibt bei einem Fehler nur eine
festgelegte Kategorie und den Exit-Code weiter. Das Migrationsjournal bewahrt
die Kategorie für die Ergebnisanzeige nach dem Rückweg auf. Unbekannte Werte
werden an der Host- und API-Grenze verworfen. Die Kategorie ist ein Hinweis aus
der Client-Ausgabe und ersetzt bei unklaren Fehlern keine Host-Diagnose.

Ein älterer Rückweg kann keinen solchen Hinweis enthalten. Die Oberfläche zeigt
dann an, dass die Ursache nicht erfasst wurde. Eine erfolgreiche
Wiederherstellung bestätigt den alten Zustand und die geprüften Dienste.
Eine erneute Umstellung erfordert eine neue Freigabe.
