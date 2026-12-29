# Echter Neustarttest der Test-VM

Voraussetzung ist die installierte Systemd-Laborvorlage aus
[Labor-Journal](pki-labor-journal.md). Die Vorbereitung erstellt eine eigene
Labor-CA, aktiviert nur deren Systemd-Instanz und lässt nach einem simulierten
Prozessabbruch ein offenes Journal zurück.

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-approved-lab-selftest.py --stage-reboot
```

Nach Bestätigung mit `LABOR` auf `PKI_NEUSTART_BEREIT` warten. Die Ausgabe
enthält die Instanz-ID und die Befehle zum Abschließen oder Abbrechen.
Die Vorbereitung startet den Host nicht neu.

Ein Neustart unterbricht alle Dienste und SSH-Verbindungen der VM. Nur die
Test-VM in einem geeigneten Wartungsfenster neu starten. Danach den ausgegebenen
`finish`-Befehl ausführen. Er prüft die geänderte Boot-ID, den Systemd-Lauf,
die ursprüngliche Konfiguration und HTTPS. Bei Erfolg entfernt er die
Laborinstanz und deaktiviert ihren Dienst.

Mit dem ausgegebenen `abort`-Befehl lässt sich der Versuch vorher beenden.
Bei einem Fehler bleibt der geschützte Laborstand zur Prüfung erhalten.
