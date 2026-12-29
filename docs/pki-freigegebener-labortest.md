# Freigegebener CA-Wechsel im Labor

Der Selbsttest erstellt eine neue Step-CA unter einem eindeutigen
`/root/hnc-pki-lab-execution-*` Verzeichnis. Er prüft die Freigabe mit einer
verschlüsselten CA-Sicherung, wechselt die Labor-CA und prüft HTTPS.
Anschließend stellt er die ursprüngliche CA wieder her. Ein zweiter Lauf
simuliert einen Fehler nach dem Wechsel und prüft ebenfalls den Rückweg.

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-approved-lab-selftest.py
```

Mit `LABOR` bestätigen. Docker, OpenSSL, age und age-keygen werden benötigt.
Docker kann das Step-CA-Image laden. Die übrigen Snapshot-Bereiche enthalten
für diesen Test Platzhalter. Für NPM, DNS und ACME dient der separate
PKI-Gesamttest.

Bei Erfolg werden der neue Testcontainer und seine Dateien entfernt. Bei
einem Fehler bleibt der geschützte Laborstand zur Prüfung erhalten. Die
Ausgabe nennt seinen Pfad. Die produktive CA wird nicht angesprochen.

Der Ausführungshelfer akzeptiert ausschließlich eigens benannte,
markierte Laborinstanzen. Eine produktive CA-Umstellung ist weiterhin
gesperrt.
