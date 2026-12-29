# Host-Wechseladapter

Der Host-Adapter bereitet den Wechsel einer Step-CA mit Standardpfaden vor.
Er prüft den freigegebenen Plan, die laufende CA, den Kandidatenschlüssel und
das Dienstpasswort. Vor Änderungen schreibt er ein dauerhaftes Journal.
Bei einem Fehler im CA-Wechsel stellt er die ursprüngliche Konfiguration
wieder her und prüft HTTPS und ACME.

Der Adapter darf nicht separat als vollständige Migration eingesetzt werden.
Die [geführte PKI-Umstellung](pki-ausfuehrung.md) verbindet ihn mit der
Zertifikatserneuerung und dem Rückweg. Die produktive Ausführung erfordert
eine gesonderte Einrichtung und Freigabe.

## Prüfung auf der Test-VM

Der folgende Test erstellt eine neue isolierte Labor-CA und verwendet
ausschließlich deren Dateien und Container. Er prüft den Host-Adapter
mit erfolgreichem Wechsel, simuliertem HTTPS-Fehler und einem abrupten
Prozessabbruch. Docker, OpenSSL, age und age-keygen werden benötigt.

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 \
  python3 bin/pki-approved-lab-selftest.py --host-switch
```

Mit `LABOR` bestätigen. Erwartet wird `PKI_HOST_WECHSEL_LABOR_OK`.
Bei einem Fehler bleiben geschützte Labordateien zur Diagnose erhalten.
Der Test prüft noch keinen produktiven Zertifikats-Batch.
