# Funktionsprüfung des Certificate Managers

Die aktuelle Bedienung und Abnahme sind in
[PKI-Betrieb und Migration](pki-betrieb-und-migration.md) beschrieben.

## Funktionsumfang

- Root-Verlängerung, Root-Rotation und Intermediate-Ausstellung erfolgen
  auf einem getrennten Signiersystem. Die Schlüssel bleiben geschützt.
- Das Dashboard prüft öffentliche CA-Ketten und vergleicht den Host-Plan.
  Vertrauensverteilung, Freigabe und Start werden getrennt bestätigt.
- Der Host verarbeitet den vollständigen verwalteten ACME-Bestand und den
  Agent separat. NPM-Zuordnungen und ausgelieferte HTTPS-Ketten werden geprüft.
- Der Wartungsschutz und das Journal unterstützen Rückweg und Wiederanlauf.
  Verschlüsselte Sicherungen benötigen eine unabhängige Prüfung.
- Der reguläre systemd-Timer prüft die automatische ACME-Erneuerung.

Die isolierten Integrationstests prüfen CA-Wechsel, DNS-01, NPM, Teilfehler
und Wiederherstellung. Ein erfolgreicher Laborlauf ersetzt keine Abnahme der
konkreten Produktionskonfiguration und keine Freigabe zur Migration.
