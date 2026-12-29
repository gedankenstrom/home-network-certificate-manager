# Geführte Migrationsprobe

Die Migrationsprobe im PKI-Labor verwendet die aktuelle Laborfreigabe.
Sie prüft zunächst den freigegebenen Wechsel mit Journal und Rückweg.
Danach folgen die PKI-Prüfungen mit getrennten CA-, Technitium- und
NPM-Testdiensten sowie die Wiederherstellungsprobe. Zum Abschluss werden
Plan und Freigabe erneut geprüft.

Im Test-Dashboard unter **Certificate Authority → PKI-Labor →
Geführte Migrationsprobe** die angezeigte Bestätigung eingeben.
Eine aktuelle Laborfreigabe ist erforderlich. Der Lauf kann mehrere Minuten
dauern. Bei einem offenen Journal versucht der Controller den Labor-Rückweg.
Ein fehlgeschlagener Rückweg erfordert eine Prüfung des geschützten
Laborjournals.

Die Probe ändert ausschließlich registrierte Laborressourcen. Die gesonderte
Host-Ausführung und ihr Rückweg sind in [PKI-Betrieb und Migration](pki-betrieb-und-migration.md)
beschrieben. Die Freigabe im Dashboard allein startet keine Umstellung.

## Rückweg nach teilweiser Erneuerung

Der isolierte Integrationstest kann nach dem ersten erfolgreich erneuerten
Zertifikat einen Fehler auslösen. Er stellt die Labor-CA und die einzeln
gesicherten ACME-Domain-Verzeichnisse zurück, importiert die alten Zertifikate erneut in NPM und prüft
HTTPS für beide Testdomains. Der Labor-Gesamttest enthält diese Probe.

Die Domain-Sicherung enthält private Schlüssel. Ihr Manifest wird vor der
Wiederherstellung gegen die gespeicherte Prüfsumme geprüft. Bei einer
Unterbrechung bleiben ersetzte Verzeichnisse zur Prüfung erhalten. Der
Aufrufer muss konkurrierende ACME-Aufträge ausschließen und die Prüfsumme
außerhalb der Sicherung geschützt aufbewahren. Die Wiederherstellung des
NPM-Deployments und die HTTPS-Prüfung erfolgen getrennt.

Der Fehlerlauf verwendet zusätzlich ein dauerhaft geschriebenes
Migrationsjournal. Es hält den Beginn jeder Erneuerung und die geprüften
Domains fest. Bei einem Fehler wird zuerst die CA zurückgestellt, danach
werden die begonnenen Zertifikate wiederhergestellt und geprüft. Ein
unterbrochener Rückweg kann mit demselben Plan und passenden, idempotenten
Wiederherstellungsfunktionen fortgesetzt werden.

Die Laborprobe verwendet getrennte Dienste. Der Host-Start benötigt eine
gesonderte Freigabe und Bestätigung.

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 \
  python3 bin/pki-integration-smoke.py --apply --rollback-drill
```

Mit `TEST` bestätigen. Erwartet wird `PKI_BATCH_RUECKWEG_LABOR_OK`.
Diese Probe verwendet ausschließlich getrennte Testdienste. Der Host-Rückweg erfordert die vorbereitete und freigegebene Host-Konfiguration.
# Prüfung der NPM-Zuordnung beim Rückweg

Die isolierte Rückwegprobe prüft vor der Migration, ob jede Domain genau einem
Proxy-Host und einem exklusiv verwendeten NPM-Zertifikat zugeordnet ist. Die
IDs werden mit dem Laborplan verknüpft. Bei geänderten oder gemeinsam genutzten
Zuordnungen stoppt die Probe vor der Wiederherstellung der ACME-Dateien oder
dem erneuten Deployment. Eine produktive Umstellung bleibt gesperrt.
