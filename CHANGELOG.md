# Änderungsverlauf

## v0.7.0-rc.2 – Release Candidate

- Geführte Einrichtung und Prüfung verschlüsselter Sicherungen verbessert.
- Sicherungsdownload und CA-Planprüfung nach Unterbrechungen fortsetzbar.
- Öffentliche Sicherungsschlüssel werden bei der Einrichtung bewusst ausgewählt.
- Offline-Prüfwerkzeug und Installationspaket aktualisiert.

Siehe [Release Notes](docs/release-notes-v0.7.0-rc.2.md).

## v0.7.0-rc.1 – Release Candidate

- Geführte Verwaltung der Zertifizierungsstellen mit einheitlichen Karten,
  öffentlichen Downloads, Fingerabdrücken und verständlicher Fehlerhilfe.
- Getrennte Erneuerung der Zwischenstelle, Verlängerung der Root mit
  bestehendem Schlüssel und Rotation mit neuem Root-Schlüssel.
- Offline-Signierung mit Intermediate-CSR und plattformspezifischen Anleitungen.
- Prüfung des verwalteten Zertifikatsbestands, erneute ACME-Ausstellung und
  Bereitstellung im Nginx Proxy Manager mit Wiederherstellungsjournal.
- Verschlüsselte Sicherungen, signierte Nachweise und isolierte
  Wiederherstellungs- und Migrationstests.
- Verbesserte Einrichtung, Statusanzeige und Prüfung verknüpfter Dienste.

Der Release Candidate ist für die Erprobung vorgesehen. Hinweise zu
Einschränkungen stehen in den [Release Notes](docs/release-notes-v0.7.0-rc.1.md).
