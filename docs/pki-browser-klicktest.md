# Browser-Klicktest

Der Test verwendet Chromium mit Playwright. Er öffnet ausschließlich lokale
Testseiten und ersetzt alle API-Aufrufe durch simulierte Antworten. Es werden
keine echten CA-, NPM- oder DNS-Dienste verändert. Die temporären
Testzertifikate und Schlüssel werden nach dem Lauf entfernt.

## Geprüfte Bedienwege

- Anmeldung mit falschen und richtigen Eingaben, Abmeldung
- Übersicht, Navigation, Aktualisierung und alle Hauptbereiche
- Beide CA-Karten, Details, Kopieren und Downloads samt Dateiinhalten
- Ablehnung eines Downloads mit falschem Fingerabdruck
- Infrastrukturprüfung, separater Zwischenstellen-Assistent und vollständiger
  Erneuerungsassistent mit Sicherungsbestätigung, Fortschritt und Rückweg
- Root-Wechsel mit zusätzlicher Vertrauensbestätigung und Root-Download
- Manueller Import, Ablehnung einer Schlüsseldatei und Fehler beim Vorbereiten
- Offline-Anleitungen für macOS, Windows und Linux sowie Root-Verlängerung,
  Rotation und Ersteinrichtung, einschließlich CSR-Download und Kopieraktionen
- Expertenbereich und bestätigte Laboraktionen einschließlich Rückweg
- Zertifikatsausstellung, Erneuerung, Löschbestätigung und Dienstlinks
- ACME, Systemstatus, Einstellungen, HTTPS-Einrichtung und Aktivierung
- Schmale Ansicht mit 390 Pixel Breite

Der Lauf wurde am 29.12.2026 gegen die öffentlichen Dateien des installierten
Test-Frontends und einen separat gebauten aktuellen Quellstand durchgeführt.
Beide liefen erfolgreich durch. Die simulierten Aktionsaufrufe werden auf
erwartete Endpunkte geprüft.

## Wiederholen

Voraussetzungen sind ein gebautes Frontend, Python, OpenSSL und Playwright
mit Chromium. Beispielsweise in einer temporären Python-Umgebung aus dem
Projektverzeichnis:

```sh
python3 -m venv /tmp/hnc-browser-venv
/tmp/hnc-browser-venv/bin/python -m pip install playwright==1.66.1
/tmp/hnc-browser-venv/bin/python -m playwright install chromium
/tmp/hnc-browser-venv/bin/python frontend/scripts/browser-smoke.py --static-dir frontend/dist
```

Der erfolgreiche Lauf endet mit `BROWSER_SMOKE_OK`.

## Grenzen

Der Test prüft die Bedienung und die vom Browser ausgelösten Anfragen mit
simulierten Antworten. Echte CA-Wechsel, ACME-Ausstellung und Wiederherstellung
werden separat im isolierten PKI-Labor geprüft. Chromium wurde praktisch
getestet. Andere Browser und die Ausführung der Windows- und Linux-Anleitungen
auf den jeweiligen Betriebssystemen wurden in diesem Klicktest nicht geprüft.

## Abnahme auf der Debian-13-Test-VM

Zusätzlich wurde mit Chromium die tatsächlich installierte Anwendung geprüft.
Die geführte Zwischenstellen-Erneuerung wurde bei unveränderter Root mehrfach
ausgeführt. Eine vollständige Root-Rotation wurde ebenfalls bestätigt und
abgeschlossen. Der Host stellte jeweils die verwalteten Zertifikate neu aus
und prüfte HTTPS. Die öffentlichen Downloads wurden gegen die angezeigten
Fingerabdrücke geprüft. Während eines Dienstneustarts kann die Fortschrittsanzeige
kurzzeitig eine fehlende Verbindung melden und sich beim nächsten Abruf erholen.
Es darf dann kein zweiter Auftrag gestartet werden.

Die Browser-Testumgebung akzeptierte die lokale Test-CA für die Navigation.
Die TLS-Kette wurde zusätzlich mit dem tatsächlichen Test-Vertrauensanker geprüft.
