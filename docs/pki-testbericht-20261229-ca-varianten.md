# CA-Varianten und Dashboard – Testbericht vom 29.12.2026

## Umfang

Alle Schreibvorgänge am Host beschränkten sich auf isolierte Laborressourcen
und das Test-Frontend. Die produktive Infrastruktur wurde nicht umgestellt.
Es wurden keine Git-Commits oder Pushes ausgeführt.

| Prüfung | Ergebnis |
| --- | --- |
| Root-Rotation mit neuem Schlüssel | Labor-Wechsel, Domain- und Agent-Erneuerung, NPM-HTTPS und Rückweg bestanden |
| Zwischenstelle mit unveränderter Root | Root bytegleich, neue Zwischenstelle und Kette geprüft, Domain- und Agent-Erneuerung, NPM-HTTPS und Rückweg bestanden |
| Root-Verlängerung mit bestehendem Schlüssel | Öffentlicher Root-Schlüssel unverändert, neues Root-Zertifikat, neue Zwischenstelle, Wechsel und Rückweg bestanden |
| Automatische ACME-Erneuerung | Nach Zwischenstellen-Rückweg den normalen Worker ohne Zieldomain mit einem ausstehenden Erneuerungseintrag ausgeführt, neues Zertifikat und NPM-HTTPS geprüft |
| Sicherung | Verschlüsselung, Entschlüsselungsprobe, Manipulations- und Signaturprüfung bestanden |
| Wiederherstellung | CA, DNS, NPM und ACME wiederhergestellt, erneutes Deployment und HTTPS bestanden |
| Python | 199 Tests im netzisolierten Container ausgeführt, davon ein Test wegen fehlendem jq übersprungen und auf der Test-VM separat bestanden |
| Frontend | 12 Komponenten- und Darstellungstests bestanden, TypeScript-Prüfung bestanden |
| Offline-Anleitung | Befehle für Erstellung, CSR, Signatur und Verlängerung auf macOS bestanden |
| HTTP | Authentifizierung, CSRF, öffentliche Downloads und Ablehnung von Schlüsselmaterial im isolierten Backend bestanden |

Der vollständige Laborlauf einschließlich Wiederherstellung endete mit
Rückgabecode 0. Die drei CA-Szenarien und die Wiederherstellung wurden separat
ausgeführt.

## Änderungen

- `--ca-scenario intermediate` prüft eine echte neue Zwischenstelle bei
  bytegleicher Root. `--ca-scenario renew-root` prüft ein neues Root-Zertifikat
  mit demselben Schlüssel. Beide Optionen sind auf das markierte Integrationslabor
  mit Host-Adapter-Prüfung begrenzt.
- `pki-test-suite.py --labor --host-adapter-drill --ca-scenarios` ergänzt die
  beiden Varianten im Gesamttest.
- Der Laboradapter bindet das temporäre CA-Bundle am erwarteten Pfad im
  isolierten ACME-Container ein. Zuvor wies die Pfadprüfung die Erneuerung ab.
- Die Prüfung des automatischen Workers nach dem Rückweg vergleicht den
  ausgestellten Fingerabdruck und das tatsächlich über NPM ausgelieferte Zertifikat.
- Der Assistent bezeichnet die Vorbereitung der gesamten Infrastruktur nun
  korrekt. Die Textkorrektur wurde im Test-Frontend installiert und im
  ausgelieferten Build geprüft.
- Der HTTP-Test verwendet gültige öffentliche Testzertifikate und prüft
  Schlüsselmaterial und falsche Ketten weiterhin als Fehler.

## Wiederholung

Auf einer vorbereiteten Test-VM mit vorhandenem, zurückgesetztem Labor im
Projektverzeichnis ausführen. Die Befehle starten und ändern ausschließlich
die für den Labortest vorgesehenen Dienste. Vorher Laborzustand prüfen.

```sh
sudo env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-test-suite.py \
  --labor --host-adapter-drill --ca-scenarios
```

Der interaktive Aufruf verlangt die Bestätigung LABOR. Die CA-Szenarien können
auch einzeln mit `pki-integration-smoke.py --apply --rollback-drill
--host-adapter-drill --ca-scenario intermediate` beziehungsweise
`--ca-scenario renew-root` geprüft werden.

```sh
cd frontend
node --experimental-strip-types --test *.test.mjs *.test.cjs
node scripts/test-offline-guide.cjs
node node_modules/typescript/bin/tsc -b
```

## Grenzen

Die CA-Wechsel und NPM-Ausstellung wurden mit echten getrennten Laborcontainern
und dem Host-Adapter geprüft. Ein produktiver Wechsel wurde bewusst nicht
ausgeführt. Der automatische Worker wurde über einen ausstehenden Eintrag
angestoßen. Ein zeitgesteuerter Lauf über die volle Wartezeit wurde nicht
beobachtet.

Die Komponentenprüfungen rendern die React-Ansicht und prüfen Bedienelemente,
Status und Sichtbarkeit. HTTP-Tests prüfen die Download-Endpunkte. Der
zusätzliche Chromium-Klicktest bestand gegen das installierte Test-Frontend
und den separat gebauten Quellstand mit simulierten API-Antworten. Details
und Grenzen stehen in [pki-browser-klicktest.md](pki-browser-klicktest.md).
Windows- und Linux-Offline-Anleitungen wurden auf diesen Betriebssystemen
nicht praktisch ausgeführt.
