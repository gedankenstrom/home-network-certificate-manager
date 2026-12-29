# Freigabe eines geplanten CA-Wechsels

Das Werkzeug prüft einen vorbereiteten Plan und dokumentiert eine zeitlich
begrenzte Freigabe. Es ändert keine CA, startet keine Dienste und führt keine
Erneuerung aus. Ein produktiver Wechsel und sein Rückweg sind damit noch
nicht automatisiert.

## Voraussetzungen

- Ein konsistent erstellter, verschlüsselter Snapshot der bisherigen CA und
  der zugehörigen Dienste gemäß [Sicherungsanleitung](pki-snapshot-sicherung.md).
- Eine erfolgreiche Wiederherstellungsprobe auf einem getrennten Host.
  Die Prüfung des Archivs allein weist die Funktionsfähigkeit der Dienste
  nicht nach.
- Geprüfte öffentliche Übergangsdateien und ein gezielter Erneuerungsplan
  gemäß [Produktionsvorbereitung](pki-produktionsvorbereitung.md).
- Ein separater Signaturschlüssel auf dem Prüfsystem. Den zugehörigen
  öffentlichen Prüfschlüssel vorab über einen unabhängigen Weg verifizieren
  und auf dem Produktionshost geschützt hinterlegen. Den privaten
  Signaturschlüssel und die private age-Identität nicht auf den
  Produktionshost kopieren.

## Sicherungsnachweis erstellen

Auf dem getrennten Prüfsystem mit privater age-Identität und privatem
Signaturschlüssel ausführen. Die Pfade sind Beispiele. Ausgabedateien müssen
neu sein und in einem privaten Verzeichnis des ausführenden Benutzers liegen.

```bash
python3 bin/pki-production-approval.py receipt \
  --archive /geschuetzt/snapshot.tar.age \
  --identity /geschuetzt/age-identity \
  --signing-key /geschuetzt/signing.key \
  --output /geschuetzt/receipt.json
```

Der Nachweis signiert die Prüfsumme des Archivs, den Fingerabdruck der darin
enthaltenen Root CA und die Anzahl geprüfter Dateien. Er bestätigt die
Entschlüsselung und Manifestprüfung. Die Wiederherstellungsprobe bleibt ein
separat zu dokumentierender Schritt.

## Plan auf dem Produktionshost prüfen

Archiv und Nachweis sowie den zuvor verifizierten öffentlichen Prüfschlüssel
geschützt übertragen. Alle Eingaben müssen root gehören und dürfen für
Gruppe und andere nicht schreibbar sein. Symbolische Pfade werden abgelehnt.
Ausgaben werden nur in privaten Root-Verzeichnissen neu angelegt.
Die CA-Konfiguration muss als geschützte Datei vorliegen. Die Pfade und
die aktuelle Root CA mit den tatsächlich laufenden Diensten abgleichen.

```bash
sudo -H python3 bin/pki-production-approval.py plan \
  --transition /root/pki-transition \
  --ca-config /root/pki-input/ca.json \
  --current-root /root/pki-input/root_ca.crt \
  --batch /root/pki-input/renew-plan.json \
  --archive /root/pki-input/snapshot.tar.age \
  --receipt /root/pki-input/receipt.json \
  --public-key /root/pki-input/signing.pub \
  --output /root/pki-input/production-plan.json
```

Der Plan bindet die Eingabedateien, den geprüften CA-Übergang und den
Sicherungsnachweis zusammen. Die archivierte Root muss zur bisherigen Root
passen. Der Host-Agent bleibt vom Erneuerungsplan ausgeschlossen.

## Freigabe dokumentieren

Vor der Freigabe das Wartungsfenster, die Wiederherstellungsprobe und die
Verteilung des neuen Root-Vertrauens prüfen. Bei einem Root-Wechsel fordert
das Werkzeug zusätzlich die Bestätigung des neuen Fingerabdrucks nach der
Verteilung. Die Bestätigung dokumentiert die Aussage des Bedieners und prüft
keine Geräte automatisch.

```bash
sudo -H python3 bin/pki-production-approval.py approve \
  --plan /root/pki-input/production-plan.json \
  --output /root/pki-input/approval.json
sudo -H python3 bin/pki-production-approval.py check \
  --plan /root/pki-input/production-plan.json \
  --approval /root/pki-input/approval.json
```

Die Freigabe gilt eine Stunde und nur für den unveränderten Plan. Die
Prüfung kontrolliert keine laufenden Container, keine DNS- oder NPM-Verbindung
und startet keinen Wechsel. Vor einer tatsächlichen Umstellung sind diese
Prüfungen und ein getesteter Rückweg weiterhin erforderlich.
