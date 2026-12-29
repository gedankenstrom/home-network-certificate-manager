# Externe Root-CA und geführte Erneuerung

## Sicherheitsentscheidung

Der Erneuerungsassistent erhält keinen privaten Root-Schlüssel. Ein Angreifer
mit Zugriff auf den Online-Host soll keine neue Intermediate-CA signieren
können. Die Step-CA benötigt für die tägliche Ausstellung ihren eigenen
verschlüsselten Intermediate-Schlüssel. Dieser bleibt auf dem Host und ist
gegen einen vollständig kompromittierten Host nur begrenzt geschützt.

Die Neuinstallation eines eigenen Dienst-Stacks mit `step ca init` erzeugt
zunächst eine Root auf dem Host. Vor dem Dienststart verlangt der Installer
eine bestätigte Offline-Sicherung und die Entfernung der Host-Kopie.
Für eine von Anfang an getrennte Root vorhandene, extern eingerichtete
Dienste anbinden. Frühere Host-Snapshots können Schlüssel enthalten.

Der Host erzeugt auf ausdrückliche Bestätigung einen verschlüsselten
Intermediate-Schlüssel und einen signierten CSR. Nur der CSR wird heruntergeladen.
Die externe Root signiert ihn. Der Host prüft Namen, öffentlichen Schlüssel,
Signaturkette und Laufzeiten vor der Planung. Root-Schlüssel und Passphrase
werden nie über das Dashboard übertragen. Vor dem Wechsel sind geprüfte
verschlüsselte Sicherung, Freigabe und Rückweg erforderlich.

## Bedienung

1. Im Bereich Certificate Authority die Erneuerung öffnen und die Anforderung
   für die externe Root auswählen.
2. Schlüsselerstellung bestätigen und intermediate.csr herunterladen.
3. Die Anleitung im Assistenten für macOS, Windows oder Linux öffnen. Den
   CSR auf den getrennten Signierrechner übertragen und seinen Ursprung
   unabhängig prüfen. Die dort erzeugten öffentlichen Zertifikate zurückbringen.
4. Root und signiertes Intermediate auswählen und prüfen lassen. Die
   Fingerabdrücke unabhängig vergleichen. Bei geänderter Root den neuen
   Vertrauensanker auf allen betroffenen Geräten installieren. Die bisherige
   Root für den Rückweg behalten.
5. Sicherung und Bestand prüfen, Auswirkungen bestätigen und die Ausführung
   separat freigeben. Der Koordinator erneuert die verwalteten Zertifikate,
   aktualisiert NPM und prüft HTTPS. Bei Fehlern versucht er die Wiederherstellung.

Die Anleitung verwendet OpenSSL 3 und beispielhafte Laufzeiten. Bei bestehenden
Roots mit zusätzlichen Einschränkungen oder abweichenden Profilen müssen
Erweiterungen fachlich geprüft und erhalten werden. Die Intermediate-Laufzeit
muss vor dem Ablauf der Root enden. WSL teilt die Vertrauensgrenze mit Windows.
Für eine echte Offline-Root einen separaten, vom Netz getrennten Rechner nutzen.

## Bestehende Root-Schlüssel auf dem Host

Das Dashboard meldet einen Schlüssel am bekannten Step-CA-Pfad
`secrets/root_ca_key`. Es kann weitere Kopien nicht ausschließen.
Vor der Entfernung einer bestehenden Kopie eine geprüfte, getrennte
Wiederherstellung des Root-Schlüssels und seiner Passphrase sicherstellen.
Die Entfernung und Prüfung aller Sicherungen erfolgen als eigener
Administrationsvorgang. Ein neuer Offline-Root-Schlüssel wird ausschließlich
auf dem getrennten Signierrechner erstellt.

## Migration und Betrieb

Die Host-Konfiguration, Dienstpasswortdatei, geprüften Sicherungen und
Systemd-Dienste gemäß pki-betrieb-und-migration.md einrichten. Die
Freigabeschnittstelle bietet keine Root-Signatur an. Die Verzeichnisse
`issuance-*` enthalten geschützte Zwischenstellen-Schlüssel und Anforderungen.
Sie dürfen erst nach Prüfung laufender Pläne und Journale bereinigt werden.
Bei einem Import bereits vorbereiteter Zertifikate muss der passende
Intermediate-Schlüssel geschützt auf dem Host bereitstehen. Für neue Schlüssel
den CSR-Ablauf verwenden.

Vor der Produktivübernahme die Regression und den isolierten
Host-Adapter-Rückwegtest ausführen. Die Freigabe der produktiven Umstellung
bleibt ein separater Schritt. Auf den Geräten installierte Vertrauensanker
werden vom Host nicht automatisch nachgewiesen.
