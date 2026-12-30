# Ersteinrichtung und Wartung

## Erste Installation auf Debian

Der Installer fragt, ob vorhandene Dienste verbunden oder neue Dienste eingerichtet
werden sollen. Bei vorhandenen Diensten bleiben deren CA-Schlüssel und Daten erhalten.
Die öffentliche CA-Kette und die Verbindung müssen zur gewählten Konfiguration passen.

Bei neuen Diensten initialisiert Step die CA. Vor dem Dienststart bietet der Installer
einen lokalen Browser-Assistenten für die Root-Sicherung an. Bei einer SSH-Sitzung
zeigt er den Befehl für einen zweiten, verschlüsselten SSH-Tunnel und eine private
Browser-Adresse. Die Adresse enthält eine kurzlebige Freigabe und darf nicht geteilt
werden. Verwende beim Tunnel bei Bedarf denselben SSH-Schlüssel wie beim Login.
Der Assistent ist nur auf dem Host-Loopback erreichbar und beendet sich nach
Bestätigung oder nach 20 Minuten. Bei Abbruch bleibt die Root-Datei erhalten und
der Dienststart gesperrt. Erneut über `--setup` fortsetzen und den eigenen Stack
fortsetzen. Bestehende Daten nicht löschen.

Die Sicherung enthält `root.p12` mit passwortgeschütztem privatem Schlüssel und
öffentlichem Zertifikat sowie `WIEDERHERSTELLUNG.txt`. Das äußere TAR ist nicht
verschlüsselt. Verwende eine lange, einzigartige Passphrase und bewahre sie
getrennt von mindestens zwei Offline-Kopien auf. Der Assistent prüft das
verschlüsselte Paket und die Übereinstimmung von Schlüssel und Zertifikat.
Prüfe die Wiederherstellung auch auf einem getrennten Rechner, bevor du die
Aufbewahrung bestätigst. Erst nach dieser Bestätigung entfernt der Installer die
Root-Schlüsseldatei und setzt die Installation fort.

**Grenze des Verfahrens:** Die Root entsteht zunächst auf dem Manager-Host.
Ein kompromittierter Host kann sie währenddessen kopieren. Löschen garantiert
auf SSDs, virtuellen Platten, in Snapshots oder Backups keine sichere Vernichtung.
Für höhere Anforderungen eine externe Offline-Root verwenden. Ein laufender
Step-Dienst benötigt den privaten Root-Schlüssel nicht.

## Erstes HTTPS und Geräte

Folge beim Setup der Auswahl für die Dashboard-Adresse. Das Setup kann HTTPS
über Nginx Proxy Manager und ACME vorbereiten. Dafür müssen DNS-Zone, Name und
Erreichbarkeit stimmen. Die öffentliche Root vor dem Zugriff auf die neue
HTTPS-Adresse auf dem Browser-Gerät installieren und ihren Fingerabdruck über
einen unabhängigen Weg vergleichen. Die HTTP-Erstanmeldung ist optional und
überträgt Zugangsdaten ohne TLS. Wenn sie genutzt wurde, HTTPS anschließend
unter **Einstellungen** aktivieren und den Zugang über HTTPS bestätigen.
Die Root-Vertrauensanleitung im CA-Bereich zeigt die Schritte für macOS,
Windows und Debian/Ubuntu.

## Wartung

### Geschützte CA-Verwaltung einrichten

Unter **Certificate Authority → Geschützte CA-Verwaltung einrichten** prüft
der Assistent den Einrichtungsdienst. Fehlt er, muss zuerst der aktuelle
Projektstand mit `bin/install-debian.sh` aus dem geprüften Projektordner
installiert und der Host-Agent neu gestartet werden. Anschließend das Dashboard
mit dem aktualisierten Stand neu bereitstellen. Bestehende Daten und
Dienstkonfigurationen dabei sichern und erhalten.

Der Installer aktiviert ausschließlich den begrenzten Einrichtungs-Socket.
Die eigentliche CA-Freigabe und Wiederherstellung bleiben bis zur gesonderten
Bestätigung gesperrt. Der Socket akzeptiert keine frei wählbaren Befehle oder
Dateipfade aus dem Dashboard. Für eine Aktivierung müssen folgende Schritte
abgeschlossen sein.

1. Einen vollständigen konsistenten, verschlüsselten Snapshot erstellen und
   getrennt prüfen. Das Verfahren steht in [PKI-Sicherung](pki-snapshot-sicherung.md).
   Den signierten Prüfbericht, den unabhängig geprüften öffentlichen
   Signaturschlüssel und das verschlüsselte Archiv geschützt auf dem Host
   bereitstellen. Die private Entschlüsselungs- und Signaturidentität bleiben
   auf dem getrennten Prüfsystem.
2. Der Assistent ermittelt, soweit eindeutig möglich, CA-Container, Verzeichnis,
   HTTPS-Adresse und den Pfad zur Passwortdatei. Prüfe die Angaben. Der
   vorbereitete Terminalbefehl enthält nur Pfade, keine Passwörter. Er bindet
   den Nachweis an die aktive Root und erstellt einen geschützten Ausgangsplan.
   Der vorhandene verwaltete Domain-Bestand und seine NPM-Zuordnung müssen
   für die Vorprüfung vorhanden sein. Der Host-Agent wird separat behandelt.
3. Falls erforderlich, schlägt das journalgeführte Werkzeug eine Anpassung der
   Dateirechte der CA vor. Bestätige den angezeigten Rechteplan im Terminal.
   Bei einem Fehler wird die Rücknahme versucht. Das ausgegebene Journal
   aufbewahren. Die Rechteänderung betrifft laufende CA-Dateien und setzt
   einen geprüften Snapshot und einen unabhängigen Host-Zugang voraus.
4. Im Browser erneut prüfen und die Aktivierung bestätigen. Die Aktivierung
   prüft den Plan und die Live-Zuordnungen nochmals, richtet die geschützten
   Dateien ein und aktiviert Freigabe und Wiederherstellung. Es erfolgt dabei
   keine CA-Umstellung. Eine spätere Erneuerung erfordert eine eigene Freigabe.

Ein bestehender Ausgangsplan wird niemals überschrieben. Bei einer fehlgeschlagenen
Vorprüfung muss die Administration die Ursache prüfen und einen vorhandenen
Plan sowie gegebenenfalls das Rechtejournal kontrolliert behandeln. Geschützte
Dateien nicht eigenmächtig löschen. Ein erfolgreich geprüfter Archivnachweis
ersetzt keinen vollständigen Wiederherstellungstest der Dienste.

Der lokale Einrichtungsbrowser zeigt bei einer SSH-Sitzung die erkannten
erreichbaren IPv4-Schnittstellen und den passenden Tunnelbefehl. Bei mehreren
Adressen kann im Assistenten eine Schnittstelle ausgewählt werden. Falls der
Anmeldebenutzer oder eine geeignete Schnittstelle nicht ermittelt werden kann,
verwendest du deine bisherige SSH-Anmeldung als Grundlage. Der Tunnel bleibt
auf Loopback beschränkt. Die kurzlebige Browser-Adresse vertraulich behandeln.

Im CA-Bereich öffnet **Hilfe zur Erneuerung und Wartung** die Anleitung zum
jeweiligen Vorhaben. Die Root wird mit ihrem Offline-Schlüssel verlängert oder
mit einem neuen Schlüssel ersetzt. Ein neuer Vertrauensanker muss auf den
betroffenen Geräten installiert werden. Eine separate Erneuerung der
Zwischenstelle behält die Root bei. Der Assistent prüft die öffentlichen
Zertifikate und verlangt eine ausdrückliche Freigabe. Die Host-Verwaltung und
eine geprüfte Sicherung müssen verfügbar sein. Private Root-Schlüssel werden
nicht importiert. Domain-Zertifikate verwaltest du unter **Zertifikate**.

## Software-Update

Sichere zuerst CA-, Host- und Laufzeitdaten und prüfe die Wiederherstellung.
Lade den gewünschten veröffentlichten Tag in ein separates Verzeichnis.
Führe dort auf Debian den Installer aus. Er erhält bestehende Konfigurationen
und systemd-Units. Gleiche die Units bei Änderungen gesondert ab, bevor du
den Host-Agent neu startest. Baue und starte die Dashboard-Container mit
`docker compose up -d --build` im Installationsverzeichnis. Bei Portainer
den gleichen Release-Tag für den Stack verwenden und neu bereitstellen.
Prüfe danach Systemstatus, CA-Kette und die Zertifikate. Details stehen in
[README](../README.md).

## Verwendete Dokumentation

- [Smallstep: Step-CA initialisieren](https://smallstep.com/docs/step-cli/reference/ca/init/)
- [Smallstep: bestehende Root und Zwischenstelle](https://smallstep.com/docs/tutorials/intermediate-ca-new-ca/)
- [OpenSSL 3: PKCS#12](https://docs.openssl.org/3.0/man1/openssl-pkcs12/)
- [OpenSSL 3: Zertifikatsprüfung](https://docs.openssl.org/3.0/man1/openssl-verification-options/)
- [Apple: Zertifikatsvertrauen](https://support.apple.com/guide/keychain-access/change-the-trust-settings-of-a-certificate-kyca11871/mac)
- [Debian: update-ca-certificates](https://manpages.debian.org/trixie/ca-certificates/update-ca-certificates.8.en.html)
- [Docker Compose: Bereitstellung und Updates](https://docs.docker.com/compose/how-tos/production/)

## Prüfung auf der Test-VM

Am 29.12.2026 wurden der Dashboard-Build und 212 Python-Tests ausgeführt.
Zwei Tests benötigten zusätzliche Voraussetzungen. Die Prüfungen für jq und
Linux-Dateirechte wurden anschließend separat erfolgreich ausgeführt.
Ein isoliertes Step-CA-Setup im Arbeitsspeicher prüfte die erzeugte Kette und
die wiederherstellbare, verschlüsselte Root-Sicherung.

Der Browser prüfte die neue Sicherungsübergabe und die Dashboard-Abläufe mit
simulierten API-Antworten, einschließlich fehlender CA, Downloads und
Wartungsanleitungen. Das Test-Dashboard wurde mit Rückweg-Sicherung aktualisiert.
Eine vollständige Neuinstallation auf einer weiteren leeren Debian-VM und
die Bedienung der Geräteanleitungen unter Windows wurden hier nicht praktisch
geprüft. Diese Prüfungen stehen vor der Veröffentlichung noch aus.

## Geführte Einrichtung der geschützten CA-Wartung

Nach der grundlegenden Host-Installation öffnet die Vertrauensstellen-Seite
„Geschützte CA-Verwaltung einrichten“. Der Assistent prüft die unterstützte
verwaltete Dienstinstallation und erstellt nach ausdrücklicher Bestätigung
eine verschlüsselte Sicherung. Dazu werden die betroffenen Container und
Erneuerungstimer kurz angehalten. Das Dashboard kann währenddessen ausfallen
und verbindet sich anschließend erneut. Ein Wiederanlaufjournal und ein
systemd-Wiederherstellungsdienst schützen den Wiederanlauf bei Unterbrechungen.

Der öffentliche age-Empfänger wird vom Anwender angegeben. Der private
Entschlüsselungsschlüssel bleibt auf dem getrennten Gerät. Der Host prüft
den verschlüsselten Datenstrom zusätzlich mit einer nur im Arbeitsspeicher
erzeugten Einmalidentität. Das beweist die Integrität des Archivs, bestätigt
aber **nicht** die Wiederherstellung mit dem Offline-Schlüssel. Dafür bleibt
der separat signierte Prüfbericht erforderlich. Das Archiv herunterladen,
auf dem getrennten System entschlüsseln und mit
`bin/pki-production-approval.py receipt` prüfen und signieren. Die dafür
benötigte Signaturidentität wird auf diesem System separat verwaltet. Im
Assistenten werden ausschließlich Bericht und öffentlicher Prüfschlüssel
übernommen. Dessen Fingerabdruck unabhängig vergleichen.

Die Vorschau bindet Sicherung, Nachweis, ermittelte Dienste und Rechteplan.
Nach ausdrücklicher Bestätigung werden die CA-Dateirechte mit Journal
angepasst und der geschützte Ausgangsplan erstellt. Die Aktivierung der
Wartungsdienste ist ein weiterer Schritt. Es erfolgt kein CA-Wechsel.
Bei einem unterbrochenen Rechtevorgang mit vorhandenen Plänen stoppt die
Wiederherstellung zur manuellen Prüfung, um keine bestehende Einrichtung
zu überschreiben. Der ursprüngliche Rechtejournalpfad steht im geschützten
Nachweisverzeichnis.

Das Verfahren unterstützt die verwaltete lokale Installation mit den
standardisierten Containern und lokalen Datenbanken. Abweichende Installationen
werden vor dem Anhalten abgewiesen. Die erstmalige Installation des
Host-Agenten und der Systemdienste benötigt weiterhin einen administrativen
Host-Zugang. Die Offline-Prüfung benötigt Zugriff auf das getrennte
Schlüsselmaterial. Die Integritätsprüfung ersetzt keinen vollständigen
Wiederherstellungstest der Anwendungen.

## Dateien für die Offline-Sicherungsprüfung

Unter „Sicherungsschlüssel vorbereiten“ das Werkzeug `hnc-pruefung.pyz`
auf den getrennten Prüfrechner laden. Bei der ersten Einrichtung führt der
Assistent durch die Schlüsselerstellung. Bei einer neuen VM mit demselben
Prüfrechner „Ja, vorhandene verwenden“ wählen. Nur den öffentlichen
age-Schlüssel ins Dashboard einfügen. Die Dateien `backup.key`, `signing.key`
und `signing.pub` zusammen auf dem Prüfrechner behalten. Die age-Identität
ist ohne zusätzliche Passphrase lesbar und gehört auf einen verschlüsselten
Datenträger mit geschützter Offline-Sicherung.

Die verschlüsselte Sicherung herunterladen und den Befehl aus dem aktuellen
Vorgang verwenden. Auf dem Mac findet das Werkzeug auch nummerierte Downloads
anhand der SHA-256-Prüfsumme. Nur `dashboard-nachweis.json` auswählen und den
Fingerabdruck unabhängig vergleichen.

Nach Übernahme des geprüften Plans verwendet „Ausgangssicherung aktualisieren“
dessen öffentlichen Empfänger automatisch, auch in einem anderen Browser.
Ein Root-Wechsel braucht keinen neuen Sicherungsschlüssel. Für ältere Pläne
ohne Zuordnung den öffentlichen Schlüssel einmal erneut angeben. Auf dem Mac
zeigt ihn `age-keygen -y "$HOME/HNC-Schluessel/backup.key"` an.

„Sicherungsschlüssel wechseln“ nur wählen, wenn der neue private age-Schlüssel
vorliegt. Der bisherige Prüfschlüssel für die Signatur bleibt erforderlich.
Erst die erfolgreiche Übernahme der neuen Ausgangssicherung ändert die
Zuordnung. Für ältere Archive die jeweiligen privaten Schlüssel aufbewahren.

Die Quellen liegen unter `tools/offline-backup` und `bin/pki-snapshot-backup.py`.
Nach Änderungen mit `python3 tools/build-offline-backup.py` neu bauen.
Das Werkzeug aus einer unabhängigen vertrauenswürdigen Projektversion
prüfen, bevor es auf dem Offline-Rechner ausgeführt wird.

Offizielle Installationshinweise stammen aus dem
[age-Projekt](https://github.com/FiloSottile/age#installation),
[Microsoft WSL](https://learn.microsoft.com/en-us/windows/wsl/install)
und der [OpenSSL-Dokumentation](https://docs.openssl.org/3.5/man1/openssl-dgst/).
Windows verwendet Ubuntu unter WSL. Linux-Befehle gelten für Debian/Ubuntu.

Die lokale Prüfung umfasst einen age-Archiv-Rundlauf, beschädigte Archive,
die interaktive Schlüsselerstellung auf macOS und Browser-Klicktests mit
simulierten API-Antworten. Die Windows-/Linux-Anleitungen wurden hier
nicht auf nativen Systemen durchlaufen. Ein vollständiger Wiederherstellungstest
der Anwendungen bleibt eine separate Aufgabe.

## Qualitätsprüfung vom 29.12.2026

Die lokale Regression umfasste 231 Tests, davon wurden zwei aufgrund ihrer
Plattformvoraussetzungen übersprungen. Der Browser-Klicktest und die separate
Ersteinrichtungsprüfung mit temporären Testschlüsseln waren erfolgreich.
Der Dashboard-Klicktest verwendet simulierte API-Antworten.

Auf der Test-VM wurden mit getrennten Laborcontainern die vollständige
Root-Rotation, die Zwischenstellen-Erneuerung mit unveränderter Root und die
Root-Verlängerung mit bestehendem Schlüssel geprüft. Alle drei Prüfungen
umfassten den Rückweg, die Bereitstellung im Proxy Manager und die erneute
ACME-Erneuerung mit HTTPS-Prüfung. Die Wiederherstellung von CA, DNS, Proxy
Manager und ACME wurde ebenfalls erfolgreich geprüft. Das eigens angelegte
Labor wurde anschließend entfernt. Die laufende CA blieb unverändert.

Die Oberfläche weist nun fehlerhafte öffentliche Zertifikatsdateien direkt am
Auswahlfeld zurück. Der vollständige CA-Assistent startet mit der Root-Rotation.
Die Sicherungshilfe verhindert das Überschreiben des bestehenden Schlüsselordners.
Ein abgelehnter Sicherungsstart wird als solcher angezeigt. Die Update-Hilfe
begrenzt den Neustart auf die betroffenen Dashboard-Dienste.

Eine vollständige Neuinstallation auf einer neu angelegten Debian-VM und
native Windows-/Linux-Desktop-Klicktests wurden bei dieser Prüfung nicht erneut
durchgeführt. Vor einer Veröffentlichung diese Plattformen separat abnehmen.
