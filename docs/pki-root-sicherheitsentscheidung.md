# Root-Erstellung und Offline-Sicherung

## Entscheidung

Der Erneuerungsassistent erstellt und signiert keine Root-CA. Ein kompromittierter Host kann
einen temporären Root-Schlüssel während der Erstellung kopieren. Ein
verschlüsselter Download verhindert das nicht. Swap, Prozessabbilder,
Hypervisor-Snapshots und Sicherungen können weitere Kopien erzeugen. Das
Löschen einer Datei garantiert auf SSDs und virtuellen Datenträgern keine
physische Löschung. tmpfs kann ohne passende Schutzmaßnahmen auslagern.
Auf der geprüften Test-VM war Swap aktiv und /dev/shm ohne noswap eingebunden.
Ein Neustart oder das Löschen einer Datei beweist keine vollständige Löschung.

Die Root wird auf einem getrennten Offline-Rechner erstellt und aufbewahrt.
Der Manager erstellt nach Bestätigung nur den verschlüsselten Intermediate-
Schlüssel und den öffentlichen CSR. Der signierte CSR und das öffentliche
Root-Zertifikat werden geprüft. Die Intermediate bleibt für den Betrieb auf
dem Host. Ein Hardware-Sicherheitsmodul wäre eine weitere Möglichkeit und
ist hier nicht angebunden.

Bei der Ersteinrichtung eines neuen Dienst-Stacks erzeugt `step ca init`
zunächst eine Root auf dem Host. Der Installer stoppt vor dem Dienststart,
solange `step/secrets/root_ca_key` vorhanden ist. Die verschlüsselte
Root-Schlüsseldatei und die zum Entschlüsseln benötigte Passphrase müssen
über einen geschützten Weg auf das Offline-System gelangen. Die Passphrase
stammt bei dieser Ersteinrichtung aus
`/opt/hnc-services/secrets/step-password` und wird auch vom laufenden
Intermediate-Dienst benötigt. Diese Dienstdatei nicht löschen. Auf dem
Offline-System den Root-Schlüssel getrennt sichern und eine
Wiederherstellungsprobe durchführen. Erst danach die Host-Kopie des
Root-Schlüssels entfernen und die Einrichtung fortsetzen. Frühere
Host-Snapshots oder Sicherungen können eine Kopie enthalten. Wer schon bei
der Erzeugung jede Offenlegung an den Host vermeiden muss, benötigt eine
separat vorbereitete Offline-PKI und bindet einen vorhandenen Dienst an.

## Offline-Sicherung

Auf dem Signierrechner erstellt das Werkzeug mit
`backup-root --root root.crt --key root.key --output root-backup.tar`
ein TAR mit einer passwortgeschützten PKCS#12-Datei und einer öffentlichen
Wiederherstellungsanleitung. Der private Schlüssel ist innerhalb der
PKCS#12-Datei mit AES-256-CBC geschützt. Die Datei hat einen SHA-256-MAC
und 600.000 Iterationen. Der äußere TAR-Container und die Anleitung sind
unverschlüsselt. Die Archiv-Passphrase muss mindestens 16 Zeichen lang sein,
wird zweimal abgefragt und über eine Pipe an OpenSSL übergeben. Wähle eine
zufällige, einzigartige Passphrase und bewahre sie getrennt auf.

Das Werkzeug prüft den MAC vor der Ausgabe. Mit
`restore-root --archive root-backup.tar --directory restore-check`
lassen sich Zertifikat und verschlüsselter Schlüssel auf einem geschützten
Offline-Datenträger wiederherstellen und auf Übereinstimmung prüfen.
Vergleiche zusätzlich den Zertifikatsfingerabdruck unabhängig. Halte mindestens
zwei getrennte Offline-Kopien. Archiv, Schlüssel und Passphrasen dürfen niemals
zum Manager gelangen. Die Wiederherstellungsprobe erzeugt eine weitere
verschlüsselte Schlüsselkopie.

Prüfe das Signierwerkzeug vor dem Offline-Einsatz gegen eine unabhängig
vertrauenswürdige Projektversion. Ein vom selben Manager gelieferter Hash
bietet bei einer Kompromittierung keine unabhängige Bestätigung.

## Grundlagen

- [Smallstep zur Trennung von Root und Intermediate](https://smallstep.com/docs/step-ca/certificate-authority-server-production/)
- [Smallstep zum Entfernen des nicht benötigten Root-Schlüssels](https://smallstep.com/docs/design-document/)
- [Linux-Dokumentation zu tmpfs und Swap](https://docs.kernel.org/7.0/filesystems/tmpfs.html)
- [OpenSSL PKCS#12](https://docs.openssl.org/3.5/man1/openssl-pkcs12/)
