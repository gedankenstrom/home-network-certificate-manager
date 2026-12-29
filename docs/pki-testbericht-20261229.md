# Testbericht zur Fehleranzeige und Erneuerung

## Geprüft

- Isolierter PKI-Gesamttest auf der Test-VM einschließlich CA-Wechsel,
  DNS-01, NPM, Batch-Fehler, Host-Anbindung und Wiederherstellung bestanden.
- Dashboard und Backend als separate Test-Images gebaut. Fünf Tests zur
  Statusanzeige bestanden. Die neue Testansicht und die Host-Fehleranzeige
  wurden installiert. Der nicht angemeldete Zugriff auf den Status blieb gesperrt.
- Linux-Regression im netzisolierten Container mit schreibgeschütztem Quellstand
  und temporärem Arbeitsverzeichnis durchgeführt. 192 Tests liefen, einer wurde
  wegen des fehlenden Werkzeugs `jq` übersprungen. Dieser Test bestand anschließend
  auf der Test-VM. Der zusätzliche API-Test bestand im Backend-Container.
- Die rein lesende Host-Vorprüfung war erfolgreich. Während der Installation
  wurden keine CA-Zertifikate umgestellt.
- Der Host-Adapter-Labortest wurde zusätzlich mit dem tatsächlichen
  Erneuerungsdienst ausgeführt. Er erneuerte drei Laborzertifikate und prüfte
  NPM, HTTPS und den Rückweg nach einem simulierten Abschlussfehler.

## Grenzen und Vorbereitung

Die genaue Ursache des früheren ACME-Fehlers ist wegen der damals verworfenen
Client-Ausgabe weiterhin unbekannt. Neue Fehler liefern eine begrenzte Kategorie
für die Ergebnisanzeige. Ein weiterer tatsächlicher Wechsel benötigt eine
gesonderte Freigabe und eine aktuelle Prüfung der Vertrauensverteilung und Sicherung.

Ein weiterer isolierter Lauf nutzte zur Erneuerung die auf der Test-VM
installierten Programme ACME 3.1.8 und den Technitium-DNS-Adapter, jeweils
schreibgeschützt im Laborcontainer eingebunden. Die Erneuerung aller drei
Laborzertifikate und der Rückweg bestanden. Die erste Ausstellung erfolgte
weiterhin mit dem Labor-Client. Der eigentliche Host-Wechsel wurde dabei
simuliert. Die Ursache des früheren Fehlers bleibt offen, da dessen Ausgabe
nicht erfasst wurde.

Vor der finalen Migration temporäre passwortlose Administratorrechte entfernen
und die verbleibenden Berechtigungen prüfen. Die gesicherten vorherigen
Testversionen bis zur Abnahme aufbewahren.
