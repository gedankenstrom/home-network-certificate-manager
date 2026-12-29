# CA-Karten im Dashboard

Die Root-CA und Intermediate-CA nutzen dieselbe Karte für Status, Ablaufdatum,
Restlaufzeit, Download und technische Details. Der Root-Vertrauensanker gehört
auf die betroffenen Geräte. Die Intermediate-CA wird üblicherweise mit der
Serverkette ausgeliefert. Der SHA-256-Fingerabdruck lässt sich in den Details
kopieren.

Die beiden Download-Endpunkte liefern jeweils genau ein öffentliches
CA-Zertifikat als PEM mit den Namen `root-ca.crt` und `intermediate-ca.crt`.
Der Server prüft das Zertifikat und beim Intermediate die Verbindung zur Root.
Gemischte Dateien mit Schlüsselmaterial werden abgewiesen. Der Browser prüft
bei verfügbarem Web Crypto zusätzlich den Fingerabdruck gegen die angezeigte
Information. Bei einer zwischenzeitlichen Änderung muss der Status aktualisiert
werden.

## Prüfung und Übernahme

Der Frontend-Build enthält die gemeinsamen Karten und bleibt mit den bisherigen
Erneuerungsabläufen verbunden. Für die spätere Migration gehören die geänderten
Frontend-Dateien und die Download-Funktion in `backend/main.py` zusammen.
Vor der Übernahme die vorhandenen öffentlichen CA-Pfade prüfen und die
bisherigen Frontend- und Backend-Versionen sichern.

Die Präsentationstests liegen in `frontend/caCertificatePresentation.test.mjs`,
die Download-Tests in `tests/test_ca_download.py`. Zusätzlich beide Downloads,
die angezeigten Fingerabdrücke und die mobile Darstellung im Zielsystem prüfen.
Die CA-Umstellung und die Erneuerungsdienste werden durch diese Änderung nicht
gestartet oder konfiguriert.
