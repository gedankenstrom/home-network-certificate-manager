# Release-Prüfung v0.7.0-rc.1

## Entscheidung

Der Kandidat ist für eine gesondert freizugebende Erprobung vorgesehen.
Eine produktive Migration benötigt eine eigene Freigabe und eine Prüfung der
jeweiligen Installation. Es wurde kein GitHub-Release erstellt.

Der geführte Neuaufbau wurde auf einer zurückgesetzten Debian-13-Test-VM
mit echtem systemd und Docker durchgeführt. Step-CA, Technitium, NPM und
Dashboard wurden eingerichtet. Der private Root-Schlüssel wurde verschlüsselt
ausgelagert und die Host-Kopie nach Prüfung entfernt. Die lokale Ablage auf
dem Mac war eine Testsimulation und kein Nachweis echter Offline-Verwahrung.

Auf der Test-VM wurde zusätzlich die geschützte CA-Ausführung eingerichtet.
Im echten Dashboard wurden die Zwischenstelle bei unveränderter Root und eine
vollständige Root-Rotation durchgeführt. Die Browserläufe prüften den
Assistenten, die Sicherungsvorbereitung, den Fortschritt und die Abschlussanzeige.
Die verwalteten Dienstzertifikate wurden erneut ausgestellt und HTTPS geprüft.
Die öffentlichen Downloads und die TLS-Kette wurden zusätzlich unabhängig
geprüft. Der Browser verwendete für die Test-CA eine Ausnahme; die separate
TLS-Prüfung verwendete den tatsächlichen Vertrauensanker.

Die geschützte CA-Ausführung ist nach einer Neuinstallation weiterhin gesondert
administrativ einzurichten. Siehe [Betrieb und Migration](pki-betrieb-und-migration.md).

## Prüfung und Nachweise

- Python-Regression im gebauten Backend-Container: 207 Tests, ein Test wegen
  fehlendem jq übersprungen und anschließend auf dem Testhost bestanden.
- Frontend: 12 Darstellungs- und Komponententests, TypeScript und
  Produktionsbuild bestanden. Beide Container-Images wurden gebaut.
- Chromium: Klicktest des gebauten Frontends mit simulierten API-Antworten
  bestanden. Geprüft wurden Anmeldung, Navigation, Downloads, Assistenten,
  Bestätigungen, ACME, Einstellungen, HTTPS und schmale Ansicht.
- Offline-Befehle für Root, CSR, Signatur und Verlängerung auf macOS geprüft.
  Die Windows- und Linux-Anleitungen wurden auf diesen Plattformen noch nicht
  praktisch abgenommen.
- Getrennte PKI-Labortests prüfen Root-Rotation, Root-Verlängerung mit
  bestehendem Schlüssel und die Zwischenstelle bei unveränderter Root,
  einschließlich ACME, NPM, HTTPS und Rückweg. Der automatische Worker wurde
  mit einem ausstehenden Erneuerungseintrag geprüft. Ein Lauf über das gesamte
  reale Timer-Intervall wurde nicht beobachtet.
- Der erneute PKI-Gesamtlauf nach den Korrekturen bestand alle neun Prüfgruppen,
einschließlich separater Zwischenstellen-Erneuerung und Root-Verlängerung.
Er endete mit `PKI_GESAMTTEST_OK` und
  `PKI_ABSCHLUSS_LABOR_OK`. Im Host-Teillauf waren acht Tests wegen fehlender
  Backend-Abhängigkeiten übersprungen. Die Regression im Backend-Container
  deckte diese ab. Der Root-Aufbewahrungsschutz der Neuinstallation wurde
  anschließend separat getestet.
- Auf der zurückgesetzten Debian-13-VM bestanden außerdem die echte
  Docker-/systemd-Installation, der geführte Dienstaufbau und der
  PKI-Gesamtlauf mit getrennten Zwischenstellen- und Root-Verlängerungstests.
  Alle neun Prüfgruppen endeten erfolgreich. Die Browserprüfung auf der
  installierten Anwendung umfasste Anmeldung, öffentliche Downloads,
  Infrastrukturprüfung, Navigation und Abmeldung.
- Im Backend-Container liefen 207 Tests mit einem übersprungenen Test.
  Der wegen fehlendem jq ausgelassene Test bestand anschließend auf der VM.
  Die TLS-Kette der Testinstallation wurde mit der Test-Root separat geprüft.
- Die Portainer-Varianten und der HTTP-Sicherheitstest bestanden. Der neue
  Root-Aufbewahrungsschutz wurde außerdem mit dem tatsächlichen Step-
  Schlüsselpfad in einem isolierten Container abgeglichen.
- Verschlüsselte Sicherung, signierter Nachweis, Manipulationserkennung,
  Fehler im Zertifikatsbatch und Wiederherstellung wurden geprüft.
  Siehe auch [Laborbericht](pki-testbericht-20261229-ca-varianten.md).
- Quellstand und öffentlich erreichbare Git-Historie wurden mit
  detect-secrets sowie zusätzlichen Schlüssel- und Tokenmustern geprüft.
  Die öffentliche Historie umfasste 87 Commits und 256 unterschiedliche
  Dateiobjekte. Gefundene Muster betrafen Testwerte, Schlüsselkopf-Markierungen
  in Prüfcode und einen festgelegten ACME-Quellcommit. Keine vollständigen
  privaten PEM-Schlüssel oder erkannten echten Zugangstokens gefunden.
  Ein automatischer Scan kann unbekannte Geheimnisformate nicht ausschließen.
- Private Netzwerkadressen und lokale Benutzerpfade wurden im regulären
  Anwendungscode geprüft. Dienstadressen kommen aus der Konfiguration.
  Isolierte Labortests behalten bewusst feste geschützte Laborpfade.
  Standard-Installationspfade bleiben Bestandteil des Debian-Installers.

## Korrekturen

- Die Neuinstallation eines Dienst-Stacks hält nun vor dem Dienststart an,
  solange der von Step erzeugte Root-Schlüssel am vorgesehenen Host-Pfad
  liegt. Die geprüfte Offline-Aufbewahrung muss bestätigt werden. Frühere
  Snapshots können den Schlüssel weiterhin enthalten.
- Öffentliche Offline-Werkzeuge und Release-Versionen werden zusätzlich
  automatisch auf Übereinstimmung geprüft.
- Installationspakete enthalten Sicherheitsinformationen und Changelog.
  Ausschlüsse für Schlüssel, Sicherungen und lokale Konfiguration wurden
  verschärft. Generierte lokale Caches und eine testhostspezifische
  Berechtigungsanleitung wurden entfernt.
- Die CI prüft zusätzlich Frontend und Offline-Anleitung.

## Vor Veröffentlichung

1. Vor einer produktiven Migration die geschützte CA-Ausführung für den
   jeweiligen Host einrichten und Sicherung, Vertrauensverteilung und Rückweg
   prüfen. Die Test-VM ist keine Freigabe für eine produktive Umstellung.
2. Den vollständigen Quellstand einschließlich der derzeit unversionierten
   Dateien prüfen und bewusst in einen Release-Commit übernehmen.
3. Erst nach Freigabe Tag und GitHub-Release erstellen. Der Workflow für
   Container-Images veröffentlicht beim Tag-Push Images für amd64 und arm64.
   Die Veröffentlichung und deren Architekturprüfung stehen noch aus.
4. Eine produktive Migration separat planen. Sicherung, Wiederherstellbarkeit,
   Vertrauensverteilung und Rückweg vor Ort prüfen. Siehe
   [Betrieb und Migration](pki-betrieb-und-migration.md).

## Zusätzliche Prüfung nach Root-Rotation

Bei der Abnahme wurde ein veralteter Root-Pfad in den Step-Standardwerten
nach einem Wechsel entdeckt. Der Wechsel und Rückweg aktualisieren diese
Werte nun zusammen mit der CA-Konfiguration. Der Sicherungsnachweis ermittelt
die aktive CA aus der Konfiguration. Dadurch werden auch aufeinanderfolgende
Wechsel und Sicherungen nach einer Rotation berücksichtigt.

Die Initialisierung begrenzt die Laufzeit der ersten Zwischenstelle auf die
Root-Laufzeit. Ein separater Test mit einem echten Step-Container prüft dies.
Bei bestehenden Installationen ist die Einrichtung der geschützten
Dateirechte anhand der Betriebsanleitung zu prüfen.
