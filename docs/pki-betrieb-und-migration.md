# PKI-Betrieb und vorbereitete Migration

## Ablauf und Grenzen

Die CA-Ansicht zeigt Laufzeiten und die öffentliche Signaturkette. Der
Migrationsassistent kann aus den ausgewählten öffentlichen Zertifikaten einen
geschützten Host-Plan erstellen und vergleicht ihn vor der Freigabe erneut.
Voraussetzung ist eine initial eingerichtete Host-Konfiguration mit passendem
Intermediate-Schlüssel und unabhängig geprüftem Sicherungsnachweis.
Die Freigabe und der Start sind getrennte Bestätigungen. Während der
Ausführung zeigt das Dashboard den Host-Journalstatus und die Anzahl geprüfter
Zertifikate. Bei Fehlern versucht der Koordinator den Rückweg.

Die Root wird auf einem getrennten Signiersystem ausgestellt. Private
Schlüssel und Passphrasen werden niemals im Dashboard eingegeben. Die
[Offline-Ausstellung](pki-offline-ausstellung.md) unterstützt Verlängerung und
Rotation sowie die Signierung des Intermediate-CSR. Bei verändertem
Root-Zertifikat die Vertrauensspeicher der betroffenen Geräte prüfen und den
neuen Anker vor dem Wechsel verteilen. Den alten Anker bis zum Abschluss und
für den Rückweg behalten. Die Bestätigung im Dashboard dokumentiert die
Prüfung durch den Bediener.

Unterstützt werden Standardpfade der Step-CA und eindeutig zugeordnete
Einzeldomain-Zertifikate in NPM. Gemeinsam verwendete Zertifikate,
Mehrfachnamen, nicht zugeordnete ACME-Einträge oder geänderte Zuordnungen
stoppen die Vorprüfung. Der Host-Agent wird separat erneuert. Die DNS- und
HTTPS-Namen müssen vom Host aus erreichbar sein. NPM-HTTP-Zugriff ist nur
über Loopback zulässig. Für andere Installationen eine geprüfte HTTPS-Adresse
verwenden.

Bei geteiltem DNS kann `PKI_HTTPS_CONNECT_IP` in der Host-Konfiguration auf
eine lokale Host-Adresse zeigen. Die HTTPS-Prüfung behält den ursprünglichen
DNS-Namen für SNI und Zertifikatsprüfung bei. Die Adresse muss dem Host gehören.
Ohne diese Einstellung wird der DNS-Name normal aufgelöst.

## Vorbereitung auf dem Host

1. Docker-Mounts, Datenbanktyp, CA-Konfiguration, Dienstkennung und
   Netzwerkzuordnung inventarisieren. Einen unabhängigen Host-Zugang und ein
   Wartungsfenster vorsehen. Keine laufenden Sicherungs- oder
   Erneuerungsarbeiten zulassen.
2. Eine konsistente, verschlüsselte Sicherung von CA, Datenbank, ACME,
   NPM einschließlich Zuordnungen, DNS und Manager-Konfiguration erstellen.
   Die Wiederherstellung getrennt testen und den signierten Nachweis mit
   dem unabhängig geprüften öffentlichen Signaturschlüssel verifizieren.
   Siehe [Sicherung](pki-snapshot-sicherung.md).
3. Neue öffentliche CA-Kette und den passenden Intermediate-Schlüssel
   geschützt bereitstellen. Der Schlüssel muss mit dem CA-Dienstpasswort
   lesbar sein. Root-Schlüssel bleiben offline.
4. Die Rechte der Step-Konfiguration prüfen. Der Host-Executor benötigt
   root-kontrollierte Konfiguration, Zertifikats- und Schlüsselpfade.
   `bin/pki-step-layout.py plan` erstellt eine Vorschau für die tatsächliche
   Dienst-UID/GID. `apply` verlangt den angezeigten Plan-Hash und schreibt
   vorher ein privates Journal. `restore` benötigt dessen Hash und bricht
   bei ersetzten Dateien ab. Vor Einsatz die
   [isolierte Rechteprobe](../bin/pki-step-permissions-drill.py) ausführen.
   Die Datenbankrechte bleiben unberührt.
5. Mit `prepare-pki-transition.py` den öffentlichen Übergang und mit
   `pki-renew-batch.py plan-all` den vollständigen verwalteten Bestand
   vorbereiten. Anschließend `pki-production-approval.py plan` mit
   Übergang, CA-Konfiguration, aktueller Root, Gesamtplan, Archiv, Nachweis
   und Signatur-Prüfschlüssel ausführen. Pfade stammen aus der jeweiligen
   Installation. Der Plan bindet die Eingaben über Prüfsummen.
6. Unter `/etc/cert-manager/pki-production` root-exklusiv (0700)
   `config.json`, `migration.json` und `production-plan.json` mit 0600
   installieren. Die Konfigurationsfelder sind in
   [Host-Ausführung](pki-ausfuehrung.md) beschrieben. Schlüssel und
   Passwortdatei ebenfalls ausschließlich root zugänglich halten.
   Das Statusverzeichnis `/etc/cert-manager/pki-status` gehört root und
   der Gruppe des Host-Agents mit 0750.
7. Die geprüften Vorlagen für Approval-Socket, Migration und Recovery aus
   `systemd/` installieren, systemd neu laden und Recovery für den
   Systemstart aktivieren. Den Approval-Socket starten. Den Migrationsdienst
   dabei noch nicht starten. Bestehende Units vor Änderungen vergleichen.
   Der Host-Agent braucht Zugriff auf den Socket und muss den aktuellen
   Programmstand laden.

## Bedienung

Unter Certificate Authority die beiden öffentlichen Zertifikate auswählen,
den Migrationsplan prüfen und bei Bedarf **Host-Plan für diese Zertifikate
vorbereiten** öffnen. Das Ersetzen hebt eine frühere Freigabe auf und ändert
keine laufenden Dienste. Anschließend den Host-Plan abgleichen. Fingerabdrücke über
einen unabhängigen Weg vergleichen. Bei geändertem Root-Zertifikat die
Verteilung auf den Geräten abschließen und bestätigen. Erst die Freigabe
dokumentieren, dann den getrennten Start bestätigen. Der Host prüft Plan,
Sicherung, Schlüssel und NPM-Zuordnung erneut. Der Prüfbericht gilt fünf
Minuten, die Freigabe eine Stunde. Nach Ablauf erneut prüfen und freigeben.

Bei einem Fehler keine Journale oder Wartungssperren löschen. Über einen
unabhängigen Host-Zugang den Dienststatus und das geschützte Journal prüfen.
Der Recovery-Dienst versucht bei einem offenen Journal die Wiederherstellung.
Bei fehlgeschlagenem Rückweg den dokumentierten Sicherungsstand und die
NPM-Zuordnungen kontrolliert wiederherstellen. HTTPS und ACME anschließend
erneut prüfen. Keine privaten Daten aus Protokollen veröffentlichen.

## Abnahme auf der Test-VM

Die Regression mit `python3 -m unittest discover -s tests -p 'test_pki_*.py'`
ausführen. Für den isolierten Host-Wechsel und den Rückweg
`bin/pki-integration-smoke.py --apply --rollback-drill --host-adapter-drill --systemd-agent`
mit root starten und die Laborbestätigung eingeben. Die getrennte
Wiederherstellungsprobe verwendet `--apply --restore-drill`. Die Tests
benötigen Docker, systemd und eine initialisierte Labor-CA. Sie ändern die
aktive CA nicht. Die konkrete Host-Konfiguration und das Gerätevertrauen
bleiben vor jeder späteren Migration gesondert zu prüfen.
