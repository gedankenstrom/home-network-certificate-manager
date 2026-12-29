# Verschlüsselte PKI-Sicherung vorbereiten

Das Werkzeug verschlüsselt einen bereits konsistent erstellten Offline-Snapshot
mit age. Es liest keine laufenden Container aus und stoppt keine Dienste.
Es führt keine CA-Migration oder Wiederherstellung aus.

## Selbsttest auf der Test-VM

Benötigt werden Python 3, `age` und `age-keygen`. Der Selbsttest erzeugt
ausschließlich synthetische Dateien und einen temporären Testschlüssel.

```bash
sudo apt install age
python3 bin/pki-snapshot-selftest.py
```

Er prüft Verschlüsselung, Entschlüsselung, temporäre Wiederherstellung, Manifest und die Erkennung einer
manipulierten Sicherung. Temporäre Testdateien werden entfernt.

## Voraussetzungen für eine echte Sicherung

Der Betreiber erstellt zuerst einen konsistenten Snapshot im Wartungsfenster.
Eine laufende Badger- oder SQLite-Datenbank darf nicht einfach kopiert werden.
Für die Konsistenz und den Wiederherstellungstest ist der Betreiber verantwortlich.
Externe Datenbanken und zusätzliche Bind-Mounts benötigen ein eigenes Verfahren.

Der Snapshot enthält folgende Verzeichnisse

| Bereich | Inhalt |
| --- | --- |
| `step` | CA-Konfiguration, öffentliche Zertifikate, verschlüsselte Signaturschlüssel und lokale CA-Datenbank |
| `acme` | Vollständiger ACME-Zustand einschließlich Konten, Zertifikaten und Deployment-Hooks |
| `npm` | NPM-Datenverzeichnis einschließlich konsistenter Datenbank und Zertifikate |
| `npm-letsencrypt` | NPM-Let's-Encrypt-Verzeichnis, gegebenenfalls leer |
| `manager` | Konfiguration, Dienstdateien, benötigte Zugangsdaten und Betriebsinformationen |

Die Snapshot-Wurzel muss privat sein. Dateien und Unterverzeichnisse müssen
dem ausführenden Benutzer gehören und dürfen für Gruppe und andere nicht
schreibbar sein. Symbolische Links und mehrfach verlinkte Dateien werden
abgelehnt. Ursprüngliche Eigentümer und Berechtigungen für die spätere
Wiederherstellung separat geschützt dokumentieren. Private Root-Schlüssel
möglichst offline halten und deren Sicherung separat verwalten.

Das Werkzeug prüft Mindestdateien und Prüfsummen. Eine vollständige oder
anwendungskonsistente Sicherung lässt sich daraus allein nicht ableiten.
Insbesondere CA-Datenbankpfad, Schlüsselreferenzen, NPM-Mounts, Agent-TLS,
DNS-Konfiguration und weitere externe Datenquellen manuell abgleichen.

## Sicherung erstellen und prüfen

Eine geschützte Empfängerdatei enthält pro Zeile einen öffentlichen
age-Empfänger. Die zugehörige private Identität getrennt und offline verwahren.
Pfade im folgenden Beispiel an die geprüfte Umgebung anpassen.

```bash
sudo -H python3 bin/pki-snapshot-backup.py inspect --snapshot /root/pki-snapshot
sudo -H python3 bin/pki-snapshot-backup.py create \
  --snapshot /root/pki-snapshot --recipients /root/age-recipients.txt \
  --output /root/pki-snapshot.tar.age
```

Die Erstellung verlangt die Bestätigung `BACKUP` und überschreibt keine
vorhandene Ausgabe. Der Klartext wird direkt an age gestreamt. Das Archiv
enthält sensible Daten und muss geschützt aufbewahrt werden.

Auf einem getrennten Wiederherstellungssystem mit der privaten age-Identität
prüfen.

```bash
python3 bin/pki-snapshot-backup.py verify \
  --archive /pfad/zur/sicherung.tar.age --identity /geschuetzt/age-identity
```

Die Prüfung entschlüsselt im Speicherstrom und vergleicht die Dateien mit dem
Manifest. Sie stellt keine Dienste wieder her. Vor einem produktiven Wechsel
muss eine Wiederherstellung auf einem getrennten Host erfolgreich sein.

Mit `restore-check` lassen sich die Dateien auf einem getrennten Host
probeweise in ein privates temporäres Verzeichnis entschlüsseln und prüfen.
Das Verzeichnis wird anschließend entfernt. Der Datenträger kann dabei
entschlüsselte Daten enthalten. Einen geschützten, geeigneten Datenträger
verwenden. Die Probe startet keine Dienste und ersetzt keinen vollständigen
Wiederherstellungstest der Anwendungen.

## Freigabegrenze

Die Sicherungsprobe verteilt keine Vertrauensanker. Die gesondert freizugebende
Host-Umstellung und ihr Rückweg sind in
[PKI-Betrieb und Migration](pki-betrieb-und-migration.md) beschrieben.

## Gesamte Laborumgebung wiederherstellen

Auf der Test-VM erstellt `bin/pki-integration-smoke.py --apply --restore-drill`
eigene Container für Step-CA, NPM und Technitium. Nach der Ausstellung werden
diese gestoppt und ihre Daten samt ACME-Zustand verschlüsselt gesichert.
Anschließend werden die Testdienste aus den entschlüsselten Daten neu gestartet.
Die Probe prüft DNS-Einträge, HTTPS, ACME-Erneuerung und NPM-Deployment.
Die Technitium-Testdaten liegen im Snapshot unter `manager/technitium`.
Bei Erfolg werden die Testressourcen entfernt. Bei Fehlern können geschützte
Testdateien zurückbleiben. Bestehende Dienste werden nicht umgestellt.
