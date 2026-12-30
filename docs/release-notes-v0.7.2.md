# Home Network Certificate Manager v0.7.2

Diese Wartungsversion korrigiert die Wiederaufnahme des CA-Assistenten nach einem Browser- oder Systemneustart.

- Ein gespeicherter Browserstand öffnet die Ausführungsansicht nur noch automatisch, wenn der Host den passenden laufenden Auftrag bestätigt.
- Ein nicht bestätigter Start wird verständlich angezeigt. Ein lokaler Stand kann verworfen werden, wenn kein Auftrag läuft.
- Abgeschlossene Ergebnisse und vorübergehend nicht erreichbare Host-Status bleiben unterscheidbar.

## Aktualisierung

Vor dem Update eine geprüfte Sicherung erstellen und laufende PKI-Aufträge abschließen lassen. Den neuen Tag in ein separates Verzeichnis laden und die Host-Programme sowie systemd-Units gemäß README aktualisieren. Anschließend die v0.7.2-Images für Backend und Frontend gemeinsam bereitstellen. Die CA-Einrichtung auf bestehenden Hosts nicht erneut ausführen.
