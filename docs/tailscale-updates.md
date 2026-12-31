# Tailscale-Versionen und Updates

Die geprüfte Container-Version und der unveränderliche Image-Digest stehen zentral in
`bin/tailscale_release.py`. Neue Knoten verwenden ausschließlich dieses Image.
Ein neuerer Stand bei Tailscale wird auf Wunsch in den Einstellungen abgefragt.
Ein unbekanntes Image wird dabei nicht automatisch installiert. Neue geprüfte
Versionen werden mit einem Projektupdate bereitgestellt.

Unter **Externes HTTPS → Tailscale-Einstellungen → Tailscale-Versionen** lassen
sich installierte Versionen prüfen und laufende Knoten einzeln aktualisieren.
Das geprüfte Image muss dazu auf dem Host vorhanden sein. Das Herunterladen
ändert keine laufende Freigabe. Beim Knoten-Update wird die Verbindung kurz
unterbrochen. Der Manager sichert den lokalen Knotenzustand geschützt, behält
die bisherigen Container vorübergehend und prüft Identität, DNS-Namen,
Serve-/Funnel-Konfiguration und Relay-Netzwerk. Schlägt die Prüfung fehl,
versucht er den vorherigen Stand wiederherzustellen. Unterbrochene Vorgänge
werden im Dialog zur Wiederherstellung angeboten. Bei einem fehlgeschlagenen
Rückweg muss die Host-Administration den geschützten Zustand prüfen.

Für einen gestoppten Knoten zuerst die Verbindung wieder starten. Die
Erreichbarkeit der HTTPS-Adresse anschließend aus dem Tailnet beziehungsweise
bei Funnel von außerhalb prüfen. Die lokale Konfigurationsprüfung ersetzt
diesen Ende-zu-Ende-Test nicht.

## Freigabe einer neuen Projektversion

Vor dem Ändern der zentralen Vorgabe die offiziellen
[Security Bulletins](https://tailscale.com/security-bulletins) und
[Container-Dokumentation](https://tailscale.com/kb/1282/docker) prüfen.
Die stabile Container-Version aus dem offiziellen Paketindex mit dem
verfügbaren Image abgleichen, den Multiarch-Digest verifizieren und
Versionsnummer, Digest sowie gegebenenfalls die Sicherheitsuntergrenze
gemeinsam aktualisieren. Die Sicherheitsuntergrenze bezieht sich auf die
bei dieser Projektversion geprüften Hinweise. Sie ist keine Garantie für
zukünftige Sicherheitsmeldungen. Danach Tests und einen privaten
Serve-Test in einer getrennten Testumgebung durchführen.
