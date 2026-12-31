# Prüfbericht zur Tailscale-Integration

## Isolierter Docker-Test auf Debian

Am 30.12.2026 wurden Backend und Frontend als getrennte Test-Images gebaut. Vor dem Test wurde die vorhandene Host-Konfiguration verschlüsselt gesichert und das Archiv auf Lesbarkeit geprüft.

Erfolgreich geprüft wurden das Anlegen eines isolierten Testdienstes, des zugehörigen Netzwerks und der Tailscale- und Relay-Container. Der HTTP-Weiterleiter wurde innerhalb des Test-Netzwerk-Namensraums aufgerufen. Die Steuerung lehnte Funnel ohne gesonderte Bestätigung ab. Die ausgehende Netzwerkverbindung des Testknotens wurde getrennt und wieder verbunden. Deaktivierung, erneuter Start und Entfernen der Testressourcen liefen durch.

Die 17 Tailscale-Tests für Steuerung, Sicherheitsprüfungen und verschlüsselte Sicherung und Wiederherstellung bestanden.

## Privater Serve-Livetest

Ein temporäres Testgerät wurde bei Tailscale angemeldet und Serve ausschließlich privat aktiviert. Von einem zweiten autorisierten Gerät wurde die Testseite über den normalen HTTPS-Namen erreicht. HTTP 200, die Zertifikatsprüfung und der Inhalt der Testseite waren erfolgreich.

Bei wiederholter Prüfung bis zu drei Minuten war der Zugriff nach rund 36 Sekunden erfolgreich. Die vorherigen Versuche liefen in ein Zeitlimit. Die genaue Ursache der Anlaufzeit wurde nicht bestimmt. Auch ein früherer Versuch über die vorgegebene IP mit passendem TLS-Hostnamen war erfolgreich.

Die lokalen Testcontainer und Testressourcen wurden entfernt. Die Abmeldung des letzten Testgeräts vom Tailnet konnte nicht bestätigt werden. Verbliebene Geräte mit dem Namen `hnc-test-…` in der Tailscale-Verwaltung prüfen und entfernen.

## Grenzen des Tests

Funnel wurde nicht aktiviert. Ein öffentlicher Test erfordert eine gesonderte Zustimmung. Die vorhandene Installation wurde für diesen Test nicht umgestellt. Die Produktion blieb unberührt.

## Netzwerkziele in der Testvorschau

24 Tailscale-Tests bestanden. Auf der Test-VM wurden ein Containerziel und ein simuliertes Netzwerkziel über den jeweiligen Weiterleiter erreicht. Netzunterbrechung, Deaktivierung und Entfernen wurden ebenfalls geprüft. Die aktualisierte Dashboard-Vorschau enthält ein isoliertes Demoziel ohne veröffentlichten Host-Port. Für dieses Ziel wurden weder Serve noch Funnel aktiviert. Ein echter Raspberry Pi wurde nicht geprüft.

## Neustart und Wiederherstellung

Der Mac-Testdienst wurde von der Test-VM direkt erreicht. Nach einem gezielten Neustart des Tailscale-Knotens zeigte sich ein veralteter Netzwerk-Namensraum des Weiterleiters mit HTTP 502. Der Weiterleiter wurde neu verbunden. Die automatische Prüfung erkennt abweichende Namensräume und startet ausschließlich den zugehörigen verwalteten Weiterleiter neu, sofern das Ziel weiterhin freigegeben ist.

Nach dem erneuten Knotenneustart lieferte die private HTTPS-Adresse HTTP 200 mit dem erwarteten Mac-Testinhalt. Der Neustart der Test-VM und das vorübergehende Abschalten der privaten Freigabe mit anschließender Wiederherstellung wurden ebenfalls geprüft. Das Test-Dashboard wurde nach dem VM-Neustart wieder gestartet und seine drei Testcontainer auf automatischen Neustart eingestellt.

## Automatische Zielauswahl

34 Tailscale-Tests bestanden. In der Testvorschau wurde ein isolierter Docker-Webdienst erkannt. Die Auswahl im Dashboard übernahm seinen deklarierten Port 8000 und den Gerätenamen automatisch. Die begrenzte Aufnahme für den Mac-Testdienst war sichtbar. Die bestehende private Mac-Freigabe blieb erreichbar. Es wurde für den neuen Docker-Testdienst keine externe Freigabe aktiviert.

## Release-Prüfung v0.8.0

Ein zeitlich begrenzter Funnel-Test mit künstlichem Inhalt bestätigte eine gültige TLS-Verbindung, HTTP 200 und den erwarteten Inhalt. Die Freigabe wurde anschließend zurückgesetzt. Die Abmeldung der temporären Geräte bei Tailscale konnte nicht bestätigt werden. Verbliebene Testgeräte sind in der Tailscale-Verwaltung zu prüfen.

Die aktuelle HTTPS-Prüfung bestätigte einen bereits eingerichteten Testdienst vom Debian-Testsystem aus. Dabei wurden keine bestehenden Freigaben verändert. Ein früherer kurzer Test scheiterte an der DNS-Auflösung. Tailscale nennt für öffentliche DNS-Einträge eine Verteilung von bis zu zehn Minuten.

Die Installationsdateien und der Wechsel von v0.7.2 auf v0.8.0 wurden in einem getrennten Debian-Container geprüft. Konfiguration und CA-Testdaten blieben erhalten. Die Aufrufe von systemd und Docker wurden für diese Installationsprüfung ersetzt. Der tatsächliche Docker-Build wurde separat geprüft.

Der Installer wurde zusätzlich auf dem Debian-Testsystem mit echtem systemd gegen die vorhandene Installation ausgeführt. Die neuen Einheiten wurden geprüft und waren aktiv. Anschließend wurde die vorherige Installation wiederhergestellt. Der bestehende HTTPS-Testdienst blieb erreichbar. Eine vollständige Neuinstallation auf einem leeren systemd-System wurde dabei nicht durchgeführt.
