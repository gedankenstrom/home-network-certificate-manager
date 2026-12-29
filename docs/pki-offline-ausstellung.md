# Root und Intermediate offline ausstellen

Das Werkzeug erstellt ausschließlich öffentliche CA-Zertifikate aus geprüften
CSR-Dateien und einem ausdrücklich angegebenen Signaturschlüssel. Es startet
keine Dienste und installiert keine Zertifikate. Es gehört auf ein getrenntes,
geschütztes Signiersystem. Private Schlüssel und Passphrasen gehören weder
in das Dashboard noch in Git. Die Schlüssel und CSR-Dateien werden außerhalb
des Managers erzeugt und unabhängig geprüft.

## Verfahren

- `renew-root` stellt ein neues Root-Zertifikat mit demselben Schlüssel und
  Namen aus. Der Fingerabdruck des Zertifikats ändert sich. Die Verteilung
  des erneuerten Vertrauensankers hängt vom jeweiligen Client ab.
- `rotate-root` verlangt einen anderen Root-Schlüssel. Der neue
  Vertrauensanker muss vor der Umstellung auf betroffenen Geräten installiert
  und sein Fingerabdruck unabhängig geprüft werden.
- `intermediate` signiert einen Intermediate-CSR mit der angegebenen Root.
  Die Laufzeit darf die der Root nicht überschreiten.

Der Signaturschlüssel muss dem ausführenden Benutzer gehören und darf für
Gruppe und andere keine Berechtigungen haben. OpenSSL fragt bei verschlüsselten
Schlüsseln am Terminal nach der Passphrase. Ausgabedateien dürfen noch nicht
existieren. Das Werkzeug verwendet ein festes CA-Profil mit maximal einer
Intermediate-Ebene für die Root und ohne weitere CA-Ebene für das Intermediate.
Bei zusätzlichen Root-Erweiterungen bricht die Root-Ausstellung ab. Abweichende
PKI-Profile benötigen eine separate fachliche Prüfung.

Beispiel mit Platzhaltern für die geschützten Offline-Pfade

```bash
python3 bin/pki-offline-issue.py renew-root \
  --csr /offline/root.csr --signing-key /offline/root.key \
  --root /offline/bisherige-root.crt --days 3650 \
  --output /offline/erneuerte-root.crt

python3 bin/pki-offline-issue.py intermediate \
  --csr /offline/intermediate.csr --signing-key /offline/root.key \
  --root /offline/erneuerte-root.crt --days 1825 \
  --output /offline/neue-intermediate.crt
```

Für eine Rotation `rotate-root` mit dem CSR und Signaturschlüssel des neuen
Root-Paars verwenden. Vor der Übernahme Zertifikatsinhalt, Laufzeit,
Signaturkette und Fingerabdrücke unabhängig prüfen. Die private Intermediate
bleibt bei der Step-CA beziehungsweise ihrem geschützten Schlüsselspeicher.
Die produktive Umstellung und Verteilung der Root bleiben gesonderte Schritte.

## Grenzen

Die Werkzeuge ersetzen keine Offline-Sicherung und keine Freigabe. Die
Ausstellung ändert keine laufenden Dienste. Die anschließende Umstellung
und Vertrauensverteilung beschreibt
[PKI-Betrieb und Migration](pki-betrieb-und-migration.md).
