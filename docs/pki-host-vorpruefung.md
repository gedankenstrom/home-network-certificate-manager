# Lesende CA-Host-Vorprüfung

Die Vorprüfung vergleicht den angegebenen laufenden Container mit seinem
`/home/step`-Mount und prüft die konfigurierte öffentliche CA-Kette.
Sie prüft HTTPS und das ACME-Verzeichnis über die angegebene Adresse mit
der konfigurierten Root CA. Der private Intermediate-Schlüssel wird nur
auf Vorhandensein geprüft. Es werden keine Dienste geändert.

Die Adresse muss unabhängig dem ausgewählten Container zugeordnet werden.
Eine erfolgreiche TLS-Verbindung beweist die Vertrauenskette, die
Containeridentität allein lässt sich daraus nicht ableiten. Ungewöhnliche
Mounts, Startbefehle oder Zertifikatspfade erfordern eine gesonderte Prüfung.

## Laborprüfung

Bei einer laufenden Standard-Labor-CA auf der Test-VM

```bash
sudo -H bash -c '
  id=$(jq -r .id /root/hnc-pki-lab/lab.json)
  name=hnc-pki-lab-$id
  port=$(docker port "$name" 9000/tcp | cut -d: -f2)
  python3 "$1" --container "$name" --step-directory /root/hnc-pki-lab/step \
    --ca-url "https://localhost:$port"
' _ "$PWD/bin/pki-production-preflight.py"
```

Auf einem anderen Host Containername, tatsächliches Host-Verzeichnis und
HTTPS-Basisadresse ausdrücklich angeben. Optional vergleicht
`--expected-root-sha256` den Fingerabdruck mit einem unabhängig geprüften Wert.
Die Vorprüfung erteilt keine Produktionsfreigabe und prüft keine Sicherung.
