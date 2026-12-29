# Wiederherstellung nach Prozessabbruch im Labor

Vor dem Wechsel schreibt das Laborwerkzeug ein geschütztes Journal mit der
ursprünglichen Konfiguration und den Prüfsummen beider Zustände. Nach einem
Abbruch kann es die ursprüngliche Konfiguration wiederherstellen und HTTPS
prüfen. Unbekannte Konfigurationsstände werden abgelehnt.

Der Selbsttest erzeugt eine eigene Labor-CA und beendet einen Kindprozess
unmittelbar nach dem Wechsel. Anschließend prüft er den Rückweg.

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-approved-lab-selftest.py
```

Nach einem fehlgeschlagenen Lauf den geschützten Laborpfad aus der Ausgabe
prüfen. Die Wiederherstellung für ein vorhandenes Ausführungslabor lässt sich
mit `pki-lab-recovery-journal.py recover --lab <Laborpfad>` starten.
Sie erfordert ein interaktives Root-Terminal und die angezeigte Bestätigung.
Das Werkzeug entfernt das Journal erst nach erfolgreicher HTTPS-Prüfung.

## Systemd-Startweg auf der Test-VM

Die Vorlage startet nach Docker nur für eine ausdrücklich aktivierte
Laborinstanz mit offenem Journal. Die Installation der Vorlage aktiviert
noch keine Instanz. Der Dienst verwendet ausschließlich root-eigene
Werkzeuge unter `/opt/hnc-pki-lab-recovery`.

Im Projektverzeichnis auf der Test-VM ausführen

```bash
for file in bin/pki-lab-recovery-journal.py bin/pki-approved-lab-run.py \
  bin/pki-production-approval.py bin/pki-snapshot-backup.py \
  bin/prepare-pki-transition.py bin/pki-lab.py backend/domain_policy.py; do
  sudo install -D -o root -g root -m 0644 "$file" "/opt/hnc-pki-lab-recovery/$file"
done
sudo install -o root -g root -m 0644 systemd/hnc-pki-lab-recovery@.service.example \
  /etc/systemd/system/hnc-pki-lab-recovery@.service
sudo systemctl daemon-reload
sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-approved-lab-selftest.py --systemd
```

Der Test startet die Vorlage nach einem simulierten Prozessabbruch und prüft
den Rückweg. Mit `LABOR` bestätigen. Er führt keinen Host-Neustart aus.

Für einen späteren echten Starttest muss die konkrete Laborinstanz vor dem
Wechsel mit `systemctl enable hnc-pki-lab-recovery@<Instanz-ID>.service`
aktiviert werden. Die Instanz-ID ist der 32-stellige Namenssuffix des
Laborverzeichnisses. Nach dem Test die Instanz mit `systemctl disable`
deaktivieren. Produktive CA-Instanzen werden nicht unterstützt.
