# Gemeinsamer PKI-Testlauf

Der Gesamttest bündelt die PKI-Unit-Tests, den verschlüsselten
Snapshot-Selbsttest und die Prüfung des signierten Sicherungsnachweises.
Er benötigt Python 3, OpenSSL, age und age-keygen.

```bash
python3 bin/pki-test-suite.py
```

Für den vollständigen Labortest zusätzlich eine laufende, auf die
ursprüngliche CA zurückgestellte Laborinstanz unter `/root/hnc-pki-lab`
bereitstellen. Docker, curl und jq werden benötigt. Der Test erstellt
getrennte Container und Netze und kann fehlende Docker-Images laden.
Die produktiven Dienste werden nicht umgestellt.

```bash
sudo -H python3 bin/pki-test-suite.py --labor
```

Für den abschließenden Lauf einschließlich Host-Adapter und Systemd-Agent
zusätzlich `--host-adapter-drill` verwenden. Der normale Batch-Rückweg bleibt
Teil des Tests.

```bash
sudo -H env PYTHONDONTWRITEBYTECODE=1 python3 bin/pki-test-suite.py \
  --labor --host-adapter-drill
```

Nach erfolgreichem Abschluss erscheint `PKI_ABSCHLUSS_LABOR_OK`. Das bestätigt
den Laborlauf und erteilt keine Freigabe für den Produktionshost. Dort müssen
Installation, aktueller Plan, Sicherung und Vertrauensverteilung gesondert
geprüft werden.

Nach Eingabe von `LABOR` folgen zusätzlich der Freigabeablauf, der
CA-Wechsel mit DNS-01 und NPM-Rückweg sowie die Wiederherstellung und
Erneuerung aus einer verschlüsselten Laborsicherung. Die Tests laufen
nacheinander. Beim ersten Fehler werden die folgenden Schritte ausgelassen.
Unit-Tests können je nach installierten Python-Abhängigkeiten übersprungen
werden. Die Anzahl erscheint in der Testausgabe.

Ein erfolgreicher Lauf endet mit `PKI_GESAMTTEST_OK`. Bei einem
abgebrochenen Labortest die ausgegebenen geschützten Testpfade und den
Laborstatus prüfen, bevor ein weiterer Lauf gestartet wird. Ein
fehlgeschlagener Rückweg kann Testcontainer und Testdateien zur Diagnose
zurücklassen.
