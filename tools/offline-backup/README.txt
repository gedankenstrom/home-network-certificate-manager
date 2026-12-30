Home Network Certificate Manager – getrennte Sicherungsprüfung

Für die geführte Prüfung das einzelne Werkzeug hnc-pruefung.pyz aus dem
Dashboard herunterladen. Python 3, age und OpenSSL werden auf dem getrennten
Prüfrechner benötigt. Unter Windows Ubuntu/WSL verwenden.

  python3 hnc-pruefung.pyz recipient-guide
zeigt den öffentlichen Schlüssel vorhandener Schlüsselordner.

  python3 hnc-pruefung.pyz guide
öffnet die Auswahl für die Sicherung, findet den passenden Schlüssel und
erstellt dashboard-nachweis.json im Vorgangsordner unter ~/HNC-Pruefung.
Nur diese Datei im Dashboard auswählen. Den angezeigten Fingerabdruck
unabhängig vergleichen. Vorhandene Schlüssel werden nicht kopiert.

Neue Schlüssel nur bei einer erstmaligen Einrichtung ausdrücklich erstellen:
  python3 hnc-pruefung.pyz new-keys
backup.key und signing.key sind geheim. Nie hochladen. Beide Schlüssel
sicher und mit getrennt aufbewahrter Passphrase sichern.
