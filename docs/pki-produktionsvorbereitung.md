# Vorbereitung einer CA-Migration

Die aktuelle Anleitung steht in
[PKI-Betrieb und Migration](pki-betrieb-und-migration.md). Sie beschreibt
Sicherung, Rechte, Host-Konfiguration, Freigabe und Rückweg.

Die öffentlichen Übergangsdateien werden mit
`bin/prepare-pki-transition.py` vorbereitet und geprüft. Die getrennte
[Offline-Ausstellung](pki-offline-ausstellung.md) erstellt neue
CA-Zertifikate aus geprüften CSRs. Der Root-Schlüssel bleibt offline.
Die Umstellung erfordert eine gesonderte Freigabe im Dashboard.
