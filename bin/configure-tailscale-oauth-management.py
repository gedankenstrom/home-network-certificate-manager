#!/usr/bin/env python3
"""Let the host administrator opt in to dashboard OAuth management."""
import os
import sys

from tailscale_policy import POLICY, read_policy, write_policy


def main():
    if sys.argv[1:] not in ([], ["--offer"]):
        raise SystemExit("Verwendung: configure-tailscale-oauth-management.py [--offer]")
    if os.geteuid() != 0:
        raise SystemExit("Bitte mit sudo starten.")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Die Freigabe erfordert eine interaktive Host-Administration.")
    try:
        policy = read_policy(POLICY)
        enabled = policy.get("dashboard_oauth_management") is True
        if enabled and sys.argv[1:] == ["--offer"]:
            print("OAuth-Verwaltung im Dashboard ist bereits erlaubt.")
            return
        print("OAuth-Verwaltung im Dashboard:", "Erlaubt" if enabled else "Nicht erlaubt")
        print("Diese Berechtigung erlaubt Dashboard-Administratoren, den OAuth-Zugang zur Tailscale-Geräteverwaltung zu ändern.")
        if enabled:
            answer = input("Berechtigung entziehen? [j/N]: ").strip().lower()
            if answer not in ("j", "ja"):
                return
            desired = False
        else:
            answer = input("OAuth-Verwaltung im Dashboard erlauben? [j/N]: ").strip().lower()
            if answer not in ("j", "ja"):
                return
            desired = True
        write_policy(POLICY, {**policy, "dashboard_oauth_management": desired})
        print("OAuth-Verwaltung im Dashboard:", "Erlaubt" if desired else "Deaktiviert")
        print("Bestehende OAuth-Zugänge und HTTPS-Freigaben bleiben unverändert.")
    except (OSError, ValueError, TypeError) as error:
        raise SystemExit("Host-Konfiguration konnte nicht geändert werden: " + str(error)) from None


if __name__ == "__main__":
    main()
