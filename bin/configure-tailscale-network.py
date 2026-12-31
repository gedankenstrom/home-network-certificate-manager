#!/usr/bin/env python3
"""Configure which network targets dashboard administrators may enroll."""
import argparse
import os

from tailscale_policy import IMAGE_ID, POLICY, read_policy, relay_image, write_policy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--allow-private", action="store_true", help="Private IPv4-Ziele mit beliebigem HTTP(S)-Port erlauben")
    mode.add_argument("--restricted", action="store_true", help="Nur bestehende Host-Regeln verwenden")
    mode.add_argument("--status", action="store_true", help="Aktuellen Modus anzeigen")
    mode.add_argument("--enable-npm-suggestions", action="store_true", help="NPM-Zielvorschläge erlauben")
    mode.add_argument("--disable-npm-suggestions", action="store_true", help="NPM-Zielvorschläge abschalten")
    parser.add_argument("--confirm", action="store_true", help="Mögliche Deaktivierung bestehender Freigaben bestätigen")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "Bitte mit sudo starten.\n")
    try:
        data = read_policy(POLICY)
        if args.status:
            print("Netzwerkziele:", "Private IPv4 frei" if data.get("dashboard_private_network_targets") is True else "Eingeschränkt")
            print("NPM-Zielvorschläge:", "Erlaubt" if data.get("npm_proxy_suggestions") is True else "Deaktiviert")
            return
        if args.enable_npm_suggestions or args.disable_npm_suggestions:
            data["npm_proxy_suggestions"] = args.enable_npm_suggestions
            write_policy(POLICY, data)
            print("NPM-Zielvorschläge:", "Erlaubt" if args.enable_npm_suggestions else "Deaktiviert")
            print("Es wurden keine HTTPS-Freigaben erstellt.")
            return
        if args.restricted and data.get("dashboard_private_network_targets") is True and not args.confirm:
            parser.exit(1, "Beim Einschränken können bestehende Freigaben deaktiviert werden. Mit --restricted --confirm bestätigen.\n")
        if args.allow_private and not IMAGE_ID.fullmatch(str(data.get("relay_image", ""))):
            data["relay_image"] = relay_image()
        data["dashboard_private_network_targets"] = args.allow_private
        write_policy(POLICY, data)
        print("Netzwerkziele:", "Private IPv4 frei" if args.allow_private else "Eingeschränkt")
        print("Es wurden keine neuen HTTPS-Freigaben erstellt.")
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, "Einrichtung fehlgeschlagen: " + str(error) + "\n")


if __name__ == "__main__":
    main()
