#!/usr/bin/env python3
"""Opt in to Docker discovery without publishing any service."""
import argparse
import os

from tailscale_policy import IMAGE_ID, POLICY, read_policy, relay_image, write_policy
def updated_policy(data, enabled, image=None):
    result = {**data, "docker_discovery": enabled}
    if enabled and not IMAGE_ID.fullmatch(str(result.get("relay_image", ""))):
        if not image or not IMAGE_ID.fullmatch(image):
            raise ValueError("Gültige Relay-Image-ID fehlt.")
        result["relay_image"] = image
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--enable", action="store_true", help="Erkennung erlauben")
    group.add_argument("--disable", action="store_true", help="Erkennung deaktivieren")
    group.add_argument("--status", action="store_true", help="Status lesen")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "Bitte mit sudo starten.\n")
    try:
        data = read_policy(POLICY)
        if args.status:
            print("Docker-Erkennung:", "aktiviert" if data.get("docker_discovery") is True else "deaktiviert")
            return
        image = None
        if args.enable and not IMAGE_ID.fullmatch(str(data.get("relay_image", ""))):
            image = relay_image()
        write_policy(POLICY, updated_policy(data, args.enable, image))
        print("Docker-Erkennung:", "aktiviert" if args.enable else "deaktiviert")
        print("Es wurden keine HTTPS-Freigaben erstellt.")
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, "Einrichtung fehlgeschlagen: " + str(error) + "\n")


if __name__ == "__main__":
    main()
