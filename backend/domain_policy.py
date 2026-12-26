"""DNS name validation shared by the API, host agent and host scripts."""
import ipaddress
import os
import re
import sys

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def valid_name(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return False
    labels = value.split(".")
    if len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels):
        return False
    if labels[-1].isdigit():
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return True
    return False


def parse_zones(value):
    zones = tuple(dict.fromkeys(part.strip().lower().rstrip(".") for part in value.split(",")))
    if not zones or not all(valid_name(zone) for zone in zones):
        raise ValueError("MANAGED_DOMAIN_SUFFIXES muss gültige DNS-Zonen enthalten")
    return zones


def configured_zones():
    # An explicitly empty list fails closed. Keep the old variable for upgrades.
    value = os.environ.get("MANAGED_DOMAIN_SUFFIXES")
    if value is None:
        value = os.environ.get("MANAGED_DOMAIN_SUFFIX", "example.internal")
    return parse_zones(value)


def allowed_domain(value, zones):
    return valid_name(value) and any(value == zone or value.endswith("." + zone) for zone in zones)


if __name__ == "__main__":
    try:
        zones = configured_zones()
        if sys.argv[1:] == ["--zones"]:
            print(",".join(zones))
        elif len(sys.argv) != 2 or not allowed_domain(sys.argv[1], zones):
            sys.exit(1)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
