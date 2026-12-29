#!/usr/bin/env python3
"""Read-only inventory for planning a PKI migration. Never print container environments."""
import argparse
import json
import subprocess
import sys


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("Docker-Inventar nicht lesbar.")
    return result.stdout


def role(image):
    image = image.lower().split("@", 1)[0].split(":")[0]
    if image.endswith("/step-ca") or image == "step-ca":
        return "Step-CA"
    if image.endswith("/dns-server") or image == "technitium-dns-server":
        return "Technitium"
    if image.endswith("/nginx-proxy-manager"):
        return "NPM"
    if "home-network-certificate-manager" in image or "cert-manager" in image:
        return "Certificate Manager"
    return None


def summarize(info):
    config = info.get("Config") or {}
    image = config.get("Image", "")
    name = info.get("Name", "").lstrip("/")
    kind = role(image)
    if not kind:
        return None
    network = info.get("NetworkSettings") or {}
    mounts = [{"ziel": m.get("Destination"), "quelle": m.get("Source"),
               "schreibbar": m.get("RW")} for m in info.get("Mounts", [])
              if m.get("Destination") in ("/home/step", "/data", "/etc/letsencrypt", "/etc/dns")]
    ports = {port: [{"adresse": b.get("HostIp"), "port": b.get("HostPort")}
                    for b in (bindings or [])]
             for port, bindings in (network.get("Ports") or {}).items() if bindings}
    return {"dienst": kind, "container": name, "image": image,
            "status": (info.get("State") or {}).get("Status"),
            "netze": sorted((network.get("Networks") or {}).keys()),
            "ports": ports, "mounts": mounts}


def inventory():
    ids = docker("ps", "-aq").decode().split()
    if not ids:
        return []
    objects = json.loads(docker("inspect", *ids))
    return [entry for obj in objects if (entry := summarize(obj)) is not None]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Strukturierte Ausgabe")
    args = parser.parse_args()
    try:
        entries = inventory()
        if args.json:
            print(json.dumps(entries, indent=2, ensure_ascii=False))
            return 0
        for entry in entries:
            print(f"{entry['dienst']}: {entry['container']} · {entry['status']}")
            print("  Image:", entry["image"])
            print("  Netze:", ", ".join(entry["netze"]) or "keine")
            for mount in entry["mounts"]:
                print("  Mount:", mount["quelle"], "→", mount["ziel"],
                      "(schreibbar)" if mount["schreibbar"] else "(lesend)")
            for port, bindings in entry["ports"].items():
                for binding in bindings:
                    print("  Port:", port, "→", binding["adresse"], binding["port"])
        print("PKI_INVENTAR_OK: Nur gelesen. Keine Dienste geändert.")
        return 0
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        print("PKI-Inventar fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
