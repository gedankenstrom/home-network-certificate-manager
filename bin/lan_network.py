"""Determine the IPv4 address used by the host's default route."""
import ipaddress
import json
import subprocess


def select_ipv4(routes, interfaces):
    by_name = {item.get("ifname"): item for item in interfaces}
    for route in sorted(routes, key=lambda item: item.get("metric", 0)):
        device = route.get("dev", "")
        if not device or device == "lo" or device.startswith(("docker", "br-", "veth")):
            continue
        addresses = by_name.get(device, {}).get("addr_info", [])
        candidates = []
        for address in addresses:
            if address.get("family") != "inet" or address.get("scope") != "global":
                continue
            try:
                ip = ipaddress.IPv4Address(address["local"])
            except (KeyError, ValueError):
                continue
            if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast):
                candidates.append(str(ip))
        preferred = route.get("prefsrc") or route.get("src")
        if preferred in candidates:
            return preferred
        if candidates:
            return candidates[0]
    raise ValueError("Keine geeignete IPv4-Adresse auf der Standardroute gefunden.")


def detect_ipv4():
    def ip_json(*args):
        result = subprocess.run(["ip", "-j", "-4", *args], check=True,
                                capture_output=True, text=True, timeout=10)
        return json.loads(result.stdout)
    try:
        return select_ipv4(ip_json("route", "show", "default"), ip_json("address", "show"))
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        raise ValueError("IPv4-Erkennung fehlgeschlagen. Prüfe iproute2 und die Standardroute.") from error
