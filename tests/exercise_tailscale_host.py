#!/usr/bin/env python3
"""Isolated test-host exercise. Does not authenticate a node or enable Serve/Funnel."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

spec = importlib.util.spec_from_file_location("control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--relay-image", required=True, help="Local trusted Python image ID")
    parser.add_argument("--pull", action="store_true", help="Download the pinned Tailscale image")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Administratorrechte erforderlich.")
    if not args.relay_image.startswith("sha256:") or len(args.relay_image) != 71:
        raise SystemExit("Unveränderliche Image-ID erforderlich.")
    suffix = secrets.token_hex(5)
    fixture = "ts-demo-web-" + suffix
    name = "hnc-test-" + suffix
    service_id = None
    with tempfile.TemporaryDirectory(prefix="hnc-ts-test-") as tmp:
        root = Path(tmp)
        control.BASE = root / "state"
        control.BASE.mkdir(mode=0o700)
        control.POLICY = root / "policy.json"
        control.RELAY = Path(__file__).resolve().parents[1] / "bin/tailscale-relay.py"
        control.POLICY.write_text(json.dumps({"relay_image": args.relay_image,
            "targets": [{"container": fixture, "ports": [8080]}]}))
        control.POLICY.chmod(0o600)
        try:
            if args.pull:
                control.docker("pull", control.IMAGE, timeout=300)
            control.docker("run", "-d", "--pull=never", "--name", fixture,
                           "--label", "org.hncm.ts-test=" + suffix, "--network", "bridge",
                           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                           "--entrypoint", "python3", args.relay_image, "-m", "http.server", "8080", "--directory", "/tmp")
            assert control.handle({"action": "status"})["enabled"] is False
            control.handle({"action": "enable"})
            result = control.handle({"action": "create", "name": name, "container": fixture, "port": 8080})
            service_id = result["id"]
            node, relay, net = control.names(service_id)
            assert control.owned("container", node, service_id)
            assert control.owned("container", relay, service_id)
            assert control.owned("network", net, service_id)
            # Exercise the relay directly inside its namespace, without any Tailscale login.
            for attempt in range(15):
                try:
                    control.docker("exec", relay, "python3", "-c",
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18080',timeout=3).read()")
                    break
                except control.Refused:
                    if attempt == 14:
                        raise
                    time.sleep(1)
            try:
                control.handle({"action": "mode", "id": service_id, "mode": "funnel", "confirmed": True})
                raise AssertionError("Funnel ohne Bestätigung akzeptiert")
            except control.Refused:
                pass
            # Only the isolated test node is disconnected from the outbound bridge.
            control.docker("network", "disconnect", "bridge", node)
            control.handle({"action": "status"})
            control.docker("network", "connect", "bridge", node)
            control.handle({"action": "disable"})
            assert control.handle({"action": "status"})["enabled"] is False
            control.handle({"action": "enable"})
            control.handle({"action": "resume", "id": service_id, "confirmed": True})
            control.handle({"action": "remove", "id": service_id})
            service_id = None
            address = control.inspect("container", fixture)["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
            control.POLICY.write_text(json.dumps({"relay_image": args.relay_image,
                "targets": [], "network_targets": [{"name": "network-demo", "address": address,
                "ports": [8080], "scheme": "http"}]}))
            result = control.handle({"action": "create", "name": name + "-net",
                                     "network_target": "network-demo", "port": 8080})
            service_id = result["id"]
            node, relay, net = control.names(service_id)
            assert not control.owned("network", net, service_id)
            for attempt in range(15):
                try:
                    control.docker("exec", relay, "python3", "-c",
                        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18080',timeout=3).read()")
                    break
                except control.Refused:
                    if attempt == 14:
                        raise
                    time.sleep(1)
            control.handle({"action": "remove", "id": service_id})
            service_id = None
            control.handle({"action": "disable"})
            print("TAILSCALE_HOST_ISOLATED_OK: Container- und Netzwerkziel, Relay, Sperre, Netzunterbrechung, Deaktivierung, Start und Entfernen.")
            print("Keine Anmeldung, kein Serve und kein Funnel aktiviert.")
        finally:
            journal = control.BASE / "state.json"
            if journal.exists():
                try:
                    state = json.loads(journal.read_text())
                    for record in state["services"].values():
                        control.cleanup(record)
                except (OSError, KeyError, control.Refused):
                    print("WARNUNG: Testressourcen anhand des geschützten Journals prüfen.")
            obj = control.inspect("container", fixture, optional=True)
            if obj and (obj.get("Config", {}).get("Labels") or {}).get("org.hncm.ts-test") == suffix:
                control.docker("rm", "-f", fixture)


if __name__ == "__main__":
    main()
