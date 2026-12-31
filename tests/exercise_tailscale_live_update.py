#!/usr/bin/env python3
"""Private, explicitly authorized live update exercise. Requires host OAuth for cleanup."""
import argparse
import http.server
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import tempfile
import threading
import time

spec = importlib.util.spec_from_file_location("control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"HNCM private update test"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def interrupt(*args):
    raise KeyboardInterrupt()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    if not args.run or os.geteuid() != 0:
        raise SystemExit("Nur mit --run als Administrator in einer isolierten Testumgebung ausführen.")
    config = c.oauth_config()
    if not config:
        raise SystemExit("Kein OAuth-Zugang zur sicheren Entfernung vorhanden. Kein Knoten erstellt.")
    c.verify_oauth(config)
    relay_image = c.resolve_relay_image(c.policy())
    bridge = c.inspect("network", "bridge")
    gateway = bridge["IPAM"]["Config"][0]["Gateway"]
    if not any(ipaddress.ip_address(gateway) in ipaddress.ip_network(n)
               for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise SystemExit("Kein privates Docker-Bridge-Gateway.")
    server = http.server.ThreadingHTTPServer((gateway, 0), Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = Path(tempfile.mkdtemp(prefix="hncm-private-update-", dir="/var/tmp"))
    c.BASE = base
    c.RELAY = Path(__file__).resolve().parents[1] / "bin/tailscale-relay.py"
    id_ = secrets.token_hex(16)
    name = "hncm-upd-" + secrets.token_hex(5)
    node, relay, _ = c.names(id_)
    target = {"address": gateway, "port": server.server_port, "scheme": "http", "tls_name": gateway}
    r = dict(id=id_, name=name, container="fixture", port=server.server_port, mode="off",
             kind="network", network_target=target)
    policy = {"network_targets": [{"name": "fixture", "address": gateway,
                                  "ports": [server.server_port], "scheme": "http"}]}
    created = False
    success = False
    signal.signal(signal.SIGHUP, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    try:
        print("Prüfe und lade Testimages. Es wird kein Funnel aktiviert.", flush=True)
        old = "tailscale/tailscale:v1.94.2"
        c.docker("pull", old, timeout=300)
        c.docker("pull", c.tailscale_release.IMAGE, timeout=300)
        (base / id_).mkdir(mode=0o700)
        created = True
        c.start_containers(r, relay_image, old)
        print("Bitte nur den neuen privaten Testknoten " + name + " bei Tailscale anmelden.", flush=True)
        end = time.monotonic() + 300
        shown = False
        while time.monotonic() < end:
            try:
                status = c.node_status(id_)
                if status.get("backend") == "Running" and status.get("node_id") and status.get("dns", "").split(".")[0] == name:
                    r["node_id"] = status["node_id"]
                    break
                if status.get("auth_url") and not shown:
                    print("Anmeldelink nur im lokalen Terminal öffnen: " + status["auth_url"], flush=True)
                    shown = True
            except c.Refused:
                pass
            time.sleep(2)
        else:
            raise c.Refused("Anmeldung nicht rechtzeitig abgeschlossen.")
        c.apply_mode(r, "serve")
        r["mode"] = "serve"
        before = c.node_status(id_)
        c.tailscale_updates.update(vars(c), r, policy)
        after = c.node_status(id_)
        if (before["node_id"], before["dns"]) != (after["node_id"], after["dns"]):
            raise c.Refused("Identität oder DNS-Name geändert.")
        if c.tailscale_updates.installed(vars(c), id_) != c.tailscale_release.VERSION:
            raise c.Refused("Neue Version nicht aktiv.")
        response = c.docker("exec", relay, "python3", "-c",
            "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:18080',timeout=10).read().decode())")
        if response.strip() != "HNCM private update test":
            raise c.Refused("Testziel antwortet nicht.")
        success = True
        print("Privater Update-Ablauf und lokales Relay geprüft.", flush=True)
    finally:
        server.shutdown()
        server.server_close()
        if created:
            try:
                if c.tailscale_updates.pending(vars(c), id_):
                    c.tailscale_updates.recover(vars(c), r)
                current = c.node_status(id_)
                if current.get("node_id") and current.get("dns", "").split(".")[0] == name:
                    r["node_id"] = current["node_id"]
                if r.get("node_id"):
                    if c.owned("container", node, id_):
                        c.apply_mode(r, "off")
                    c.remove_remote(r)
                c.cleanup(r)
                shutil.rmtree(base)
                print("Testknoten und lokale Testdaten entfernt.", flush=True)
            except (c.Refused, OSError, ValueError):
                for resource in (relay, node):
                    try:
                        if c.owned("container", resource, id_):
                            c.docker("stop", resource)
                    except c.Refused:
                        pass
                print("Aufräumen fehlgeschlagen. Geschützte Testdaten erhalten: " + str(base)
                      + " · Testknoten: " + name, flush=True)
                raise
        else:
            shutil.rmtree(base)
    if success:
        print("TAILSCALE_LIVE_UPDATE_OK", flush=True)


if __name__ == "__main__":
    main()
