#!/usr/bin/env python3
"""Interactive private-only test. Run as root on the isolated test host."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import struct
import tempfile
import time

spec = importlib.util.spec_from_file_location("control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)


def https_via_socks(host):
    with socket.create_connection(("127.0.0.1", 1055), timeout=12) as sock:
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            return False
        domain = host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + struct.pack("!H", 443))
        def read(n):
            data = b""
            while len(data) < n:
                part = sock.recv(n - len(data))
                if not part:
                    raise OSError("Proxy closed")
                data += part
            return data
        header = read(4)
        if header[1] != 0:
            return False
        size = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            size = read(1)[0]
        if size is None:
            return False
        read(size + 2)
        with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n").encode())
            return b"hncm-private-test" in tls.recv(4096)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--relay-image", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Administratorrechte erforderlich.")
    suffix = secrets.token_hex(5)
    fixture, name = "ts-demo-web-" + suffix, "hnc-test-" + suffix
    original_docker = control.docker
    def test_docker(*args, **kwargs):
        if len(args) > 2 and args[0] == "run" and args[-1] == control.IMAGE:
            args = (*args[:-1], "-e", "TS_SOCKS5_SERVER=127.0.0.1:1055", args[-1])
        return original_docker(*args, **kwargs)
    control.docker = test_docker
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    with tempfile.TemporaryDirectory(prefix="hnc-ts-private-") as tmp:
        root = Path(tmp)
        control.BASE = root / "state"
        control.BASE.mkdir(mode=0o700)
        control.POLICY = root / "policy.json"
        control.RELAY = Path(__file__).resolve().parents[1] / "bin/tailscale-relay.py"
        control.POLICY.write_text(json.dumps({"relay_image": args.relay_image,
            "targets": [{"container": fixture, "ports": [8080]}]}))
        control.POLICY.chmod(0o600)
        success = False
        try:
            server = ("from http.server import BaseHTTPRequestHandler,HTTPServer\n"
                      "class H(BaseHTTPRequestHandler):\n"
                      " def do_GET(self):\n"
                      "  self.send_response(200); self.end_headers(); self.wfile.write(b'hncm-private-test')\n"
                      " def log_message(self,*a): pass\n"
                      "HTTPServer(('0.0.0.0',8080),H).serve_forever()")
            control.docker("run", "-d", "--pull=never", "--name", fixture,
                "--label", "org.hncm.ts-test=" + suffix, "--network", "bridge",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--log-driver", "none", "--entrypoint", "python3", args.relay_image, "-c", server)
            control.handle({"action": "enable"})
            sid = control.handle({"action": "create", "name": name, "container": fixture, "port": 8080})["id"]
            node, _, _ = control.names(sid)
            print("TEST_WAITING: Bitte nur das neue Gerät " + name + " bei Tailscale anmelden.", flush=True)
            deadline = time.monotonic() + 600
            shown = False
            while time.monotonic() < deadline:
                try:
                    status = control.node_status(sid)
                except control.Refused:
                    time.sleep(3)
                    continue
                if status.get("auth_url") and not shown:
                    print("Diesen Link im Browser öffnen und das Testgerät bestätigen:", flush=True)
                    print(status["auth_url"], flush=True)
                    shown = True
                if status.get("backend") == "Running" and status.get("dns"):
                    break
                time.sleep(3)
            else:
                print("TEST_TIMEOUT: Keine Anmeldung erfolgt.", flush=True)
                raise control.Refused("Anmeldung abgelaufen.")
            if status["dns"].split(".")[0] != name:
                raise control.Refused("Gerätename bereits vergeben.")
            control.handle({"action": "mode", "id": sid, "mode": "serve", "confirmed": True})
            print("TEST_SERVE_CONFIGURED: Nur im Tailnet freigegeben.", flush=True)
            print("TEST_ADDRESS: " + status["dns"], flush=True)
            ip = control.docker("exec", node, "tailscale", "ip", "-4").strip()
            if not ip.startswith("100.") or not all(c in "0123456789." for c in ip):
                raise control.Refused("Ungültige Testadresse.")
            print("TEST_IP: " + ip, flush=True)
            marker = Path("/home/bs/hnc-ts-private-result")
            deadline = time.monotonic() + 360
            result = ""
            while time.monotonic() < deadline:
                try:
                    value = marker.read_text().strip()
                except (FileNotFoundError, OSError):
                    value = ""
                if value in ("ok", "failed"):
                    result = value
                    break
                time.sleep(2)
            reachable = result == "ok"
            print("TEST_HTTPS_EXTERNAL_" + ("OK" if reachable else "NOT_CONFIRMED"), flush=True)
            control.handle({"action": "mode", "id": sid, "mode": "off", "confirmed": True})
            try:
                control.docker("exec", node, "tailscale", "logout", timeout=30)
                print("TEST_LOGOUT_OK: Gerät gegebenenfalls in Tailscale entfernen.", flush=True)
            except control.Refused:
                print("TEST_LOGOUT_UNCONFIRMED: Testgerät in Tailscale entfernen.", flush=True)
            control.handle({"action": "remove", "id": sid})
            control.handle({"action": "disable"})
            print("TEST_PRIVATE_DONE: Lokale Testressourcen entfernt. Kein Funnel aktiviert.", flush=True)
            success = reachable
        except control.Refused as error:
            print("TEST_PRIVATE_FAILED: " + str(error), flush=True)
        except (OSError, ValueError, KeyboardInterrupt):
            print("TEST_PRIVATE_FAILED: Lokaler Fehler oder Abbruch. Bereinigung folgt.", flush=True)
        finally:
            journal = control.BASE / "state.json"
            if journal.exists():
                for r in json.loads(journal.read_text()).get("services", {}).values():
                    try:
                        node = control.names(r["id"])[0]
                        if control.owned("container", node, r["id"]):
                            try:
                                control.docker("exec", node, "tailscale", "serve", "reset")
                                control.docker("exec", node, "tailscale", "logout", timeout=30)
                            except control.Refused:
                                print("TEST_LOGOUT_UNCONFIRMED: Testgerät in Tailscale prüfen.", flush=True)
                        control.cleanup(r)
                    except (OSError, control.Refused):
                        print("TEST_CLEANUP_CHECK_REQUIRED", flush=True)
            obj = control.inspect("container", fixture, optional=True)
            if obj and (obj.get("Config", {}).get("Labels") or {}).get("org.hncm.ts-test") == suffix:
                control.docker("rm", "-f", fixture)
        if not success:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
