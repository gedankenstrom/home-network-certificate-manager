"""Exercise the shipped nginx config with isolated loopback peers and a dummy backend."""
import argparse
import http.client
import http.server
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nginx", required=True)
    args = parser.parse_args()
    source = (Path(__file__).resolve().parents[1] / "frontend/nginx.conf").read_text()
    bootstrap_allowed = [False]

    class Backend(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/transport-check":
                allowed = self.headers.get("X-Forwarded-Proto") == "https" or bootstrap_allowed[0]
                self.send_response(204 if allowed else 403)
                self.end_headers()
                return
            data = json.dumps({"proto": self.headers.get("X-Forwarded-Proto")}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Backend) as backend, tempfile.TemporaryDirectory() as tmp:
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        folder = Path(tmp)
        trusted = folder / "trusted.conf"
        trusted.write_text("127.0.0.2 1;\n")
        bootstrap = folder / "bootstrap.conf"
        bootstrap.write_text("http 1;\n")
        transport = folder / "transport.conf"
        transport.write_text("auth_request /_hnc_transport_check;\n")
        site = (source.replace("/etc/nginx/hnc-trusted-proxies.conf", str(trusted))
                .replace("/etc/nginx/hnc-http-bootstrap.conf", str(bootstrap))
                .replace("/etc/nginx/hnc-transport-check.conf", str(transport))
                .replace("listen 80;", f"listen 127.0.0.1:{port};")
                .replace("http://backend:8000", f"http://127.0.0.1:{backend.server_port}"))
        (folder / "site.conf").write_text(site)
        config = (f"daemon off; master_process off; pid {folder}/nginx.pid; error_log stderr;\n"
                  f"events {{}}\nhttp {{ access_log off; client_body_temp_path {folder}/body; "
                  f"proxy_temp_path {folder}/proxy; fastcgi_temp_path {folder}/fastcgi; "
                  f"uwsgi_temp_path {folder}/uwsgi; scgi_temp_path {folder}/scgi; "
                  f"include {folder}/site.conf; }}\n")
        (folder / "nginx.conf").write_text(config)
        process = subprocess.Popen([args.nginx, "-p", tmp + "/", "-c", str(folder / "nginx.conf")],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(50):
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read().decode())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("nginx did not start")
            for peer, expected in (("127.0.0.1", "http"), ("127.0.0.2", "https")):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3, source_address=(peer, 0))
                conn.request("GET", "/api/test", headers={"X-Forwarded-Proto": "https"})
                response = conn.getresponse()
                if expected == "http":
                    assert response.status == 403
                else:
                    assert response.status == 200 and json.load(response)["proto"] == expected
                conn.close()
            bootstrap_allowed[0] = True
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/api/test")
            assert conn.getresponse().status == 200
            conn.close()
            bootstrap_allowed[0] = False
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/api/test")
            assert conn.getresponse().status == 403
            conn.close()
            print("NGINX_TRUST_OK")
        finally:
            process.terminate()
            process.wait(timeout=5)
            process.stderr.close()
            backend.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
