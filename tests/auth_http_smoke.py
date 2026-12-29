"""Run inside the backend image to verify session and CSRF behavior locally."""
import http.cookiejar
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

import auth
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def main():
    with tempfile.TemporaryDirectory() as tmp:
        password = secrets.token_urlsafe(32)
        store = Path(tmp) / "users.json"
        store.write_text(json.dumps({"version": 1, "users": {"smoke": auth.password_hash(password)}}))
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        public_pem = cert.public_bytes(serialization.Encoding.PEM)
        private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())
        ca_file = Path(tmp) / "root_ca.crt"
        ca_file.write_bytes(public_pem)
        intermediate_key = ec.generate_private_key(ec.SECP256R1())
        intermediate_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Intermediate CA")])
        intermediate = (x509.CertificateBuilder().subject_name(intermediate_name).issuer_name(name)
                        .public_key(intermediate_key.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                        .sign(key, hashes.SHA256()))
        intermediate_pem = intermediate.public_bytes(serialization.Encoding.PEM)
        intermediate_file = Path(tmp) / "intermediate_ca.crt"
        intermediate_file.write_bytes(intermediate_pem)
        env = dict(os.environ, AUTH_USER_FILE=str(store), AUTH_COOKIE_SECURE="false",
                   CA_DIR=tmp, CA_ROOT_CERT_FILE="root_ca.crt", CA_INTERMEDIATE_CERT_FILE="intermediate_ca.crt")
        process = subprocess.Popen(["python", "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
                                    "--port", "18001"], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        jar = http.cookiejar.CookieJar()
        client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        def download(kind="root"):
            try:
                with client.open(f"http://127.0.0.1:18001/api/ca/{kind}-certificate", timeout=5) as response:
                    return response.status, response.read(), response.headers
            except urllib.error.HTTPError as error:
                return error.code, b"", error.headers
        def request(path, data=None, csrf=None):
            headers = {}
            if data is not None:
                headers["Content-Type"] = "application/json"
            if csrf:
                headers["X-CSRF-Token"] = csrf
            req = urllib.request.Request("http://127.0.0.1:18001" + path,
                                         data=None if data is None else json.dumps(data).encode(),
                                         headers=headers)
            try:
                with client.open(req, timeout=5) as response:
                    return response.status, json.load(response), response.headers
            except urllib.error.HTTPError as error:
                return error.code, {}, error.headers
        try:
            for _ in range(50):
                try:
                    if request("/health")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.2)
            else:
                raise RuntimeError("Backend nicht gestartet")
            assert request("/api/settings")[0] == 401
            assert request("/api/pki/lifecycle")[0] == 401
            assert request("/api/pki/plan", {"root": "", "intermediate": ""})[0] == 401
            assert download()[0] == 401
            assert download("intermediate")[0] == 401
            assert request("/api/auth/login", {"username": "smoke", "password": "wrong"})[0] == 401
            code, session, headers = request("/api/auth/login", {"username": "smoke", "password": password})
            assert code == 200 and "HttpOnly" in headers["Set-Cookie"] and "SameSite=strict" in headers["Set-Cookie"]
            assert request("/api/settings")[0] == 200
            code, body, headers = download()
            assert code == 200 and body == public_pem and b"PRIVATE KEY" not in body
            assert "attachment" in headers["Content-Disposition"]
            code, body, headers = download("intermediate")
            assert code == 200 and body == intermediate_pem and b"PRIVATE KEY" not in body
            assert 'filename="intermediate-ca.crt"' in headers["Content-Disposition"]
            intermediate_file.write_bytes(public_pem)
            assert download("intermediate")[0] == 503
            intermediate_file.write_bytes(private_pem)
            assert download("intermediate")[0] == 503
            ca_file.write_bytes(private_pem)
            assert download()[0] == 503
            ca_file.write_bytes(public_pem)
            intermediate_file.write_bytes(intermediate_pem)
            code, lifecycle, _ = request("/api/pki/lifecycle")
            assert code == 200 and lifecycle["chain_valid"] is True
            pair = {"root": public_pem.decode(), "intermediate": intermediate_pem.decode()}
            assert request("/api/pki/plan", pair)[0] == 403
            code, plan, _ = request("/api/pki/plan", pair, session["csrf"])
            assert code == 200 and plan["root_changed"] is False
            assert plan["automatic_production_migration"] is False
            invalid = {"root": private_pem.decode(), "intermediate": intermediate_pem.decode()}
            assert request("/api/pki/plan", invalid, session["csrf"])[0] == 400
            assert request("/api/auth/logout", {})[0] == 403
            assert request("/api/auth/logout", {}, session["csrf"])[0] == 200
            assert request("/api/settings")[0] == 401
            assert download()[0] == 401
            print("AUTH_HTTP_OK")
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    main()
