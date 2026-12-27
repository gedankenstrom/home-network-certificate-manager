"""Run inside the backend image to verify session and CSRF behavior locally."""
import http.cookiejar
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


def main():
    with tempfile.TemporaryDirectory() as tmp:
        password = secrets.token_urlsafe(32)
        store = Path(tmp) / "users.json"
        store.write_text(json.dumps({"version": 1, "users": {"smoke": auth.password_hash(password)}}))
        env = dict(os.environ, AUTH_USER_FILE=str(store), AUTH_COOKIE_SECURE="false")
        process = subprocess.Popen(["python", "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
                                    "--port", "18001"], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        jar = http.cookiejar.CookieJar()
        client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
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
            assert request("/api/auth/login", {"username": "smoke", "password": "wrong"})[0] == 401
            code, session, headers = request("/api/auth/login", {"username": "smoke", "password": password})
            assert code == 200 and "HttpOnly" in headers["Set-Cookie"] and "SameSite=strict" in headers["Set-Cookie"]
            assert request("/api/settings")[0] == 200
            assert request("/api/auth/logout", {})[0] == 403
            assert request("/api/auth/logout", {}, session["csrf"])[0] == 200
            assert request("/api/settings")[0] == 401
            print("AUTH_HTTP_OK")
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    main()
