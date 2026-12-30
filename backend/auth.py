"""Local password verification and short-lived, revocable dashboard sessions."""
from collections import deque
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time

USERNAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
USER_FILE = Path(os.environ.get("AUTH_USER_FILE", "/run/hnc-auth/users.json"))
SESSION_SECONDS = 8 * 60 * 60
IDLE_SECONDS = 30 * 60


def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=32768, r=8, p=1,
                            maxmem=64 * 1024 * 1024, dklen=32)
    return salt.hex() + ":" + digest.hex()


def verify_password(password, encoded):
    try:
        salt, expected = encoded.split(":")
        if len(salt) != 32 or len(expected) != 64:
            return False
        actual = password_hash(password, bytes.fromhex(salt)).split(":")[1]
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def load_users(path=USER_FILE):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("users"), dict):
        raise ValueError("Invalid user store")
    users = data["users"]
    if not all(isinstance(name, str) and USERNAME.fullmatch(name) and isinstance(value, str)
               and re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{64}", value)
               for name, value in users.items()):
        raise ValueError("Invalid user store")
    return users


def credential_id(encoded):
    return hashlib.sha256(encoded.encode()).digest()


class Sessions:
    def __init__(self, clock=time.monotonic, store=None):
        self.clock = clock
        self.store = Path(store) if store is not None else None
        self.lock = threading.Lock()
        self.sessions = {}
        self.failures = deque()
        self.hash_slots = threading.BoundedSemaphore(4)
        if self.store is not None:
            self._load()

    def _load(self):
        try:
            fd = os.open(self.store, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > 1_000_000:
                raise ValueError("Unsafe session store")
            data = json.load(stream)
        if not isinstance(data, dict):
            raise ValueError("Invalid session store")
        now = self.clock()
        for key, s in list(data.items())[:256]:
            if (not re.fullmatch(r"[0-9a-f]{64}", key) or not isinstance(s, dict)
                    or not USERNAME.fullmatch(str(s.get("username", "")))
                    or not re.fullmatch(r"[A-Za-z0-9_-]{43}", str(s.get("csrf", "")))
                    or not re.fullmatch(r"[0-9a-f]{64}", str(s.get("credential", "")))
                    or not isinstance(s.get("expires"), (int, float))
                    or not isinstance(s.get("seen"), (int, float))):
                raise ValueError("Invalid session store")
            if now < s["expires"] <= now + SESSION_SECONDS and 0 <= now - s["seen"] < IDLE_SECONDS:
                self.sessions[bytes.fromhex(key)] = {**s, "credential": bytes.fromhex(s["credential"])}

    def _persist(self):
        if self.store is None:
            return
        data = {key.hex(): {**value, "credential": value["credential"].hex()}
                for key, value in self.sessions.items()}
        temp = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.store.parent,
                                             delete=False) as stream:
                temp = Path(stream.name)
                json.dump(data, stream, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self.store)
        except OSError:
            # Never keep an older on-disk session after a failed revocation.
            self.store.unlink(missing_ok=True)
            raise
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

    def limited(self, username):
        now = self.clock()
        while self.failures and self.failures[0][0] <= now - 60:
            self.failures.popleft()
        return len(self.failures) >= 30 or sum(name == username for _, name in self.failures) >= 5

    def login(self, username, password, users):
        if not USERNAME.fullmatch(username) or len(password.encode("utf-8")) > 1024:
            return None
        with self.lock:
            if self.limited(username):
                raise OverflowError("Rate limit")
        if not self.hash_slots.acquire(blocking=False):
            raise OverflowError("Login busy")
        try:
            encoded = users.get(username, "0" * 32 + ":" + "0" * 64)
            valid = verify_password(password, encoded) and username in users
        finally:
            self.hash_slots.release()
        with self.lock:
            if not valid:
                self.failures.append((self.clock(), username))
                return None
            now = self.clock()
            self.sessions = {key: value for key, value in self.sessions.items()
                             if now < value["expires"] and now - value["seen"] < IDLE_SECONDS}
            if len(self.sessions) >= 256:
                self.sessions.pop(next(iter(self.sessions)))
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self.sessions[credential_id(token)] = {
                "username": username, "csrf": csrf, "credential": credential_id(encoded),
                "expires": now + SESSION_SECONDS, "seen": now,
            }
            self._persist()
            return token, csrf

    def resolve(self, token, users):
        if not token or len(token) > 128:
            return None
        key, now = credential_id(token), self.clock()
        with self.lock:
            session = self.sessions.get(key)
            encoded = users.get(session["username"]) if session else None
            if (not session or now >= session["expires"] or now < session["seen"]
                    or session["expires"] > now + SESSION_SECONDS or now - session["seen"] >= IDLE_SECONDS
                    or not encoded or not hmac.compare_digest(session["credential"], credential_id(encoded))):
                if self.sessions.pop(key, None) is not None:
                    self._persist()
                return None
            if now - session["seen"] >= 15:
                session["seen"] = now
                self._persist()
            return {"username": session["username"], "csrf": session["csrf"]}

    def logout(self, token):
        with self.lock:
            if self.sessions.pop(credential_id(token), None) is not None:
                self._persist()

    def clear(self):
        with self.lock:
            self.sessions.clear()
            self._persist()
