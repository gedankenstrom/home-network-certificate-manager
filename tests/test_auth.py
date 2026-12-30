import importlib.util
import hashlib
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("hnc_auth", ROOT / "backend/auth.py")
auth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auth)


@unittest.skipUnless(hasattr(hashlib, "scrypt"), "Python ohne scrypt")
class AuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.encoded = auth.password_hash("test password with enough length")

    def test_hash_and_revoked_session(self):
        clock = [0]
        sessions = auth.Sessions(lambda: clock[0])
        users = {"admin": self.encoded}
        self.assertTrue(auth.verify_password("test password with enough length", self.encoded))
        token, csrf = sessions.login("admin", "test password with enough length", users)
        self.assertEqual(sessions.resolve(token, users), {"username": "admin", "csrf": csrf})
        self.assertIsNone(sessions.resolve(token, {}))
        self.assertIsNone(sessions.resolve(token, users))

    def test_expiry_and_logout(self):
        clock = [0]
        sessions = auth.Sessions(lambda: clock[0])
        users = {"admin": self.encoded}
        token, _ = sessions.login("admin", "test password with enough length", users)
        clock[0] = auth.IDLE_SECONDS
        self.assertIsNone(sessions.resolve(token, users))
        token, _ = sessions.login("admin", "test password with enough length", users)
        sessions.logout(token)
        self.assertIsNone(sessions.resolve(token, users))

    def test_rate_limit(self):
        sessions = auth.Sessions()
        for _ in range(5):
            self.assertIsNone(sessions.login("admin", "wrong", {"admin": self.encoded}))
        with self.assertRaises(OverflowError):
            sessions.login("admin", "wrong", {"admin": self.encoded})

    def test_store_rejects_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "users.json"
            path.write_text('{"version":1,"users":{"admin":"invalid"}}')
            with self.assertRaises(ValueError):
                auth.load_users(path)

    def test_persistent_session_restart_revocation_and_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sessions.json"
            clock = [1000]
            users = {"admin": self.encoded}
            sessions = auth.Sessions(lambda: clock[0], store=path)
            token, csrf = sessions.login("admin", "test password with enough length", users)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            restarted = auth.Sessions(lambda: clock[0], store=path)
            self.assertEqual(restarted.resolve(token, users), {"username": "admin", "csrf": csrf})
            restarted.logout(token)
            self.assertIsNone(auth.Sessions(lambda: clock[0], store=path).resolve(token, users))
            token, _ = restarted.login("admin", "test password with enough length", users)
            clock[0] += auth.IDLE_SECONDS
            self.assertIsNone(auth.Sessions(lambda: clock[0], store=path).resolve(token, users))

    def test_persistent_store_rejects_unsafe_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sessions.json"
            path.write_text("{}")
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                auth.Sessions(store=path)
