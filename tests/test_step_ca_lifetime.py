import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "step_ca_lifetime", Path(__file__).resolve().parents[1] / "bin/configure-step-ca-lifetime.py")
lifetime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lifetime)


class LifetimeTests(unittest.TestCase):
    def config(self):
        return {"authority": {"provisioners": [
            {"type": "ACME", "name": "acme", "claims": {"minTLSCertDuration": "5m"}},
            {"type": "JWK", "name": "admin", "claims": {"defaultTLSCertDuration": "24h"}},
        ]}}

    def test_preview_apply_and_repeat(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ca.json"
            original = json.dumps(self.config()).encode()
            path.write_bytes(original)
            path.chmod(0o640)
            changed, backup = lifetime.apply_config(path, "acme")
            self.assertTrue(changed)
            self.assertIsNone(backup)
            self.assertEqual(path.read_bytes(), original)
            changed, backup = lifetime.apply_config(path, "acme", apply=True)
            self.assertTrue(changed)
            self.assertEqual(backup.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            data = json.loads(path.read_bytes())
            acme, admin = data["authority"]["provisioners"]
            self.assertEqual(acme["claims"]["defaultTLSCertDuration"], "4320h")
            self.assertEqual(acme["claims"]["maxTLSCertDuration"], "4320h")
            self.assertEqual(acme["claims"]["minTLSCertDuration"], "5m")
            self.assertEqual(admin["claims"]["defaultTLSCertDuration"], "24h")
            self.assertEqual(lifetime.apply_config(path, "acme", apply=True), (False, None))

    def test_rejects_remote_management_and_ambiguous_names(self):
        data = self.config()
        data["authority"]["enableAdmin"] = True
        with self.assertRaises(ValueError):
            lifetime.update_claims(data, "acme")
        data = self.config()
        data["authority"]["provisioners"].append({"type": "ACME", "name": "acme"})
        with self.assertRaises(ValueError):
            lifetime.update_claims(data, "acme")

    def test_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ca.json"
            path.write_text(json.dumps(self.config()))
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                lifetime.apply_config(link, "acme", apply=True)


if __name__ == "__main__":
    unittest.main()
