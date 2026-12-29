import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ReleaseAssetTests(unittest.TestCase):
    def test_public_offline_tool_matches_source(self):
        self.assertEqual(
            (ROOT / "frontend/public/pki-offline-issue.py").read_bytes(),
            (ROOT / "bin/pki-offline-issue.py").read_bytes(),
        )

    def test_public_assets_do_not_contain_secret_files(self):
        forbidden = {".key", ".pem", ".p12", ".pfx", ".age", ".env"}
        for path in (ROOT / "frontend/public").rglob("*"):
            if path.is_file():
                self.assertNotIn(path.suffix.lower(), forbidden, str(path))
                self.assertFalse(path.name.startswith(".env"), str(path))

    def test_release_versions_agree(self):
        version = json.loads((ROOT / "frontend/package.json").read_text())["version"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+(?:-rc\.\d+)?$")
        self.assertIn(f'APP_VERSION = "{version}"', (ROOT / "backend/main.py").read_text())
        self.assertIn(f"VERSION {version}", (ROOT / "frontend/src/App.tsx").read_text())
        self.assertIn(f"HNC_VERSION=v{version}", (ROOT / "portainer/stack.github.env.example").read_text())


if __name__ == "__main__":
    unittest.main()
