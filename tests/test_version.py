"""Keep the displayed and packaged release versions in sync."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VersionTests(unittest.TestCase):
    def test_release_versions_match(self):
        backend = re.search(r'^APP_VERSION = "([^"]+)"', (ROOT / "backend/main.py").read_text(), re.M)
        frontend = re.search(r'VERSION ([0-9][0-9A-Za-z.-]*)', (ROOT / "frontend/src/App.tsx").read_text())
        self.assertIsNotNone(backend)
        self.assertIsNotNone(frontend)
        version = backend.group(1)
        package = json.loads((ROOT / "frontend/package.json").read_text())
        lock = json.loads((ROOT / "frontend/package-lock.json").read_text())
        self.assertEqual(frontend.group(1), version)
        self.assertEqual(package["version"], version)
        self.assertEqual(lock["version"], version)
        self.assertEqual(lock["packages"][""]["version"], version)


if __name__ == "__main__":
    unittest.main()
