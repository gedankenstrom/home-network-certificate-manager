import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("jq"), "jq is required")
class ProxyPayloadTests(unittest.TestCase):
    def test_locations_are_arrays_when_npm_returns_null(self):
        scripts = Path(__file__).resolve().parents[1] / "bin" / "npm-deploy"
        for script in ("deploy.sh", "remove-domain.sh"):
            source = (scripts / script).read_text()
            match = re.search(r"jq -c(?: --argjson cert_id \"\$CERT_ID\")? '(\{.*?\})' <<<", source, re.S)
            self.assertIsNotNone(match, script)
            for locations in (None, [{"path": "/api"}]):
                with self.subTest(script=script, locations=locations):
                    result = subprocess.run(
                        ["jq", "-c", "--argjson", "cert_id", "42", match.group(1)],
                        input=json.dumps({"locations": locations}), text=True,
                        capture_output=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["locations"], locations or [])


if __name__ == "__main__":
    unittest.main()
