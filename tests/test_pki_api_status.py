import sys
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

HAS_BACKEND = all(importlib.util.find_spec(name) for name in ("fastapi", "cryptography", "pydantic"))
if HAS_BACKEND:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
    import main


@unittest.skipUnless(HAS_BACKEND, "Backend-Abhängigkeiten nicht installiert")
class ExecutionStatusApiTests(unittest.TestCase):
    def test_only_allowlisted_failure_codes_leave_backend(self):
        response = {"phase": "recovered", "verified": 0, "total": 2, "failure_code": "acme_dns"}
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request", return_value=response):
            self.assertEqual(main.api_pki_execution_status()["failure_code"], "acme_dns")
            response["failure_code"] = "secret"
            self.assertNotIn("failure_code", main.api_pki_execution_status())
            response.update(phase="completed", failure_code="acme_dns")
            self.assertNotIn("failure_code", main.api_pki_execution_status())
