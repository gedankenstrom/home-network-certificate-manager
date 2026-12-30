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
    def test_setup_exposes_only_installed_public_recipient(self):
        key = "age1" + "a" * 58
        response = dict(service="active", configuration="present", verified_recipient=key, secret="hidden")
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request", return_value=response):
            self.assertEqual(main.api_pki_setup_status(), dict(service="active", configuration="present", verified_recipient=key))
            response["configuration"] = "missing"
            self.assertNotIn("verified_recipient", main.api_pki_setup_status())
            response.update(configuration="present", verified_recipient="private")
            self.assertNotIn("verified_recipient", main.api_pki_setup_status())

    def test_progress_exposes_only_valid_public_fields(self):
        response = {"phase": "renewing", "current_domain": "app.home.arpa",
                    "verified": 1, "total": 3, "secret": "hidden"}
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request", return_value=response):
            self.assertEqual(main.api_pki_progress(), {
                "phase": "renewing", "current_domain": "app.home.arpa", "verified": 1, "total": 3})
            response.update(current_domain="../secret", verified=True, total=101)
            self.assertEqual(main.api_pki_progress(), {"phase": "renewing"})
            response["phase"] = "unexpected"
            self.assertEqual(main.api_pki_progress(), {"phase": "unavailable"})

    def test_progress_unavailable_does_not_claim_completion(self):
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request", side_effect=OSError()):
            self.assertEqual(main.api_pki_progress(), {"phase": "unavailable"})

    def test_progress_identifies_the_job_without_exposing_other_fields(self):
        response = {"phase": "completed", "plan_sha256": "a" * 64, "secret": "hidden"}
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request", return_value=response):
            self.assertEqual(main.api_pki_progress(), {"phase": "completed", "plan_sha256": "a" * 64})
            response["plan_sha256"] = "../invalid"
            self.assertNotIn("plan_sha256", main.api_pki_progress())

    def test_preflight_is_read_only_and_limits_error_categories(self):
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request",
                return_value={"ready": False, "reason": "secret"}) as host:
            self.assertEqual(main.api_renewal_preflight(), {"ready": False, "reason": "host"})
            host.assert_called_once_with("/pki/renewal-preflight", timeout=190)

    def test_only_allowlisted_failure_codes_leave_backend(self):
        response = {"phase": "recovered", "verified": 0, "total": 2, "failure_code": "acme_dns"}
        with patch.object(main.pki_lab_client, "SOCKET", None), patch.object(main, "host_agent_request", return_value=response):
            self.assertEqual(main.api_pki_execution_status()["failure_code"], "acme_dns")
            response["failure_code"] = "secret"
            self.assertNotIn("failure_code", main.api_pki_execution_status())
            response.update(phase="completed", failure_code="acme_dns")
            self.assertNotIn("failure_code", main.api_pki_execution_status())
