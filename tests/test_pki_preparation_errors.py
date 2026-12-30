import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("approval_service", Path(__file__).resolve().parents[1] / "bin/pki-approval-service.py")
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)


class PreparationErrorTests(unittest.TestCase):
    def test_only_fixed_codes_are_returned(self):
        for error, expected in (
            (BlockingIOError(), "prepare_busy"),
            (ValueError("Wartungssperre aktiv."), "prepare_busy"),
            (ValueError("Intermediate-Schlüssel passt nicht zum Zertifikat."), "prepare_key"),
            (OSError("/secret/path and sensitive details"), "prepare_host"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(service.preparation_failure(error), expected)

    def test_chain_error_is_classified_without_disclosing_details(self):
        try:
            exec(compile("raise ValueError('private detail')", "prepare-pki-transition.py", "exec"))
        except ValueError as error:
            self.assertEqual(service.preparation_failure(error), "prepare_chain")

    def test_backup_error_from_approval_is_classified(self):
        try:
            exec(compile("raise ValueError('Sicherungsnachweis passt nicht zur Sicherung.')",
                         "pki-production-approval.py", "exec"))
        except ValueError as error:
            self.assertEqual(service.preparation_failure(error), "prepare_backup")
