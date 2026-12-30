import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("csr", Path(__file__).resolve().parents[1] / "bin/pki-offline-csr.py")
csr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(csr)


class MatchingCandidateTests(unittest.TestCase):
    def test_only_unique_verified_request_is_selected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            a, b = "a" * 32, "b" * 32
            for name in ("issuance-" + a, "issuance-" + b, "issuance-invalid"):
                (base / name).mkdir()
            def candidate(base, identifier, intermediate, approval):
                if identifier == a:
                    return base / identifier / "intermediate.key"
                raise ValueError()
            with patch.object(csr, "candidate", side_effect=candidate):
                result = csr.matching_candidate(base, base / "intermediate.crt", object())
            self.assertEqual(result, (a, base / a / "intermediate.key"))

    def test_ambiguous_requests_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            for letter in "ab":
                (base / ("issuance-" + letter * 32)).mkdir()
            with patch.object(csr, "candidate", return_value=base / "key"):
                with self.assertRaisesRegex(ValueError, "Mehrere passende"):
                    csr.matching_candidate(base, base / "intermediate.crt", object())

    def test_no_match_does_not_select_a_key(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertIsNone(csr.matching_candidate(Path(temp), Path(temp) / "intermediate.crt", object()))

    def test_stale_id_uses_only_unique_verified_request(self):
        old, current = "a" * 32, "b" * 32
        key = Path("/protected/intermediate.key")
        with patch.object(csr, "candidate", side_effect=ValueError()), \
                patch.object(csr, "matching_candidate", return_value=(current, key)):
            self.assertEqual(csr.resolve_candidate(Path("/base"), old, Path("/cert"), object()), (current, key))

    def test_stale_id_without_verified_match_is_rejected(self):
        with patch.object(csr, "candidate", side_effect=ValueError("mismatch")), \
                patch.object(csr, "matching_candidate", return_value=None):
            with self.assertRaisesRegex(ValueError, "mismatch"):
                csr.resolve_candidate(Path("/base"), "a" * 32, Path("/cert"), object())

    def test_malformed_id_is_rejected_without_search(self):
        with patch.object(csr, "matching_candidate") as search:
            with self.assertRaisesRegex(ValueError, "kennung"):
                csr.resolve_candidate(Path("/base"), "invalid", Path("/cert"), object())
            search.assert_not_called()
