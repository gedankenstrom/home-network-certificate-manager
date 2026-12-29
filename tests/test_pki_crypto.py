from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from pki_lifecycle import inspect_pair, migration_plan, parse_ca
    AVAILABLE = (hasattr(x509.Certificate, "not_valid_before_utc")
                 and hasattr(x509.Certificate, "verify_directly_issued_by"))
except ImportError:
    AVAILABLE = False


@unittest.skipUnless(AVAILABLE, "cryptography erforderlich")
class CryptoTests(unittest.TestCase):
    def pair(self, root_key=None):
        now = datetime.now(timezone.utc)
        root_key = root_key or ec.generate_private_key(ec.SECP256R1())
        inter_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
        inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Intermediate")])
        def cert(subject, issuer, key, signer, days, pathlen):
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
                    .sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        return (cert(root_name, root_name, root_key, root_key, 1000, 1),
                cert(inter_name, root_name, inter_key, root_key, 500, 0))

    def test_chain_and_plan(self):
        root, intermediate = self.pair()
        current = inspect_pair(root, intermediate)
        self.assertTrue(current["chain_valid"])
        self.assertFalse(migration_plan(current, root, intermediate)["root_changed"])
        other_root, other_inter = self.pair()
        self.assertTrue(migration_plan(current, other_root, other_inter)["root_changed"])
        with self.assertRaises(ValueError):
            migration_plan(current, root, other_inter)

    def test_root_renewal_distinguishes_public_keys(self):
        key = ec.generate_private_key(ec.SECP256R1())
        root, intermediate = self.pair(key)
        current = inspect_pair(root, intermediate)
        self.assertEqual(migration_plan(current, root, intermediate)["root_change_type"], "unchanged")
        renewed_root, renewed_intermediate = self.pair(key)
        renewed = migration_plan(current, renewed_root, renewed_intermediate)
        self.assertTrue(renewed["root_changed"])
        self.assertEqual(renewed["root_change_type"], "same_key")
        rotated_root, rotated_intermediate = self.pair()
        rotated = migration_plan(current, rotated_root, rotated_intermediate)
        self.assertEqual(rotated["root_change_type"], "new_key")
        self.assertEqual(migration_plan({}, rotated_root, rotated_intermediate)["root_change_type"], "unknown")

    def test_rejects_private_and_multiple_pem(self):
        root, _ = self.pair()
        for data in (root + root, b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"):
            with self.assertRaises(ValueError):
                parse_ca(data)
