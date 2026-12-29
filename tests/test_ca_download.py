import tempfile
import unittest
import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

HAS_BACKEND = all(importlib.util.find_spec(name) for name in ("cryptography", "fastapi", "pydantic"))
if HAS_BACKEND:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID
    from fastapi import HTTPException
    import main


def certificate(name, key, issuer=None, signer=None, ca=True):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(signer or key, hashes.SHA256()))


@unittest.skipUnless(HAS_BACKEND, "Backend-Abhängigkeiten nicht installiert")
class CertificateDownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root_path = Path(self.tmp.name) / "root.crt"
        self.inter_path = Path(self.tmp.name) / "inter.crt"
        root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = certificate("root", root_key)
        self.inter = certificate("intermediate", ec.generate_private_key(ec.SECP256R1()), self.root, root_key)
        self.root_path.write_bytes(self.root.public_bytes(Encoding.PEM))
        self.inter_path.write_bytes(self.inter.public_bytes(Encoding.PEM))
        self.addCleanup(patch.stopall)
        patch.object(main, "CA_ROOT_CERT", self.root_path).start()
        patch.object(main, "CA_INTERMEDIATE_CERT", self.inter_path).start()

    def test_public_downloads(self):
        for intermediate, expected, name in ((False, self.root, "root-ca.crt"),
                                             (True, self.inter, "intermediate-ca.crt")):
            result = main.ca_certificate_download(intermediate)
            self.assertEqual(result.body, expected.public_bytes(Encoding.PEM))
            self.assertIn(name, result.headers["content-disposition"])

    def test_rejects_mixed_key_and_unrelated_ca(self):
        self.root_path.write_bytes(self.root.public_bytes(Encoding.PEM) + b"-----BEGIN PRIVATE KEY-----\nYWJjZA==\n-----END PRIVATE KEY-----\n")
        with self.assertRaises(HTTPException) as error:
            main.ca_certificate_download()
        self.assertEqual(error.exception.status_code, 503)
        self.root_path.write_bytes(self.root.public_bytes(Encoding.PEM))
        other = certificate("other", ec.generate_private_key(ec.SECP256R1()))
        self.inter_path.write_bytes(other.public_bytes(Encoding.PEM))
        with self.assertRaises(HTTPException) as error:
            main.ca_certificate_download(True)
        self.assertEqual(error.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
