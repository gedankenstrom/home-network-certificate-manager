import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
import subprocess
import ssl

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / "bin" / filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


@unittest.skipUnless(AVAILABLE, "cryptography erforderlich")
class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.transition = module("transition", "prepare-pki-transition.py")
        self.batch = module("batch", "pki-renew-batch.py")
        self.old, self.old_key = self.cert("Old Root", ca=True)
        self.new, self.new_key = self.cert("New Root", ca=True)
        self.inter, self.inter_key = self.cert("Intermediate", self.new, self.new_key, ca=True)
        for name, cert in (("old", self.old), ("new", self.new), ("inter", self.inter)):
            (self.path / name).write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def cert(self, name, issuer=None, signer=None, ca=False, expires=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(subject)
                   .issuer_name(issuer.subject if issuer else subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                   .not_valid_after(expires or now + timedelta(days=100))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if not ca:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        return builder.sign(signer or key, hashes.SHA256()), key

    def test_existing_root_one_second_expiry_rounding(self):
        expiry = self.old.not_valid_after.replace(tzinfo=timezone.utc)
        for seconds in (1, 2):
            inter, _ = self.cert("Existing Intermediate", self.old, self.old_key, ca=True,
                                 expires=expiry + timedelta(seconds=seconds))
            path = self.path / ("inter-" + str(seconds))
            path.write_bytes(inter.public_bytes(serialization.Encoding.PEM))
            if seconds == 1:
                self.transition.prepare(self.path / "old", self.path / "old", path, self.path / "allowed")
                self.transition.verify(self.path / "allowed")
                with self.assertRaises(ValueError):
                    self.transition.prepare(self.path / "new", self.path / "old", path, self.path / "new-root")
            else:
                with self.assertRaises(ValueError):
                    self.transition.prepare(self.path / "old", self.path / "old", path, self.path / "rejected")

    def test_prepare_verify_and_tamper(self):
        dest = self.path / "transition"
        result = self.transition.prepare(self.path / "new", self.path / "new", self.path / "inter", dest)
        self.assertEqual(self.transition.verify(dest), result)
        (dest / "trust-bundle.pem").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.transition.verify(dest)

    def test_bundle_contains_both_roots(self):
        dest = self.path / "overlap"
        self.transition.prepare(self.path / "old", self.path / "new", self.path / "inter", dest)
        context = ssl.create_default_context(cafile=str(dest / "trust-bundle.pem"))
        # Some platforms also load system trust anchors into the context.
        loaded = set(context.get_ca_certs(binary_form=True))
        expected = {cert.public_bytes(serialization.Encoding.DER) for cert in (self.old, self.new)}
        self.assertTrue(expected.issubset(loaded))
        bundle = (dest / "trust-bundle.pem").read_bytes()
        self.assertEqual(bundle, (self.path / "old").read_bytes() + (self.path / "new").read_bytes())

    def test_reject_wrong_chain_and_private_material(self):
        with self.assertRaises(ValueError):
            self.transition.prepare(self.path / "old", self.path / "old", self.path / "inter", self.path / "bad")
        (self.path / "private").write_bytes(b"-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----")
        with self.assertRaises(ValueError):
            self.transition.public_ca(self.path / "private")

    def test_batch_excludes_agent_and_validates_leaf(self):
        help_result = subprocess.run(["openssl", "verify", "-help"], capture_output=True)
        if b"-verify_hostname" not in help_result.stdout + help_result.stderr:
            self.skipTest("OpenSSL mit -verify_hostname erforderlich")
        inter, key = self.cert("Old Intermediate", self.old, self.old_key, ca=True)
        leaf, _ = self.cert("app.example.internal", inter, key)
        dest = self.path / "transition"
        self.transition.prepare(self.path / "old", self.path / "new", self.path / "inter", dest)
        home = self.path / "acme"
        folder = home / "app.example.internal_ecc"
        folder.mkdir(parents=True)
        pem = leaf.public_bytes(serialization.Encoding.PEM)
        (folder / "app.example.internal.cer").write_bytes(pem)
        (folder / "fullchain.cer").write_bytes(pem + inter.public_bytes(serialization.Encoding.PEM))
        plan = self.batch.plan_data(dest, ["app.example.internal"], home, "agent.example.internal")
        self.assertEqual(plan["entries"][0]["domain"], "app.example.internal")
        with self.assertRaises(ValueError):
            self.batch.plan_data(dest, ["agent.example.internal"], home, "agent.example.internal")
