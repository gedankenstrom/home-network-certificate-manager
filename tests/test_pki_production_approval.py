import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "approval", PROJECT / "bin/pki-production-approval.py")
approval = importlib.util.module_from_spec(spec)
spec.loader.exec_module(approval)


class ProductionApprovalTests(unittest.TestCase):
    def setUp(self):
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.uid = os.geteuid()
        self.key = self.root / "signing.key"
        self.public = self.root / "signing.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                        "rsa_keygen_bits:2048", "-out", str(self.key)],
                       check=True, capture_output=True)
        self.key.chmod(0o600)
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout",
                        "-out", str(self.public)], check=True, capture_output=True)
        self.archive = self.root / "snapshot.age"
        self.archive.write_bytes(b"synthetic archive")

    def test_signed_receipt_rejects_archive_and_signature_changes(self):
        record = {"version": 1, "check": "age-manifest", "file_count": 2,
                  "root_sha256": "A" * 64, "archive_sha256": approval.sha(self.archive)}
        import base64
        signature = base64.b64encode(approval.sign(approval.encode(record), self.key)).decode()
        receipt = self.root / "receipt.json"
        approval.write_new(receipt, approval.encode({"record": record, "signature": signature}), self.uid)
        self.assertEqual(approval.load_receipt(receipt, self.archive, self.public, self.uid), record)
        self.archive.write_bytes(b"modified")
        with self.assertRaises(ValueError):
            approval.load_receipt(receipt, self.archive, self.public, self.uid)
        self.archive.write_bytes(b"synthetic archive")
        receipt.write_bytes(approval.encode({"record": dict(record, file_count=3), "signature": signature}))
        with self.assertRaises(ValueError):
            approval.load_receipt(receipt, self.archive, self.public, self.uid)

    def test_receipt_binds_verified_root(self):
        identity = self.root / "age.key"
        identity.write_bytes(b"test")
        identity.chmod(0o600)
        root = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
        def verify(archive, identity, public_root):
            public_root["root"] = root
            return 7
        with patch.object(approval.vault, "verify", side_effect=verify), \
                patch.object(approval.transition, "fingerprint", return_value="B" * 64):
            result = approval.receipt(self.archive, identity, self.key, self.uid)
        self.assertEqual(result["record"]["root_sha256"], "B" * 64)
        self.assertEqual(result["record"]["file_count"], 7)

    def test_private_output_is_exclusive(self):
        output = self.root / "plan.json"
        approval.write_new(output, b"first", self.uid)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            approval.write_new(output, b"second", self.uid)
        output.chmod(0o666)
        with self.assertRaises(ValueError):
            approval.protected(output, self.uid)

    def test_symlink_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.archive)
        with self.assertRaises(ValueError):
            approval.protected(link, self.uid)

    def test_plan_recheck_binds_backup_and_inputs(self):
        def openssl(*args):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)

        root = self.root / "root.crt"
        inter = self.root / "inter.crt"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", "/CN=Test Root", "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", self.root / "root.key", "-out", root)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test Intermediate",
                "-keyout", self.root / "inter.key", "-out", self.root / "inter.csr")
        ext = self.root / "extensions"
        ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
        openssl("x509", "-req", "-in", self.root / "inter.csr", "-CA", root,
                "-CAkey", self.root / "root.key", "-CAcreateserial", "-days", "1",
                "-extfile", ext, "-out", inter)
        transition_dir = self.root / "transition"
        record = approval.transition.prepare(root, root, inter, transition_dir)
        config = self.root / "ca.json"
        config.write_text(json.dumps({key: "/home/step/" + key for key in ("root", "crt", "key")}))
        batch = self.root / "batch.json"
        batch.write_text(json.dumps({"version": 1, "transition": record,
            "agent_excluded": "agent.example.internal",
            "entries": [{"domain": "app.example.internal", "previous_sha256": "a" * 64}]}))
        proof = {"version": 1, "check": "age-manifest", "file_count": 2,
                 "root_sha256": record["current_root_sha256"],
                 "archive_sha256": approval.sha(self.archive)}
        import base64
        signature = base64.b64encode(approval.sign(approval.encode(proof), self.key)).decode()
        receipt = self.root / "receipt.json"
        receipt.write_bytes(approval.encode({"record": proof, "signature": signature}))
        paths = dict(transition=transition_dir, ca_config=config, current_root=root,
                     batch=batch, archive=self.archive, receipt=receipt, public_key=self.public)
        result = approval.plan_data(paths, self.uid)
        plan = self.root / "plan.json"
        approval.write_new(plan, approval.encode(result), self.uid)
        self.assertEqual(approval.recheck(plan, self.uid)[0], result)
        config.write_text(config.read_text() + "\n")
        with self.assertRaises(ValueError):
            approval.recheck(plan, self.uid)


if __name__ == "__main__":
    unittest.main()
