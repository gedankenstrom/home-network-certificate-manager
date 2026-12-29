import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "snapshot", Path(__file__).resolve().parents[1] / "bin/pki-snapshot-backup.py")
snapshot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshot)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / "snapshot"
        self.root.mkdir(mode=0o700)
        names = (*snapshot.REQUIRED, "step/db/000001.vlog", "acme/account.conf",
                 "npm-letsencrypt/example", "manager/config")
        for name in names:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"synthetic-test-data")
            path.chmod(0o600)
        (self.root / "step/config/ca.json").write_text(json.dumps({
            "root": "/home/step/certs/root_ca.crt", "crt": "/home/step/certs/intermediate_ca.crt",
            "key": "/home/step/secrets/intermediate_ca_key"}))
        self.uid = os.geteuid()

    def test_receipt_uses_active_root_after_rotation(self):
        tag = "a" * 32
        config = {"root": f"/home/step/certs/hnc-{tag}-root.crt",
                  "crt": f"/home/step/certs/hnc-{tag}-intermediate.crt",
                  "key": f"/home/step/secrets/hnc-{tag}-intermediate-key"}
        (self.root / "step/config/ca.json").write_text(json.dumps(config))
        with self.assertRaises(ValueError):
            snapshot.inventory(self.root, self.uid)
        for name in snapshot.active_ca_files(config):
            path = self.root / name
            path.write_bytes(b"new-active-root" if name.endswith("-root.crt") else b"new-data")
            path.chmod(0o600)
        stream = io.BytesIO()
        snapshot.write_snapshot(stream, snapshot.inventory(self.root, self.uid))
        public = {}
        snapshot.verify_stream(io.BytesIO(stream.getvalue()), public_root=public)
        self.assertEqual(public["root"], b"new-active-root")
        with self.assertRaises(ValueError):
            snapshot.active_ca_files(dict(config, key="/home/step/secrets/intermediate_ca_key"))

    def test_roundtrip_manifest_and_tampering(self):
        entries = snapshot.inventory(self.root, self.uid)
        stream = io.BytesIO()
        snapshot.write_snapshot(stream, entries)
        data = stream.getvalue()
        public = {}
        self.assertEqual(snapshot.verify_stream(io.BytesIO(data), public_root=public), len(entries))
        self.assertEqual(public["root"], (self.root / "step/certs/root_ca.crt").read_bytes())
        restored = Path(self.tmp.name).resolve() / "restored"
        restored.mkdir(mode=0o700)
        self.assertEqual(snapshot.verify_stream(io.BytesIO(data), restored), len(entries))
        for path, name, _ in entries:
            target = restored / name
            self.assertEqual(target.read_bytes(), path.read_bytes())
            self.assertEqual(target.stat().st_mode & 0o077, 0)
        damaged = data.replace(b"synthetic-test-data", b"modified-test-data!", 1)
        with self.assertRaises(ValueError):
            snapshot.verify_stream(io.BytesIO(damaged))

    def test_rejects_symlink_and_incomplete_snapshot(self):
        link = self.root / "manager/link"
        link.symlink_to(self.root / "manager/config")
        with self.assertRaises(ValueError):
            snapshot.inventory(self.root, self.uid)
        link.unlink()
        (self.root / "npm/database.sqlite").unlink()
        with self.assertRaises(ValueError):
            snapshot.inventory(self.root, self.uid)

    def test_restores_empty_optional_directory(self):
        (self.root / "npm-letsencrypt/example").unlink()
        stream = io.BytesIO()
        snapshot.write_snapshot(stream, snapshot.inventory(self.root, self.uid))
        restored = Path(self.tmp.name).resolve() / "restored"
        restored.mkdir(mode=0o700)
        snapshot.verify_stream(io.BytesIO(stream.getvalue()), restored)
        self.assertTrue((restored / "npm-letsencrypt").is_dir())
        self.assertEqual(list((restored / "npm-letsencrypt").iterdir()), [])

    def test_rejects_public_snapshot_and_private_recipient(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            snapshot.inventory(self.root, self.uid)
        recipient = self.root / "recipient"
        recipient.write_text("AGE-SECRET-KEY-TEST")
        recipient.chmod(0o600)
        with self.assertRaises(ValueError):
            snapshot.validate_recipients(recipient, self.uid)
