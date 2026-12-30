import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "bin" / name)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


online = load("pki-online-copy.py")
helper = load("pki-test-host-backup.py")


class OnlineCopyTests(unittest.TestCase):
    def test_technitium_query_log_can_change_during_backup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, dest = root / "live", root / "copy"
            dbpath = source / online.QUERY_LOG_DB
            dbpath.parent.mkdir(parents=True)
            (source / "config.json").write_text("unchanged")
            with sqlite3.connect(dbpath) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("CREATE TABLE queries (value TEXT)")
                db.execute("INSERT INTO queries VALUES ('before')")
                db.commit()
                before = online.scan(source)
                original_copy = online.sqlite_copy
                def copy_and_write(src, dst):
                    original_copy(src, dst)
                    db.execute("INSERT INTO queries VALUES ('after')")
                    db.commit()
                with patch.object(online, "sqlite_copy", copy_and_write):
                    snapshots = online.copy_live(source, dest, "dns", {}, helper.copy_tree)
                online.validate_unchanged(before, online.scan(source), snapshots)
                with sqlite3.connect(dest / online.QUERY_LOG_DB) as copy:
                    self.assertEqual(copy.execute("SELECT value FROM queries").fetchall(), [("before",)])
                    self.assertEqual(copy.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                (source / "config.json").write_text("changed")
                with self.assertRaises(ValueError):
                    online.validate_unchanged(before, online.scan(source), snapshots)

    def test_query_log_replacement_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            path = source / online.QUERY_LOG_DB
            path.parent.mkdir(parents=True)
            path.write_text("before")
            before = online.scan(source)
            replacement = path.with_name("replacement")
            replacement.write_text("after")
            replacement.replace(path)
            with self.assertRaises(ValueError):
                online.validate_unchanged(before, online.scan(source), {online.QUERY_LOG_DB})

    def test_live_sqlite_wal_and_logs_are_copied(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, dest = root / "live", root / "copy"
            source.mkdir()
            db = sqlite3.connect(source / "database.sqlite")
            try:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("CREATE TABLE example (value TEXT)")
                db.execute("INSERT INTO example VALUES ('committed')")
                db.commit()
                (source / "access.log").write_text("first line\n")
                (source / "config.json").write_text('{"ok":true}')
                metadata = {}
                online.copy_live(source, dest, "npm", metadata, helper.copy_tree)
                with sqlite3.connect(dest / "database.sqlite") as copy:
                    self.assertEqual(copy.execute("SELECT value FROM example").fetchall(), [("committed",)])
                    self.assertEqual(copy.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                self.assertFalse((dest / "database.sqlite-wal").exists())
                self.assertEqual((dest / "access.log").read_text(), "first line\n")
                self.assertIn("npm/database.sqlite", metadata)
            finally:
                db.close()

    def test_changed_configuration_rejects_snapshot(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            config = source / "config.json"
            config.write_text("before")
            before = online.scan(source)
            config.write_text("different")
            with self.assertRaises(ValueError):
                online.validate_unchanged(before, online.scan(source))

    def test_append_only_logs_are_allowed_but_removal_is_not(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            log = source / "access.log"
            log.write_text("first")
            before = online.scan(source)
            with log.open("a") as stream:
                stream.write(" second")
            online.validate_unchanged(before, online.scan(source))
            log.unlink()
            with self.assertRaises(ValueError):
                online.validate_unchanged(before, online.scan(source))


if __name__ == "__main__":
    unittest.main()
