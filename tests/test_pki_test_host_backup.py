import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("backup", ROOT / "bin/pki-test-host-backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


class TestHostBackupTests(unittest.TestCase):
    def test_test_host_must_exclude_protected_address(self):
        addresses = [{"addr_info": [{"local": "10.77.0.2"}]}]
        with patch.object(backup.os, "geteuid", return_value=0, create=True), \
             patch.object(backup, "run", return_value=SimpleNamespace(stdout=json.dumps(addresses))):
            backup.test_host("10.77.0.2", "10.77.0.3")
            with self.assertRaises(ValueError):
                backup.test_host("10.77.0.2", "10.77.0.2")
            with self.assertRaises(ValueError):
                backup.test_host("10.77.0.4", "10.77.0.3")

    def test_dashboard_pair_must_be_complete_and_unique(self):
        for pair in backup.MANAGER_PAIRS:
            with patch.object(backup, "run", return_value=SimpleNamespace(stdout="\n".join(pair))):
                self.assertEqual(backup.container_names()[3:], pair)
        for names in (backup.MANAGER_PAIRS[0][:1],
                      backup.MANAGER_PAIRS[0] + backup.MANAGER_PAIRS[1]):
            with patch.object(backup, "run", return_value=SimpleNamespace(stdout="\n".join(names))):
                with self.assertRaises(ValueError):
                    backup.container_names()

    def test_mount_requires_one_existing_absolute_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            mount = {"Destination": "/home/step", "Source": str(Path(tmp).resolve())}
            self.assertEqual(backup.mount_source({"Mounts": [mount]}, "/home/step"), Path(tmp).resolve())
            for mounts in ([], [mount, mount], [{**mount, "Source": "relative"}]):
                with self.assertRaises(ValueError):
                    backup.mount_source({"Mounts": mounts}, "/home/step")

    def test_password_inside_ca_mount_is_confined(self):
        with tempfile.TemporaryDirectory() as tmp:
            step = Path(tmp).resolve()
            (step / "secrets").mkdir()
            password = step / "secrets/password"
            password.touch()
            info = {"Mounts": [{"Destination": "/home/step", "Source": str(step)}],
                    "Args": ["step-ca", "--password-file", "/home/step/secrets/password"]}
            self.assertEqual(backup.ca_password({"step-ca": info}), password)
            info["Args"] = ["--password-file=/home/step/secrets/password"]
            self.assertEqual(backup.ca_password({"step-ca": info}), password)
            (step / "secrets/link").symlink_to(password)
            for value in ("/etc/shadow", "/home/step/../other", "/home/step/secrets/link"):
                info["Args"] = ["--password-file", value]
                with self.assertRaises(ValueError):
                    backup.ca_password({"step-ca": info})
            info["Args"] = ["--password-file", "/home/step/secrets/password"]
            info["Mounts"].append({"Destination": "/home/step/secrets", "Source": str(step)})
            with self.assertRaises(ValueError):
                backup.ca_password({"step-ca": info})

    def test_resume_portainer_pair(self):
        names = backup.CONTAINERS[:3] + backup.MANAGER_PAIRS[1]
        record = {"containers": {n: "a" * 64 for n in names}, "units": []}
        with patch.object(backup, "run", return_value=SimpleNamespace(
                stdout=json.dumps([{"Id": "b" * 64, "State": {"Running": False}}]))) as run:
            with self.assertRaises(ValueError):
                backup.resume(record)
            self.assertTrue(all(call.args[:2] == ("docker", "inspect") for call in run.call_args_list))

    def test_inspect_portainer_layout_and_require_password_mount(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            step, npm, lets, dns, acme = (root / n for n in ("step", "npm", "lets", "dns", "acme"))
            for path in (step / "config", step / "db", step / "certs", step / "secrets",
                         npm, lets, dns, acme):
                path.mkdir(parents=True)
            (step / "config/ca.json").write_text(json.dumps(
                {"db": {"type": "badgerv2", "dataSource": "/home/step/db"}}))
            for path in (step / "certs/root_ca.crt", step / "certs/intermediate_ca.crt",
                         step / "secrets/intermediate_ca_key", npm / "database.sqlite"):
                path.touch()
            password = root / "password"
            password.touch()
            names = backup.CONTAINERS[:3] + backup.MANAGER_PAIRS[1]
            def mount(target, source):
                return {"Destination": target, "Source": str(source)}
            mounts = {
                "step-ca": [mount("/home/step", step), mount("/run/secrets/step-password", password)],
                "nginx-proxy-manager": [mount("/data", npm), mount("/etc/letsencrypt", lets)],
                "technitium-dns-server": [mount("/etc/dns", dns)],
            }
            objects = [{"Name": "/" + n, "State": {"Running": True}, "Mounts": mounts.get(n, []),
                        "Config": {"Env": []}} for n in names]
            def run(*args, **kwargs):
                return SimpleNamespace(stdout="\n".join(names) if args[1] == "ps" else json.dumps(objects))
            with patch.object(backup, "run", run), patch.object(backup, "ACME", acme):
                result, sources = backup.inspect()
                self.assertEqual(sources["step"], step)
                self.assertEqual(backup.ca_password(result), password)
                mounts["step-ca"].pop()
                with self.assertRaises(ValueError):
                    backup.inspect()
                internal = step / "secrets/password"
                internal.touch()
                objects[names.index("step-ca")]["Args"] = [
                    "--password-file", "/home/step/secrets/password"]
                result, sources = backup.inspect()
                self.assertEqual(backup.ca_password(result), internal)

    def test_copy_records_links_without_following_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            (source / "file").write_text("data")
            (source / "link").symlink_to("file")
            metadata = {}
            backup.copy_tree(source, root / "copy", "step", metadata)
            self.assertEqual((root / "copy/file").read_text(), "data")
            self.assertFalse((root / "copy/link").exists())
            self.assertEqual(metadata["step/link"]["link"], "file")

    def test_resume_only_known_units_and_containers(self):
        record = {"containers": {n: "a" * 64 for n in backup.CONTAINERS},
                  "units": [backup.AGENT, *backup.TIMERS]}
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("docker", "inspect"):
                running = ("docker", "start", args[2]) in calls
                return SimpleNamespace(stdout=json.dumps([{"Id": "a" * 64, "State": {"Running": running}}]))
            return SimpleNamespace(returncode=0)

        with patch.object(backup, "run", run):
            backup.resume(record)
            self.assertLess(calls.index(("systemctl", "start", backup.AGENT)),
                            calls.index(("docker", "start", "cert-manager-backend-1")))
            record["units"].append("other.service")
            with self.assertRaises(ValueError):
                backup.resume(record)

    def test_resume_refuses_replaced_container(self):
        record = {"containers": {n: "a" * 64 for n in backup.CONTAINERS}, "units": []}
        with patch.object(backup, "run", return_value=SimpleNamespace(
                stdout=json.dumps([{"Id": "b" * 64, "State": {"Running": False}}]))) as run:
            with self.assertRaises(ValueError):
                backup.resume(record)
            self.assertTrue(all(call.args[:2] == ("docker", "inspect") for call in run.call_args_list))


if __name__ == "__main__":
    unittest.main()
