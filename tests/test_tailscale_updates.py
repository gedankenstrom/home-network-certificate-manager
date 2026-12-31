import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("ts_update_control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)
u = ts.tailscale_updates


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.id = "a" * 32
        (self.base / self.id).mkdir()
        (self.base / self.id / "identity").write_text("private-old")
        self.r = dict(id=self.id, name="example", mode="serve", kind="network")
        self.node, self.relay, _ = ts.names(self.id)
        self.config = {"TCP": {"443": {"HTTPS": True}}, "Web": {"example.ts.net:443": {}}}
        self.containers = {}
        for name, id_ in [(self.node, "1" * 64), (self.relay, "2" * 64)]:
            self.containers[id_] = {"Id": id_, "Name": "/" + name, "Image": "sha256:" + "c" * 64,
                                    "Config": {"Labels": {ts.LABEL: self.id}}, "State": {"Running": True}}
        self.calls = []
        self.new_version = False
        self.fail_new = False
        self.ctx = patch.object(ts, "BASE", self.base)
        self.ctx.start()
        self.addCleanup(self.ctx.stop)
        self.addCleanup(self.temp.cleanup)
        for key, fn in {"inspect": self.inspect, "docker": self.docker, "node_status": self.status,
                        "container_namespace": self.namespace, "validate_record_target": lambda *a: {},
                        "start_containers": self.start}.items():
            p = patch.object(ts, key, fn)
            p.start()
            self.addCleanup(p.stop)

    def inspect(self, kind, name, optional=False):
        if kind == "image":
            return {"Id": "sha256:" + "d" * 64}
        for obj in self.containers.values():
            if name in (obj["Id"], obj["Name"].lstrip("/")):
                return copy.deepcopy(obj)
        if optional:
            return None
        raise ts.Refused("missing")

    def status(self, id_):
        return dict(backend="Running", node_id="node123", dns="example.test.ts.net")

    def namespace(self, name, id_):
        obj = self.inspect("container", name, True)
        return 100 if obj and obj["State"]["Running"] else None

    def docker(self, *args, **kwargs):
        self.calls.append(args)
        if args[:2] == ("exec", self.node):
            if args[2:] == ("tailscale", "version"):
                return ts.tailscale_release.VERSION if self.new_version else "1.94.2"
            if args[2:] == ("tailscale", "serve", "status", "--json"):
                return json.dumps(self.config)
        op, id_ = args[:2]
        if op == "rm" and id_ == "-f":
            id_ = args[2]
        obj = self.containers[id_]
        if op == "stop":
            obj["State"]["Running"] = False
        elif op == "start":
            obj["State"]["Running"] = True
            if id_ == "1" * 64:
                self.new_version = False
        elif op == "rename":
            obj["Name"] = "/" + args[2]
        elif op == "rm":
            del self.containers[id_]
        else:
            raise AssertionError(args)
        return ""

    def start(self, r, relay_image, image):
        self.new_version = True
        (self.base / self.id / "identity").write_text("private-new")
        for name, id_ in [(self.node, "3" * 64), (self.relay, "4" * 64)]:
            self.containers[id_] = {"Id": id_, "Name": "/" + name, "Image": image,
                                    "Config": {"Labels": {ts.LABEL: self.id}}, "State": {"Running": True}}
        if self.fail_new:
            raise ts.Refused("failed")

    def test_update_preserves_identity_and_configuration(self):
        result = u.update(vars(ts), self.r, {})
        self.assertTrue(result["ok"])
        self.assertFalse(u.pending(vars(ts), self.id))
        self.assertEqual(self.inspect("container", self.node)["Id"], "3" * 64)
        self.assertNotIn("1" * 64, self.containers)
        self.assertEqual((self.base / self.id / "identity").read_text(), "private-new")
        self.assertFalse(any("reset" in call for call in self.calls))

    def test_failed_update_restores_original_and_private_state(self):
        self.fail_new = True
        with self.assertRaisesRegex(ts.Refused, "wiederhergestellt"):
            u.update(vars(ts), self.r, {})
        self.assertEqual(self.inspect("container", self.node)["Id"], "1" * 64)
        self.assertTrue(self.inspect("container", self.node)["State"]["Running"])
        self.assertEqual((self.base / self.id / "identity").read_text(), "private-old")
        self.assertFalse(u.pending(vars(ts), self.id))

    def test_public_mismatch_and_identity_mismatch_are_refused(self):
        self.r["mode"] = "funnel"
        with self.assertRaisesRegex(ts.Refused, "weicht"):
            u.update(vars(ts), self.r, {})
        self.r["mode"] = "serve"
        self.r["node_id"] = "different"
        with self.assertRaisesRegex(ts.Refused, "identität"):
            u.update(vars(ts), self.r, {})
        self.assertFalse(any(call[0] == "stop" for call in self.calls))

    def test_foreign_resources_are_never_removed(self):
        self.containers["1" * 64]["Config"]["Labels"] = {}
        with self.assertRaises(ts.Refused):
            u.update(vars(ts), self.r, {})
        self.assertFalse(any(call[0] in ("stop", "rm") for call in self.calls))

    def test_recover_prepared_journal(self):
        folder = u.directory(vars(ts), self.id)
        folder.mkdir(parents=True)
        ts.save(folder / "journal.json", dict(phase="prepared", old_node="1" * 64, old_relay="2" * 64,
                node_id="node123", dns="example.test.ts.net", serve_config=self.config))
        with patch.object(ts, "secure_json", return_value=json.loads((folder / "journal.json").read_text())):
            self.assertTrue(u.recover(vars(ts), self.r)["ok"])
        self.assertFalse(folder.exists())

    def test_stable_version_validation(self):
        for bad in ("latest", "1.2.3;evil", "", None, "1.2.3-dev"):
            self.assertIsNone(ts.tailscale_release.version_tuple(bad))
        self.assertLess(ts.tailscale_release.version_tuple("1.94.2"), ts.tailscale_release.version_tuple("1.106.6"))


if __name__ == "__main__":
    unittest.main()
