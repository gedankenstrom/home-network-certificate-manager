import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("ts_control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)


class TailscaleControlTests(unittest.TestCase):
    def test_disconnect_requires_confirmation_and_preserves_identity(self):
        id_ = "a" * 32
        self.state["services"][id_]["mode"] = "funnel"
        with patch.object(ts, "apply_mode") as mode, patch.object(ts, "owned", return_value=True), patch.object(ts, "docker") as docker:
            with self.assertRaises(ts.Refused):
                self.call({"action": "disconnect", "id": id_})
            self.call({"action": "disconnect", "id": id_, "confirmed": True})
        mode.assert_called_once_with(self.state["services"][id_], "off")
        self.assertEqual(self.state["services"][id_]["mode"], "off")
        self.assertEqual(docker.call_count, 2)

    def test_disconnect_failure_marks_blocked_and_stops_owned_resources(self):
        id_ = "a" * 32
        with patch.object(ts, "apply_mode", side_effect=ts.Refused("failed")), \
                patch.object(ts, "owned", return_value=True), patch.object(ts, "docker") as docker:
            with self.assertRaises(ts.Refused):
                self.call({"action": "disconnect", "id": id_, "confirmed": True})
        self.assertEqual(self.state["services"][id_]["mode"], "blocked")
        self.assertEqual(docker.call_count, 2)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = patch.object(ts, "BASE", Path(temporary.name))
        base.start()
        self.addCleanup(base.stop)
        self.state = {"enabled": True, "services": {
            "a" * 32: {"id": "a" * 32, "name": "paperless", "container": "paperless",
                       "container_id": "b" * 64, "port": 8000, "mode": "off"}}}
        self.policy = {"targets": [{"container": "paperless", "ports": [8000]}],
                       "relay_image": "sha256:" + "c" * 64}
        self.obj = {"Id": "b" * 64, "Config": {"Image": "paperless", "Labels": {}},
                    "State": {"Running": True}, "HostConfig": {"NetworkMode": "bridge"},
                    "NetworkSettings": {"Networks": {"hncm-net-" + "a" * 32: {}}}}
        self.saved = []

    def call(self, request):
        with patch.object(ts, "secure_json", return_value=self.state), \
             patch.object(ts, "policy", return_value=self.policy), \
             patch.object(ts, "save", side_effect=lambda path, value: self.saved.append(copy.deepcopy(value))):
            return ts.handle(request)

    def test_disabled_default_and_no_implicit_creation(self):
        self.state = {"enabled": False, "services": {}}
        with patch.object(ts, "inspect", return_value=None), patch.object(ts, "docker") as docker, \
             patch.object(ts, "node_status", return_value={}):
            self.assertFalse(self.call({"action": "status"})["enabled"])
            with self.assertRaises(ts.Refused):
                self.call({"action": "create", "name": "test"})
            docker.assert_not_called()

    def test_summary_disabled_does_not_query_docker_or_policy(self):
        state = {"enabled": False, "services": self.state["services"]}
        with patch.object(ts, "secure_json", return_value=state), \
             patch.object(ts, "policy") as policy, patch.object(ts, "node_status") as node:
            result = ts.handle({"action": "summary"})
        self.assertEqual(result, dict(enabled=False, total=1, active=0, inactive=1,
                                      serve=0, funnel=0, issues=0))
        policy.assert_not_called()
        node.assert_not_called()

    def test_summary_counts_modes_and_only_running_nodes_as_active(self):
        services = {
            "a": dict(mode="serve"), "b": dict(mode="funnel"),
            "c": dict(mode="off"), "d": dict(mode="blocked"),
        }
        records = [dict(status="Running", url="https://example.ts.net"),
                   dict(status="Stopped", url=""), dict(status="NeedsLogin", url=""),
                   dict(status="Unavailable", url="")]
        with patch.object(ts, "public_record", side_effect=records):
            result = ts.overview_summary(dict(enabled=True, services=services))
        self.assertEqual(result, dict(enabled=True, total=4, active=1, inactive=3,
                                      serve=1, funnel=1, issues=2))

    def test_preferences_are_available_when_disabled_and_public_requires_confirmation(self):
        self.state["enabled"] = False
        self.assertEqual(ts.preferences(self.state), {"default_mode": "serve", "name_prefix": ""})
        request = dict(action="save_preferences", default_mode="funnel", name_prefix="home-", confirmed=True)
        with self.assertRaises(ts.Refused):
            self.call(request)
        with self.assertRaises(ts.Refused):
            self.call(dict(request, public_confirmed=True))
        self.state["preferences"] = {"default_mode": "funnel", "name_prefix": "home-"}
        self.assertEqual(ts.preferences(self.state), {"default_mode": "serve", "name_prefix": "home-"})
        self.call(dict(request, default_mode="serve"))
        self.assertEqual(ts.preferences(self.state), {"default_mode": "serve", "name_prefix": "home-"})
        self.assertFalse(self.state["enabled"])

    def test_preferences_reject_invalid_values_without_saving(self):
        for prefix in ("UPPER-", "a" * 21, "bad", "../", None):
            with self.subTest(prefix=prefix), self.assertRaises(ts.Refused):
                self.call(dict(action="save_preferences", default_mode="serve", name_prefix=prefix, confirmed=True))
        self.assertEqual(self.saved, [])

    def test_settings_only_expose_configuration_flags(self):
        with patch.object(ts, "oauth_config", return_value={"client_secret": "secret"}):
            result = ts.settings_view(self.policy, self.state)
        self.assertTrue(result["oauth_configured"])
        self.assertNotIn("secret", repr(result))
        self.assertNotIn("relay_image", result)

    def test_diagnostics_reports_unavailable_docker_without_modifying_state(self):
        before = copy.deepcopy(self.state)
        self.state["enabled"] = False
        before["enabled"] = False
        with patch.object(ts, "docker", side_effect=ts.Refused("offline")), \
             patch.object(ts, "oauth_config", return_value=None):
            result = ts.diagnostics(self.state, self.policy)
        self.assertEqual(result["checks"][0]["status"], "error")
        self.assertEqual(self.state, before)

    def test_funnel_requires_separate_confirmation(self):
        with patch.object(ts, "target_for", return_value=self.obj), patch.object(ts, "apply_mode") as apply:
            with self.assertRaises(ts.Refused):
                self.call({"action": "mode", "id": "a" * 32, "mode": "funnel", "confirmed": True})
            apply.assert_not_called()

    def test_mode_failure_records_blocked_and_stops_owned_node(self):
        with patch.object(ts, "target_for", return_value=self.obj), \
             patch.object(ts, "apply_mode", side_effect=ts.Refused("failure")), \
             patch.object(ts, "owned", return_value=True), patch.object(ts, "docker", side_effect=[ts.Refused("reset"), None]) as docker:
            with self.assertRaises(ts.Refused):
                self.call({"action": "mode", "id": "a" * 32, "mode": "serve", "confirmed": True})
            self.assertEqual(docker.call_args.args, ("stop", "hncm-ts-" + "a" * 32))
            self.assertEqual(self.state["services"]["a" * 32]["mode"], "blocked")

    def test_failed_mode_can_retry_after_successful_reset(self):
        with patch.object(ts, "target_for", return_value=self.obj), \
             patch.object(ts, "apply_mode", side_effect=ts.Refused("failure")), \
             patch.object(ts, "owned", return_value=True), patch.object(ts, "docker"):
            with self.assertRaises(ts.Refused):
                self.call({"action": "mode", "id": "a" * 32, "mode": "serve", "confirmed": True})
            self.assertEqual(self.state["services"]["a" * 32]["mode"], "off")

    def test_rejects_replaced_target(self):
        self.obj["Id"] = "d" * 64
        with patch.object(ts, "target_for", return_value=self.obj), patch.object(ts, "apply_mode") as apply:
            with self.assertRaises(ts.Refused):
                self.call({"action": "mode", "id": "a" * 32, "mode": "serve", "confirmed": True})
            apply.assert_not_called()

    def test_target_validation_and_protected_names(self):
        for name in ("step-ca", "cert-manager-backend", "nginx-proxy-manager", "portainer", "tailscale"):
            with self.subTest(name=name), self.assertRaises(ts.Refused):
                ts.target_for({"targets": [{"container": name, "ports": [80]}]}, name, 80)
        for name, port in (("x;id", 80), ("paperless", True), ("paperless", 0), ("paperless", 65536), ("paperless", 81)):
            with self.subTest(name=name, port=port), self.assertRaises(ts.Refused):
                ts.target_for(self.policy, name, port)

    def test_checks_image_and_compose_identity(self):
        self.obj["Config"]["Labels"] = {"com.docker.compose.project": "cert-manager"}
        with patch.object(ts, "inspect", return_value=self.obj), self.assertRaises(ts.Refused):
            ts.target_for(self.policy, "paperless", 8000)

    def test_foreign_resources_never_removed(self):
        with patch.object(ts, "inspect", return_value={"Config": {"Labels": {ts.LABEL: "other"}}}), \
             patch.object(ts, "docker") as docker:
            with self.assertRaises(ts.Refused):
                ts.cleanup(self.state["services"]["a" * 32])
            docker.assert_not_called()

    def test_provision_is_fixed_and_never_enables_public_access(self):
        r = self.state["services"]["a" * 32]
        class Group:
            gr_gid = 123
        with patch.object(ts, "docker") as docker, patch.object(ts.grp, "getgrnam", return_value=Group()):
            ts.provision(r, self.obj, "sha256:" + "c" * 64)
        calls = [call.args for call in docker.call_args_list]
        self.assertEqual(len(calls), 5)
        self.assertEqual(calls[0][:3], ("network", "create", "--internal"))
        self.assertIn("TS_HOSTNAME=paperless", calls[2])
        self.assertIn("TS_BOOT_TIMEOUT=10m", calls[2])
        self.assertIn("--log-driver", calls[2])
        self.assertIn("container:hncm-ts-" + "a" * 32, calls[4])
        self.assertEqual(calls[4][-1], "8000")
        self.assertFalse(any("funnel" in call or "serve" in call for call in calls))

    def test_docker_failure_is_not_treated_as_missing(self):
        class Result:
            returncode = 1
            stdout = ""
            stderr = "Cannot connect to the Docker daemon"
        with patch.object(ts.subprocess, "run", return_value=Result()), self.assertRaises(ts.Refused):
            ts.docker("container", "inspect", "example", optional=True)

    def test_unknown_state_never_advertises_url(self):
        r = self.state["services"]["a" * 32]
        r["mode"] = "unknown"
        with patch.object(ts, "node_status", return_value={"dns": "paperless.example.ts.net", "backend": "Running"}):
            self.assertEqual(ts.public_record(r)["url"], "")

    def test_name_conflict(self):
        r = self.state["services"]["a" * 32]
        with patch.object(ts, "node_status", return_value={"dns": "paperless-1.example.ts.net"}):
            self.assertEqual(ts.public_record(r)["status"], "name_conflict")

    def test_disable_stops_owned_resources_and_preserves_identity(self):
        with patch.object(ts, "owned", return_value=True), patch.object(ts, "docker") as docker:
            self.call({"action": "disable"})
            self.assertFalse(self.state["enabled"])
            self.assertEqual(len(self.state["services"]), 1)
            self.assertEqual(docker.call_count, 2)

    def test_resume_requires_confirmation(self):
        with self.assertRaises(ts.Refused):
            self.call({"action": "resume", "id": "a" * 32})


if __name__ == "__main__":
    unittest.main()
