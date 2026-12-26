import importlib.util
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
spec = importlib.util.spec_from_file_location("setup_runtime", ROOT / "bin/setup-runtime.py")
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class RuntimeSetupTests(unittest.TestCase):
    def test_existing_service_network_suggestions(self):
        services = {
            "npm": [{"name": "npm-1", "networks": {"proxy": {"Aliases": ["npm"]}}}],
            "ca": [{"name": "ca-1", "networks": {"pki": {"Aliases": ["step-ca"]}}}],
            "dns": [{"name": "dns-1", "networks": {"pki": {"Aliases": ["dns"]}}}],
        }
        self.assertEqual(runtime.suggested_network(services, ("npm",)), "proxy")
        self.assertEqual(runtime.suggested_network(services, ("ca", "dns")), "pki")
        self.assertEqual(runtime.suggested_host(services, "ca", "pki", "step-ca"), "step-ca")
        self.assertEqual(runtime.suggested_host(services, "dns", "pki", "technitium-dns-server"), "dns-1")
        services["dns"][0]["networks"]["other"] = {}
        services["ca"][0]["networks"]["other"] = {}
        self.assertEqual(runtime.suggested_network(services, ("ca", "dns")), "")

    def test_service_environment_drops_sudo_context(self):
        with patch.dict(os.environ, {"SUDO_USER": "operator", "SUDO_UID": "1000", "SHARED": "old"}):
            env = runtime.service_environment({"SHARED": "new"})
        self.assertNotIn("SUDO_USER", env)
        self.assertNotIn("SUDO_UID", env)
        self.assertEqual(env["USER"], "cert-manager")
        self.assertEqual(env["SHARED"], "new")

    def test_url_rejects_embedded_credentials_and_insecure_ca(self):
        for value in ("http://ca.example.org", "https://user:secret@ca.example.org",
                      "https://ca.example.org/?token=secret"):
            with self.assertRaises(ValueError):
                runtime.url(value, https=True)
        self.assertEqual(runtime.url("https://ca.example.org/acme/", https=True),
                         "https://ca.example.org/acme")

    def test_update_values_preserves_unrelated_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "env"
            path.write_text("# comment\nA=old\nB=keep\nA=duplicate\n")
            runtime.update_values(path, {"A": "new"})
            self.assertEqual(runtime.read_values(path), {"A": "new", "B": "keep"})
            with self.assertRaises(ValueError):
                runtime.update_values(path, {"A": "bad\nvalue"})

    def test_prepare_merges_overlapping_environment_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            name = "agent.home.arpa"
            (home / (name + "_ecc")).mkdir()
            (home / (name + "_ecc") / (name + ".conf")).touch()
            (home / (name + "_ecc") / (name + ".key")).touch()
            (home / (name + "_ecc") / "fullchain.cer").touch()
            npm = {"ACME_HOME": str(home), "ACME_BIN": "/bin/true", "SHARED": "npm"}
            host = {"HOST_AGENT_TLS_NAME": name, "SHARED": "host"}
            ca = home / "root.crt"
            ca.touch()
            with patch.object(runtime, "read_values", side_effect=[npm, host]), \
                 patch.object(runtime, "acme_ready", return_value=True), \
                 patch.object(runtime.subprocess, "run", return_value=SimpleNamespace(returncode=0)), \
                 patch.object(runtime, "ROOT_CA", ca), \
                 patch.object(runtime.runpy, "run_path", return_value={"sync_agent": lambda: None}) as sync, \
                 patch.object(runtime, "command") as command:
                before = os.environ.copy()
                runtime.prepare()
                self.assertEqual(os.environ, before)
                sync.assert_called_once()
                command.assert_not_called()

    def test_secret_validation_happens_before_truncation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials"
            path.write_text("previous")
            with self.assertRaises(ValueError):
                runtime.save_secret(path, {"PASSWORD": "bad\nvalue"})
            self.assertEqual(path.read_text(), "previous")

    def test_configure_reuses_existing_credentials_and_dns(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            compose, host, npm = (base / name for name in ("compose", "host", "npm"))
            credentials, dns_credentials = base / "credentials", base / "dns-credentials"
            compose.write_text("MANAGED_DOMAIN_SUFFIXES=home.arpa\nNPM_NETWORK_NAME=npm\nCA_NETWORK_NAME=ca\n")
            host.write_text("HOST_AGENT_HOST=172.17.0.1\nHOST_AGENT_TLS_NAME=agent.home.arpa\n")
            npm.write_text(f"ACME_SERVER_URL=https://step-ca.home.arpa/acme/directory\n"
                           f"ACME_HOME={base}\nACME_BIN=/bin/true\nNPM_CREDENTIALS_FILE={credentials}\n"
                           "NPM_URL=http://127.0.0.1:81\nTechnitium_Token=test-token\n")
            credentials.write_text("NPM_IDENTITY=admin\nNPM_SECRET=secret\n")
            dns_credentials.write_text("")
            root, intermediate = base / "root.crt", base / "intermediate.crt"
            root.touch()
            intermediate.touch()

            def dns_api(server, path, **params):
                if path == "zones/list":
                    return {"response": {"zones": [{"name": "home.arpa"}]}}
                if path == "settings/get":
                    return {"response": {"dnsServerDomain": "ns.home.arpa"}}
                if path == "zones/records/get":
                    return {"response": {"records": [{"type": "A"}]}}
                self.fail("Unexpected DNS change: " + path)

            with patch.multiple(runtime, COMPOSE_ENV=compose, HOST_ENV=host, NPM_ENV=npm,
                                ROOT_CA=root, INTERMEDIATE_CA=intermediate, DNS_CREDENTIALS=dns_credentials), \
                 patch.object(runtime.os, "isatty", return_value=True), \
                 patch.object(runtime.subprocess, "run", return_value=SimpleNamespace(returncode=0)), \
                 patch.object(runtime, "acme_ready", return_value=True), \
                 patch.object(runtime, "discover_services", return_value={}), \
                 patch.object(runtime, "ask", side_effect=lambda label, default="": default or "ns.home.arpa"), \
                 patch.object(runtime, "dns_api", side_effect=dns_api), \
                 patch.object(runtime.getpass, "getpass", side_effect=AssertionError("Unexpected password prompt")):
                runtime.configure()
            self.assertEqual(runtime.read_values(compose)["HOST_AGENT_URL"], "https://agent.home.arpa:8765")
            self.assertEqual(runtime.read_values(npm)["Technitium_Token"], "test-token")


if __name__ == "__main__":
    unittest.main()
