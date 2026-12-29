import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL erforderlich")
class InitialStepLifetimeTests(unittest.TestCase):
    def test_long_intermediate_is_reissued_once(self):
        script = Path(__file__).resolve().parents[1] / "bin/normalize-initial-step-intermediate.py"
        spec = importlib.util.spec_from_file_location("normalize_initial", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            step = Path(tmp)
            (step / "certs").mkdir()
            (step / "secrets").mkdir()
            password = step / "password"
            password.write_text("test-only-password\n")
            password.chmod(0o600)
            root, inter = step / "certs/root_ca.crt", step / "certs/intermediate_ca.crt"
            root_key, inter_key = step / "secrets/root_ca_key", step / "secrets/intermediate_ca_key"

            def run(*args):
                subprocess.run(["openssl", *map(str, args)], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            run("req", "-new", "-x509", "-newkey", "rsa:2048", "-keyout", root_key,
                "-passout", "file:" + str(password), "-out", root, "-days", "10",
                "-subj", "/CN=Test Root", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1")
            csr, ext = step / "request.csr", step / "extensions"
            run("req", "-new", "-newkey", "rsa:2048", "-keyout", inter_key,
                "-passout", "file:" + str(password), "-out", csr, "-subj", "/CN=Test Intermediate")
            ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                           "keyUsage=critical,keyCertSign,cRLSign\n")
            run("x509", "-req", "-in", csr, "-CA", root, "-CAkey", root_key,
                "-passin", "file:" + str(password), "-set_serial", "1",
                "-days", "20", "-extfile", ext, "-out", inter)
            self.assertTrue(module.normalize(step, password))
            self.assertLessEqual(module.expires(inter), module.expires(root))
            self.assertFalse(module.normalize(step, password))
            run("verify", "-CAfile", root, inter)
