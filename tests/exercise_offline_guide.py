"""Exercise the actual dashboard commands with disposable synthetic keys."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

commands = json.load(sys.stdin)
helper = Path(__file__).resolve().parents[1] / "bin/pki-offline-issue.py"
real = shutil.which("openssl")
if not real:
    raise SystemExit("OpenSSL fehlt.")
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    work = base / "hnc-offline-ca-test"
    work.mkdir(mode=0o700)
    tools = base / "tools"
    tools.mkdir()
    password = base / "test-password"
    password.write_text("test-only-password\n")
    password.chmod(0o600)
    env = dict(os.environ, HOME=str(base), PATH=str(tools) + os.pathsep + os.environ["PATH"],
               REAL_OPENSSL=real, TEST_PASSWORD=str(password))
    wrapper = tools / "openssl"
    wrapper.write_text("""#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
if "-newkey" in a: a += ["-passout", "pass:test-only-password"]
elif "-signkey" in a or "-CAkey" in a or (a[0] == "pkey" and "-in" in a and a[a.index("-in") + 1].endswith(".key")) or (a[0] == "req" and "-key" in a):
    a += ["-passin", "pass:test-only-password"]
os.execv(os.environ["REAL_OPENSSL"], [os.environ["REAL_OPENSSL"], *a])
""")
    wrapper.chmod(0o700)
    def run(args, **kw):
        if "input" not in kw: kw["stdin"] = subprocess.DEVNULL
        result = subprocess.run(args, cwd=work, env=env, capture_output=True, timeout=60, text=True, **kw)
        if result.returncode:
            raise SystemExit("Testbefehl fehlgeschlagen (" + str(args) + "): " + result.stderr[-4000:])
        return result
    def shell(name):
        run(["/bin/bash", "-c", commands[name]], input="ja\n" if name != "signRenew" else "renewed-root.crt\nJa\n")
    shutil.copyfile(helper, work / "pki-offline-issue.py")
    shell("rootCreate")
    run([str(wrapper), "pkey", "-in", "root.key", "-noout"])
    # A disposable CSR stands in for the host-generated intermediate request.
    run([real, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "intermediate.key",
         "-subj", "/CN=Test Intermediate", "-out", "source.csr"])
    picker = tools / "osascript"
    picker.write_text('#!/bin/sh\nprintf "%s\\n" "$PICKED_FILE"\n')
    picker.chmod(0o700)
    env["PICKED_FILE"] = str(work / "source.csr")
    shell("copy")
    shell("sign")
    run(["openssl", "verify", "-CAfile", "root.crt", "intermediate.crt"])
    (work / "intermediate.crt").unlink()
    shell("rootRenew")
    shell("signRenew")
    run(["openssl", "verify", "-CAfile", "renewed-root.crt", "intermediate.crt"])
print("OFFLINE_GUIDE_COMMANDS_OK: Root, CSR, Signatur und Verlängerung geprüft.")
