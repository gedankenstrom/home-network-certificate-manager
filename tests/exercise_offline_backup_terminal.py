"""Exercise real OpenSSL and password prompts on a disposable Unix PTY."""
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import sys
import tempfile
import time

HELPER = Path(__file__).resolve().parents[1] / "bin/pki-offline-issue.py"
PASSWORD = b"synthetic-test-password\n"
PROMPT = re.compile(rb"(?:Enter pass phrase for [^\r\n]*:|Enter (?:Import|Export) Password:|"
                    rb"(?:Verifying - )?Enter PEM pass phrase:|"
                    rb"Neue Archiv-Passphrase \(mindestens 16 Zeichen\): |Archiv-Passphrase wiederholen: )", re.I)


def interactive(args, cwd):
    pid, fd = pty.fork()
    if pid == 0:
        os.set_blocking(0, True)
        os.chdir(cwd)
        os.execv(sys.executable, [sys.executable, str(HELPER), *args])
    pending = b""
    transcript = b""
    deadline = time.monotonic() + 90
    try:
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                data = os.read(fd, 8192)
            except OSError:
                break
            if not data:
                break
            pending += data
            transcript += data
            while True:
                match = PROMPT.search(pending)
                if not match:
                    break
                time.sleep(0.15)
                os.write(fd, PASSWORD)
                pending = pending[match.end():]
            pending = pending[-4096:]
        else:
            os.kill(pid, 9)
            raise RuntimeError("Passwortabfrage hat das Zeitlimit überschritten.")
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    if status != 0:
        raise RuntimeError("Interaktiver Test fehlgeschlagen: " + transcript.replace(PASSWORD.strip(), b"[test]").decode(errors="replace")[-1000:])


with tempfile.TemporaryDirectory() as temp:
    folder = Path(temp)
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-sha256",
                    "-days", "3650", "-subj", "/CN=Disposable Root",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-passout", "pass:" + PASSWORD.decode().strip(),
                    "-keyout", "root.key", "-out", "root.crt"], cwd=folder,
                   stdin=subprocess.DEVNULL, capture_output=True, check=True)
    (folder / "root.key").chmod(0o600)
    interactive(["backup-root", "--root", "root.crt", "--key", "root.key", "--output", "root-backup.tar"], folder)
    interactive(["restore-root", "--archive", "root-backup.tar", "--directory", "restored"], folder)
    assert (folder / "restored/root.crt").is_file()
    assert (folder / "restored/root.key").read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----")
print("OFFLINE_BACKUP_TERMINAL_OK")
