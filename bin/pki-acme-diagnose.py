#!/usr/bin/env python3
"""Probe only the first isolated ACME issue; never switch the CA."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys


class ProbeDone(BaseException):
    pass


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit("Als root mit Projektpfad ausführen.")
    project = Path(sys.argv[1]).resolve()
    spec = importlib.util.spec_from_file_location("smoke", project / "bin/pki-acme-smoke.py")
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    original = smoke.docker

    def probe(*args, **kwargs):
        if not args or args[0] != "run":
            return original(*args, **kwargs)
        result = subprocess.run(["docker", *map(str, args)], capture_output=True, timeout=360)
        output = result.stdout + result.stderr
        work = next(Path(str(args[i + 1]).removesuffix(":/acme.sh"))
                    for i, arg in enumerate(args[:-1])
                    if arg == "-v" and str(args[i + 1]).endswith(":/acme.sh"))
        fd = os.open(work / "diagnostic.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(output)
        print("Client-Exit:", result.returncode)
        markers = (
            "Using CA:", "Creating account key", "Registering account",
            "Creating domain key", "Single domain=", "Verifying:",
            "Can not init api", "Cannot init api", "Cannot register account",
            "Invalid authorization url", "Invalid challenge", "Invalid response",
            "Invalid option", "Unknown option", "Unknown parameter",
            "not found", "permission denied", "certificate verify failed",
            "SSL certificate problem", "connection refused", "address already in use",
            "socat", "timeout", "unauthorized", "invalid domain", "read-only file system",
            "Please refer to", "Error", "Failed",
        )
        lower = output.lower()
        found = [marker for marker in markers if marker.lower().encode() in lower]
        print("Diagnosemerkmale:", ", ".join(found) if found else "keine bekannten")
        allowed = {"accountDoesNotExist", "badCSR", "badNonce", "badPublicKey", "connection",
                   "dns", "malformed", "rejectedIdentifier", "serverInternal", "tls",
                   "unauthorized", "unsupportedIdentifier"}
        codes = re.findall(rb"urn:ietf:params:acme:error:([A-Za-z]+)", output)
        print("ACME-Fehlertypen:", ", ".join(sorted({c.decode() for c in codes
                                                   if c.decode() in allowed})) or "keine erkannt")
        print("Geschütztes Protokoll:", work / "diagnostic.log")
        raise ProbeDone()

    smoke.docker = probe
    with open("/dev/tty") as terminal:
        sys.stdin = terminal
        try:
            smoke.run("neilpang/acme.sh:latest")
        except ProbeDone:
            print("Probe beendet. Kein CA-Wechsel ausgeführt.")
        finally:
            sys.stdin = sys.__stdin__


if __name__ == "__main__":
    main()
