#!/usr/bin/env python3
"""Exercise a root-controlled Step-CA layout with a disposable Docker CA."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Local Step-CA image or image ID")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("Linux und Root erforderlich.")
    spec = importlib.util.spec_from_file_location("lab", Path(__file__).with_name("pki-lab.py"))
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    work = Path("/root") / ("hnc-pki-lab-permissions-" + uuid.uuid4().hex)
    stage = "Laborstart"
    try:
        lab.init(work, args.image)
        marker = lab.load_lab(work)
        name, info = lab.container_info(work, marker)
        lab.command("docker", "stop", "-t", "30", name)
        lab.command("docker", "rm", name)
        step = work / "step"
        # Reproduce the service-owned layout before applying the real tool.
        for parent, dirs, files in os.walk(step, followlinks=False):
            for entry in [Path(parent), *(Path(parent) / f for f in files),
                          *(Path(parent) / d for d in dirs)]:
                if entry.is_symlink():
                    raise ValueError("Symbolischer Laborpfad.")
                os.chown(entry, 1000, 1000)
                entry.chmod(0o700 if entry.is_dir() else 0o600)
        db = step / "db"
        for parent, dirs, files in os.walk(db, followlinks=False):
            for entry in [Path(parent), *(Path(parent) / f for f in files),
                          *(Path(parent) / d for d in dirs)]:
                if entry.is_symlink():
                    raise ValueError("Symbolischer Datenbankpfad.")
                os.chown(entry, 1000, 1000)
                entry.chmod(0o700 if entry.is_dir() else 0o600)
        layout = Path(__file__).with_name("pki-step-layout.py")
        journal = work / "layout.json"
        common = ("--step-directory", step, "--service-uid", "1000", "--service-gid", "1000",
                  "--journal", journal)
        proposal = subprocess.check_output(
            [sys.executable, str(layout), "plan", *map(str, common)], text=True)
        fingerprint = proposal.splitlines()[0].split()[-1]
        lab.command(sys.executable, layout, "apply", *common, "--confirm", "APPLY " + fingerprint)
        os.chown(work / "password", 0, 1000)
        (work / "password").chmod(0o640)
        lab.command("docker", "run", "-d", "--name", name, "--label", lab.LABEL + "=" + marker["id"],
                    "--user", "1000:1000", "-p", "127.0.0.1::9000",
                    "-v", str(step) + ":/home/step",
                    "-v", str(work / "password") + ":/run/hnc-lab-password:ro",
                    "--entrypoint", "/usr/local/bin/step-ca", args.image,
                    "--password-file", "/run/hnc-lab-password", "/home/step/config/ca.json")
        stage = "Start mit geschützten Dateien"
        lab.container_info(work, marker)
        lab.health(work, name, step / "certs/root_ca.crt")
        stage = "Zertifikatsausstellung"
        out = work / "issue"
        out.mkdir(mode=0o700)
        lab.command("docker", "run", "--rm", "--network", "container:" + name,
                    "--user", "0:0", "-v", str(out) + ":/out",
                    "-v", str(step / "certs/root_ca.crt") + ":/run/root.crt:ro",
                    "-v", str(work / "password") + ":/run/password:ro",
                    "--entrypoint", "step", args.image, "ca", "certificate",
                    "permissions.hnc-pki.test", "/out/leaf.crt", "/out/leaf.key",
                    "--ca-url", "https://localhost:9000", "--root", "/run/root.crt",
                    "--provisioner", "lab", "--provisioner-password-file", "/run/password",
                    "--password-file", "/run/password")
        lab.command("openssl", "verify", "-CAfile", step / "certs/root_ca.crt",
                    "-untrusted", step / "certs/intermediate_ca.crt", out / "leaf.crt")
        stage = "Neustart"
        lab.command("docker", "restart", name)
        lab.health(work, name, step / "certs/root_ca.crt")
        stage = "Rechte-Rückweg"
        lab.command("docker", "stop", "-t", "30", name)
        lab.command(sys.executable, layout, "restore", *common, "--confirm", "RESTORE " + fingerprint)
        os.chown(work / "password", 0, 0)
        (work / "password").chmod(0o600)
        # Restore the original root-run lab container for the final health check.
        lab.command("docker", "rm", name)
        lab.command("docker", "run", "-d", "--name", name, "--label", lab.LABEL + "=" + marker["id"],
                    "--user", "0:0", "-p", "127.0.0.1::9000",
                    "-v", str(step) + ":/home/step",
                    "-v", str(work / "password") + ":/run/hnc-lab-password:ro",
                    "--entrypoint", "/usr/local/bin/step-ca", args.image,
                    "--password-file", "/run/hnc-lab-password", "/home/step/config/ca.json")
        lab.health(work, name, step / "certs/root_ca.crt")
        print("PKI_STEP_RECHTE_LABOR_OK: Start, Ausstellung, Kette und Neustart geprüft.")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("Step-Rechtetest fehlgeschlagen:", stage, type(error).__name__, file=sys.stderr)
        return 1
    finally:
        # Only remove the container bearing this fixture's label and mount.
        cleanup_safe = True
        if (work / "lab.json").is_file():
            try:
                marker = lab.load_lab(work)
                name, _ = lab.container_info(work, marker)
                lab.command("docker", "rm", "-f", name)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                cleanup_safe = False
                print("Laborcontainer bitte anhand der Labor-Markierung prüfen.", file=sys.stderr)
        if cleanup_safe and work.is_dir():
            shutil.rmtree(work)


if __name__ == "__main__":
    sys.exit(main())
