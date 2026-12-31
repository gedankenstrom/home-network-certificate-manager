#!/usr/bin/env python3
"""Isolated Docker exercise. Uses fake nodes; never contacts or changes a tailnet."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location("control", Path(__file__).resolve().parents[1] / "bin/tailscale-control.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    if not args.run or os.geteuid() != 0:
        raise SystemExit("Nur mit --run als Administrator in einer isolierten Testumgebung ausführen.")
    id_ = secrets.token_hex(16)
    node, relay, _ = c.names(id_)
    prefix = "hncm-update-exercise-" + id_
    old, new = prefix + ":old", prefix + ":new"
    original_image = c.tailscale_release.IMAGE
    with tempfile.TemporaryDirectory(prefix=prefix + "-") as tmp:
        root = Path(tmp)
        (root / "Dockerfile").write_text(
            "FROM " + original_image + "\n"
            "ARG VERSION\nENV HNCM_TEST_VERSION=$VERSION\n"
            "COPY tailscale /hncm-fake/tailscale\nENV PATH=/hncm-fake:$PATH\n"
            'ENTRYPOINT ["/bin/sleep","infinity"]\n')
        cli = root / "tailscale"
        cli.write_text("""#!/bin/sh
case "$1" in
 version) echo "$HNCM_TEST_VERSION" ;;
 status) echo '{"BackendState":"Running","Self":{"ID":"testnode","DNSName":"example.test.ts.net."}}' ;;
 serve) echo '{"TCP":{"443":{"HTTPS":true}},"Web":{"example.test.ts.net:443":{}}}' ;;
 *) exit 1 ;;
esac
""")
        cli.chmod(0o755)
        c.BASE = root / "state"
        c.BASE.mkdir(mode=0o700)
        (c.BASE / id_).mkdir(mode=0o700)
        (c.BASE / id_ / "identity").write_text("original")
        r = {"id": id_, "name": "example", "mode": "serve", "kind": "network",
             "container": "example", "port": 80,
             "network_target": {"address": "10.77.0.1", "port": 80, "scheme": "http", "tls_name": "10.77.0.1"}}
        policy = {"network_targets": [{"name": "example", "address": "10.77.0.1",
                                       "ports": [80], "scheme": "http"}]}
        def start(record, relay_image, image):
            label = c.LABEL + "=" + id_
            c.docker("run", "-d", "--pull=never", "--network", "none", "--name", node,
                     "--label", label, "--mount", f"type=bind,src={c.BASE / id_},dst=/var/lib/tailscale", image)
            c.docker("run", "-d", "--pull=never", "--network", "container:" + node,
                     "--name", relay, "--label", label, relay_image)
        try:
            print("Prüfe offizielles Image und Versionsnummer.", flush=True)
            c.docker("pull", original_image, timeout=300)
            version = c.docker("run", "--rm", "--network", "none", "--entrypoint", "tailscale",
                               original_image, "version").splitlines()[0]
            if version != c.tailscale_release.VERSION:
                raise RuntimeError("Image-Version stimmt nicht.")
            for tag, version in ((old, "1.94.2"), (new, c.tailscale_release.VERSION)):
                c.docker("build", "--build-arg", "VERSION=" + version, "-t", tag, str(root), timeout=300)
            start(r, old, old)
            c.tailscale_release.IMAGE = new
            c.start_containers = start
            print("Prüfe Austausch isolierter Docker-Knoten mit simuliertem Tailscale-Status.", flush=True)
            c.tailscale_updates.update(vars(c), r, policy)
            if c.tailscale_updates.installed(vars(c), id_) != c.tailscale_release.VERSION:
                raise RuntimeError("Neue Version nicht aktiv.")
            if c.container_namespace(node, id_) != c.container_namespace(relay, id_):
                raise RuntimeError("Relay-Namespace stimmt nicht.")
            # A second simulated upgrade must roll back on a deliberately failed start.
            for name in (relay, node):
                if c.owned("container", name, id_):
                    c.docker("rm", "-f", name)
            start(r, old, old)
            def fail(record, relay_image, image):
                start(record, relay_image, image)
                raise c.Refused("Absichtlicher Testfehler.")
            c.start_containers = fail
            try:
                c.tailscale_updates.update(vars(c), r, policy)
            except c.Refused as error:
                if "wiederhergestellt" not in str(error):
                    raise
            else:
                raise RuntimeError("Erwarteter Fehler blieb aus.")
            if c.tailscale_updates.installed(vars(c), id_) != "1.94.2":
                raise RuntimeError("Rückweg fehlgeschlagen.")
            print("TAILSCALE_UPDATE_EXERCISE_OK", flush=True)
        finally:
            # Remove only containers carrying this run's unique ownership label.
            for name in (relay, relay + "-previous", node, node + "-previous"):
                if c.owned("container", name, id_):
                    c.docker("rm", "-f", name)
            for tag in (old, new):
                if c.inspect("image", tag, True):
                    c.docker("image", "rm", tag)


if __name__ == "__main__":
    main()
