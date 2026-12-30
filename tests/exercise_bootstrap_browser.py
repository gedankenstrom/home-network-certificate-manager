#!/usr/bin/env python3
"""Exercise the local first-setup browser without touching an installed CA."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import threading
from playwright.sync_api import sync_playwright, expect

spec = importlib.util.spec_from_file_location(
    "bootstrap_guide", Path(__file__).resolve().parents[1] / "bin/pki-bootstrap-guide.py")
guide = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guide)


def main():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        root, key, password = (folder / n for n in ("root.crt", "root.key", "password"))
        password.write_text("synthetic-key-password\n")
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                        "-sha256", "-days", "3650", "-subj", "/CN=Browser Test Root",
                        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                        "-passout", "file:" + str(password), "-keyout", str(key), "-out", str(root)],
                       capture_output=True, check=True)
        with guide.GuideServer(root, key, password) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch()
                    page = browser.new_page(accept_downloads=True)
                    page.goto(f"http://127.0.0.1:{server.server_port}/#{server.token}")
                    page.locator("#pw").fill("synthetic-archive-passphrase")
                    page.locator("#again").fill("different-passphrase")
                    page.get_by_role("button", name="Verschlüsseln und prüfen").click()
                    expect(page.get_by_role("alert")).to_contain_text("stimmen nicht überein")
                    page.locator("#again").fill("synthetic-archive-passphrase")
                    page.get_by_role("button", name="Verschlüsseln und prüfen").click()
                    expect(page.get_by_role("heading", name="Sicherung herunterladen")).to_be_visible(timeout=60000)
                    assert page.get_by_role("button", name="Einrichtung fortsetzen").is_disabled()
                    with page.expect_download() as download:
                        page.get_by_role("link", name="Sicherung herunterladen").click()
                    download.value.save_as(folder / "backup.tar")
                    assert (folder / "backup.tar").is_file()
                    page.locator("#saved").check()
                    page.get_by_role("button", name="Einrichtung fortsetzen").click()
                    expect(page.get_by_role("heading", name="Übergabe bestätigt")).to_be_visible()
                    assert server.confirmed and key.is_file()
                    browser.close()
            finally:
                server.shutdown()
                thread.join(timeout=5)
    print("Browserprüfung der Ersteinrichtung erfolgreich.")


if __name__ == "__main__":
    main()
