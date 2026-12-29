#!/usr/bin/env python3
"""Isolated browser smoke test. All API requests are intercepted in Playwright."""
import argparse
import hashlib
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from functools import partial
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--static-dir", type=Path, default=Path(__file__).resolve().parents[1] / "dist")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        pem = {}
        for role in ("root", "intermediate", "new_root"):
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                            "-nodes", "-days", "2", "-subj", "/CN=Browser Test " + role,
                            "-keyout", str(temp / (role + ".key")),
                            "-out", str(temp / (role + ".crt"))], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            pem[role] = (temp / (role + ".crt")).read_text()
        def info(role):
            fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[role])).hexdigest().upper()
            return dict(name=role, status="valid", days_remaining=30, fingerprint=fingerprint,
                        sha256_fingerprint=fingerprint, not_before="2026-01-01T12:00:00Z",
                        not_after="2030-01-01T12:00:00Z")
        root, inter, new_root = info("root"), info("intermediate"), info("new_root")
        counts = dict(total=1, valid=1, warning=0, critical=0, expired=0, errors=0,
                      certificates=[dict(domain="demo.home.arpa", status="valid",
                                         not_after="2030-01-01T12:00:00Z", days_remaining=30)])
        life = dict(status="ok", root=root, intermediate=inter, chain_valid=True,
                    checked_at="2026-12-29T12:00:00Z", alerts=[])
        ca = dict(status="ok", root_ca=root, intermediate_ca=inter, health=dict(reachable=True),
                  acme=dict(reachable=True), checked_at=life["checked_at"])
        infra = dict(status="ok", nginx_proxy_manager=dict(reachable=True),
                     technitium_dns=dict(reachable=True), technitium_web=dict(reachable=True))
        digest = "A" * 64
        plan = dict(root_changed=False, intermediate_changed=True, root_change_type="unchanged",
                    proposed=dict(root=root, intermediate=inter))
        preview = dict(available=True, lab=False, plan_sha256=digest, root_changed=False,
                       current_root_sha256=root["fingerprint"], new_root_sha256=root["fingerprint"],
                       new_intermediate_sha256=inter["fingerprint"])
        state = dict(logged_in=False, phase="idle", root_changed=False, fail=None, calls=[],
                     bad_download=False, https_ready=False, polls=0, lab_migrated=False)
        class Handler(SimpleHTTPRequestHandler):
            def log_message(self, *_): pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(args.static_dir.resolve())))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:" + str(server.server_port)
        secure_server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(args.static_dir.resolve())))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(temp / "root.crt", temp / "root.key")
        secure_server.socket = tls.wrap_socket(secure_server.socket, server_side=True)
        threading.Thread(target=secure_server.serve_forever, daemon=True).start()
        secure_base = "https://127.0.0.1:" + str(secure_server.server_port)
        def api(route):
            request = route.request
            path = urlparse(request.url).path
            method = request.method
            state["calls"].append((method, path))
            def reply(data, status=200):
                route.fulfill(status=status, json=data)
            if state["fail"] == path:
                reply({"detail": "Testdienst nicht erreichbar."}, 503); return
            if path == "/api/auth/session":
                reply(dict(username="test", csrf="test-csrf") if state["logged_in"] else {}, 200 if state["logged_in"] else 401); return
            if path == "/api/auth/login":
                data = request.post_data_json
                if data != dict(username="test", password="test"):
                    reply(dict(detail="Anmeldung fehlgeschlagen."), 401); return
                state["logged_in"] = True
                reply(dict(username="test", csrf="test-csrf")); return
            if path == "/api/auth/logout":
                state["logged_in"] = False; reply({}); return
            if not state["logged_in"]:
                reply({}, 401); return
            if path in ("/api/ca/root-certificate", "/api/ca/intermediate-certificate"):
                role = "root" if "root-certificate" in path else "intermediate"
                if state["bad_download"]:
                    role = "intermediate" if role == "root" else "root"
                route.fulfill(status=200, content_type="application/x-pem-file", body=pem[role]); return
            if path == "/api/pki/plan":
                reply(dict(plan, root_changed=state["root_changed"],
                           proposed=dict(root=new_root if state["root_changed"] else root, intermediate=inter))); return
            if path == "/api/pki/approval-preview":
                reply(dict(preview, root_changed=state["root_changed"],
                           new_root_sha256=(new_root if state["root_changed"] else root)["fingerprint"])); return
            if path == "/api/pki/csr-create":
                reply(dict(issuance_id="a"*32, csr="-----BEGIN CERTIFICATE REQUEST-----\nVEVTVA==\n-----END CERTIFICATE REQUEST-----\n")); return
            if path == "/api/pki/prepare":
                reply(dict(prepared=True, plan_sha256=digest)); return
            if path == "/api/pki/approve":
                reply(dict(approved=True, plan_sha256=digest)); return
            if path == "/api/pki/execute":
                state["phase"] = "switching"; state["polls"] = 0; reply(dict(started=True)); return
            if path == "/api/pki/execution-status":
                if state["phase"] == "switching":
                    state["polls"] += 1
                    if state["polls"] > 1:
                        state["phase"] = "completed"
                reply(dict(phase=state["phase"], available=True, total=3, verified=3 if state["phase"] == "completed" else 0)); return
            job = dict(job_id="a"*32, status="completed", success=True, returncode=0, logs="Erneuert: demo.home.arpa",
                       domain="demo.home.arpa", action="renew", created_at=life["checked_at"])
            if path.startswith("/api/manage/jobs/"):
                reply(job); return
            if path == "/api/dashboard-https":
                state["https_ready"] = True
                reply(dict(job_id="a"*32, status="queued")); return
            if path == "/api/dashboard-https/confirm":
                reply({}); return
            if path.startswith("/api/manage/"):
                reply(dict(job_id="a"*32, status="queued")); return
            if path.startswith("/api/pki/lab/"):
                if path == "/api/pki/lab/migrate":
                    state["lab_migrated"] = True
                elif path == "/api/pki/lab/rollback":
                    state["lab_migrated"] = False
                reply(dict(id="a"*32, status="completed", step="Laborprüfung abgeschlossen")); return
            data = {
                "/api": dict(status="ok", name="Certificate Manager"),
                "/api/certificates": counts, "/api/ca": ca, "/api/infrastructure": infra,
                "/api/domain-policy": dict(zones=["home.arpa"]),
                "/api/service-links": dict(links=[dict(name="Technitium DNS", url="/test-service/dns"),
                                                   dict(name="Nginx Proxy Manager", url="/test-service/npm")]),
                "/api/pki/lifecycle": life, "/api/pki/csr-status": dict(available=True),
                "/api/pki/readiness": dict(checks=[dict(name="Sicherung", status="ok")]),
                "/api/pki/lab": dict(enabled=True, busy=False, migrated=state["lab_migrated"], backup_id="c"*32,
                                     fingerprint="B"*64, approved_plan=digest),
                "/api/acme": dict(checked_at=life["checked_at"], directory=dict(reachable=True, response={}),
                                  renewal=dict(available=True, timer=dict(ActiveState="active", UnitFileState="enabled"),
                                               service=dict(Result="success"),
                                               certificates=[dict(domain="demo.home.arpa", state="scheduled",
                                                                  not_after="2030-01-01T12:00:00Z")])),
                "/api/system-status": dict(status="ok", checked_at=life["checked_at"], checks=[dict(name="CA", ok=True)], certificates=counts),
                "/api/settings": dict(version="test", managed_zones=["home.arpa"], ca=dict(host="test", port=9000),
                                      npm=dict(host="test", port=81), dns=dict(host="test", port=53, web_port=5380, test_name="test"),
                                      renewal=dict(remaining_fraction=3),
                                      dashboard_https=dict(bootstrap=True, ready=state["https_ready"], url=secure_base + "/")),
            }
            if path in data:
                reply(data[path]); return
            reply(dict(detail="Unbekannter Test-Endpunkt " + path), 404)
        def passed(name):
            print("OK", name, flush=True)
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                context = browser.new_context(accept_downloads=True, ignore_https_errors=True,
                                              permissions=["clipboard-read", "clipboard-write"])
                # The browser may only reach this local fixture.
                context.route("**/*", lambda route: route.continue_() if route.request.url.startswith((base + "/", secure_base + "/"))
                              else route.abort())
                # Routes are matched in reverse order. Install the API handler last.
                context.route("**/api/**", api)
                context.route("**/api", api)
                page = context.new_page()
                page.set_default_timeout(7000)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("dialog", lambda dialog: dialog.accept())
                page.goto(base)
                expect(page.get_by_role("button", name="Anmelden")).to_be_disabled()
                page.get_by_label("Benutzername").fill("test")
                page.get_by_label("Passwort").fill("wrong")
                page.get_by_role("button", name="Anmelden").click()
                expect(page.get_by_role("alert")).to_contain_text("Anmeldung fehlgeschlagen")
                page.get_by_label("Passwort").fill("test")
                page.get_by_role("button", name="Anmelden").click()
                expect(page.get_by_text("Dein Zertifikatssystem")).to_be_visible()
                passed("Anmeldung, Fehler und Dashboard")
                for name in ("Dienstzertifikate", "Vertrauensstelle", "Automatische Erneuerung"):
                    page.locator(".overview-card").filter(has=page.get_by_text(name, exact=True)).click()
                    expect(page).to_have_url(__import__("re").compile(r"#(certificates|ca|acme)$"))
                    page.get_by_role("link", name="Dashboard", exact=True).click()
                page.get_by_role("button", name="Aktualisieren").click()
                passed("Übersichtskarten, Navigation und Aktualisieren")
                page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                expect(page.get_by_text("Alle Systeme in Ordnung")).to_be_visible()
                page.get_by_role("button", name="Überprüfen", exact=True).click()
                cards = page.locator(".ca-cert-card")
                expect(cards).to_have_count(2)
                cards.nth(0).get_by_role("button", name="Technische Details").click()
                expect(cards.nth(0).get_by_role("button", name="Fingerabdruck kopieren")).to_be_visible()
                cards.nth(0).get_by_role("button", name="Fingerabdruck kopieren").click()
                expect(cards.nth(0)).to_contain_text("Fingerabdruck kopiert")
                cards.nth(1).get_by_role("button", name="Technische Details").click()
                expect(cards.nth(0).get_by_role("button", name="Technische Details")).to_have_attribute("aria-expanded", "false")
                for index, role in enumerate(("root", "intermediate")):
                    with page.expect_download() as download:
                        cards.nth(index).get_by_role("button", name="Zertifikat herunterladen").click()
                    assert Path(download.value.path()).read_text() == pem[role]
                    assert download.value.suggested_filename == ("root-ca.crt" if index == 0 else "intermediate-ca.crt")
                state["bad_download"] = True
                cards.nth(0).get_by_role("button", name="Root-Zertifikat herunterladen").click()
                expect(cards.nth(0)).to_contain_text("Download nicht möglich")
                state["bad_download"] = False
                passed("CA-Karten, Details, Kopieren und beide Downloads")
                page.get_by_role("button", name="Zertifikatsinfrastruktur überprüfen").click()
                page.get_by_role("button", name="Prüfung starten").click()
                expect(page.get_by_text("Ergebnis der Überprüfung")).to_be_visible()
                page.get_by_role("button", name="Fertig", exact=True).click()
                page.get_by_role("button", name="Zwischenstelle erneuern").click()
                page.get_by_role("button", name="Voraussetzungen prüfen").click()
                expect(page.get_by_text("Was möchtest du erneuern?")).to_be_visible()
                for os_name in ("macOS", "Windows", "Linux"):
                    page.get_by_label("Rechner").select_option(label=os_name)
                    page.get_by_role("button", name="Werkzeuge vorbereiten").click()
                    expect(page.get_by_text("Werkzeuge auf dem Signierrechner")).to_be_visible()
                    for copy in page.get_by_role("button", name="Befehle kopieren").all():
                        copy.click()
                    with page.expect_download() as d:
                        page.get_by_role("link", name="Signierwerkzeug herunterladen").click()
                    assert d.value.suggested_filename == "pki-offline-issue.py"
                    page.get_by_role("button", name="Zurück", exact=True).click()
                page.get_by_role("button", name="Werkzeuge vorbereiten").click()
                page.get_by_role("button", name="Zum Root-Zertifikat").click()
                with page.expect_download() as d:
                    page.get_by_role("button", name="Aktuelles öffentliches Root-Zertifikat herunterladen").click()
                assert Path(d.value.path()).read_text() == pem["root"]
                page.get_by_role("button", name="Anforderung vorbereiten").click()
                page.get_by_label("Erstellung des neuen Schlüssels bestätigen").check()
                page.get_by_role("button", name="Anforderung erstellen").click()
                with page.expect_download() as d:
                    page.get_by_role("button", name="intermediate.csr herunterladen").click()
                assert d.value.suggested_filename == "intermediate.csr"
                page.get_by_role("button", name="Dateien liegen bereit").click()
                page.get_by_role("button", name="Öffentliche Zertifikate übernehmen").click()
                page.locator('input[type=file]').set_input_files(dict(name="intermediate.crt", mimeType="application/x-pem-file", buffer=pem["intermediate"].encode()))
                page.get_by_role("button", name="Zertifikate prüfen").click()
                expect(page.get_by_text("Auswirkungen ansehen")).to_be_visible()
                page.get_by_role("button", name="Zur Sicherung").click()
                expect(page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten")).to_be_disabled()
                page.get_by_label("Vorhandenen Plan ersetzen und seine Freigabe aufheben").check()
                page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                expect(page.get_by_role("button", name="Erneuerung starten")).to_be_disabled()
                page.get_by_label("Ich bestätige die angezeigten Auswirkungen").check()
                page.get_by_role("button", name="Erneuerung starten").click()
                expect(page.get_by_text("Erneuerung läuft", exact=True)).to_be_visible(timeout=5000)
                page.get_by_role("button", name="Status aktualisieren").click()
                expect(page.get_by_text("Die Umstellung wurde abgeschlossen.", exact=False)).to_be_visible(timeout=15000)
                page.get_by_role("button", name="Zurück zur Übersicht").click()
                passed("Zwischenstelle, Offline-Anleitungen, CSR, Sicherung und simulierte Ausführung")
                page.get_by_role("button", name="Gesamte Infrastruktur erneuern").click()
                page.get_by_label("Bereits vorbereitete Zertifikate importieren").check()
                page.get_by_role("button", name="Voraussetzungen prüfen").click()
                expect(page.locator('input[type=file]')).to_have_count(2)
                state["root_changed"] = True
                page.locator('input[type=file]').nth(0).set_input_files(dict(name="secret.key", mimeType="text/plain", buffer=b"-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----"))
                expect(page.get_by_role("alert")).to_contain_text("Schlüsseldateien")
                for index, role in enumerate(("new_root", "intermediate")):
                    page.locator('input[type=file]').nth(index).set_input_files(dict(name=role + ".crt", mimeType="application/x-pem-file", buffer=pem[role].encode()))
                page.get_by_role("button", name="Zertifikate und Dienste prüfen").click()
                expect(page.get_by_text("Die Root ändert sich.", exact=False)).to_be_visible()
                page.get_by_role("button", name="Zur Sicherung").click()
                page.get_by_label("Vorhandenen Plan ersetzen und seine Freigabe aufheben").check()
                state["fail"] = "/api/pki/prepare"
                page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                expect(page.get_by_role("alert")).to_contain_text("Testdienst nicht erreichbar")
                state["fail"] = None
                page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                expect(page.get_by_role("button", name="Erneuerung starten")).to_be_disabled()
                page.get_by_label("Ich bestätige die angezeigten Auswirkungen").check()
                expect(page.get_by_role("button", name="Erneuerung starten")).to_be_disabled()
                with page.expect_download() as d:
                    page.get_by_role("button", name="Neue Root herunterladen").click()
                assert d.value.suggested_filename == "neue-root-ca.crt"
                assert Path(d.value.path()).read_text() == pem["new_root"]
                page.get_by_label("Neue Root auf betroffenen Geräten installiert").check()
                page.get_by_role("button", name="Erneuerung starten").click()
                expect(page.get_by_text("Die Umstellung wurde abgeschlossen.", exact=False)).to_be_visible(timeout=15000)
                page.get_by_role("button", name="Zurück zur Übersicht").click()
                state["root_changed"] = False
                state["phase"] = "renewing"
                page.get_by_role("button", name="Überprüfen", exact=True).click()
                page.get_by_role("button", name="Erneuerung läuft", exact=False).click()
                expect(page.get_by_text("Dienstzertifikate werden erneuert")).to_be_visible()
                state["phase"] = "recovered"
                page.get_by_role("button", name="Status aktualisieren").click()
                expect(page.get_by_text("Der Host meldet den erfolgreichen Rückweg.", exact=False)).to_be_visible()
                page.get_by_role("button", name="Zurück zur Übersicht").click()
                page.get_by_role("button", name="Gesamte Infrastruktur erneuern").click()
                page.get_by_role("button", name="Voraussetzungen prüfen").click()
                for purpose in ("renew", "rotate", "setup"):
                    page.get_by_label("Vorhaben").select_option(purpose)
                    page.get_by_role("button", name="Werkzeuge vorbereiten").click()
                    page.get_by_role("button", name="Zum Root-Zertifikat").click()
                    expect(page.get_by_role("button", name="Anforderung vorbereiten")).to_be_disabled()
                    for copy in page.get_by_role("button", name="Befehle kopieren").all():
                        copy.click()
                    page.get_by_label("Sicherung getrennt aufbewahrt und Wiederherstellung geprüft").check()
                    page.get_by_role("button", name="Anforderung vorbereiten").click()
                    page.get_by_role("button", name="Zurück", exact=True).click()
                    page.get_by_role("button", name="Zurück", exact=True).click()
                    page.get_by_role("button", name="Zurück", exact=True).click()
                page.get_by_role("button", name="Zurück zur Vertrauensstelle").click()
                page.get_by_role("button", name="Bestehende CA-Zertifikate übernehmen").click()
                page.get_by_role("button", name="Voraussetzungen prüfen").click()
                expect(page.locator('input[type=file]')).to_have_count(2)
                for index, role in enumerate(("root", "intermediate")):
                    page.locator('input[type=file]').nth(index).set_input_files(dict(name=role + ".crt", mimeType="application/x-pem-file", buffer=pem[role].encode()))
                page.get_by_role("button", name="Zertifikate und Dienste prüfen").click()
                page.get_by_role("button", name="Zur Sicherung").click()
                page.get_by_label("Vorhandenen Plan ersetzen und seine Freigabe aufheben").check()
                page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                expect(page.get_by_text("Laufende Dienste bleiben unverändert.", exact=False)).to_be_visible()
                page.get_by_role("button", name="Zurück zur Übersicht").click()
                passed("Gesamtassistent und manueller Import")
                page.get_by_text("Hilfe bei Problemen", exact=True).click()
                page.get_by_role("button", name="Zertifikate und Verbindungen prüfen").click()
                page.get_by_role("button", name="Prüfung starten").click()
                page.get_by_role("button", name="Fertig", exact=True).click()
                page.get_by_text("Hilfe bei Problemen", exact=True).click()
                page.get_by_role("link", name="Systemstatus ansehen").click()
                expect(page).to_have_url(__import__("re").compile(r"#system$"))
                page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                page.get_by_text("Hilfe bei Problemen", exact=True).click()
                page.get_by_text("Technische Tests für die Administration", exact=True).click()
                expect(page.get_by_text("PKI-Labor", exact=True)).to_be_visible()
                for title, label, button, prefix in (
                    ("Geführte Migrationsprobe", "Migrationsprobe bestätigen", "Migrationsprobe starten", "PROBE "),
                    ("Freigegebenen Laborwechsel testen", "Laborauftrag bestätigen", "Laborwechsel mit Rückweg starten", "LABOR "),
                    ("Freigegebene Integration mit NPM und Technitium", "Freigegebenen Integrationstest bestätigen", "Freigegebene Integration starten", "INTEGRATION "),
                    ("Integration mit NPM und Technitium", "Integrationstest bestätigen", "Integrationstest starten", "TEST "),
                    ("PKI-Gesamttest", "Gesamttest mit Laborfreigabe bestätigen", "Freigegebenen Gesamttest starten", "GESAMTTEST "),
                ):
                    page.get_by_text(title, exact=True).click()
                    field = page.get_by_label(label, exact=True)
                    expected = "B"*64 if prefix == "TEST " else digest
                    field.fill(prefix + expected)
                    page.get_by_role("button", name=button, exact=True).click()
                    expect(page.get_by_text("Erfolgreich", exact=False).first).to_be_visible()
                page.get_by_text("Laborwechsel", exact=True).click()
                page.get_by_label("Laborwechsel bestätigen", exact=True).fill("B"*64)
                page.get_by_role("button", name="Laborwechsel starten", exact=True).click()
                expect(page.get_by_text("Neue Labor-CA aktiv.")).to_be_visible()
                page.get_by_text("Labor-Rückweg", exact=True).click()
                page.get_by_label("Laborwechsel bestätigen", exact=True).fill("ROLLBACK " + "c"*32)
                page.get_by_role("button", name="Labor-Rückweg starten", exact=True).click()
                expect(page.get_by_text("Ursprüngliche Labor-CA aktiv.")).to_be_visible()
                page.get_by_text("Technische Tests für die Administration", exact=True).click()
                expect(page.get_by_text("PKI-Labor", exact=True)).not_to_be_visible()
                passed("Expertenbereich und bestätigte Laboraktionen")
                page.get_by_role("link", name="Zertifikate", exact=True).click()
                page.locator("summary").filter(has_text="Neues Zertifikat ausstellen").click()
                for label in ("Technitium DNS öffnen", "Nginx Proxy Manager öffnen"):
                    expect(page.get_by_role("link", name=label)).to_be_visible()
                for label in ("Technitium DNS öffnen", "Nginx Proxy Manager öffnen"):
                    with page.expect_popup() as popup:
                        page.get_by_role("link", name=label).click()
                    popup.value.close()
                page.get_by_label("Vollständiger Hostname").fill("new.home.arpa")
                page.get_by_role("button", name="Zertifikat ausstellen").click()
                expect(page.get_by_text("Abgeschlossen", exact=True).first).to_be_visible(timeout=15000)
                page.get_by_role("button", name="Erneuern", exact=True).click()
                page.get_by_role("button", name="Löschen", exact=True).click()
                dialog = page.get_by_role("dialog")
                expect(dialog.get_by_role("button", name="Endgültig löschen")).to_be_disabled()
                dialog.get_by_placeholder("demo.home.arpa").fill("demo.home.arpa")
                expect(dialog.get_by_role("button", name="Endgültig löschen")).to_be_enabled()
                dialog.get_by_role("button", name="Abbrechen").click()
                page.get_by_role("button", name="Löschen", exact=True).click()
                page.get_by_role("dialog").get_by_placeholder("demo.home.arpa").fill("demo.home.arpa")
                page.get_by_role("button", name="Endgültig löschen").click()
                assert ("POST", "/api/manage/delete") in state["calls"]
                page.get_by_role("button", name="Liste aktualisieren").click()
                passed("Zertifikatsausstellung, Erneuerung und Löschbestätigung")
                page.get_by_role("link", name="Automatische Erneuerung").click()
                page.get_by_role("button", name="Aktualisieren").click()
                page.get_by_role("button", name="Jetzt erneuern").click()
                page.get_by_role("button", name="Abbrechen").click()
                page.get_by_role("button", name="Jetzt erneuern").click()
                page.get_by_role("button", name="Erneuerung starten").click()
                page.get_by_role("link", name="Systemstatus").click()
                page.get_by_role("button", name="Aktualisieren").click()
                page.get_by_role("link", name="Einstellungen").click()
                page.get_by_label("Aktualisierungsintervall").select_option("120")
                page.get_by_role("button", name="Konfiguration laden").click()
                page.get_by_role("button", name="HTTPS einrichten").click()
                expect(page.get_by_text("HTTPS ist vorbereitet.", exact=False)).to_be_visible(timeout=10000)
                page.get_by_role("link", name="HTTPS-Adresse öffnen").click()
                expect(page).to_have_url(secure_base + "/")
                page.get_by_role("link", name="Einstellungen").click()
                page.get_by_role("button", name="HTTPS verbindlich aktivieren").click()
                assert ("POST", "/api/dashboard-https/confirm") in state["calls"]
                expect(page.get_by_text("Dein Zertifikatssystem")).to_be_visible()
                page.set_viewport_size(dict(width=390, height=844))
                page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                expect(page.get_by_role("button", name="Zwischenstelle erneuern")).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.get_by_role("button", name="Abmelden").click()
                expect(page.get_by_role("button", name="Anmelden")).to_be_visible()
                for path in ("/api/auth/login", "/api/auth/logout", "/api/pki/csr-create",
                             "/api/pki/prepare", "/api/pki/approve", "/api/pki/execute",
                             "/api/pki/lab/migrate", "/api/pki/lab/rollback",
                             "/api/pki/lab/approved-rehearsal", "/api/pki/lab/approved-migrate",
                             "/api/pki/lab/approved-integration", "/api/pki/lab/integration",
                             "/api/pki/lab/approved-suite", "/api/manage/issue",
                             "/api/manage/renew", "/api/manage/delete",
                             "/api/dashboard-https", "/api/dashboard-https/confirm"):
                    assert ("POST", path) in state["calls"], "Nicht ausgelöste Testaktion: " + path
                passed("ACME, Systemstatus, Einstellungen, HTTPS und Abmeldung")
                assert not errors, "Browserfehler: " + repr(errors)
                context.close()
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            secure_server.shutdown()
            secure_server.server_close()
        print("BROWSER_SMOKE_OK", flush=True)


if __name__ == "__main__":
    main()
