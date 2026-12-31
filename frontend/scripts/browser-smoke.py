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
    parser.add_argument("--full-wizard-only", action="store_true")
    parser.add_argument("--ca-navigation-only", action="store_true")
    parser.add_argument("--setup-only", action="store_true")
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
        digest = "a" * 64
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
                if path == "/api/pki/prepare":
                    state["prepare_failed"] = True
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
            if path == "/api/tailscale/action":
                payload = request.post_data_json
                prefs = state.get("ts_preferences", dict(default_mode="serve", name_prefix=""))
                if payload["action"] == "settings":
                    reply(dict(preferences=prefs, oauth_configured=False, oauth_valid=True,
                               docker_discovery=False, relay_configured=True, target_count=0, network_enrollment=[])); return
                if payload["action"] == "save_preferences":
                    state["ts_preferences"] = {k: payload[k] for k in ("default_mode", "name_prefix")}
                    reply(dict(ok=True)); return
                if payload["action"] == "diagnostics":
                    reply(dict(checks=[dict(name="Docker", status="ok", detail="Docker ist erreichbar.")])); return
            if path in ("/api/ca/root-certificate", "/api/ca/intermediate-certificate"):
                role = "root" if "root-certificate" in path else "intermediate"
                if state["bad_download"]:
                    role = "intermediate" if role == "root" else "root"
                route.fulfill(status=200, content_type="application/x-pem-file", body=pem[role]); return
            if path == "/api/pki/plan":
                reply(dict(plan, root_changed=state["root_changed"],
                           proposed=dict(root=new_root if state["root_changed"] else root, intermediate=inter))); return
            if path == "/api/pki/approval-preview":
                if state.get("prepare_failed"):
                    reply({"available": False}); return
                reply(dict(preview, root_changed=state["root_changed"],
                           new_root_sha256=(new_root if state["root_changed"] else root)["fingerprint"])); return
            if path == "/api/pki/csr-create":
                reply(dict(issuance_id="a"*32, csr="-----BEGIN CERTIFICATE REQUEST-----\nVEVTVA==\n-----END CERTIFICATE REQUEST-----\n")); return
            if path == "/api/pki/prepare":
                state["prepare_failed"] = False
                if state.pop("lose_prepare", False):
                    state["fail"] = "/api/pki/approval-preview"
                    route.abort("failed"); return
                reply(dict(prepared=True, plan_sha256=digest)); return
            if path == "/api/pki/approve":
                reply(dict(approved=True, plan_sha256=digest)); return
            if path == "/api/pki/execute":
                state["phase"] = "switching"; state["polls"] = 0
                if state.pop("lose_start", False):
                    reply({"detail": "Antwort unterbrochen"}, 503); return
                reply(dict(started=True)); return
            if path in ("/api/pki/execution-status", "/api/pki/progress"):
                if state["phase"] == "switching":
                    state["polls"] += 1
                    if state["polls"] > 1:
                        state["phase"] = "completed"
                reply(dict(phase=state["phase"], plan_sha256=digest, approved_plan_sha256=digest,
                           available=True, total=3, verified=3 if state["phase"] == "completed" else 0)); return
            if path == "/api/pki/setup-status":
                reply(state.get("setup_status", {"service": "missing"})); return
            if path == "/api/pki/wizard-backup-status":
                reply({"phase": state.get("backup_phase", "idle"), "recipient": state.get("backup_recipient") if state.get("backup_phase") == "ready" else None,
                       "request_id": state.get("backup_request_id"),
                       "archive_sha256": "a"*64 if state.get("backup_phase") == "ready" else None}); return
            if path == "/api/pki/wizard-backup-start":
                state["backup_recipient"] = request.post_data_json["recipient"]
                state["backup_request_id"] = request.post_data_json.get("request_id")
                state["backup_phase"] = "ready"; reply({"started": True}); return
            if path == "/api/pki/wizard-backup-download":
                route.fulfill(status=200, body=b"test archive", content_type="application/octet-stream",
                              headers={"Content-Disposition": 'attachment; filename="hnc-pki-snapshot.tar.age"'}); return
            if path == "/api/pki/baseline-refresh":
                state["baseline_needed"] = False; reply({"refreshed": True}); return
            if path == "/api/pki/wizard-backup-check":
                reply({"ready": True}); return
            if path == "/api/pki/wizard-stage-preview":
                reply({"plan_sha256": "a"*64, "key_sha256": "b"*64}); return
            if path == "/api/pki/wizard-stage-apply":
                state["setup_status"] = dict(service="active", configuration="missing", stage="present", plan_sha256="a"*64)
                reply({"prepared": True}); return
            if path == "/api/pki/setup-activate":
                assert request.post_data_json == {"plan_sha256": "a" * 64, "confirmed": True}
                state["phase"] = "idle"; reply({"configured": True}); return
            if path == "/api/pki/lifecycle" and state.get("setup_missing"):
                reply({**life, "root": None, "intermediate": None, "chain_valid": False, "status": "critical"}); return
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
                "/api/tailscale/summary": state.get("external_summary", dict(enabled=False, total=0,
                    active=0, inactive=0, serve=0, funnel=0, issues=0)),
                "/api/tailscale/status": dict(enabled=False, image_ready=False, targets=[], services=[],
                    preferences=state.get("ts_preferences", dict(default_mode="serve", name_prefix=""))),
                "/api/certificates": counts, "/api/ca": ca, "/api/infrastructure": infra,
                "/api/domain-policy": dict(zones=["home.arpa"]),
                "/api/service-links": dict(links=[dict(name="Technitium DNS", url="/test-service/dns"),
                                                   dict(name="Nginx Proxy Manager", url="/test-service/npm")]),
                "/api/pki/lifecycle": life, "/api/pki/csr-status": dict(available=True),
                "/api/pki/renewal-preflight": dict(ready=not state.get("baseline_needed"),
                    reason="baseline" if state.get("baseline_needed") else None),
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
                if args.ca_navigation_only:
                    draft = dict(version=1, mode="full", purpose="renew", step=1, offlineStep=0,
                        operation="a"*32, source="manual", manualPart="root", root="", intermediate="", csr="", issuanceId="",
                        previous=dict(root="B"*64, intermediate=""))
                    page.evaluate("draft => localStorage.setItem('hnc-ca-renewal-v1', JSON.stringify(draft))", draft)
                    page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                    expect(page.get_by_text("Der gespeicherte Entwurf gehört zu einer anderen Root-CA.")).to_be_visible()
                    expect(page.get_by_role("heading", name="Was möchtest du tun?")).to_be_visible()
                    cards = page.locator(".ca-cert-card")
                    expect(cards).to_have_count(2)
                    closed_height = cards.nth(1).bounding_box()["height"]
                    assert abs(cards.nth(0).bounding_box()["height"] - closed_height) < 1
                    cards.nth(0).get_by_role("button", name="Technische Details").click()
                    assert cards.nth(1).bounding_box()["height"] <= closed_height
                    assert cards.nth(0).bounding_box()["height"] > closed_height
                    cards.nth(0).get_by_role("button", name="Technische Details").click()
                    assert abs(cards.nth(0).bounding_box()["height"] - cards.nth(1).bounding_box()["height"]) < 1
                    draft["previous"]["root"] = root["fingerprint"]
                    page.evaluate("draft => localStorage.setItem('hnc-ca-renewal-v1', JSON.stringify(draft))", draft)
                    page.reload()
                    page.get_by_role("button", name="Gespeicherten Assistenten fortsetzen").click()
                    expect(page.get_by_role("heading", name="Root-CA verlängern")).to_be_visible()
                    page.reload()
                    expect(page.get_by_role("heading", name="Root-CA verlängern")).to_be_visible()
                    page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                    expect(page.get_by_role("heading", name="Was möchtest du tun?")).to_be_visible()
                    page.get_by_role("button", name="Zertifikatsinfrastruktur überprüfen").click()
                    page.get_by_role("button", name="Prüfung starten").click()
                    page.get_by_role("button", name="Fertig", exact=True).click()
                    expect(page.get_by_role("button", name="Gespeicherten Assistenten fortsetzen")).to_be_visible()
                    page.get_by_role("link", name="Dashboard", exact=True).click()
                    page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                    expect(page.get_by_role("heading", name="Was möchtest du tun?")).to_be_visible()
                    browser.close()
                    print("CA_NAVIGATION_OK", flush=True)
                    return
                if args.full_wizard_only:
                    page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                    page.get_by_role("button", name="Gesamte Infrastruktur erneuern").click()
                    state["baseline_needed"] = True
                    page.get_by_role("button", name="Voraussetzungen prüfen").click()
                    state["setup_status"] = dict(service="active", configuration="present", verified_recipient="age1" + "a"*58)
                    page.evaluate("""() => localStorage.setItem('hnc-backup-request-setup', JSON.stringify({
                        id: '1'.repeat(32), recipient: 'age1' + 'c'.repeat(58), accepted: true
                    }))""")
                    page.get_by_role("button", name="Ausgangssicherung aktualisieren").click()
                    expect(page.locator(".ca-step-progress")).to_contain_text("Schritt 1 von 13 · Ausgangssicherung aktualisieren")
                    page.reload()
                    expect(page.locator(".ca-step-progress")).to_contain_text("Schritt 1 von 13 · Ausgangssicherung aktualisieren")
                    expect(page.get_by_text("age1" + "a"*58, exact=True)).to_be_visible()
                    expect(page.get_by_label("Öffentlicher age-Schlüssel")).to_have_count(0)
                    page.get_by_role("button", name="Sicherungsschlüssel wechseln").click()
                    page.get_by_label("Öffentlicher age-Schlüssel").fill("age1" + "b" * 58)
                    expect(page.get_by_text("Der Schlüssel weicht von der geprüften Ausgangssicherung", exact=False)).to_be_visible()
                    page.get_by_label("Ich bestätige das kurze Anhalten der Dienste.").check()
                    expect(page.get_by_role("button", name="Neue Sicherung erstellen")).to_be_disabled()
                    page.get_by_role("button", name="Geprüften Schlüssel beibehalten").click()
                    page.get_by_label("Ich bestätige das kurze Anhalten der Dienste.").check()
                    page.get_by_role("button", name="Neue Sicherung erstellen").click()
                    page.get_by_role("link", name="Sicherung herunterladen").wait_for()
                    assert state["backup_recipient"] == "age1" + "a"*58
                    with page.expect_download() as backup_download:
                        page.get_by_role("link", name="Sicherung herunterladen").click()
                    assert backup_download.value.suggested_filename == "hnc-pki-snapshot.tar.age"
                    page.get_by_label("Sicherung heruntergeladen").click()
                    page.reload()
                    expect(page.get_by_label("Prüfnachweis auswählen")).to_be_visible()
                    assert state["calls"].count(("POST", "/api/pki/wizard-backup-start")) == 1
                    page.get_by_role("button", name="Zurück zum Download").click()
                    page.get_by_label("Sicherung heruntergeladen").click()
                    receipt = dict(record=dict(version=1, check="age-manifest", archive_sha256="a"*64,
                        root_sha256="A"*64, file_count=1, verified_at=123), signature="YWJj")
                    pub = subprocess.check_output(["openssl", "pkey", "-in", str(temp / "root.key"), "-pubout"]).decode()
                    bundle = dict(version=1, receipt=receipt, public_key=pub)
                    page.get_by_label("Prüfnachweis auswählen").set_input_files(
                        dict(name="dashboard-nachweis.json", mimeType="application/json", buffer=json.dumps(bundle).encode()))
                    page.get_by_label("Alten Plan ersetzen und seine Freigabe aufheben", exact=False).check()
                    page.get_by_role("button", name="Ausgangssicherung übernehmen").click()
                    expect(page.get_by_label("Vorhaben")).to_have_value("rotate")
                    expect(page.locator(".ca-step-progress")).to_contain_text("Schritt 2 von 13 · Vorhaben")
                    expect(page.get_by_text("Ausgangssicherung übernommen", exact=True)).to_be_visible()
                    assert state["calls"].count(("POST", "/api/pki/baseline-refresh")) == 1
                    page.get_by_role("button", name="Werkzeuge vorbereiten").click()
                    expect(page.get_by_text("Werkzeuge auf dem Signierrechner")).to_be_visible()
                    with page.expect_download() as tool:
                        page.get_by_role("link", name="Signierwerkzeug herunterladen").click()
                    assert tool.value.suggested_filename == "pki-offline-issue.py"
                    page.get_by_role("button", name="Zum Root-Zertifikat").click()
                    expect(page.get_by_role("button", name="Anforderung vorbereiten")).to_be_disabled()
                    page.get_by_label("Wo möchtest du beginnen?").select_option("backup")
                    expect(page.locator("pre")).to_contain_text("guide backup-root")
                    page.get_by_label("Wo möchtest du beginnen?").select_option("create")
                    expect(page.locator("pre")).to_contain_text("guide create-root")
                    expect(page.locator("pre")).to_contain_text("guide restore-root")
                    page.get_by_label("Sicherung getrennt aufbewahrt und Wiederherstellung geprüft").check()
                    page.get_by_role("button", name="Anforderung vorbereiten").click()
                    page.get_by_label("Erstellung des neuen Schlüssels bestätigen").check()
                    page.get_by_role("button", name="Anforderung erstellen").click()
                    with page.expect_download() as csr_download:
                        page.get_by_role("button", name="intermediate.csr herunterladen").click()
                    assert csr_download.value.suggested_filename == "intermediate.csr"
                    page.get_by_role("button", name="Dateien liegen bereit").click()
                    expect(page.locator("pre")).to_contain_text("guide intermediate")
                    page.get_by_role("button", name="Öffentliche Zertifikate übernehmen").click()
                    page.get_by_label("Root-Zertifikat").set_input_files(
                        dict(name="root.crt", mimeType="application/x-pem-file", buffer=pem["new_root"].encode()))
                    expect(page.get_by_role("button", name="Zertifikate prüfen")).to_be_disabled()
                    page.get_by_label("Signierte Zwischenstelle").set_input_files(
                        dict(name="intermediate.crt", mimeType="application/x-pem-file", buffer=pem["intermediate"].encode()))
                    state["root_changed"] = True
                    page.get_by_role("button", name="Zertifikate prüfen").click()
                    expect(page.get_by_text("Vertrauen auf den Geräten vorbereiten")).to_be_visible()
                    with page.expect_download() as root_download:
                        page.get_by_role("button", name="Neue Root herunterladen").click()
                    assert Path(root_download.value.path()).read_text() == pem["new_root"]
                    page.get_by_role("button", name="Zur Sicherung").click()
                    expect(page.locator(".ca-step-progress")).to_contain_text("Schritt 9 von 13")
                    # A dashboard restart while rechecking the saved plan must
                    # not send the user back to the offline CA selection.
                    state["fail"] = "/api/pki/plan"
                    page.reload()
                    expect(page.get_by_text("Gespeicherter Stand bleibt erhalten")).to_be_visible(timeout=15000)
                    assert page.evaluate("JSON.parse(localStorage.getItem('hnc-ca-renewal-v1')).step") == 3
                    state["fail"] = None
                    expect(page.get_by_role("heading", name="Sicherung und Rückweg")).to_be_visible(timeout=15000)
                    expect(page.locator(".ca-step-progress")).to_contain_text("Schritt 9 von 13")
                    page.get_by_role("button", name="Ausgangssicherung aktualisieren").click()
                    page.get_by_label("Ich bestätige das kurze Anhalten der Dienste.").check()
                    page.get_by_role("button", name="Neue Sicherung erstellen").click()
                    page.get_by_label("Sicherung heruntergeladen").click()
                    page.get_by_label("Prüfnachweis auswählen").set_input_files(
                        dict(name="dashboard-nachweis.json", mimeType="application/json", buffer=json.dumps(bundle).encode()))
                    page.get_by_label("Alten Plan ersetzen und seine Freigabe aufheben", exact=False).check()
                    page.get_by_role("button", name="Ausgangssicherung übernehmen").click()
                    expect(page.get_by_role("heading", name="Sicherung und Rückweg")).to_be_visible()
                    expect(page.locator(".ca-step-progress")).to_contain_text("Schritt 9 von 13")
                    expect(page.get_by_label("Vorhandenen Plan ersetzen und seine Freigabe aufheben")).not_to_be_checked()
                    page.get_by_label("Vorhandenen Plan ersetzen und seine Freigabe aufheben").check()
                    page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                    expect(page.get_by_role("button", name="Erneuerung starten")).to_be_disabled()
                    page.get_by_label("Ich bestätige die angezeigten Auswirkungen").check()
                    page.get_by_label("Neue Root auf betroffenen Geräten installiert").check()
                    state["lose_start"] = True
                    state["fail"] = "/api/pki/progress"
                    with page.expect_response("**/api/pki/execute") as start_response:
                        page.get_by_role("button", name="Erneuerung starten").click()
                    assert start_response.value.status == 503
                    page.reload()
                    expect(page.get_by_text("Verbindung zur Fortschrittsanzeige unterbrochen.", exact=False)).to_be_visible(timeout=15000)
                    expect(page.locator(".renewal-step.done")).to_have_count(0)
                    state["phase"] = "renewing"
                    state["fail"] = None
                    expect(page.locator(".renewal-step.current")).to_contain_text("Dienstzertifikate erneuern", timeout=12000)
                    expect(page.locator(".renewal-step.current .renewal-spin")).to_be_visible()
                    expect(page.locator(".activity-notice")).not_to_be_visible()
                    expect(page.get_by_label("Geprüfte Dienstzertifikate")).to_have_attribute("max", "3")
                    state["fail"] = "/api/infrastructure"
                    state["phase"] = "completed"
                    expect(page.get_by_text("Abschlussprüfung läuft", exact=True)).to_be_visible(timeout=12000)
                    expect(page.locator(".renewal-step.done")).to_have_count(3)
                    expect(page.locator(".renewal-step.current")).to_contain_text("Abschlussprüfung")
                    expect(page.get_by_text("Automatischer Prüfversuch 2 von 10", exact=False)).to_be_visible(timeout=10000)
                    state["fail"] = None
                    expect(page.get_by_text("Die Umstellung wurde abgeschlossen.", exact=False)).to_be_visible(timeout=20000)
                    expect(page.locator(".renewal-step.done")).to_have_count(4)
                    assert state["calls"].count(("POST", "/api/pki/execute")) == 1
                    assert not errors, repr(errors)
                    browser.close()
                    print("FULL_WIZARD_BROWSER_OK", flush=True)
                    return
                expect(page.get_by_text("Geschützte CA-Verwaltung noch nicht eingerichtet")).to_be_visible()
                page.get_by_role("link", name="Einrichtung starten").click()
                expect(page.get_by_role("region", name="Geführte CA-Einrichtung")).to_be_visible()
                page.get_by_role("button", name="Zurück zur Vertrauensstelle").click()
                page.get_by_role("link", name="Dashboard", exact=True).click()
                passed("Anmeldung, Fehler und Dashboard")
                card = page.locator(".external-overview-card")
                expect(card).to_contain_text("Deaktiviert")
                card.click()
                expect(page).to_have_url(__import__("re").compile(r"#external$"))
                page.get_by_role("link", name="Dashboard", exact=True).click()
                state["external_summary"] = dict(enabled=True, total=4, active=2, inactive=2, serve=2, funnel=1, issues=1)
                page.get_by_role("button", name="Aktualisieren").click()
                expect(card).to_contain_text("4 Freigaben")
                expect(card).to_contain_text("2 aktiv · 2 inaktiv")
                expect(card).to_contain_text("2 privat (Serve) · 1 öffentlich (Funnel)")
                expect(card).to_contain_text("Freigabe(n) prüfen")
                state["fail"] = "/api/tailscale/summary"
                page.get_by_role("button", name="Aktualisieren").click()
                expect(card).to_contain_text("Nicht verfügbar")
                state["fail"] = None
                state.pop("external_summary")
                page.get_by_role("button", name="Aktualisieren").click()
                expect(card).to_contain_text("Deaktiviert")
                viewport = page.viewport_size
                for scheme in ("light", "dark"):
                    page.emulate_media(color_scheme=scheme)
                    page.set_viewport_size({"width": 390, "height": 844})
                    expect(card).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                page.set_viewport_size(viewport)
                page.emulate_media(color_scheme="no-preference")
                passed("HTTPS-Übersicht, Status, Fehler und mobile Darstellung")
                card.click()
                page.get_by_role("button", name="Tailscale-Einstellungen").click()
                dialog = page.get_by_role("dialog", name="Tailscale-Einstellungen")
                expect(dialog).to_be_visible()
                dialog.get_by_label("Bevorzugte Freigabeart").select_option("funnel")
                dialog.get_by_label("Präfix für Knotennamen").fill("home-")
                expect(dialog.get_by_role("button", name="Speichern")).to_be_disabled()
                dialog.get_by_label("Ich möchte öffentliche Freigaben als bevorzugte Option anzeigen.").check()
                dialog.get_by_text("Erweiterte Host-Einstellungen").click()
                expect(dialog.get_by_text("Keine Aufnahmebereiche hinterlegt.")).to_be_visible()
                dialog.get_by_role("button", name="Prüfen").click()
                expect(dialog.get_by_text("Docker ist erreichbar.", exact=False)).to_be_visible()
                dialog.get_by_role("button", name="Speichern").click()
                expect(dialog).not_to_be_visible()
                assert state["ts_preferences"] == dict(default_mode="funnel", name_prefix="home-")
                page.get_by_role("link", name="Dashboard", exact=True).click()
                passed("Tailscale-Einstellungen, Bestätigung und Diagnose")
                for name in ("Dienstzertifikate", "Vertrauensstelle", "Automatische Erneuerung"):
                    page.locator(".overview-card").filter(has=page.get_by_text(name, exact=True)).click()
                    expect(page).to_have_url(__import__("re").compile(r"#(certificates|ca|acme)$"))
                    page.get_by_role("link", name="Dashboard", exact=True).click()
                page.get_by_role("button", name="Aktualisieren").click()
                passed("Übersichtskarten, Navigation und Aktualisieren")
                page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                expect(page.get_by_text("Alle Systeme in Ordnung")).to_be_visible()
                page.get_by_role("button", name="Überprüfen", exact=True).click()
                state["phase"] = "unavailable"
                page.get_by_role("button", name="Überprüfen", exact=True).click()
                page.get_by_role("button", name="Geschützte CA-Verwaltung einrichten").click()
                expect(page.get_by_text("Programme vor dem Start vorbereiten")).to_be_visible()
                page.get_by_label("Betriebssystem deines Rechners").select_option("macOS")
                expect(page.get_by_text("brew install age openssl@3 python", exact=False)).to_be_visible()
                expect(page.get_by_role("button", name="Einrichtung starten")).to_be_disabled()
                page.get_by_label("Die Programme sind auf meinem Rechner bereit.").check()
                page.get_by_role("button", name="Einrichtung starten").click()
                expect(page.get_by_text("Der geschützte Einrichtungsdienst ist noch nicht aktiv.", exact=False)).to_be_visible()
                state["setup_status"] = dict(service="active", configuration="missing", stage="missing")
                page.get_by_role("button", name="Erneut prüfen").click()
                page.get_by_role("button", name="Zur Datensicherung").click()
                # Restart while the backup is running, then reopen the same wizard.
                state["backup_phase"] = "copying"
                state["backup_recipient"] = "age1" + "a"*58
                page.reload()
                expect(page.get_by_text("CA-Daten werden kopiert. Proxy und DNS bleiben erreichbar.")).to_be_visible(timeout=15000)
                state["fail"] = "/api/pki/wizard-backup-status"
                expect(page.get_by_text("Verbindung unterbrochen. Der Assistent wartet auf die Dienste", exact=False)).to_be_visible(timeout=15000)
                state["fail"] = None
                state.pop("backup_recipient", None)
                state["backup_phase"] = "idle"
                expect(page.get_by_text("Wähle zuerst deine Sicherungsschlüssel", exact=False)).to_be_visible(timeout=15000)
                passed("Wizard nach Neustart und Browser-Neuladen fortgesetzt")
                # A ready host backup must never silently fill the public key.
                state["backup_phase"] = "ready"
                state["backup_recipient"] = "age1" + "b"*58
                page.reload()
                expect(page.get_by_text("Auf dem Host liegt bereits eine Sicherung.", exact=False)).to_be_visible()
                expect(page.get_by_label("Öffentlichen Schlüssel hier einfügen")).to_have_value("")
                expect(page.get_by_role("link", name="Verschlüsselte Sicherung herunterladen")).to_have_count(0)
                state["backup_phase"] = "idle"
                state.pop("backup_recipient", None)
                page.reload()
                expect(page.get_by_role("button", name="Sicherungsschlüssel vorbereiten")).to_be_visible()
                passed("Gespeicherter öffentlicher Schlüssel wird nicht automatisch übernommen")
                page.get_by_role("button", name="Sicherungsschlüssel vorbereiten").click()
                page.get_by_role("button", name="Nein, erstmals einrichten").click()
                for platform in ("macOS", "Windows", "Linux"):
                    page.get_by_role("button", name=platform, exact=True).click()
                    expect(page.get_by_text("Werkzeug herunterladen", exact=True)).to_be_visible()
                    with page.expect_download() as kit:
                        page.get_by_role("link", name="Prüfwerkzeug herunterladen").click()
                    assert kit.value.suggested_filename == "hnc-pruefung.pyz"
                    assert kit.value.failure() is None
                    import zipfile
                    with zipfile.ZipFile(kit.value.path()) as archive:
                        assert archive.testzip() is None
                        assert {"__main__.py", "hnc-backup-pruefen.py", "pki-snapshot-backup.py"}.issubset(archive.namelist())
                    page.get_by_role("button", name="Weiter", exact=True).click()
                    expect(page.get_by_text("Passenden öffentlichen Schlüssel anzeigen")).to_be_visible()
                    expect(page.locator("section.ca-source pre").last).to_contain_text("setup-keys --mode new")
                    page.get_by_role("button", name="Zurück", exact=True).click()
                    page.get_by_role("button", name="Zurück", exact=True).click()
                page.get_by_role("button", name="Schlüsselhilfe schließen").click()
                recipient = "age1" + "a"*58
                page.get_by_text("Ich habe eine öffentliche Schlüsseldatei").click()
                page.get_by_label("Öffentliche Schlüsseldatei (backup-recipient.txt)").set_input_files(
                    dict(name="backup-recipient.txt", mimeType="text/plain", buffer=recipient.encode()))
                page.get_by_label("Ich bestätige das kurze Anhalten der Dienste.").check()
                state["fail"] = "/api/pki/wizard-backup-start"
                page.get_by_role("button", name="Sicherung erstellen und prüfen").click()
                expect(page.get_by_text("Die Sicherung wurde nicht gestartet.", exact=False)).to_be_visible()
                state["fail"] = None
                page.get_by_role("button", name="Sicherung erstellen und prüfen").click()
                page.get_by_role("link", name="Verschlüsselte Sicherung herunterladen").wait_for()
                expect(page.get_by_text("Archiv und passenden privaten Schlüssel getrennt sicher aufbewahren.", exact=False)).to_be_visible()
                page.get_by_label("Öffentliche Schlüsseldatei (backup-recipient.txt)").set_input_files(
                    dict(name="anderer.txt", mimeType="text/plain", buffer=("age1" + "c"*58).encode()))
                expect(page.get_by_text("Die vorhandene Sicherung gehört zu einem anderen Schlüssel.", exact=False)).to_be_visible()
                page.get_by_label("Öffentliche Schlüsseldatei (backup-recipient.txt)").set_input_files(
                    dict(name="backup-recipient.txt", mimeType="text/plain", buffer=recipient.encode()))
                page.get_by_label("Ich habe diese Sicherung heruntergeladen.").check()
                page.get_by_role("button", name="Sicherung prüfen", exact=True).click()
                page.get_by_role("button", name="Ich brauche den Nachweis").click()
                page.get_by_role("button", name="macOS", exact=True).click()
                page.locator("section.ca-source").get_by_role("button", name="Weiter", exact=True).click()
                expect(page.get_by_text("Passende Schlüssel automatisch finden")).to_be_visible()
                receipt = dict(record=dict(version=1, check="age-manifest", archive_sha256="a"*64,
                    root_sha256="A"*64, file_count=1, verified_at=123), signature="YWJj")
                pub = subprocess.check_output(["openssl", "pkey", "-in", str(temp / "root.key"), "-pubout"])
                bundle = dict(version=1, receipt=receipt, public_key=pub.decode())
                page.get_by_label("Dashboard-Nachweis (dashboard-nachweis.json)").set_input_files(
                    dict(name="dashboard-nachweis.json", mimeType="application/json", buffer=json.dumps(bundle).encode()))
                page.get_by_role("button", name="Nachweis und Plan prüfen").click()
                page.get_by_label("Fingerabdruck vom getrennten Prüfsystem eingeben").fill("b"*64)
                page.get_by_label("Die Fingerabdrücke stimmen überein.").check()
                page.get_by_role("button", name="Installation vorbereiten").click()
                page.get_by_label("Ich möchte die geschützten Wartungsdienste aktivieren.").check()
                page.get_by_role("button", name="Wartung aktivieren").click()
                state["setup_status"] = dict(service="active", configuration="present", socket="active", recovery="enabled")
                page.get_by_role("button", name="Einrichtung überprüfen").click()
                expect(page.get_by_text("Einrichtung abgeschlossen")).to_be_visible()
                if args.setup_only:
                    browser.close()
                    print("SETUP_KEY_UX_OK", flush=True)
                    return
                page.get_by_role("button", name="Zur Vertrauensstelle", exact=True).click()
                page.get_by_role("link", name="Dashboard", exact=True).click()
                expect(page.get_by_text("Geschützte CA-Verwaltung noch nicht eingerichtet")).to_have_count(0)
                expect(page.get_by_text("Einrichtung noch nicht abgeschlossen")).to_have_count(0)
                page.get_by_role("link", name="Vertrauensstelle (CA)").click()
                passed("Geschützte CA-Einrichtung, Datei-Prüfung und Aktivierung")
                cards = page.locator(".ca-cert-card")
                expect(cards).to_have_count(2)
                page.wait_for_function("""() => {
                  const cards = [...document.querySelectorAll('.ca-cert-card')];
                  return cards.length === 2 && cards.every(c => c.querySelector('.ca-cert-badge')?.textContent.includes('Gültig')) &&
                    Math.abs(cards[0].getBoundingClientRect().height - cards[1].getBoundingClientRect().height) < 2;
                }""")
                cards.nth(0).get_by_role("button", name="Technische Details").click()
                expect(cards.nth(0).get_by_role("button", name="Fingerabdruck kopieren")).to_be_visible()
                cards.nth(0).get_by_role("button", name="Fingerabdruck kopieren").click()
                expect(cards.nth(0)).to_contain_text("Fingerabdruck kopiert")
                cards.nth(1).get_by_role("button", name="Technische Details").click()
                expect(cards.nth(0).get_by_role("button", name="Technische Details")).to_have_attribute("aria-expanded", "false")
                for index, role in enumerate(("root", "intermediate")):
                    expect(cards.nth(index).locator(".download-hint")).to_have_count(0)
                    with page.expect_download() as download:
                        cards.nth(index).get_by_role("button", name="Zertifikat herunterladen").click()
                    assert Path(download.value.path()).read_text() == pem[role]
                    assert download.value.suggested_filename == ("root-ca.crt" if index == 0 else "intermediate-ca.crt")
                state["bad_download"] = True
                cards.nth(0).get_by_role("button", name="Root-Zertifikat herunterladen").click()
                expect(cards.nth(0)).to_contain_text("Download nicht möglich")
                state["bad_download"] = False
                passed("CA-Karten, Details, Kopieren und beide Downloads")
                state["setup_missing"] = True
                page.get_by_role("button", name="Überprüfen", exact=True).click()
                expect(page.get_by_text("Einrichtung prüfen", exact=True)).to_be_visible()
                page.get_by_role("button", name="Neue Vertrauensstelle einrichten", exact=False).click()
                expect(page.get_by_text("Einrichtung auf dem Host starten")).to_be_visible()
                page.get_by_role("button", name="Zurück", exact=True).click()
                page.get_by_role("button", name="Vorhandene Dienste verwenden", exact=False).click()
                expect(page.get_by_text("Bestehende Dienste verbinden")).to_be_visible()
                state["setup_missing"] = False
                page.get_by_role("button", name="Überprüfen", exact=True).click()
                expect(page.get_by_text("Alle Systeme in Ordnung")).to_be_visible()
                page.get_by_text("Geräten der Root-CA vertrauen lassen", exact=True).click()
                for platform in ("macOS", "Windows", "Debian / Ubuntu"):
                    page.get_by_role("button", name=platform, exact=True).click()
                    page.get_by_role("button", name="Weiter", exact=True).click()
                    page.get_by_role("button", name="Weiter", exact=True).click()
                    page.get_by_role("button", name="Fertig", exact=True).click()
                page.get_by_text("Geräten der Root-CA vertrauen lassen", exact=True).click()
                page.get_by_text("Weitere Wartungsanleitungen", exact=True).click()
                expect(page.locator(".ca-help-topics .ca-action")).to_have_count(2)
                for topic in ("Dienstzertifikate aktualisieren",
                              "Software aktualisieren"):
                    page.locator(".ca-help-topics .ca-action").filter(has_text=topic).click()
                    page.get_by_role("button", name="Weiter", exact=True).click()
                    if topic == "Software aktualisieren":
                        page.get_by_role("button", name="Weiter", exact=True).click()
                        expect(page.get_by_text("Debian mit compose.lan.yaml")).to_be_visible()
                        page.get_by_text("Debian mit compose.lan.yaml").click()
                        expect(page.get_by_text("sudo docker compose -f compose.yaml", exact=False)).to_be_visible()
                    page.get_by_role("button", name="Zurück", exact=True).last.click()
                    page.get_by_role("button", name="Alle Anleitungen").click()
                page.get_by_text("Weitere Wartungsanleitungen", exact=True).click()
                passed("Gerätevertrauen und Wartungsanleitungen")
                page.get_by_role("button", name="Root-CA verlängern").click()
                expect(page.get_by_role("heading", name="Root-CA verlängern")).to_be_visible()
                page.get_by_role("button", name="Voraussetzungen prüfen").click()
                expect(page.get_by_text("Root-Verlängerung vorbereiten")).to_be_visible()
                expect(page.get_by_label("Vorhaben")).to_have_count(0)
                page.get_by_role("button", name="Zurück", exact=True).click()
                page.get_by_role("button", name="Zurück zur Vertrauensstelle").click()
                passed("Geführte Root-Verlängerung")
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
                    if os_name == "Linux":
                        page.reload()
                        page.get_by_role("button", name="Gespeicherten Assistenten fortsetzen").click()
                        expect(page.get_by_text("Werkzeuge auf dem Signierrechner")).to_be_visible()
                        expect(page.locator(".ca-step-progress")).to_have_count(1)
                        expect(page.get_by_label("Betriebssystem")).to_have_count(0)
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
                expect(page.get_by_text("Die Anforderung wird im nächsten Schritt mit der Offline-Root signiert.")).to_be_visible()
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
                before = state["calls"].count(("POST", "/api/pki/execute"))
                state["lose_start"] = True
                with page.expect_response(lambda r: r.url.endswith("/api/pki/execute")) as started:
                    page.get_by_role("button", name="Erneuerung starten").click()
                assert started.value.status == 503
                expect(page.locator(".renewal-status")).to_contain_text("Verbindung wird wiederhergestellt", timeout=5000)
                page.reload()
                result_button = page.get_by_role("button", name="Gespeichertes Ergebnis ansehen")
                result_text = page.get_by_text("Die Umstellung wurde abgeschlossen.", exact=False)
                result_button.or_(result_text).wait_for(timeout=15000)
                if result_button.is_visible():
                    result_button.click()
                expect(page.get_by_text("Die Umstellung wurde abgeschlossen.", exact=False)).to_be_visible(timeout=15000)
                assert state["calls"].count(("POST", "/api/pki/execute")) == before + 1
                page.get_by_role("button", name="Zurück zur Übersicht").click()
                passed("Zwischenstelle, Offline-Anleitungen, CSR, Sicherung und simulierte Ausführung")
                page.get_by_role("button", name="Gesamte Infrastruktur erneuern").click()
                page.get_by_label("Bereits vorbereitete Zertifikate importieren").check()
                page.get_by_role("button", name="Voraussetzungen prüfen").click()
                expect(page.locator('input[type=file]')).to_have_count(1)
                state["root_changed"] = True
                page.locator('input[type=file]').nth(0).set_input_files(dict(name="secret.key", mimeType="text/plain", buffer=b"-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----"))
                expect(page.get_by_role("alert")).to_contain_text("privaten Schlüssel")
                page.locator('input[type=file]').set_input_files(dict(name="root.crt", mimeType="application/x-pem-file", buffer=pem["new_root"].encode()))
                page.get_by_role("button", name="Zur Zwischenstelle").click()
                page.locator('input[type=file]').set_input_files(dict(name="intermediate.crt", mimeType="application/x-pem-file", buffer=pem["intermediate"].encode()))
                page.get_by_role("button", name="Zertifikate und Dienste prüfen").click()
                expect(page.get_by_text("Die Root ändert sich.", exact=False)).to_be_visible()
                page.get_by_role("button", name="Zur Sicherung").click()
                page.get_by_label("Vorhandenen Plan ersetzen und seine Freigabe aufheben").check()
                state["fail"] = "/api/pki/prepare"
                page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                expect(page.get_by_role("alert")).to_contain_text("Testdienst nicht erreichbar", timeout=20000)
                state["fail"] = None
                state["lose_prepare"] = True
                page.get_by_role("button", name="Sicherung prüfen und Plan vorbereiten").click()
                expect(page.get_by_text("Der Host prüft die Sicherung und bereitet den Plan vor.")).to_be_visible()
                page.reload()
                state["fail"] = None
                page.get_by_role("button", name="Gespeicherten Assistenten fortsetzen").click()
                expect(page.get_by_role("button", name="Erneuerung starten")).to_be_visible(timeout=20000)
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
                expect(page.get_by_label("Vorhaben")).to_have_value("rotate")
                expect(page.get_by_label("Vorhaben").locator('option[value="intermediate"]')).to_have_count(0)
                for purpose in ("renew", "rotate", "setup"):
                    page.get_by_label("Vorhaben").select_option(purpose)
                    page.get_by_role("button", name="Werkzeuge vorbereiten").click()
                    page.get_by_role("button", name="Zum Root-Zertifikat").click()
                    expect(page.get_by_role("button", name="Anforderung vorbereiten")).to_be_disabled()
                    if purpose == "renew":
                        page.reload()
                        page.get_by_role("button", name="Gespeicherten Assistenten fortsetzen").click()
                        expect(page.get_by_role("heading", name="Gesamte Infrastruktur erneuern")).to_be_visible()
                        expect(page.get_by_label("Wo möchtest du beginnen?")).to_be_visible()
                        assert sum(t.count("guide renew-root") for t in page.locator("pre").all_text_contents()) == 1
                        page.get_by_label("Wo möchtest du beginnen?").select_option("restore")
                        expect(page.locator("pre").last).not_to_contain_text("guide renew-root")
                    if purpose == "rotate":
                        expect(page.locator("pre").last).to_contain_text("guide create-root")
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
                expect(page.locator('input[type=file]')).to_have_count(1)
                page.locator('input[type=file]').set_input_files(dict(name="root.crt", mimeType="application/x-pem-file", buffer=pem["root"].encode()))
                page.get_by_role("button", name="Zur Zwischenstelle").click()
                page.locator('input[type=file]').set_input_files(dict(name="intermediate.crt", mimeType="application/x-pem-file", buffer=pem["intermediate"].encode()))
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
