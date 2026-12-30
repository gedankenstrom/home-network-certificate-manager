#!/usr/bin/env python3
"""Temporary loopback-only first-setup guide. Never logs requests or key material."""
import hashlib
import hmac
import importlib.util
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import tarfile
import time

_access_spec = importlib.util.spec_from_file_location('pki_ssh_access', Path(__file__).with_name('pki_ssh_access.py'))
_access = importlib.util.module_from_spec(_access_spec)
_access_spec.loader.exec_module(_access)
discover = _access.discover

README = """Home Network Certificate Manager – Root-Sicherung

root.p12 enthält das öffentliche Root-Zertifikat und den privaten Root-Schlüssel.
Bewahre Archiv und Passphrase getrennt und offline auf. Halte zwei getrennte Kopien.
Übertrage root.p12 und die Passphrase niemals zum Certificate-Manager-Host.

Wiederherstellung auf einem getrennten Rechner mit OpenSSL 3:
  umask 077
  openssl pkcs12 -in root.p12 -nokeys -out root-bag.pem
  openssl x509 -in root-bag.pem -out root.crt
  openssl pkcs12 -in root.p12 -nocerts -aes256 -out root.key
  openssl verify -check_ss_sig -CAfile root.crt root.crt
Vergleiche den SHA-256-Fingerabdruck mit deiner unabhängigen Aufzeichnung:
  openssl x509 -in root.crt -noout -fingerprint -sha256
OpenSSL fragt nach der Archiv-Passphrase und beim Schlüsselexport nach einer neuen
Passphrase. root-bag.pem ist öffentlich. Prüfe die Wiederherstellung offline.
"""


def openssl(*args, data=None, password=None):
    """Pass passwords through an inherited pipe, never arguments or environment."""
    fds = ()
    read_fd = None
    try:
        if password is not None:
            read_fd, write_fd = os.pipe()
            with os.fdopen(write_fd, "wb") as stream:
                stream.write(password.encode("utf-8") + b"\n")
            fds = (read_fd,)
            args = tuple(str(arg).replace("{password_fd}", "fd:" + str(read_fd)) for arg in args)
        result = subprocess.run(["openssl", *map(str, args)], input=data,
                                capture_output=True, pass_fds=fds, timeout=120)
        if result.returncode:
            raise ValueError("Die kryptografische Prüfung ist fehlgeschlagen.")
        return result.stdout
    finally:
        if read_fd is not None:
            os.close(read_fd)


def key_identity(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Root-Schlüssel fehlt oder ist nicht eindeutig.")
    st = path.stat()
    if st.st_nlink != 1:
        raise ValueError("Root-Schlüssel ist nicht eindeutig.")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def make_backup(root, key, key_password_file, password):
    if (not isinstance(password, str) or len(password) < 16 or
            len(password.encode("utf-8")) > 512 or any(c in password for c in "\r\n\x00")):
        raise ValueError("Bitte eine Archiv-Passphrase mit mindestens 16 Zeichen verwenden.")
    key_identity(key)
    openssl("verify", "-check_ss_sig", "-CAfile", root, root)
    public = openssl("x509", "-in", root, "-pubkey", "-noout")
    key_public = openssl("pkey", "-in", key, "-passin", "file:" + str(key_password_file), "-pubout")
    if public != key_public:
        raise ValueError("Root-Zertifikat und Schlüssel passen nicht zusammen.")
    p12 = openssl("pkcs12", "-export", "-inkey", key, "-in", root,
                  "-passin", "file:" + str(key_password_file), "-passout", "{password_fd}",
                  "-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC",
                  "-macalg", "SHA256", "-iter", "600000", password=password)
    # Verify both the MAC and the restored key. The decrypted key stays in process memory.
    restored_key = openssl("pkcs12", "-nocerts", "-noenc", "-passin", "{password_fd}",
                          data=p12, password=password)
    if openssl("pkey", "-pubout", data=restored_key) != public:
        raise ValueError("Die wiederhergestellte Sicherung passt nicht zum Root-Zertifikat.")
    restored_cert = openssl("pkcs12", "-clcerts", "-nokeys", "-passin", "{password_fd}",
                            data=p12, password=password)
    if openssl("x509", "-outform", "DER", data=restored_cert) != openssl("x509", "-in", root, "-outform", "DER"):
        raise ValueError("Das wiederhergestellte Zertifikat stimmt nicht überein.")
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w") as archive:
        for name, value in (("root.p12", p12), ("WIEDERHERSTELLUNG.txt", README.encode())):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(value), 0o600
            archive.addfile(entry, io.BytesIO(value))
    return result.getvalue()


HTML = """<!doctype html><html lang="de"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Home Network Certificate Manager · Einrichtung</title>
<link rel="stylesheet" href="/style.css"><script src="/guide.js" defer></script>
<main><p class="eyebrow">HOME NETWORK CERTIFICATE MANAGER</p>
<h1>Erste Vertrauensstelle einrichten</h1>
<details id="access" hidden><summary>Lokalen Zugriff anzeigen</summary><p>Der SSH-Tunnel verbindet deinen Browser verschlüsselt mit dem Host. Wähle eine erreichbare Schnittstelle.</p><select id="interface"></select><pre id="tunnel"></pre><button id="copy-tunnel">Befehl kopieren</button><p><a id="local-link">Lokalen Assistenten öffnen</a></p></details><p id="progress"></p>
<section id="content"></section><p id="error" role="alert"></p></main></html>"""
CSS = """*{box-sizing:border-box}body{background:#111c2c;color:#e7edf7;font:16px/1.55 system-ui;margin:0}
main{max-width:680px;margin:6vh auto;padding:24px}section{background:#192b40;border:1px solid #354b65;border-radius:14px;padding:24px}
h1{font-size:28px;line-height:1.2}.eyebrow{color:#a9ceff;font-size:12px;letter-spacing:.1em}
button,a.action{display:inline-block;background:#2563eb;color:white;border:0;border-radius:8px;padding:11px 16px;font:inherit;cursor:pointer;text-decoration:none;margin:8px 8px 0 0}
button:disabled{opacity:.5;cursor:not-allowed}input[type=password]{display:block;width:100%;padding:10px;margin:6px 0 15px;border-radius:6px;border:1px solid #64748b;font:inherit}
#error{color:#ffb4a8}small,p{color:#b8c8dc}label{display:block}code,pre{overflow-wrap:anywhere}pre{white-space:pre-wrap}"""
JS = r"""
const token = location.hash.slice(1);
history.replaceState(null, "", "/");
const content = document.querySelector("#content"), error = document.querySelector("#error");
const progress = document.querySelector("#progress");
fetch("/access", {headers:{Authorization:"Bearer "+token}}).then(r => r.ok ? r.json() : []).then(items => {
  if (!items.length) return;
  const box = document.querySelector("#access"), select = document.querySelector("#interface");
  const command = document.querySelector("#tunnel"), link = document.querySelector("#local-link");
  for (const item of items) { const opt = document.createElement("option"); opt.textContent = item.interface+" · "+item.address; select.append(opt); }
  const update = () => command.textContent = items[select.selectedIndex].command;
  select.onchange = update; update(); link.href = location.origin+"/#"+token;
  document.querySelector("#copy-tunnel").onclick = () => navigator.clipboard.writeText(command.textContent).catch(() => { command.focus(); });
  box.hidden = false;
}).catch(() => {});
let digest = "", downloadUrl = "";
function show(step, html) { progress.textContent = "Schritt " + step + " von 3"; content.innerHTML = html; error.textContent = ""; }
async function call(path, body) {
  const r = await fetch(path, {method:"POST", headers:{"Content-Type":"application/json","Authorization":"Bearer "+token}, body:JSON.stringify(body)});
  if (!r.ok) {
    const detail = await r.json().catch(() => ({}));
    throw Error(detail.error || "Die Prüfung ist fehlgeschlagen. Bitte erneut versuchen oder die Einrichtung im Terminal fortsetzen.");
  }
  return r;
}
show(1, '<h2>Root-Sicherung erstellen</h2><p>Die neue Vertrauensstelle wurde vorbereitet. Sichere ihren privaten Schlüssel getrennt vom Manager. Ohne diese Sicherung kannst du die Root später nicht erneuern.</p><form id="form"><label>Neue Archiv-Passphrase<input id="pw" type="password" minlength="16" maxlength="128" autocomplete="new-password" required></label><label>Passphrase wiederholen<input id="again" type="password" minlength="16" maxlength="128" autocomplete="new-password" required></label><small>Mindestens 16 Zeichen. Bewahre die Passphrase getrennt vom Archiv auf.</small><br><button>Verschlüsseln und prüfen</button></form>');
document.querySelector("#form").onsubmit = async e => {
  e.preventDefault(); const pw = document.querySelector("#pw"), again = document.querySelector("#again");
  if (pw.value !== again.value) { error.textContent = "Die Passphrasen stimmen nicht überein."; return; }
  const button = e.submitter; button.disabled = true; error.textContent = "Sicherung wird geprüft …";
  try {
    const response = await call("/backup", {password:pw.value});
    const bytes = await response.arrayBuffer();
    digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b=>b.toString(16).padStart(2,"0")).join("");
    if (digest !== response.headers.get("X-Backup-SHA256")) throw Error("Die heruntergeladene Sicherung stimmt nicht überein.");
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = URL.createObjectURL(new Blob([bytes], {type:"application/x-tar"}));
    pw.value = ""; again.value = "";
    show(2, '<h2>Sicherung herunterladen</h2><p>Die verschlüsselte Sicherung wurde auf dem Host und beim Empfang geprüft. Lade sie herunter und bewahre sie offline auf.</p><a class="action" id="download" download="hnc-root-backup.tar">Sicherung herunterladen</a><details><summary>Wiederherstellung prüfen</summary><p>Entpacke das Archiv auf einem getrennten Rechner. Öffne WIEDERHERSTELLUNG.txt und folge den Schritten. Bewahre Archiv und Passphrase getrennt auf.</p></details><p><label><input id="saved" type="checkbox" disabled> Ich habe die Datei getrennt aufbewahrt und die Wiederherstellung geprüft.</label></p><button id="confirm" disabled>Einrichtung fortsetzen</button><button id="retry">Neue Sicherung erstellen</button>');
    document.querySelector("#download").href = downloadUrl;
    document.querySelector("#download").onclick = () => { document.querySelector("#saved").disabled = false; };
    document.querySelector("#saved").onchange = e => document.querySelector("#confirm").disabled = !e.target.checked;
    document.querySelector("#retry").onclick = () => { URL.revokeObjectURL(downloadUrl); location.hash = token; location.reload(); };
    document.querySelector("#confirm").onclick = async e => {
      e.target.disabled = true;
      try { await call("/confirm", {sha256:digest, confirmed:true}); show(3, '<h2>Übergabe bestätigt</h2><p>Der Installer setzt die Einrichtung fort. Kehre zum Terminal zurück. Danach öffnest du das Dashboard und installierst das öffentliche Root-Zertifikat auf deinen Geräten.</p>'); URL.revokeObjectURL(downloadUrl); }
      catch (err) { error.textContent = err.message; e.target.disabled = false; }
    };
  } catch (err) { error.textContent = err.message; button.disabled = false; }
};
if (!token) { content.textContent = "Bitte die vollständige Einrichtungsadresse aus dem Installationsterminal öffnen."; }
"""


class GuideServer(HTTPServer):
    def __init__(self, root, key, password_file):
        super().__init__(("127.0.0.1", 0), GuideHandler)
        self.root, self.key, self.password_file = root, key, password_file
        self.token = secrets.token_urlsafe(32)
        self.digest = None
        self.confirmed = False
        self.identity = key_identity(key)
        self.root_digest = hashlib.sha256(root.read_bytes()).digest()
        self.timeout = 1

    def unchanged(self):
        return (key_identity(self.key) == self.identity and
                hashlib.sha256(self.root.read_bytes()).digest() == self.root_digest)


class GuideHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def valid_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def reply(self, status, data=b"", content_type="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if not self.valid_host():
            return self.reply(403)
        if self.path == "/access":
            if not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + self.server.token):
                return self.reply(403)
            return self.reply(200, json.dumps(discover(self.server.server_port)).encode())
        assets = {"/": (HTML, "text/html; charset=utf-8"), "/style.css": (CSS, "text/css; charset=utf-8"),
                  "/guide.js": (JS, "text/javascript; charset=utf-8")}
        if self.path not in assets:
            return self.reply(404)
        data, kind = assets[self.path]
        self.reply(200, data.encode(), kind)

    def do_POST(self):
        origin = "http://" + self.headers.get("Host", "")
        auth = self.headers.get("Authorization", "")
        if (not self.valid_host() or self.headers.get("Origin") != origin or
                not hmac.compare_digest(auth, "Bearer " + self.server.token) or
                self.headers.get_content_type() != "application/json"):
            return self.reply(403)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048:
                return self.reply(400)
            self.connection.settimeout(10)
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or not self.server.unchanged():
                return self.reply(409)
            if self.path == "/backup":
                self.server.digest = None
                data = make_backup(self.server.root, self.server.key, self.server.password_file, body.get("password"))
                self.server.digest = hashlib.sha256(data).hexdigest()
                return self.reply(200, data, "application/x-tar", {"X-Backup-SHA256": self.server.digest})
            if self.path == "/confirm":
                digest = body.get("sha256")
                if (body.get("confirmed") is not True or not isinstance(digest, str) or not self.server.digest or
                        not hmac.compare_digest(digest, self.server.digest)):
                    return self.reply(400)
                self.server.confirmed = True
                return self.reply(200, b'{"confirmed":true}')
            return self.reply(404)
        except ValueError as error:
            self.reply(400, json.dumps({"error": str(error)}).encode())
        except (OSError, subprocess.SubprocessError, UnicodeError):
            self.reply(400, json.dumps({"error": "Sicherung konnte nicht geprüft werden. Prüfe den Host und versuche es erneut."}).encode())


def guide(root, key, password_file):
    """Return only after explicit custody confirmation. Caller removes the same key."""
    with GuideServer(root, key, password_file) as server:
        port = server.server_port
        connection = os.environ.get("SSH_CONNECTION", "").split()
        print("\nGeführte Root-Sicherung im Browser (nur lokal erreichbar).", flush=True)
        if len(connection) == 4 or os.environ.get("SUDO_USER"):
            candidates = discover(port)
            print("In einem zweiten Terminal auf deinem Rechner den SSH-Tunnel öffnen:", flush=True)
            if not candidates:
                print("Verwende deinen bisherigen SSH-Benutzer und deine erreichbare Host-Adresse:", flush=True)
                print(f"ssh -N -o ExitOnForwardFailure=yes -L {port}:127.0.0.1:{port} BENUTZER@HOST", flush=True)
            for index, candidate in enumerate(candidates):
                print(f"{candidate['interface']} · {candidate['address']}" +
                      (" (bevorzugt)" if index == 0 else ""), flush=True)
                print(candidate['command'], flush=True)
            print("Der Tunnel leitet nur diese lokale Browser-Verbindung verschlüsselt zum Host weiter. "
                  "Bei mehreren Adressen wähle die vom Rechner erreichbare. "
                  "Falls nötig, ergänze -i mit deinem bisherigen SSH-Schlüssel.", flush=True)
        print("Danach diese private Adresse im Browser öffnen:", flush=True)
        print(f"http://127.0.0.1:{port}/#{server.token}", flush=True)
        print("Adresse vertraulich behandeln. Abbruch mit Strg+C lässt den Root-Schlüssel erhalten.", flush=True)
        deadline = time.monotonic() + 1200
        while not server.confirmed and time.monotonic() < deadline:
            server.handle_request()
        if not server.confirmed:
            raise ValueError("Zeit für die Sicherung abgelaufen. Einrichtung mit --resume fortsetzen.")
        if not server.unchanged():
            raise ValueError("Root-Dateien wurden zwischenzeitlich geändert. Keine Datei entfernt.")
        return server.identity
