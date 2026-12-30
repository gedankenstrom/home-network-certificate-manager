#!/usr/bin/env python3
"""Offline verification and signing for a Home Network Certificate Manager backup."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import time
import shutil
import tempfile
import shlex
import getpass

# macOS ships LibreSSL. Prefer the OpenSSL 3 installed by the guide.
if sys.platform == "darwin":
    for location in ("/opt/homebrew/opt/openssl@3/bin", "/usr/local/opt/openssl@3/bin"):
        if (Path(location) / "openssl").is_file():
            os.environ["PATH"] = location + os.pathsep + os.environ.get("PATH", "")
            break

# The archive verifier is the same implementation used by the manager.
import runpy
vault = runpy.run_path(str(Path(__file__).with_name("pki-snapshot-backup.py")))

def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)

def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()

def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()

def fingerprint(public):
    der = run(["openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER"],
              stdout=subprocess.PIPE).stdout
    return hashlib.sha256(der).hexdigest()

def show():
    recipient = run(["age-keygen", "-y", "backup.key"], stdout=subprocess.PIPE).stdout.decode().strip()
    if not recipient.startswith("age1") or len(recipient) != 62:
        raise ValueError("Der vorhandene age-Schlüsseltyp wird nicht unterstützt.")
    print("Öffentlicher age-Schlüssel:", recipient)
    print("Fingerabdruck des Prüfschlüssels:", fingerprint(Path("signing.pub")))

def export_recipient():
    """Export only the public age recipient next to the existing keys."""
    identity = Path("backup.key")
    if not identity.is_file() or identity.is_symlink():
        raise ValueError("backup.key fehlt im gewählten Ordner. Wähle den Ordner mit deinen vorhandenen Prüfschlüsseln.")
    recipient = run(["age-keygen", "-y", str(identity)], stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL).stdout.decode().strip()
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        raise ValueError("Der vorhandene Schlüssel wird nicht unterstützt.")
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", dir=".", delete=False) as out:
        temp = Path(out.name)
        out.write(recipient + "\n")
    try:
        os.replace(temp, "backup-recipient.txt")
    finally:
        temp.unlink(missing_ok=True)
    print("Öffentliche Datei erstellt: backup-recipient.txt")
    print("Nur diese Datei im Dashboard auswählen. backup.key bleibt geheim.")

def init():
    identity, signing, public = map(Path, ("backup.key", "signing.key", "signing.pub"))
    if any(p.is_symlink() for p in (identity, signing, public)):
        raise ValueError("Symbolische Schlüsseldateien sind nicht zulässig.")
    if any(p.exists() for p in (identity, signing, public)) and not all(p.is_file() for p in (identity, signing, public)):
        raise ValueError("Schlüsselordner ist unvollständig. Keine neuen Schlüssel erstellt. Nutze den vollständigen ursprünglichen Ordner.")
    if public.exists() and not signing.exists():
        raise ValueError("Öffentlicher Schlüssel ohne privaten Signaturschlüssel. Nutze den ursprünglichen Ordner.")
    password = None
    if not signing.exists():
        if not sys.stdin.isatty():
            raise ValueError("Bitte das Werkzeug in einem interaktiven Terminal starten.")
        password = getpass.getpass("Neue Passphrase für den Prüfschlüssel (mindestens 12 Zeichen): ")
        if len(password) < 12 or "\n" in password or "\r" in password:
            raise ValueError("Die Passphrase muss mindestens 12 Zeichen lang sein.")
        if password != getpass.getpass("Passphrase wiederholen: "):
            raise ValueError("Die Passphrasen stimmen nicht überein.")
    if not identity.exists():
        help_text = subprocess.run(["age-keygen", "--help"], capture_output=True, text=True)
        args = ["age-keygen"]
        if "-pq" in help_text.stdout + help_text.stderr:
            args += ["-pq=false"]  # The manager currently accepts X25519 recipients.
        run([*args, "-o", str(identity)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    identity.chmod(0o600)
    recipient = run(["age-keygen", "-y", str(identity)], stdout=subprocess.PIPE).stdout.decode().strip()
    if not recipient.startswith("age1") or len(recipient) != 62:
        raise ValueError("Dieser age-Schlüsseltyp wird vom Manager noch nicht unterstützt. Nutze eine age-Version mit X25519-Unterstützung.")
    if not signing.exists():
        run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
             "-aes-256-cbc", "-pass", "stdin", "-out", str(signing)],
            input=(password + "\n").encode(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    signing.chmod(0o600)
    if not public.exists():
        if password is None:
            run(["openssl", "pkey", "-in", str(signing), "-pubout", "-out", str(public)])
        else:
            run(["openssl", "pkey", "-in", str(signing), "-passin", "stdin", "-pubout", "-out", str(public)],
                input=(password + "\n").encode(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    print("Öffentlicher age-Schlüssel:", recipient)
    print("Fingerabdruck des Prüfschlüssels:", fingerprint(public))
    print("backup.key und signing.key geheim und getrennt sicher aufbewahren.")

def verify(archive, output, keys_dir=Path("."), quiet=False):
    identity, signing, public = (keys_dir / name for name in ("backup.key", "signing.key", "signing.pub"))
    for path in (identity, signing, public, archive):
        if not path.is_file() or path.is_symlink():
            raise ValueError("Datei fehlt oder ist ein symbolischer Link: " + path.name)
    if output.exists() or output.is_symlink():
        raise ValueError("Prüfbericht existiert bereits. Wähle einen neuen Ausgabepfad.")
    before = sha(archive)
    root = {}
    try:
        count = vault["verify"](archive, identity, public_root=root)
    except tarfile.TarError:
        check = subprocess.run(["age", "-d", "-i", str(identity), str(archive)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if b"no identity matched" in check.stderr:
            raise ValueError("Diese Sicherung wurde mit einem anderen Schlüssel erstellt. "
                             "Wähle die neueste Sicherung oder erstelle sie für deinen Schlüssel erneut.") from None
        raise ValueError("Das Archiv ist unvollständig oder kein gültiges HNC-Archiv. "
                         "Lade es erneut aus dem Dashboard herunter.") from None
    with tempfile.TemporaryDirectory(prefix="hnc-ca-check-") as directory:
        ca = Path(directory)
        (ca / "root.crt").write_bytes(root["root"])
        (ca / "intermediate.crt").write_bytes(root["intermediate"])
        for cert in (ca / "root.crt", ca / "intermediate.crt"):
            constraints = run(["openssl", "x509", "-in", str(cert), "-noout", "-ext", "basicConstraints"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
            if b"CA:TRUE" not in constraints:
                raise ValueError("Die Sicherung enthält kein gültiges CA-Zertifikat.")
        result = subprocess.run(["openssl", "verify", "-check_ss_sig", "-CAfile", str(ca / "root.crt"),
                                 str(ca / "intermediate.crt")], capture_output=True)
        if result.returncode:
            raise ValueError("Die CA-Kette der Sicherung ist ungültig. Es wurde kein Prüfbericht erstellt.")
    der = run(["openssl", "x509", "-outform", "DER"], input=root["root"], stdout=subprocess.PIPE).stdout
    record = {"version": 1, "archive_sha256": before, "root_sha256": hashlib.sha256(der).hexdigest().upper(),
              "file_count": count, "verified_at": int(time.time()), "check": "age-manifest"}
    if sha(archive) != before:
        raise ValueError("Archiv wurde während der Prüfung verändert.")
    print("Jetzt die Passphrase für signing.key eingeben.", flush=True)
    signature = run(["openssl", "dgst", "-sha256", "-sign", str(signing)],
                    input=encode(record), stdout=subprocess.PIPE).stdout
    import base64
    report = {"record": record, "signature": base64.b64encode(signature).decode()}
    # Confirm the public key really matches the signing key.
    with tempfile.NamedTemporaryFile() as sig:
        sig.write(signature); sig.flush()
        run(["openssl", "dgst", "-sha256", "-verify", str(public), "-signature", sig.name],
            input=encode(record), stdout=subprocess.DEVNULL)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(encode(report))
    if not quiet:
        print("Sicherung geprüft. Dateien für das Dashboard:", output.name, "und", public.name)
    print("Fingerabdruck unabhängig vergleichen:", fingerprint(public))

def key_directories():
    """Look only in known locations. Never move or create private keys."""
    return [p for p in key_locations() if p.is_dir() and not p.is_symlink()
            and all((p / n).is_file() and not (p / n).is_symlink()
                    for n in ("backup.key", "signing.key", "signing.pub"))]

def key_locations():
    home = Path.home()
    return (home / "HNC-KEY-SETUP" / "Schluessel", home / "HNC-KEY-SETUP",
            home / "HNC_BK" / "HNC-Schluessel", home / "HNC_BK",
            home / "HNC-Schluessel", home / "hnc-backup-pruefung",
            home / "Downloads" / "hnc-backup-pruefung", home / "hnc-backup-keys",
            home / "hnc-root-backup")

def key_hints():
    names = ("backup.key", "signing.key", "signing.pub", "test-backup-x25519.key",
             "test-backup.key")
    return [p for p in key_locations()
            if any((p / name).exists() or (p / name).is_symlink() for name in names)]

def setup_keys(mode, keys_dir=None):
    """Create or reuse one complete key set. Never replace an existing key."""
    folders = key_directories()
    if keys_dir is not None and mode != "existing":
        raise ValueError("Ein vorhandener Ordner kann nur weiterverwendet werden.")
    if keys_dir is not None:
        folder = keys_dir.expanduser().absolute()
    elif mode == "new":
        if folders:
            print("Vorhandener Schlüsselordner wird weiterverwendet.")
            if len(folders) != 1:
                raise ValueError("Mehrere Schlüsselordner gefunden. Wähle im Dashboard „Vorhandene Schlüssel verwenden“.")
            folder = folders[0]
        else:
            if key_hints():
                raise ValueError("Vorhandene Schlüsseldateien gefunden. Wähle „Vorhandene Schlüssel verwenden“. Es wurde nichts überschrieben.")
            folder = Path.home() / "HNC-Schluessel"
            new_keys(folder)
    else:
        if len(folders) == 1:
            folder = folders[0]
        else:
            folder = choose_folder()
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Bitte den ursprünglichen Schlüsselordner auswählen. Es wurde nichts geändert.")
    if not all((folder / n).is_file() and not (folder / n).is_symlink()
               for n in ("backup.key", "signing.key", "signing.pub")):
        raise ValueError("In diesem Ordner fehlen backup.key, signing.key oder signing.pub. "
                         "Wähle den ursprünglichen vollständigen Prüf-Schlüsselordner. Root-CA-Schlüssel gehören nicht hierher.")
    for name in ("backup.key", "signing.key"):
        info = (folder / name).stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Private Schlüssel müssen deinem Benutzer gehören und privat gespeichert sein. Es wurde nichts geändert.")
    recipient = run(["age-keygen", "-y", str(folder / "backup.key")],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode().strip()
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        raise ValueError("Der Sicherungsschlüssel wird nicht unterstützt.")
    print("Schlüsselordner:", folder)
    print("Öffentlicher Schlüssel für das Dashboard:", recipient)
    copier = (["pbcopy"] if sys.platform == "darwin" and shutil.which("pbcopy") else
              ["clip.exe"] if os.environ.get("WSL_DISTRO_NAME") and shutil.which("clip.exe") else
              ["wl-copy"] if shutil.which("wl-copy") else None)
    if copier and not os.environ.get("HNC_NO_CLIPBOARD"):
        result = subprocess.run(copier, input=recipient.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            print("Der öffentliche Schlüssel ist kopiert. Im Dashboard einfügen.")
            return
    print("Die Zeile ab age1 kopieren und im Dashboard einfügen.")

def native_dialog(folder=False):
    """Use the host file picker when available, without passing user text to a shell."""
    if sys.platform == "darwin" and shutil.which("osascript"):
        action = 'choose folder' if folder else 'choose file'
        prompt = 'Ursprünglichen Schlüsselordner auswählen' if folder else 'Aktuelle HNC-Sicherung auswählen'
        result = subprocess.run(["osascript", "-e", f'POSIX path of ({action} with prompt "{prompt}")'],
                                capture_output=True, text=True)
        if result.returncode:
            raise ValueError("Auswahl abgebrochen. Es wurden keine Schlüssel geändert.")
        return Path(result.stdout.strip())
    if os.environ.get("WSL_DISTRO_NAME") and shutil.which("powershell.exe") and shutil.which("wslpath"):
        dialog = "FolderBrowserDialog" if folder else "OpenFileDialog"
        script = ("Add-Type -AssemblyName System.Windows.Forms; "
                  f"$d = New-Object System.Windows.Forms.{dialog}; "
                  "if ($d.ShowDialog() -eq 'OK') { "
                  + ("[Console]::Write($d.SelectedPath)" if folder else "[Console]::Write($d.FileName)") + " }")
        result = subprocess.run(["powershell.exe", "-NoProfile", "-STA", "-Command", script],
                                capture_output=True, text=True)
        if result.returncode:
            return None  # Fall back to the terminal or Tk dialog.
        if not result.stdout.strip():
            raise ValueError("Auswahl abgebrochen. Es wurden keine Schlüssel geändert.")
        return Path(run(["wslpath", "-u", result.stdout.strip()], stdout=subprocess.PIPE,
                        text=True).stdout.strip())
    return None

def choose_file():
    selected = native_dialog()
    if selected is not None:
        return selected
    try:
        import tkinter as tk
        from tkinter import filedialog
        window = tk.Tk()
        window.withdraw()
        try:
            selected = filedialog.askopenfilename(title="Aktuelle HNC-Sicherung auswählen",
                filetypes=[("Verschlüsselte Sicherung", "*.age"), ("Alle Dateien", "*")])
        finally:
            window.destroy()
        if not selected:
            raise ValueError("Keine Sicherung ausgewählt.")
        return Path(selected)
    except ImportError:
        pass
    except Exception as error:
        if isinstance(error, ValueError):
            raise
    return entered_path("Vollständigen Pfad der .tar.age-Sicherung eingeben oder Datei ins Terminal ziehen: ")

def entered_path(prompt):
    value = input(prompt).strip()
    try:
        parts = shlex.split(value)
        if len(parts) == 1:
            value = parts[0]
    except ValueError:
        pass
    return Path(value).expanduser()

def choose_folder():
    selected = native_dialog(folder=True)
    if selected is not None:
        return selected
    try:
        import tkinter as tk
        from tkinter import filedialog
        window = tk.Tk()
        window.withdraw()
        try:
            selected = filedialog.askdirectory(title="Ursprünglichen Ordner mit den drei Schlüsseldateien auswählen")
        finally:
            window.destroy()
        if not selected:
            raise ValueError("Keine Auswahl. Es wurden keine Schlüssel geändert.")
        return Path(selected)
    except ImportError:
        pass
    except Exception as error:
        if isinstance(error, ValueError):
            raise
    return entered_path("Pfad zum ursprünglichen Schlüsselordner eingeben: ")

def matches_archive(folder, archive):
    identity = folder / "backup.key"
    if folder.is_symlink() or not identity.is_file() or identity.is_symlink():
        return False
    info = identity.lstat()
    if not identity.is_file() or identity.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        return False
    result = subprocess.run(["age", "-d", "-i", str(identity), str(archive)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return result.returncode == 0

def select_keys():
    folders = key_directories()
    if not folders:
        return choose_folder()
    if len(folders) == 1:
        return folders[0]
    print("Mehrere vorhandene Schlüsselordner gefunden. Wähle den zur bisherigen Sicherung.")
    for i, folder in enumerate(folders, 1):
        print(f"{i}. {folder}")
    choice = input("Nummer: ").strip()
    if not choice.isdigit() or not 1 <= int(choice) <= len(folders):
        raise ValueError("Keine gültige Auswahl.")
    return folders[int(choice) - 1]

def recipient_guide(keys_dir=None):
    folder = keys_dir or select_keys()
    identity = folder / "backup.key"
    if not identity.is_file() or identity.is_symlink():
        raise ValueError("backup.key fehlt im gewählten Ordner.")
    recipient = run(["age-keygen", "-y", str(identity)], stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL).stdout.decode().strip()
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        raise ValueError("Nur öffentliche X25519-Schlüssel werden unterstützt.")
    print("Vorhandener Schlüsselordner:", folder)
    print("Diesen öffentlichen Schlüssel ins Dashboard einfügen:", recipient)
    print("Die privaten Schlüssel bleiben unverändert in diesem Ordner.")

def new_keys(folder):
    # Exclusive directory creation prevents overwriting or extending any existing key set.
    home = Path.home()
    if key_hints():
        raise ValueError("Vorhandene Schlüssel gefunden. Verwende recipient-guide oder guide mit diesen Schlüsseln.")
    folder.mkdir(mode=0o700, parents=False, exist_ok=False)
    previous = Path.cwd()
    try:
        os.chdir(folder)
        init()
    except (Exception, KeyboardInterrupt):
        # This directory was created exclusively by this invocation.
        os.chdir(previous)
        for name in ("backup.key", "signing.key", "signing.pub"):
            (folder / name).unlink(missing_ok=True)
        try:
            folder.rmdir()
        except OSError:
            pass
        raise
    finally:
        os.chdir(previous)
    print("Neue Schlüssel liegen in:", folder)

def guided_verify(archive=None, keys_dir=None, workspace=None):
    archive = (archive or choose_file()).expanduser().absolute()
    if not archive.is_file() or archive.is_symlink():
        raise ValueError("Sicherung fehlt oder ist ein Link. Bitte die heruntergeladene .tar.age-Datei auswählen.")
    folders = [keys_dir.expanduser().absolute()] if keys_dir else key_directories()
    matches = [folder for folder in folders if folder.is_dir() and matches_archive(folder, archive)]
    if not matches and keys_dir is None and sys.stdin.isatty():
        print("Kein passender Schlüssel an den üblichen Orten. Wähle den ursprünglichen Schlüsselordner.")
        folder = choose_folder()
        if folder.is_dir() and matches_archive(folder, archive):
            matches = [folder]
    if not matches:
        raise ValueError("Kein vorhandener Schlüssel öffnet diese Sicherung. Nutze --keys-dir mit dem ursprünglichen Schlüsselordner. Es wurden keine Schlüssel geändert.")
    if len(matches) > 1:
        print("Mehrere Schlüsselordner öffnen die Sicherung.")
        for i, folder in enumerate(matches, 1):
            print(f"{i}. {folder}")
        choice = input("Nummer des gewünschten Ordners: ").strip()
        if not choice.isdigit() or not 1 <= int(choice) <= len(matches):
            raise ValueError("Keine gültige Auswahl.")
        folder = matches[int(choice) - 1]
    else:
        folder = matches[0]
    public = folder / "signing.pub"
    signing = folder / "signing.key"
    if any(not p.is_file() or p.is_symlink() for p in (public, signing)):
        raise ValueError("signing.key oder signing.pub fehlt im passenden Ordner.")
    info = signing.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("signing.key muss dem aktuellen Benutzer gehören und privat sein.")
    print("Passender Entschlüsselungsschlüssel gefunden:", folder)
    print("Die Sicherung wird vollständig geprüft. Bei Nachfrage die Passphrase von signing.key eingeben.", flush=True)
    if workspace is None:
        base = Path.home() / "HNC-Pruefung"
        if base.is_symlink():
            raise ValueError("Der Prüfungsordner darf kein symbolischer Link sein.")
        base.mkdir(mode=0o700, exist_ok=True)
        target = base / (sha(archive)[:16] + "-" + fingerprint(public)[:12])
    else:
        target = workspace
    if target.is_symlink():
        raise ValueError("Der Vorgangsordner darf kein symbolischer Link sein.")
    target.mkdir(mode=0o700, exist_ok=True)
    pubcopy = target / "signing.pub"
    if pubcopy.is_symlink() or (pubcopy.exists() and pubcopy.read_bytes() != public.read_bytes()):
        raise ValueError("Öffentlicher Prüfschlüssel im Vorgangsordner stimmt nicht überein.")
    bundle = target / "dashboard-nachweis.json"
    if bundle.is_symlink():
        raise ValueError("Der Nachweis darf kein symbolischer Link sein.")
    if bundle.exists():
        if not bundle.is_file() or bundle.stat().st_size > 16384:
            raise ValueError("Vorhandener Nachweis ist ungültig. Bitte die Administration fragen.")
        data = json.loads(bundle.read_text())
        record = data["receipt"]["record"]
        if data.get("version") != 1 or data.get("public_key") != public.read_text() or record.get("archive_sha256") != sha(archive):
            raise ValueError("Vorhandener Nachweis gehört nicht zu diesem Vorgang. Er wurde nicht überschrieben.")
        import base64
        signature = base64.b64decode(data["receipt"]["signature"], validate=True)
        with tempfile.NamedTemporaryFile() as sig:
            sig.write(signature); sig.flush()
            result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(public),
                                     "-signature", sig.name], input=encode(record), capture_output=True)
        if result.returncode:
            raise ValueError("Vorhandener Nachweis hat keine gültige Signatur.")
        print("Bereits geprüfter Nachweis wird wiederverwendet.")
        print("Fingerabdruck unabhängig vergleichen:", fingerprint(public))
    else:
        with tempfile.TemporaryDirectory(prefix="hnc-nachweis-") as tmp:
            output = Path(tmp) / "receipt.json"
            verify(archive, output, folder, quiet=True)
            data = {"version": 1, "receipt": json.loads(output.read_text()), "public_key": public.read_text()}
            with bundle.open("xb") as out:
                out.write(encode(data))
    print("Dashboard-Ordner:", target)
    print("Im Dashboard nur diese Datei auswählen:", bundle.name)
    print("Fingerabdruck unabhängig vergleichen. Archiv und private Schlüssel sicher aufbewahren.")
    if sys.stdin.isatty():
        try:
            if sys.platform == "darwin":
                subprocess.Popen(["open", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif os.environ.get("WSL_DISTRO_NAME") and shutil.which("explorer.exe"):
                winpath = subprocess.check_output(["wslpath", "-w", str(target)], text=True).strip()
                subprocess.Popen(["explorer.exe", winpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif os.environ.get("DISPLAY") and shutil.which("xdg-open"):
                subprocess.Popen(["xdg-open", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass

def workspace_setup(expected=None, keys_dir=None):
    """Collect public tool and encrypted archive, then write one dashboard report."""
    home = Path.home()
    workspace = home / "HNC-KEY-SETUP"
    if workspace.is_symlink():
        raise ValueError("HNC-KEY-SETUP darf kein symbolischer Link sein.")
    workspace.mkdir(mode=0o700, exist_ok=True)
    info = workspace.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("HNC-KEY-SETUP muss dir gehören und darf nur für dich beschreibbar sein.")
    tool = Path(os.environ.get("HNC_TOOL_PATH", ""))
    if tool.suffix != ".pyz" or not tool.is_file() or tool.is_symlink():
        raise ValueError("Starte das heruntergeladene hnc-pruefung.pyz.")
    name = "hnc-pki-snapshot.tar.age"
    downloads = home / "Downloads"
    archive = downloads / name
    candidates = [p for p in downloads.glob("hnc-pki-snapshot*")
                  if "age" in p.name and not p.is_symlink() and p.is_file()]
    if expected:
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("Ungültige SHA-256-Prüfsumme.")
        workspace = workspace / expected
        if workspace.is_symlink():
            raise ValueError("Der Vorgangsordner darf kein symbolischer Link sein.")
        workspace.mkdir(mode=0o700, exist_ok=True)
        info = workspace.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("Unsicherer Vorgangsordner.")
        cached = workspace / name
        archive = next((p for p in [cached, *candidates]
                        if not p.is_symlink() and p.is_file() and sha(p) == expected), None)
        if archive is None:
            raise ValueError("Keine Sicherung mit der Prüfsumme aus dem Dashboard gefunden. "
                             "Lade die aktuelle Sicherung erneut in Downloads.")
    elif len(candidates) > 1:
        raise ValueError("Mehrere Sicherungen in Downloads. Verwende den aktuellen Befehl aus dem "
                         "Dashboard oder guide --archive mit dem genauen Dateipfad.")
    print("Sicherung:", archive)
    for source, name in ((tool, "hnc-pruefung.pyz"),
                         (archive, name)):
        dest = workspace / name
        if dest.is_symlink():
            raise ValueError(name + " darf kein symbolischer Link sein.")
        if dest.exists():
            if not dest.is_file() or (source.is_file() and sha(source) != sha(dest)):
                raise ValueError(name + " liegt bereits in HNC-KEY-SETUP und unterscheidet sich vom Download. "
                                 "Bewahre die alte Datei getrennt auf und starte erneut.")
            continue
        if not source.is_file() or source.is_symlink():
            raise ValueError(name + " fehlt. Lade die Datei erneut aus dem Dashboard herunter.")
        with tempfile.NamedTemporaryFile(dir=workspace, delete=False) as tmp:
            temp = Path(tmp.name)
            try:
                with source.open("rb") as stream:
                    shutil.copyfileobj(stream, tmp)
                tmp.flush()
                os.link(temp, dest)
            finally:
                temp.unlink(missing_ok=True)
    print("Arbeitsordner:", workspace, flush=True)
    if expected and sha(workspace / name) != expected:
        raise ValueError("Die Sicherung hat sich beim Kopieren geändert.")
    guided_verify(workspace / name, keys_dir, workspace=workspace)

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("init")
    sub.add_parser("show")
    sub.add_parser("recipient")
    guide = sub.add_parser("guide")
    guide.add_argument("--archive", type=Path)
    guide.add_argument("--keys-dir", type=Path)
    recipient = sub.add_parser("recipient-guide")
    recipient.add_argument("--keys-dir", type=Path)
    setup = sub.add_parser("setup-keys")
    setup.add_argument("--mode", choices=("new", "existing"), required=True)
    setup.add_argument("--keys-dir", type=Path)
    workspace = sub.add_parser("workspace")
    workspace.add_argument("--archive-sha256")
    workspace.add_argument("--keys-dir", type=Path)
    new = sub.add_parser("new-keys")
    new.add_argument("--directory", type=Path, default=Path.home() / "HNC-Schluessel")
    check = sub.add_parser("verify")
    check.add_argument("--archive", type=Path, required=True)
    check.add_argument("--output", type=Path, default=Path("receipt.json"))
    args = parser.parse_args()
    try:
        if args.action == "init":
            init()
        elif args.action == "show":
            show()
        elif args.action == "recipient":
            export_recipient()
        elif args.action == "guide":
            guided_verify(args.archive, args.keys_dir)
        elif args.action == "recipient-guide":
            recipient_guide(args.keys_dir)
        elif args.action == "setup-keys":
            setup_keys(args.mode, args.keys_dir)
        elif args.action == "workspace":
            workspace_setup(args.archive_sha256, args.keys_dir)
        elif args.action == "new-keys":
            new_keys(args.directory.expanduser().absolute())
        else:
            verify(args.archive, args.output)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("Prüfung abgebrochen:", str(error) if isinstance(error, ValueError) else type(error).__name__,
              file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
