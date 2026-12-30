#!/usr/bin/env python3
"""Issue CA certificates offline from an explicit CSR and signing key."""
import argparse
import email.utils
import getpass
import io
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile
import warnings


def openssl(*args, data=None, interactive=False, pass_fds=()):
    result = subprocess.run(["openssl", *map(str, args)], input=data, stdout=subprocess.PIPE,
                            stderr=None if interactive else subprocess.PIPE, timeout=None if interactive else 60,
                            env=dict(os.environ, LC_ALL="C"), pass_fds=pass_fds)
    if result.returncode:
        raise ValueError("OpenSSL-Prüfung fehlgeschlagen.")
    return result.stdout


def cert_key(path):
    public = openssl("x509", "-in", path, "-pubkey", "-noout")
    return openssl("pkey", "-pubin", "-outform", "DER", data=public)


def csr_key(path):
    result = subprocess.run(["openssl", "req", "-in", str(path), "-verify", "-noout"],
                            capture_output=True, timeout=30, env=dict(os.environ, LC_ALL="C"))
    if result.returncode or not re.search(rb"verify OK", result.stdout + result.stderr, re.I):
        raise ValueError("CSR-Signatur ungültig.")
    public = openssl("req", "-in", path, "-pubkey", "-noout")
    return openssl("pkey", "-pubin", "-outform", "DER", data=public)


def require_encrypted_key(path):
    with path.open("rb") as file:
        header = file.read(256)
    if not (header.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") or
            (header.startswith((b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN EC PRIVATE KEY-----"))
             and b"Proc-Type: 4,ENCRYPTED" in header)):
        raise ValueError("Der Root-Schlüssel muss als verschlüsselte PEM-Datei vorliegen.")


def private_public_key(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Signaturschlüssel muss dem Benutzer gehören und privat sein.")
    require_encrypted_key(path)
    return openssl("pkey", "-in", path, "-pubout", "-outform", "DER", interactive=True)


def subject(path, csr=False):
    command = "req" if csr else "x509"
    return openssl(command, "-in", path, "-noout", "-subject", "-nameopt", "RFC2253").strip().split(b"=", 1)[1].strip()


def end_date(path):
    raw = openssl("x509", "-in", path, "-noout", "-enddate").decode().strip().split("=", 1)[1]
    return email.utils.parsedate_to_datetime(raw)


def check_root_profile(path, renew=False):
    details = openssl("x509", "-in", path, "-text", "-noout").decode()
    if "CA:TRUE" not in details:
        raise ValueError("Aussteller ist keine CA.")
    if "X509v3 Key Usage:" in details and "Certificate Sign" not in details:
        raise ValueError("Aussteller darf keine Zertifikate signieren.")
    if re.search(r"CA:TRUE,\s*pathlen:0(?:\D|$)", details):
        raise ValueError("Root erlaubt keine weitere CA-Ebene.")
    if renew:
        # Refuse profiles whose restrictions this fixed offline profile cannot preserve.
        section = details.partition("X509v3 extensions:")[2].partition("\n    Signature Algorithm:")[0]
        headers = re.findall(r"^ {12}(\S[^\n]*?):[^\n]*$", section, re.M)
        allowed = {"X509v3 Basic Constraints", "X509v3 Key Usage",
                   "X509v3 Subject Key Identifier", "X509v3 Authority Key Identifier"}
        if not headers or any(header not in allowed for header in headers):
            raise ValueError("Root enthält zusätzliche Erweiterungen. Offline-Profil gesondert prüfen.")
        if "X509v3 Key Usage:" in details and "CRL Sign" not in details:
            raise ValueError("Root-Schlüsselverwendung passt nicht zum Offline-Profil.")


def issue(mode, csr, key, issuer, days, output):
    if mode not in ("renew-root", "rotate-root", "intermediate") or not 1 <= days <= 36500:
        raise ValueError("Ungültiger Modus oder Zeitraum.")
    if output.exists() or output.is_symlink():
        raise ValueError("Ausgabedatei besteht bereits.")
    check_root_profile(issuer, renew=mode != "intermediate")
    request_key = csr_key(csr)
    issuer_key = private_public_key(key)
    if mode == "intermediate":
        if cert_key(issuer) != issuer_key or request_key == issuer_key:
            raise ValueError("Signaturschlüssel oder Intermediate-Schlüssel ungültig.")
    else:
        same = cert_key(issuer) == request_key
        if request_key != issuer_key or same != (mode == "renew-root"):
            raise ValueError("Root-Schlüssel passt nicht zum gewählten Modus.")
        if mode == "renew-root" and subject(issuer) != subject(csr, csr=True):
            raise ValueError("Bei Verlängerung muss der Root-Name erhalten bleiben.")
    openssl("verify", "-check_ss_sig", "-CAfile", issuer, issuer)
    extensions = ("basicConstraints=critical,CA:TRUE,pathlen:" + ("0" if mode == "intermediate" else "1")
                  + "\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    if mode == "intermediate":
        extensions += "authorityKeyIdentifier=keyid:always\n"
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        ext, cert = folder / "extensions", folder / "certificate.pem"
        ext.write_text(extensions)
        signing = (["-CA", issuer, "-CAkey", key] if mode == "intermediate" else ["-signkey", key])
        openssl("x509", "-req", "-in", csr, *signing, "-set_serial", "0x" + secrets.token_hex(16),
                "-days", days, "-extfile", ext, "-out", cert, interactive=True)
        if mode == "intermediate":
            openssl("verify", "-CAfile", issuer, cert)
            if end_date(cert) > end_date(issuer):
                raise ValueError("Intermediate würde länger als die Root CA gelten.")
        else:
            openssl("verify", "-check_ss_sig", "-CAfile", cert, cert)
        if cert_key(cert) != request_key:
            raise ValueError("Ausgestellter Schlüssel stimmt nicht mit dem CSR überein.")
        # Publish only a validated public certificate, never overwrite a file.
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as file:
            file.write(cert.read_bytes())
            file.flush()
            os.fsync(file.fileno())


BACKUP_README = """Home Network Certificate Manager – Offline-Root-Sicherung

root.p12 enthält das öffentliche Root-Zertifikat und den privaten Root-Schlüssel.
Der Schlüssel ist mit der beim Export gewählten PKCS#12-Passphrase geschützt.
Die Passphrase getrennt aufbewahren. Mindestens zwei getrennte Offline-Kopien halten.
Dieses Archiv und die Passphrase niemals zum Certificate Manager übertragen.

Wiederherstellung auf einem getrennten Rechner mit OpenSSL 3 und Python 3:
  python3 pki-offline-issue.py restore-root --archive root-backup.tar --directory restored-root
OpenSSL fragt die Archiv-Passphrase und eine neue Passphrase für root.key ab.
Vergleiche danach den SHA-256-Fingerabdruck von root.crt mit deiner Aufzeichnung:
  openssl x509 -in restored-root/root.crt -noout -fingerprint -sha256
Nur das öffentliche Zertifikat darf zum Manager übertragen werden.
"""


def publish_private(source, output):
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target, source.open("rb") as src:
        import shutil
        shutil.copyfileobj(src, target)
        target.flush()
        os.fsync(target.fileno())


def backup_root(root, key, output):
    check_root_profile(root)
    openssl("verify", "-check_ss_sig", "-CAfile", root, root)
    if private_public_key(key) != cert_key(root):
        raise ValueError("Root-Zertifikat und Schlüssel passen nicht zusammen.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("Neue Archiv-Passphrase (mindestens 16 Zeichen): ")
        repeated = getpass.getpass("Archiv-Passphrase wiederholen: ")
    if len(password) < 16 or len(password.encode()) > 1024 or password != repeated or "\n" in password or "\x00" in password:
        raise ValueError("Archiv-Passphrasen müssen übereinstimmen und mindestens 16 Zeichen haben.")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        p12 = folder / "root.p12"
        # Passphrases are supplied through an inherited pipe, never command arguments.
        def container(operation, *args):
            read_fd, write_fd = os.pipe()
            try:
                with os.fdopen(write_fd, "wb") as stream:
                    stream.write(password.encode() + b"\n")
                return openssl("pkcs12", *args, operation, "fd:" + str(read_fd),
                               pass_fds=(read_fd,), interactive=True)
            finally:
                os.close(read_fd)
        container("-passout", "-export", "-inkey", key, "-in", root, "-name", "HNC Offline Root",
                "-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC", "-macalg", "SHA256",
                "-iter", "600000", "-out", p12)
        # Verify the password-protected container and its MAC before publishing.
        container("-passin", "-in", p12, "-noout")
        archive = folder / "backup.tar"
        with tarfile.open(archive, "w") as tar:
            tar.add(p12, arcname="root.p12", recursive=False)
            data = BACKUP_README.encode()
            entry = tarfile.TarInfo("WIEDERHERSTELLUNG.txt")
            entry.size = len(data)
            entry.mode = 0o600
            tar.addfile(entry, io.BytesIO(data))
        publish_private(archive, output)


def restore_root(archive, directory):
    if directory.exists() or directory.is_symlink():
        raise ValueError("Zielordner besteht bereits.")
    if not archive.is_file() or archive.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("Sicherungsarchiv fehlt oder ist zu groß.")
    # Read only the expected regular file. Never extract paths from the archive.
    with tarfile.open(archive, "r:") as tar:
        members = tar.getmembers()
        if (len(members) != 2 or {m.name for m in members} != {"root.p12", "WIEDERHERSTELLUNG.txt"}
                or any(not m.isfile() or not 0 < m.size <= 1024 * 1024 for m in members)):
            raise ValueError("Sicherungsarchiv hat ein unerwartetes Format.")
        data = tar.extractfile("root.p12").read()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        p12, bag, cert, key, keybag = (folder / n for n in
            ("root.p12", "cert-bag.pem", "root.crt", "root.key", "key-bag.pem"))
        p12.write_bytes(data)
        openssl("pkcs12", "-in", p12, "-nokeys", "-out", bag, interactive=True)
        openssl("x509", "-in", bag, "-out", cert)
        # OpenSSL prompts for a new PEM passphrase. The key stays encrypted on disk.
        openssl("pkcs12", "-in", p12, "-nocerts", "-aes256", "-out", keybag, interactive=True)
        match = re.search(rb"-----BEGIN ENCRYPTED PRIVATE KEY-----[\s\S]+?-----END ENCRYPTED PRIVATE KEY-----", keybag.read_bytes())
        if not match:
            raise ValueError("Kein verschlüsselter PKCS#8-Schlüssel im Archiv.")
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as target:
            target.write(match.group() + b"\n")
        require_encrypted_key(key)
        check_root_profile(cert)
        openssl("verify", "-check_ss_sig", "-CAfile", cert, cert)
        if private_public_key(key) != cert_key(cert):
            raise ValueError("Wiederhergestellter Schlüssel passt nicht zum Zertifikat.")
        directory.mkdir(mode=0o700)
        publish_private(key, directory / "root.key")
        publish_private(cert, directory / "root.crt")


def backup_main(argv):
    parser = argparse.ArgumentParser(description="Offline-Root sichern oder wiederherstellen")
    sub = parser.add_subparsers(dest="action", required=True)
    backup = sub.add_parser("backup-root")
    backup.add_argument("--root", type=Path, required=True)
    backup.add_argument("--key", type=Path, required=True)
    backup.add_argument("--output", type=Path, required=True)
    restore = sub.add_parser("restore-root")
    restore.add_argument("--archive", type=Path, required=True)
    restore.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.action == "backup-root":
            backup_root(args.root, args.key, args.output)
            print("Offline-Sicherung erstellt und geprüft.")
        else:
            restore_root(args.archive, args.directory)
            print("Offline-Root wiederhergestellt und geprüft.")
        return 0
    except (OSError, ValueError, getpass.GetPassWarning, tarfile.TarError, subprocess.SubprocessError) as error:
        print("Offline-Sicherung fehlgeschlagen:", str(error) if isinstance(error, ValueError)
              else type(error).__name__, file=sys.stderr)
        return 1


def guided(action=None):
    """Local-only workflow. No network access or private material leaves this computer."""
    os.umask(0o077)
    actions = ("create-root", "renew-root", "intermediate", "backup-root", "restore-root")
    if action is None:
        print("Offline-CA – Arbeitsordner:", Path.cwd())
        for i, name in enumerate(actions, 1):
            print(f"{i}. {name}")
        choice = input("Nummer wählen (leer = abbrechen): ").strip()
        if not choice:
            return 1
        if choice not in tuple(str(i) for i in range(1, len(actions) + 1)):
            raise ValueError("Ungültige Auswahl.")
        action = actions[int(choice) - 1]
    if action not in actions:
        raise ValueError("Unbekannter Vorgang.")
    root = Path("root.crt")
    key = Path("root.key")
    if action == "intermediate":
        choices = [p for p in (Path("root.crt"), Path("renewed-root.crt")) if p.is_file() and not p.is_symlink()]
        if len(choices) == 1:
            root = choices[0]
        elif len(choices) == 2:
            selected = input("Signierende Root wählen (root.crt oder renewed-root.crt): ").strip()
            if selected not in ("root.crt", "renewed-root.crt"):
                raise ValueError("Root-Auswahl ungültig.")
            root = Path(selected)
        else:
            raise ValueError("Öffentliches Root-Zertifikat fehlt im Arbeitsordner.")
        inputs, outputs = [root, key, Path("intermediate.csr")], [Path("intermediate.crt")]
    elif action == "renew-root":
        inputs, outputs = [root, key], [Path("renewed-root.crt")]
    elif action == "backup-root":
        candidates = [p for p in (root, Path("renewed-root.crt")) if p.is_file() and not p.is_symlink()]
        if len(candidates) == 1:
            root = candidates[0]
        elif len(candidates) == 2:
            selected = input("Zu sichernde Root wählen (root.crt oder renewed-root.crt): ").strip()
            if selected not in ("root.crt", "renewed-root.crt"):
                raise ValueError("Root-Auswahl ungültig.")
            root = Path(selected)
        inputs, outputs = [root, key], [Path("root-backup.tar")]
    elif action == "restore-root":
        inputs, outputs = [Path("root-backup.tar")], [Path("restore-check")]
    else:
        inputs, outputs = [], [key, root]
    if any(not p.is_file() or p.is_symlink() for p in inputs):
        raise ValueError("Benötigte Datei fehlt oder ist ein symbolischer Link: " +
                         ", ".join(str(p) for p in inputs if not p.is_file() or p.is_symlink()))
    if any(p.exists() or p.is_symlink() for p in outputs):
        raise ValueError("Ausgabe besteht bereits. Es wird nichts überschrieben: " + ", ".join(map(str, outputs)))
    print("Arbeitsordner:", Path.cwd())
    print("Eingaben:", ", ".join(map(str, inputs)) or "keine")
    print("Neue Dateien:", ", ".join(map(str, outputs)))
    print("Passphrasen nur in diesem Terminal eingeben. Private Schlüssel bleiben hier.")
    if input("Fortfahren? Ja eingeben: ").strip().lower() != "ja":
        print("Abgebrochen. Keine Dateien geändert.")
        return 1
    if action == "intermediate":
        issue("intermediate", Path("intermediate.csr"), key, root, 1825, outputs[0])
    elif action == "renew-root":
        with tempfile.TemporaryDirectory() as temp:
            csr = Path(temp) / "root.csr"
            openssl("x509", "-in", root, "-x509toreq", "-signkey", key, "-out", csr, interactive=True)
            issue("renew-root", csr, key, root, 3650, outputs[0])
    elif action == "backup-root":
        backup_root(root, key, outputs[0])
    elif action == "restore-root":
        restore_root(inputs[0], outputs[0])
    else:
        with tempfile.TemporaryDirectory() as temp:
            temp_key, temp_root = Path(temp) / "root.key", Path(temp) / "root.crt"
            openssl("req", "-new", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "3650",
                    "-keyout", temp_key, "-out", temp_root, "-subj", "/CN=Home Network Root CA",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-addext", "subjectKeyIdentifier=hash", interactive=True)
            require_encrypted_key(temp_key)
            check_root_profile(temp_root)
            openssl("verify", "-check_ss_sig", "-CAfile", temp_root, temp_root)
            if private_public_key(temp_key) != cert_key(temp_root):
                raise ValueError("Root-Schlüssel passt nicht zum Zertifikat.")
            publish_private(temp_key, key)
            publish_private(temp_root, root)
    if action == "restore-root":
        original = Path("renewed-root.crt") if Path("renewed-root.crt").is_file() else root
        if original.is_file():
            fingerprint = lambda p: openssl("x509", "-in", p, "-noout", "-fingerprint", "-sha256")
            if fingerprint(original) != fingerprint(outputs[0] / "root.crt"):
                raise ValueError("Wiederhergestelltes Zertifikat stimmt nicht mit dem Original überein.")
            print("Fingerabdrücke stimmen überein.")
        else:
            print("Kein Original zum Vergleich vorhanden. Fingerabdruck unabhängig vergleichen.")
    print("Vorgang abgeschlossen. Keine Dienste geändert.")
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "guide":
        try:
            if len(sys.argv) > 3:
                raise ValueError("Zu viele Argumente.")
            return guided(sys.argv[2] if len(sys.argv) == 3 else None)
        except (OSError, ValueError, EOFError, getpass.GetPassWarning, tarfile.TarError, subprocess.SubprocessError) as error:
            print("Offline-Assistent gestoppt:", str(error) if isinstance(error, ValueError)
                  else type(error).__name__, file=sys.stderr)
            return 1
    if len(sys.argv) > 1 and sys.argv[1] in ("backup-root", "restore-root"):
        return backup_main(sys.argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("renew-root", "rotate-root", "intermediate"))
    parser.add_argument("--csr", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True, help="Bisherige oder signierende Root CA")
    parser.add_argument("--days", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        issue(args.mode, args.csr, args.signing_key, args.root, args.days, args.output)
        print("Öffentliches CA-Zertifikat erstellt. Keine Dienste geändert.")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("Offline-Ausstellung fehlgeschlagen:", str(error) if isinstance(error, ValueError)
              else type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
