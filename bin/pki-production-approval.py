#!/usr/bin/env python3
"""Prepare and verify a production approval. This tool never switches a CA."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "backend"))
from domain_policy import valid_name


def module(filename):
    spec = importlib.util.spec_from_file_location(filename, PROJECT / "bin" / filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


transition = module("prepare-pki-transition.py")
vault = module("pki-snapshot-backup.py")


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def protected(path, uid, directory=False, private=False):
    path = path.absolute()
    if path != path.resolve():
        raise ValueError("Symbolische Pfade sind nicht zulässig.")
    for parent in path.parents:
        info = parent.stat()
        sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not sticky_root):
            raise ValueError("Übergeordnetes Verzeichnis ist nicht ausreichend geschützt.")
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if (not kind or info.st_uid != uid or info.st_mode & 0o022 or
            (private and info.st_mode & 0o077)):
        raise ValueError("Datei oder Verzeichnis ist nicht ausreichend geschützt.")
    return path


def write_new(path, data, uid):
    parent = protected(path.absolute().parent, uid, directory=True, private=True)
    target = parent / path.name
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def signing_key(path, uid):
    protected(path, uid, private=True)
    return path


def sign(data, key):
    result = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key)], input=data,
                            capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError("Signatur konnte nicht erstellt werden.")
    return result.stdout


def verify_signature(data, signature, public_key):
    if not public_key.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise ValueError("Öffentlicher Prüfschlüssel erforderlich.")
    with tempfile.TemporaryDirectory() as temp:
        sig = Path(temp) / "signature"
        sig.write_bytes(signature)
        result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(public_key),
                                 "-signature", str(sig)], input=data, capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("Signatur der Sicherungsprüfung ungültig.")


def receipt(archive, identity, key, uid):
    protected(archive, uid)
    signing_key(key, uid)
    protected(identity, uid, private=True)
    before = sha(archive)
    public = {}
    count = vault.verify(archive, identity, public_root=public)
    root = public.get("root", b"")
    if not transition.PEM.fullmatch(root):
        raise ValueError("Öffentliche Root CA fehlt im Snapshot.")
    root_sha256 = transition.fingerprint(root)
    if sha(archive) != before:
        raise ValueError("Sicherung wurde während der Prüfung verändert.")
    record = {"version": 1, "archive_sha256": before, "root_sha256": root_sha256, "file_count": count,
              "verified_at": int(time.time()), "check": "age-manifest"}
    return {"record": record, "signature": base64.b64encode(sign(encode(record), key)).decode()}


def load_receipt(path, archive, public_key, uid):
    for file in (path, archive, public_key):
        protected(file, uid)
    value = json.loads(path.read_bytes())
    record = value["record"]
    signature = base64.b64decode(value["signature"], validate=True)
    verify_signature(encode(record), signature, public_key)
    if (record.get("version") != 1 or record.get("check") != "age-manifest" or
            record.get("archive_sha256") != sha(archive) or record.get("file_count", 0) < 1):
        raise ValueError("Sicherungsnachweis passt nicht zur Sicherung.")
    return record


def plan_data(paths, uid):
    for name in ("ca_config", "batch", "archive", "receipt", "public_key"):
        protected(paths[name], uid)
    folder = protected(paths["transition"], uid, directory=True)
    for name in (*transition.FILES, "manifest.json"):
        protected(folder / name, uid)
    record = transition.verify(folder)
    batch = json.loads(paths["batch"].read_bytes())
    entries = batch.get("entries", [])
    domains = [entry.get("domain") for entry in entries]
    agent = batch.get("agent_excluded")
    if (batch.get("version") != 1 or batch.get("transition") != record or
            not valid_name(agent) or len(domains) > 100 or
            (not domains and batch.get("scope") != "all") or
            len(set(domains)) != len(domains) or agent in domains or
            not all(valid_name(d) for d in domains) or
            not all(re.fullmatch(r"[0-9a-f]{64}", e.get("previous_sha256", "")) for e in entries)):
        raise ValueError("Erneuerungsplan ist ungültig oder gehört zu einer anderen CA.")
    config = json.loads(paths["ca_config"].read_bytes())
    if not all(isinstance(config.get(key), str) and config[key].startswith("/home/step/")
               for key in ("root", "crt", "key")):
        raise ValueError("CA-Konfiguration benötigt eine gesonderte Prüfung.")
    # Bind the supplied active public root to the transition, without reading CA keys.
    current = protected(paths["current_root"], uid)
    if transition.fingerprint(transition.public_ca(current)) != record["current_root_sha256"]:
        raise ValueError("Aktuelle Root CA stimmt nicht mit dem Übergang überein.")
    proof = load_receipt(paths["receipt"], paths["archive"], paths["public_key"], uid)
    if proof.get("root_sha256") != record["current_root_sha256"]:
        raise ValueError("Sicherung gehört nicht zur bisherigen Root CA.")
    return {"version": 1, "paths": {k: str(v.absolute()) for k, v in paths.items()},
            "transition": record, "domains": domains, "agent_excluded": agent,
            "ca_config_sha256": sha(paths["ca_config"]), "batch_sha256": sha(paths["batch"]),
            "receipt_sha256": sha(paths["receipt"]), "public_key_sha256": sha(paths["public_key"]),
            "archive_sha256": proof["archive_sha256"], "current_root_sha256": sha(current)}


def recheck(plan_path, uid):
    protected(plan_path, uid, private=True)
    saved = json.loads(plan_path.read_bytes())
    paths = {key: Path(value) for key, value in saved["paths"].items()}
    if saved != plan_data(paths, uid):
        raise ValueError("Plan oder Eingabedateien haben sich geändert.")
    return saved, hashlib.sha256(plan_path.read_bytes()).hexdigest()


def check_approval(plan_path, approval_path, uid):
    result, digest = recheck(plan_path, uid)
    protected(approval_path, uid, private=True)
    record = json.loads(approval_path.read_bytes())
    root = result["transition"]
    expected = True if root["current_root_sha256"] != root["new_root_sha256"] else None
    now = int(time.time())
    if (record.get("version") != 1 or record.get("plan_sha256") != digest or
            record.get("trust_distribution_attested") is not expected or
            not record["approved_at"] <= now < record["expires_at"] or
            record["expires_at"] - record["approved_at"] != 3600):
        raise ValueError("Freigabe ungültig oder abgelaufen.")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    make = sub.add_parser("receipt", help="Auf dem getrennten Prüfsystem ausführen")
    for name in ("archive", "identity", "signing-key", "output"):
        make.add_argument("--" + name, type=Path, required=True)
    plan = sub.add_parser("plan")
    for name in ("transition", "ca-config", "current-root", "batch", "archive", "receipt", "public-key", "output"):
        plan.add_argument("--" + name, type=Path, required=True)
    approve = sub.add_parser("approve")
    approve.add_argument("--plan", type=Path, required=True)
    approve.add_argument("--output", type=Path, required=True)
    check = sub.add_parser("check")
    check.add_argument("--plan", type=Path, required=True)
    check.add_argument("--approval", type=Path, required=True)
    args = parser.parse_args()
    uid = os.geteuid()
    try:
        if args.action == "receipt":
            result = receipt(args.archive, args.identity, args.signing_key, uid)
            write_new(args.output, encode(result), uid)
            print("Signierter Sicherungsnachweis erstellt.")
            return 0
        if uid != 0:
            raise ValueError("Produktionsplanung erfordert root.")
        if args.action == "plan":
            paths = {name: getattr(args, name).absolute() for name in
                     ("transition", "ca_config", "current_root", "batch", "archive", "receipt", "public_key")}
            result = plan_data(paths, uid)
            write_new(args.output, encode(result), uid)
            print("Plan SHA-256:", hashlib.sha256(encode(result)).hexdigest())
        elif args.action == "check":
            check_approval(args.plan, args.approval, uid)
            print("Plan, Sicherungsnachweis und Freigabe gültig. Keine Dienste geändert.")
        else:
            result, digest = recheck(args.plan, uid)
            root = result["transition"]
            if args.action == "approve":
                if not sys.stdin.isatty():
                    raise ValueError("Interaktive Freigabe erforderlich.")
                if root["current_root_sha256"] != root["new_root_sha256"]:
                    if input("Nach Verteilung der neuen Root auf Geräten TRUST <SHA-256> eingeben: ").strip() != "TRUST " + root["new_root_sha256"]:
                        raise ValueError("Vertrauensverteilung nicht bestätigt.")
                if input("Freigabe APPROVE <Plan-SHA-256> eingeben: ").strip() != "APPROVE " + digest:
                    raise ValueError("Freigabe nicht bestätigt.")
                now = int(time.time())
                write_new(args.output, encode({"version": 1, "plan_sha256": digest,
                          "approved_at": now, "expires_at": now + 3600,
                          "trust_distribution_attested": True if root["current_root_sha256"] != root["new_root_sha256"] else None}), uid)
                print("Freigabe dokumentiert. Keine Dienste geändert.")
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("Freigabeprüfung fehlgeschlagen:", type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
