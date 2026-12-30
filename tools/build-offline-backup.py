#!/usr/bin/env python3
"""Build the downloadable offline verification kit from the canonical verifier."""
from pathlib import Path
import zipfile

root = Path(__file__).resolve().parents[1]
source = root / "tools/offline-backup"
with zipfile.ZipFile(root / "frontend/public/hnc-backup-pruefung.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    for name in ("hnc-backup-pruefen.py", "README.txt"):
        archive.write(source / name, name)
    archive.write(root / "bin/pki-snapshot-backup.py", "pki-snapshot-backup.py")

with zipfile.ZipFile(root / "frontend/public/hnc-pruefung.pyz", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.write(source / "launcher.py", "__main__.py")
    archive.write(source / "hnc-backup-pruefen.py", "hnc-backup-pruefen.py")
    archive.write(root / "bin/pki-snapshot-backup.py", "pki-snapshot-backup.py")
