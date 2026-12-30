"""Launch the bundled verifier without unpacking keys into Downloads."""
import subprocess
import sys
import tempfile
import os
from pathlib import Path
from zipfile import ZipFile

with tempfile.TemporaryDirectory(prefix="hnc-pruefung-") as directory:
    folder = Path(directory)
    with ZipFile(sys.argv[0]) as bundle:
        for name in ("hnc-backup-pruefen.py", "pki-snapshot-backup.py"):
            (folder / name).write_bytes(bundle.read(name))
    env = dict(os.environ, HNC_TOOL_PATH=str(Path(sys.argv[0]).absolute()))
    result = subprocess.run([sys.executable, str(folder / "hnc-backup-pruefen.py"),
                             *sys.argv[1:]], check=False, env=env)
    sys.exit(result.returncode)
