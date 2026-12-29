#!/usr/bin/env python3
"""Run one approved migration renewal as the service account."""
import importlib.util
import os
from pathlib import Path
import re
import sys

if len(sys.argv) != 4:
    sys.exit(1)
domain, migration_id, bundle = sys.argv[1:]
if not re.fullmatch(r"[0-9a-f]{32}", migration_id) or not re.fullmatch(
        r"/etc/cert-manager/ca/pki-transition-[0-9a-f]{32}\.pem", bundle):
    sys.exit(1)
os.environ["CA_BUNDLE"] = bundle
spec = importlib.util.spec_from_file_location("renew", Path(__file__).with_name("renew-certificates.py"))
renew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renew)
try:
    if not renew.DOMAIN.fullmatch(domain):
        sys.exit(1)
    sys.exit(renew.worker(domain, migration_id))
except (OSError, ValueError, KeyError):
    sys.exit(1)
