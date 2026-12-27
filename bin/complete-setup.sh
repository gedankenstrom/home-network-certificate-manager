#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "Bitte als root ausführen." >&2; exit 1; }
[[ -t 0 && -t 1 ]] || { echo "Abschluss nur im interaktiven Terminal möglich." >&2; exit 1; }
cd /opt/cert-manager

python3 ./bin/manage-dashboard-users.py init

# Prepare the ACME client and initial agent certificate before preflight.
python3 ./bin/setup-runtime.py --prepare
systemctl start npm-token-refresh.service
./bin/doctor.sh
systemctl enable --now cert-manager-host-agent.service npm-token-refresh.timer cert-manager-renew.timer
docker compose up -d --build
ready=0
for attempt in {1..30}; do
  if docker compose exec -T backend python -c \
    'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=3).close()' >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
[[ "$ready" -eq 1 ]] || { echo "Backend wurde nicht rechtzeitig bereit." >&2; exit 1; }
exec python3 ./bin/finish-setup.py
