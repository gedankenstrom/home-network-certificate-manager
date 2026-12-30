#!/usr/bin/env bash
set -Eeuo pipefail

# Build the Debian installation bundle without platform-specific metadata.
project="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $# -eq 1 ]] || { echo "Aufruf: $0 /pfad/zum/archiv.tar.gz" >&2; exit 1; }
output="$1"
options=(--no-xattrs)
if [[ "$(uname -s)" == Darwin ]]; then
  options+=(--no-mac-metadata)
fi

COPYFILE_DISABLE=1 tar "${options[@]}" -czf "$output" -C "$project" \
  --exclude='.git' --exclude='node_modules' --exclude='dist' --exclude='__pycache__' --exclude='*.tsbuildinfo' \
  --exclude='.DS_Store' --exclude='._*' --exclude='*/._*' \
  --exclude='*.key' --exclude='*.pem' --exclude='*.p12' --exclude='*.pfx' \
  --exclude='*.crt' --exclude='*.cer' --exclude='*.csr' --exclude='*.age' \
  --exclude='*.tar' --exclude='*.tar.gz' --exclude='.env' --exclude='.env.local' \
  --exclude='.npmrc' --exclude='host-agent/api-token' --exclude='host-agent/token' \
  --exclude='host-agent/credentials' --exclude='config/host-agent.env' \
  --exclude='config/npm-deploy.env' --exclude='config/npm-credentials' \
  backend frontend bin host-agent config systemd docs portainer tools compose.yaml \
  compose.lan.yaml .env.example README.md LICENSE SECURITY.md CHANGELOG.md
