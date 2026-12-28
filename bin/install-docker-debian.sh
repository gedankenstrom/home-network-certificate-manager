#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$EUID" -eq 0 ]] || { echo "Bitte als root ausführen." >&2; exit 1; }
[[ -t 0 && -t 1 ]] || { echo "Docker-Installation benötigt ein interaktives Terminal." >&2; exit 1; }
. /etc/os-release
[[ "${ID:-}" == debian && "${VERSION_CODENAME:-}" =~ ^[a-z0-9]+$ ]] || {
  echo "Debian mit gültigem Versionsnamen erforderlich." >&2; exit 1;
}

# Docker CE conflicts with distribution packages. Never remove them automatically.
conflicts=()
for package in docker.io docker-compose docker-buildx podman-docker containerd runc; do
  if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)" == installed ]]; then
    conflicts+=("$package")
  fi
done
if (( ${#conflicts[@]} )); then
  echo "Vorhandene Pakete können mit Docker CE kollidieren: ${conflicts[*]}" >&2
  echo "Bitte die bestehende Docker-Installation prüfen und Compose passend ergänzen." >&2
  exit 1
fi

echo "Docker Engine und Compose aus dem offiziellen Docker-Repository installieren?"
read -r -p "Fortfahren [j/N]: " answer
[[ "$answer" == j || "$answer" == J ]] || exit 1
apt-get update
apt-get install -y ca-certificates curl
if ! grep -Rqs 'download.docker.com/linux/debian' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null; then
  key=/etc/apt/keyrings/hnc-docker.asc
  source=/etc/apt/sources.list.d/hnc-docker.sources
  [[ ! -e "$key" && ! -e "$source" ]] || { echo "Vorhandene Docker-Repository-Dateien prüfen." >&2; exit 1; }
  install -d -m 0755 /etc/apt/keyrings
  temp_key="$(mktemp)"
  trap 'rm -f -- "$temp_key"' EXIT
  curl -fsSL https://download.docker.com/linux/debian/gpg -o "$temp_key"
  install -m 0644 "$temp_key" "$key"
  cat > "$source" <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: $key
EOF
fi
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker info >/dev/null
docker compose version
