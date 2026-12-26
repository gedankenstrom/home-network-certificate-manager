#!/usr/bin/env bash
set -Eeuo pipefail
umask 027

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="/opt/cert-manager"
SERVICE_USER="cert-manager"
SERVICE_GROUP="cert-manager"

fail() {
  printf 'FEHLER: %s\n' "$*" >&2
  exit 1
}

[[ "$EUID" -eq 0 ]] || fail "Bitte mit sudo starten: sudo $0"
[[ -r /etc/os-release ]] || fail "/etc/os-release fehlt. Debian 13 wird benötigt."
# shellcheck disable=SC1091
. /etc/os-release
[[ "${ID:-}" == "debian" ]] || fail "Unterstützt wird Debian. Erkannt: ${PRETTY_NAME:-unbekannt}"

for command_name in python3 curl jq openssl docker systemctl; do
  command -v "$command_name" >/dev/null 2>&1 \
    || fail "$command_name fehlt. Installiere die Debian-Voraussetzungen und starte den Installer erneut."
done
docker compose version >/dev/null 2>&1 \
  || fail "Das Docker-Compose-Plugin fehlt."

if ! getent group "$SERVICE_GROUP" >/dev/null; then
  groupadd --system "$SERVICE_GROUP"
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --gid "$SERVICE_GROUP" --home-dir /var/lib/cert-manager \
    --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -o root -g "$SERVICE_GROUP" -m 0750 "$INSTALL_DIR"
tar -C "$PROJECT_DIR" \
  --exclude-vcs \
  --exclude='*/.DS_Store' --exclude='.DS_Store' \
  --exclude='*.key' --exclude='*.pem' --exclude='*.p12' --exclude='*.pfx' \
  --exclude='*.crt' --exclude='*.cer' \
  --exclude='host-agent/api-token' --exclude='host-agent/token' \
  --exclude='host-agent/credentials' \
  --exclude='config/host-agent.env' --exclude='config/npm-deploy.env' \
  --exclude='config/npm-credentials' \
  --exclude='*/__pycache__' --exclude='*/node_modules' --exclude='*/dist' \
  -cf - backend frontend bin host-agent config systemd compose.yaml .env.example README.md LICENSE \
  | tar --no-same-owner -C "$INSTALL_DIR" -xf -
for item in backend frontend bin host-agent config systemd; do
  chown -R root:"$SERVICE_GROUP" "$INSTALL_DIR/$item"
  find "$INSTALL_DIR/$item" -type d -exec chmod 0750 {} +
  find "$INSTALL_DIR/$item" -type f -exec chmod u=rw,g=r,o= {} +
done
for item in compose.yaml .env.example README.md LICENSE; do
  install -o root -g "$SERVICE_GROUP" -m 0640 "$PROJECT_DIR/$item" "$INSTALL_DIR/$item"
done
find "$INSTALL_DIR/bin" -type f \( -name '*.sh' -o -name '*.py' \) \
  -exec chmod 0750 {} +
chmod 0750 "$INSTALL_DIR/host-agent/agent.py"

install -d -o root -g "$SERVICE_GROUP" -m 0750 /etc/cert-manager /etc/cert-manager/ca
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 \
  /var/lib/cert-manager/acme \
  /var/lib/cert-manager/certs \
  /var/lib/cert-manager/npm-deploy

install_if_missing() {
  local source="$1" destination="$2" owner="$3" group="$4" mode="$5"
  if [[ -e "$destination" ]]; then
    printf 'Behalte vorhandene Datei: %s\n' "$destination"
  else
    install -o "$owner" -g "$group" -m "$mode" "$source" "$destination"
    printf 'Vorlage installiert: %s\n' "$destination"
  fi
}

install_if_missing "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env" root "$SERVICE_GROUP" 0640
install_if_missing "$INSTALL_DIR/config/host-agent.env.example" \
  /etc/cert-manager/host-agent.env root "$SERVICE_GROUP" 0640
install_if_missing "$INSTALL_DIR/config/npm-deploy.env.example" \
  /etc/cert-manager/npm-deploy.env root "$SERVICE_GROUP" 0640

if [[ ! -e /etc/cert-manager/npm-credentials ]]; then
  cat > /etc/cert-manager/npm-credentials <<'EOF'
# Nginx Proxy Manager API account; replace both values before enabling refresh.
NPM_IDENTITY=CHANGE_ME
NPM_SECRET=CHANGE_ME
EOF
  chown root:"$SERVICE_GROUP" /etc/cert-manager/npm-credentials
  chmod 0640 /etc/cert-manager/npm-credentials
  printf 'Vorlage installiert: /etc/cert-manager/npm-credentials\n'
else
  printf 'Behalte vorhandene Datei: /etc/cert-manager/npm-credentials\n'
fi

create_token_if_missing() {
  local path="$1" owner="$2" group="$3" mode="$4"
  if [[ -e "$path" ]]; then
    printf 'Behalte vorhandenes Token: %s\n' "$path"
    return
  fi
  openssl rand -hex 32 > "$path"
  chown "$owner":"$group" "$path"
  chmod "$mode" "$path"
  printf 'Zufallstoken erzeugt: %s (Wert nicht angezeigt)\n' "$path"
}
create_token_if_missing /etc/cert-manager/host-agent-token root "$SERVICE_GROUP" 0640
create_token_if_missing /etc/cert-manager/management-token root root 0600

for unit in cert-manager-host-agent.service npm-token-refresh.service npm-token-refresh.timer; do
  source="$INSTALL_DIR/systemd/$unit.example"
  destination="/etc/systemd/system/$unit"
  install_if_missing "$source" "$destination" root root 0644
done
systemctl daemon-reload

printf '\nGrundinstallation abgeschlossen. Dienste wurden noch nicht gestartet.\n'
printf '1. Konfiguriere /etc/cert-manager/host-agent.env und npm-deploy.env.\n'
printf '2. Trage NPM-Zugangsdaten in /etc/cert-manager/npm-credentials ein.\n'
printf '3. Lege öffentliche CA-Zertifikate sowie Host-Agent-Zertifikat und Schlüssel ab.\n'
printf '4. Prüfe /opt/cert-manager/.env und die externen Docker-Netze.\n'
printf '5. Starte die Vorprüfung: sudo /opt/cert-manager/bin/doctor.sh\n'
printf '   Dashboard-Verwaltungstoken liegt in /etc/cert-manager/management-token.\n'
