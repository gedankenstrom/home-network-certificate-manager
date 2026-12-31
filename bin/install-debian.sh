#!/usr/bin/env bash
set -Eeuo pipefail
umask 027
# System administration tools may be outside the invoking user's PATH.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="/opt/cert-manager"
SERVICE_USER="cert-manager"
SERVICE_GROUP="cert-manager"

fail() {
  printf 'FEHLER: %s\n' "$*" >&2
  exit 1
}

[[ "$EUID" -eq 0 ]] || fail "Bitte mit sudo starten: sudo $0"

if [[ "${1:-}" == "--complete" ]]; then
  [[ $# -eq 1 ]] || fail "Verwendung: $0 --complete"
  exec "$INSTALL_DIR/bin/complete-setup.sh"
fi

if [[ "${1:-}" == "--setup" ]]; then
  [[ $# -eq 1 ]] || fail "Verwendung: $0 --setup"
  [[ -t 0 && -t 1 ]] || fail "Setup nur im interaktiven Terminal möglich."
  python3 "$INSTALL_DIR/bin/provision-services.py" --choose
  python3 "$INSTALL_DIR/bin/configure.py" --runtime-setup
  python3 "$INSTALL_DIR/bin/setup-runtime.py" --configure
  python3 "$INSTALL_DIR/bin/setup-dashboard-proxy.py" --configure
  python3 "$INSTALL_DIR/bin/configure-tailscale-oauth-management.py" --offer
  exec "$INSTALL_DIR/bin/complete-setup.sh"
fi

if [[ "${1:-}" == "--finish" ]]; then
  shift
  exec python3 "$INSTALL_DIR/bin/finish-setup.py" "$@"
fi
[[ $# -eq 0 ]] || fail "Verwendung: $0 [--setup | --complete | --finish [--check]]"

[[ -r /etc/os-release ]] || fail "/etc/os-release fehlt. Debian 13 wird benötigt."
# shellcheck disable=SC1091
. /etc/os-release
[[ "${ID:-}" == "debian" ]] || fail "Unterstützt wird Debian. Erkannt: ${PRETTY_NAME:-unbekannt}"

# A minimal Debian installation may not include the tools used by the installer.
command -v apt-get >/dev/null 2>&1 || fail "apt-get fehlt."
missing_packages=()
for entry in python3:python3 curl:curl jq:jq openssl:openssl flock:util-linux \
             runuser:util-linux git:git tar:tar gzip:gzip ip:iproute2 \
             age:age age-keygen:age useradd:passwd groupadd:passwd \
             getent:libc-bin install:coreutils sha256sum:coreutils \
             base64:coreutils timeout:coreutils mktemp:coreutils \
             find:findutils xargs:findutils grep:grep sed:sed awk:mawk; do
  command_name=${entry%%:*}
  package=${entry#*:}
  if ! command -v "$command_name" >/dev/null 2>&1; then
    [[ " ${missing_packages[*]} " == *" $package "* ]] || missing_packages+=("$package")
  fi
done
if [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
  missing_packages+=(ca-certificates)
fi
command -v systemctl >/dev/null 2>&1 || fail "systemctl fehlt. Debian mit systemd wird benötigt."
if (( ${#missing_packages[@]} )); then
  [[ -t 0 && -t 1 ]] || fail "Grundwerkzeuge fehlen. Installer im interaktiven Terminal starten."
  printf 'Für die Installation fehlen Debian-Pakete: %s\n' "${missing_packages[*]}"
  read -r -p "Jetzt aus den Debian-Paketquellen installieren? [j/N]: " answer
  [[ "$answer" == j || "$answer" == J ]] || fail "Installation der Grundwerkzeuge abgebrochen."
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing_packages[@]}"
fi

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  [[ -t 0 && -t 1 ]] || fail "Docker und Compose fehlen. Starte die Installation im Terminal."
  for command_name in curl dpkg-query apt-get systemctl; do
    command -v "$command_name" >/dev/null 2>&1 || fail "$command_name fehlt."
  done
  bash "$PROJECT_DIR/bin/install-docker-debian.sh" || fail "Docker-Installation abgebrochen."
fi
for command_name in python3 curl jq openssl docker systemctl flock runuser git tar ip; do
  command -v "$command_name" >/dev/null 2>&1 \
    || fail "$command_name fehlt. Installiere die Debian-Voraussetzungen und starte den Installer erneut."
done
docker compose version >/dev/null 2>&1 \
  || fail "Das Docker-Compose-Plugin fehlt."
docker info >/dev/null 2>&1 || fail "Docker-Dienst ist nicht erreichbar. Prüfe systemctl status docker."

if ! command -v age >/dev/null || ! command -v age-keygen >/dev/null; then
  printf 'Installiere age für verschlüsselte Sicherungen.\n'
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y age
fi
command -v age >/dev/null && command -v age-keygen >/dev/null || fail "age fehlt."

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
  --exclude='*.csr' --exclude='*.age' --exclude='*.tar' --exclude='*.tar.gz' \
  --exclude='*/.env' --exclude='*/.env.local' --exclude='*/.npmrc' \
  --exclude='host-agent/api-token' --exclude='host-agent/token' \
  --exclude='host-agent/credentials' \
  --exclude='config/host-agent.env' --exclude='config/npm-deploy.env' \
  --exclude='config/npm-credentials' \
  --exclude='*/__pycache__' --exclude='*/node_modules' --exclude='*/dist' \
  -cf - backend frontend bin host-agent config systemd docs portainer compose.yaml compose.lan.yaml .env.example README.md LICENSE SECURITY.md CHANGELOG.md \
  | tar --no-same-owner -C "$INSTALL_DIR" -xf -
for item in backend frontend bin host-agent config systemd docs portainer; do
  chown -R root:"$SERVICE_GROUP" "$INSTALL_DIR/$item"
  find "$INSTALL_DIR/$item" -type d -exec chmod 0750 {} +
  find "$INSTALL_DIR/$item" -type f -exec chmod u=rw,g=r,o= {} +
done
for item in compose.yaml compose.lan.yaml .env.example README.md LICENSE SECURITY.md CHANGELOG.md; do
  install -o root -g "$SERVICE_GROUP" -m 0640 "$PROJECT_DIR/$item" "$INSTALL_DIR/$item"
done
find "$INSTALL_DIR/bin" -type f \( -name '*.sh' -o -name '*.py' \) \
  -exec chmod 0750 {} +
chmod 0750 "$INSTALL_DIR/host-agent/agent.py"

install -d -o root -g "$SERVICE_GROUP" -m 0750 /etc/cert-manager /etc/cert-manager/ca
install -d -o root -g "$SERVICE_GROUP" -m 0750 /etc/cert-manager/auth
install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 \
  /var/lib/cert-manager/acme \
  /var/lib/cert-manager/certs \
  /var/lib/cert-manager/dashboard \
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

fresh_config=0
[[ -e "$INSTALL_DIR/.env" ]] || fresh_config=1

install_if_missing "$INSTALL_DIR/.env.example" "$INSTALL_DIR/.env" root "$SERVICE_GROUP" 0640
install_if_missing "$INSTALL_DIR/config/host-agent.env.example" \
  /etc/cert-manager/host-agent.env root "$SERVICE_GROUP" 0640
install_if_missing "$INSTALL_DIR/config/npm-deploy.env.example" \
  /etc/cert-manager/npm-deploy.env root "$SERVICE_GROUP" 0640

read_config_value() {
  local file="$1" key="$2" value
  value="$(awk -v key="$key" '
    /^[[:space:]]*#/ { next }
    {
      split($0, part, "=")
      if (part[1] == key) {
        sub(/^[^=]*=/, "")
        print
        exit
      }
    }
  ' "$file")"
  value="${value%$'\r'}"
  if [[ "$value" == '"'*'"' || "$value" == "'"*"'" ]]; then
    value="${value:1:${#value}-2}"
  fi
  printf '%s' "$value"
}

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
  local path="$1" owner="$2" group="$3" mode="$4" parent_group="$5"
  [[ "$path" == /* ]] || fail "Tokenpfad muss absolut sein: $path"
  if [[ -e "$path" ]]; then
    printf 'Behalte vorhandenes Token: %s\n' "$path"
    return
  fi
  if [[ ! -d "$(dirname -- "$path")" ]]; then
    install -d -o root -g "$parent_group" -m 0750 "$(dirname -- "$path")"
  fi
  openssl rand -hex 32 > "$path"
  chown "$owner":"$group" "$path"
  chmod "$mode" "$path"
  printf 'Zufallstoken erzeugt: %s (Wert nicht angezeigt)\n' "$path"
}
host_agent_token_file="$(read_config_value "$INSTALL_DIR/.env" HOST_AGENT_TOKEN_FILE)"
[[ -n "$host_agent_token_file" ]] || fail "HOST_AGENT_TOKEN_FILE fehlt in $INSTALL_DIR/.env"
create_token_if_missing "$host_agent_token_file" root "$SERVICE_GROUP" 0640 "$SERVICE_GROUP"

for unit in cert-manager-host-agent.service npm-token-refresh.service npm-token-refresh.timer \
  cert-manager-renew.service cert-manager-renew.timer \
  cert-manager-pki-monitor.service cert-manager-pki-monitor.timer \
  cert-manager-pki-approval.socket cert-manager-pki-approval@.service \
  cert-manager-pki-setup.socket cert-manager-pki-setup@.service \
  cert-manager-tailscale.socket cert-manager-tailscale@.service \
  cert-manager-tailscale-reconcile.service cert-manager-tailscale-reconcile.timer \
  cert-manager-pki-wizard-backup.service cert-manager-pki-wizard-recovery.service \
  cert-manager-pki-migrate.service cert-manager-pki-recovery.service; do
  source="$INSTALL_DIR/systemd/$unit.example"
  destination="/etc/systemd/system/$unit"
  install_if_missing "$source" "$destination" root root 0644
done
install -d -m 0755 /etc/systemd/system/cert-manager-host-agent.service.d
cat > /etc/systemd/system/cert-manager-host-agent.service.d/dashboard-state.conf <<'EOF'
[Service]
ReadWritePaths=/var/lib/cert-manager/dashboard
EOF
systemctl daemon-reload
systemctl enable --now cert-manager-tailscale.socket
systemctl enable --now cert-manager-tailscale-reconcile.timer
systemctl enable --now cert-manager-pki-setup.socket
systemctl enable cert-manager-pki-wizard-recovery.service

printf '\nGrundinstallation abgeschlossen. Dienste wurden noch nicht gestartet.\n'
if [[ "$fresh_config" -eq 1 && -t 0 && -t 1 ]]; then
  read -r -p "Geführtes Setup jetzt starten? [j/N]: " configure_now
  if [[ "$configure_now" == j || "$configure_now" == J ]]; then
    exec "$INSTALL_DIR/bin/install-debian.sh" --setup
  fi
fi
printf 'Geführtes Setup fortsetzen mit: sudo /opt/cert-manager/bin/install-debian.sh --setup\n'
printf '1. Konfiguriere /etc/cert-manager/host-agent.env und npm-deploy.env.\n'
printf '2. Trage NPM-Zugangsdaten in /etc/cert-manager/npm-credentials ein.\n'
printf '3. Lege öffentliche CA-Zertifikate sowie Host-Agent-Zertifikat und Schlüssel ab.\n'
printf '4. Prüfe /opt/cert-manager/.env und die externen Docker-Netze.\n'
printf '5. Starte die Vorprüfung: sudo /opt/cert-manager/bin/doctor.sh\n'
printf '6. Nach fehlerfreier Vorprüfung: Token-Refresh starten, danach Agent und beide Timer aktivieren.\n'
printf '   Dashboard-Konten mit sudo python3 /opt/cert-manager/bin/manage-dashboard-users.py init einrichten.\n'

python3 "$INSTALL_DIR/bin/configure.py" --show-links

printf '\nNach erfolgreichem Start aller Dienste: sudo /opt/cert-manager/bin/install-debian.sh --finish\n'
printf 'Zum Starten und Abschließen nach der Konfiguration: sudo /opt/cert-manager/bin/install-debian.sh --complete\n'
