#!/usr/bin/env bash
set -uo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR" || exit 1
FAILURES=0
WARNINGS=0

ok() { printf '[OK]   %s\n' "$*"; }
warn() { printf '[HINWEIS] %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
fail() { printf '[FEHLER] %s\n' "$*"; FAILURES=$((FAILURES + 1)); }

read_value() {
  local file="$1" key="$2" value
  [[ -r "$file" ]] || return 1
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

check_file() {
  local path="$1" description="$2"
  if [[ -s "$path" ]]; then
    ok "$description vorhanden"
    return 0
  fi
  fail "$description fehlt oder ist leer: $path"
  return 1
}

check_secret_mode() {
  local path="$1" mode numeric
  [[ -f "$path" ]] || return 0
  mode="$(stat -c '%a' "$path" 2>/dev/null || echo 777)"
  numeric=$((8#$mode))
  if (( (numeric & 007) == 0 && (numeric & 020) == 0 )); then
    ok "Geheimnisrechte sind eingeschränkt: $path"
  else
    fail "Zu offene Rechte für $path (aktuell $mode; empfohlen 0640 oder restriktiver)"
  fi
}

check_service_readable() {
  local path="$1"
  if id cert-manager >/dev/null 2>&1 && runuser -u cert-manager -- test -r "$path"; then
    ok "Für cert-manager lesbar: $path"
  else
    fail "Für den Dienstbenutzer cert-manager nicht lesbar: $path"
  fi
}

[[ "$EUID" -eq 0 ]] || warn "Mit sudo ausführen, damit Docker, systemd und Dateirechte geprüft werden."
for command_name in docker curl jq openssl python3 systemctl runuser flock; do
  if command -v "$command_name" >/dev/null 2>&1; then
    ok "$command_name installiert"
  else
    fail "$command_name fehlt"
  fi
done

ENV_FILE="$PROJECT_DIR/.env"
HOST_ENV_FILE="/etc/cert-manager/host-agent.env"
NPM_ENV_FILE="/etc/cert-manager/npm-deploy.env"
ca_dir=""
ca_file=""
check_file "$ENV_FILE" "Compose-Umgebung" || true
check_file "$HOST_ENV_FILE" "Host-Agent-Umgebung" || true
check_file "$NPM_ENV_FILE" "NPM-/ACME-Umgebung" || true

if [[ -r "$ENV_FILE" ]] && command -v docker >/dev/null 2>&1; then
  if docker compose --project-directory "$PROJECT_DIR" config --quiet >/dev/null 2>&1; then
    ok "Docker-Compose-Konfiguration gültig"
  else
    fail "Docker-Compose-Konfiguration ungültig. Prüfe .env, Secret-Dateien und Compose-Ausgabe."
  fi

  for key in NPM_NETWORK_NAME CA_NETWORK_NAME; do
    network="$(read_value "$ENV_FILE" "$key" || true)"
    if [[ -z "$network" ]]; then
      fail "$key fehlt in .env"
    elif docker network inspect "$network" >/dev/null 2>&1; then
      ok "Docker-Netzwerk vorhanden: $network"
    else
      fail "Docker-Netzwerk fehlt: $network"
    fi
  done

  for key in HOST_AGENT_TOKEN_FILE; do
    path="$(read_value "$ENV_FILE" "$key" || true)"
    if [[ -z "$path" ]]; then
      fail "$key fehlt in .env"
    else
      check_file "$path" "$key" || true
      check_secret_mode "$path"
    fi
  done
  auth_dir="$(read_value "$ENV_FILE" AUTH_DIR || true)"
  [[ -n "$auth_dir" ]] || auth_dir=/etc/cert-manager/auth
  if check_file "$auth_dir/users.json" "Dashboard-Benutzerdatei"; then
    check_secret_mode "$auth_dir/users.json"
    if PYTHONPATH="$PROJECT_DIR/backend" python3 -c \
      'import auth,sys; from pathlib import Path; sys.exit(0 if auth.load_users(Path(sys.argv[1])) else 1)' \
      "$auth_dir/users.json" >/dev/null 2>&1; then
      ok "Dashboard-Benutzerverwaltung gültig"
    else
      fail "Dashboard-Benutzerverwaltung ungültig"
    fi
  fi

  backend_agent_token="$(read_value "$ENV_FILE" HOST_AGENT_TOKEN_FILE || true)"
  host_agent_token="$(read_value "$HOST_ENV_FILE" HOST_AGENT_TOKEN_FILE || true)"
  if [[ -n "$backend_agent_token" && -n "$host_agent_token" && -s "$backend_agent_token" && -s "$host_agent_token" ]]; then
    if cmp -s "$backend_agent_token" "$host_agent_token"; then
      ok "Backend und Host-Agent verwenden dasselbe Agent-Token"
    else
      fail "HOST_AGENT_TOKEN_FILE in .env und host-agent.env zeigt auf unterschiedliche Token."
    fi
  elif [[ -n "$backend_agent_token" && -n "$host_agent_token" ]]; then
    fail "Agent-Token-Datei fehlt an einem der konfigurierten Pfade."
  fi

  ca_dir="$(read_value "$ENV_FILE" CA_CERT_DIR || true)"
  ca_file="$(read_value "$ENV_FILE" CA_ROOT_CERT_FILE || true)"
  if [[ -z "$ca_dir" ]]; then ca_dir="$PROJECT_DIR/ca"; fi
  if [[ -z "$ca_file" ]]; then ca_file=root_ca.crt; fi
  if check_file "$ca_dir/$ca_file" "CA-Root-Zertifikat"; then
    if openssl x509 -in "$ca_dir/$ca_file" -noout -checkend 0 >/dev/null 2>&1; then
      ok "CA-Root-Zertifikat ist lesbar und gültig"
    else
      fail "CA-Root-Zertifikat ist ungültig oder abgelaufen: $ca_dir/$ca_file"
    fi
  fi
else
  warn "Compose-Prüfungen übersprungen; .env oder Docker fehlt."
fi

# All three processes must enforce the same DNS-zone policy.
read_zones() {
  local file="$1" plural singular
  plural="$(read_value "$file" MANAGED_DOMAIN_SUFFIXES || true)"
  singular="$(read_value "$file" MANAGED_DOMAIN_SUFFIX || true)"
  if grep -q '^MANAGED_DOMAIN_SUFFIXES=' "$file"; then
    env -u MANAGED_DOMAIN_SUFFIX MANAGED_DOMAIN_SUFFIXES="$plural" \
      python3 "$PROJECT_DIR/backend/domain_policy.py" --zones
  else
    env -u MANAGED_DOMAIN_SUFFIXES MANAGED_DOMAIN_SUFFIX="${singular:-example.internal}" \
      python3 "$PROJECT_DIR/backend/domain_policy.py" --zones
  fi
}
if [[ -r "$ENV_FILE" && -r "$HOST_ENV_FILE" && -r "$NPM_ENV_FILE" ]]; then
  if backend_zones="$(read_zones "$ENV_FILE")" && host_zones="$(read_zones "$HOST_ENV_FILE")" && npm_zones="$(read_zones "$NPM_ENV_FILE")"; then
    if [[ "$backend_zones" == "$host_zones" && "$host_zones" == "$npm_zones" ]]; then
      ok "DNS-Zonen stimmen in Compose, Host-Agent und NPM überein"
      [[ "$backend_zones" != "example.internal" ]] || warn "DNS-Zone verwendet noch den Beispielwert."
    else
      fail "DNS-Zonen in .env, host-agent.env und npm-deploy.env stimmen nicht überein."
    fi
  else
    fail "Ungültige DNS-Zonen-Konfiguration."
  fi
fi

if [[ -r "$HOST_ENV_FILE" ]]; then
  host="$(read_value "$HOST_ENV_FILE" HOST_AGENT_HOST || true)"
  port="$(read_value "$HOST_ENV_FILE" HOST_AGENT_PORT || true)"
  cert="$(read_value "$HOST_ENV_FILE" HOST_AGENT_TLS_CERT_FILE || true)"
  key="$(read_value "$HOST_ENV_FILE" HOST_AGENT_TLS_KEY_FILE || true)"
  agent_token="$(read_value "$HOST_ENV_FILE" HOST_AGENT_TOKEN_FILE || true)"
  tls_name="$(read_value "$ENV_FILE" HOST_AGENT_TLS_NAME || true)"

  if [[ -z "$host" || "$host" == CHANGE_ME* || "$host" == 0.0.0.0 ]]; then
    fail "HOST_AGENT_HOST muss die vom Backend erreichbare Host-Gateway-Adresse enthalten."
  fi
  [[ -n "$port" ]] || port=8765
  [[ -n "$cert" ]] || cert=/etc/cert-manager/host-agent.crt
  [[ -n "$key" ]] || key=/etc/cert-manager/host-agent.key
  [[ -n "$agent_token" ]] || agent_token=/etc/cert-manager/host-agent-token

  cert_ok=0
  if check_file "$cert" "Host-Agent-TLS-Zertifikat"; then
    if openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
      ok "Host-Agent-TLS-Zertifikat ist gültig"
      cert_ok=1
    else
      fail "Host-Agent-TLS-Zertifikat ist ungültig oder abgelaufen."
    fi
    if [[ -n "$tls_name" ]] && openssl x509 -in "$cert" -noout -checkhost "$tls_name" >/dev/null 2>&1; then
      ok "TLS-Zertifikat deckt den konfigurierten Agent-Namen ab"
    elif [[ -n "$tls_name" ]]; then
      fail "TLS-Zertifikat enthält HOST_AGENT_TLS_NAME ($tls_name) nicht als SAN."
    fi
  fi
  if check_file "$key" "Host-Agent-TLS-Schlüssel"; then
    check_secret_mode "$key"
    if (( cert_ok )); then
      cert_pub="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
      key_pub="$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
      [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] \
        && ok "TLS-Zertifikat und privater Schlüssel gehören zusammen" \
        || fail "TLS-Zertifikat und privater Schlüssel passen nicht zusammen."
    fi
  fi
  check_file "$agent_token" "Host-Agent-Token" || true
  check_secret_mode "$agent_token"
  check_service_readable "$agent_token"

  if systemctl is-active --quiet cert-manager-host-agent.service; then
    ok "Host-Agent systemd-Dienst läuft"
    if [[ -n "$host" && -n "$tls_name" && -s "$ca_dir/$ca_file" ]]; then
      status="$(curl --noproxy '*' --silent --show-error --output /dev/null \
        --write-out '%{http_code}' --max-time 8 \
        --resolve "$tls_name:$port:$host" \
        --cacert "$ca_dir/$ca_file" \
        "https://$tls_name:$port/jobs/AAAAAAAAAAAAAAAAAAAAAAAA" 2>/dev/null || true)"
      if [[ "$status" == 401 ]]; then
        ok "Host-Agent-TLS und Authentifizierungsprüfung erfolgreich"
      else
        fail "Host-Agent-TLS-Prüfung fehlgeschlagen (HTTP ${status:-000}, erwartet 401)."
      fi
    else
      warn "Host-Agent-TLS-Laufzeitprüfung übersprungen; Host, TLS-Name oder CA-Datei fehlt."
    fi
  else
    warn "Host-Agent systemd-Dienst läuft nicht."
  fi
else
  warn "Host-Agent-Prüfungen übersprungen; Konfiguration fehlt."
fi

if [[ -r "$NPM_ENV_FILE" ]]; then
  npm_url="$(read_value "$NPM_ENV_FILE" NPM_URL || true)"
  npm_token_file="$(read_value "$NPM_ENV_FILE" NPM_TOKEN_FILE || true)"
  npm_credentials="$(read_value "$NPM_ENV_FILE" NPM_CREDENTIALS_FILE || true)"
  acme_bin="$(read_value "$NPM_ENV_FILE" ACME_BIN || true)"
  [[ -n "$npm_url" ]] || npm_url=http://127.0.0.1:81
  [[ -n "$npm_token_file" ]] || npm_token_file=/var/lib/cert-manager/npm-deploy/token
  [[ -n "$npm_credentials" ]] || npm_credentials=/etc/cert-manager/npm-credentials
  [[ -n "$acme_bin" ]] || acme_bin=/usr/local/bin/acme.sh
  if [[ -x "$acme_bin" ]]; then
    ok "acme.sh ausführbar"
  else
    fail "acme.sh fehlt oder ist nicht ausführbar: $acme_bin"
  fi
  if check_file "$npm_credentials" "NPM-Anmeldedaten-Datei"; then
    if grep -Eq '^NPM_IDENTITY=CHANGE_ME$|^NPM_SECRET=CHANGE_ME$' "$npm_credentials"; then
      fail "NPM-Anmeldedaten enthalten noch CHANGE_ME."
    fi
    check_service_readable "$npm_credentials"
  fi
  if check_file "$npm_token_file" "NPM-API-Token"; then
    check_secret_mode "$npm_token_file"
    check_service_readable "$npm_token_file"
    TOKEN="$(cat "$npm_token_file")"
    NPM_URL="$npm_url"
    if source "$PROJECT_DIR/bin/npm-deploy/secure-curl.sh"; then
      status="$(npm_curl --noproxy '*' --silent --show-error --output /dev/null \
        --write-out '%{http_code}' --max-time 10 \
        "$npm_url/api/nginx/certificates" 2>/dev/null || true)"
    else
      status=000
    fi
    if [[ "$status" == 200 ]]; then
      ok "NPM-API erreichbar und Token gültig"
    else
      fail "NPM-API/Token-Prüfung fehlgeschlagen (HTTP ${status:-000})."
    fi
    unset TOKEN
  else
    warn "Noch kein NPM-API-Token; zuerst npm-token-refresh.service ausführen."
  fi
  if systemctl is-enabled --quiet npm-token-refresh.timer 2>/dev/null; then
    ok "NPM-Token-Refresh-Timer aktiviert"
  else
    warn "NPM-Token-Refresh-Timer ist nicht aktiviert."
  fi
  if systemctl is-enabled --quiet cert-manager-renew.timer 2>/dev/null; then
    ok "Zertifikatserneuerungs-Timer aktiviert"
  else
    warn "Zertifikatserneuerungs-Timer ist nicht aktiviert."
  fi
  renewal_name="$(read_value "$HOST_ENV_FILE" HOST_AGENT_TLS_NAME || true)"
  backend_name="$(read_value "$ENV_FILE" HOST_AGENT_TLS_NAME || true)"
  acme_home="$(read_value "$NPM_ENV_FILE" ACME_HOME || true)"
  if [[ -z "$renewal_name" || "$renewal_name" != "$backend_name" ]]; then
    fail "HOST_AGENT_TLS_NAME muss in host-agent.env und .env übereinstimmen."
  elif [[ -n "$acme_home" ]] && check_file \
    "$acme_home/${renewal_name}_ecc/${renewal_name}.conf" "ACME-Agent-Konfiguration"; then
    check_service_readable "$acme_home/${renewal_name}_ecc/${renewal_name}.conf"
  else
    warn "Agent-Zertifikat ist nicht im konfigurierten ACME_HOME zur Erneuerung registriert."
  fi
fi

if command -v docker >/dev/null 2>&1 && [[ -r "$ENV_FILE" ]]; then
  running_services="$(docker compose --project-directory "$PROJECT_DIR" ps --services --filter status=running 2>/dev/null || true)"
  if grep -qx backend <<<"$running_services"; then
    if docker compose --project-directory "$PROJECT_DIR" exec -T backend python -c '
import main
for name, check in (("Backend", main.health), ("CA", main.read_ca_status),
                    ("Infrastruktur", main.read_infrastructure_status)):
    data = check()
    status = data.get("status", "Antwort erhalten")
    print(name + ": " + str(status))
    if status != "ok" and not (name == "CA" and status == "warning"):
        raise SystemExit(name + " meldet keinen Status ok")
'; then
      ok "Laufzeitprüfung im Backend abgeschlossen"
    else
      fail "Laufzeitprüfung im Backend fehlgeschlagen."
    fi
  else
    warn "Backend läuft noch nicht; CA-/DNS-/NPM-Laufzeitprüfungen übersprungen."
  fi
fi

printf '\nErgebnis: %s Fehler, %s Hinweise.\n' "$FAILURES" "$WARNINGS"
if (( FAILURES > 0 )); then
  exit 1
fi
