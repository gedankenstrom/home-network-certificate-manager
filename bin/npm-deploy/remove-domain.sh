#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
ACME_HOME="${ACME_HOME:-$HOME/.acme.sh}"
ACME="${ACME_BIN:-$ACME_HOME/acme.sh}"
NPM_URL="${NPM_URL:-http://127.0.0.1:81}"
TOKEN_FILE="${NPM_TOKEN_FILE:-$HOME/.config/npm-deploy/token}"
CERT_EXPORT_DIR="${CERT_EXPORT_DIR:-$PROJECT_DIR/certs}"
DOMAIN_SUFFIX="${MANAGED_DOMAIN_SUFFIX:-example.internal}"
SUFFIX_REGEX="${DOMAIN_SUFFIX//./\\.}"
LABEL_REGEX='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
DOMAIN_REGEX="^${LABEL_REGEX}(\\.${LABEL_REGEX})*\\.${SUFFIX_REGEX}$"

usage() {
  echo "Verwendung: $0 <domain.${DOMAIN_SUFFIX}>" >&2
  exit 2
}

fail() {
  echo "FEHLER: $*" >&2
  exit 1
}

[[ $# -eq 1 ]] || usage
DOMAIN="${1,,}"

# Nur einzelne DNS-Namen innerhalb des konfigurierten Suffixes zulassen.
[[ "$DOMAIN_SUFFIX" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$ && "$DOMAIN" =~ $DOMAIN_REGEX ]] \
  || fail "Ungültige Domain oder Domain-Suffix."

[[ "$EUID" -ne 0 ]] || fail "Bitte als unprivilegierten Benutzer ausführen, nicht mit root."
exec 9>"$ACME_HOME/.management.lock"
flock -x 9
[[ -x "$ACME" ]] || fail "acme.sh nicht gefunden: $ACME"
[[ -s "$TOKEN_FILE" ]] || fail "NPM-API-Token fehlt: $TOKEN_FILE"
command -v curl >/dev/null || fail "curl fehlt."
command -v jq >/dev/null || fail "jq fehlt."

TOKEN="$(<"$TOKEN_FILE")"
[[ -n "$TOKEN" ]] || fail "NPM-API-Token ist leer."
AUTH=(-H "Authorization: Bearer $TOKEN")

api_get() {
  curl -fsS "${AUTH[@]}" "$NPM_URL$1"
}

echo "Prüfe Zertifikat für $DOMAIN in Nginx Proxy Manager..."
CERTS="$(api_get "/api/nginx/certificates")" || fail "NPM-Zertifikatsliste konnte nicht gelesen werden."
MATCH_COUNT="$(jq --arg d "$DOMAIN" '[.[] | select((.domain_names // []) | index($d))] | length' <<<"$CERTS")"
[[ "$MATCH_COUNT" == "1" ]] || fail "Für $DOMAIN wurden $MATCH_COUNT passende NPM-Zertifikate gefunden; erwartet wird genau eines."
CERT_ID="$(jq -r --arg d "$DOMAIN" '.[] | select((.domain_names // []) | index($d)) | .id' <<<"$CERTS")"

echo "Gefundenes NPM-Zertifikat: ID $CERT_ID"
echo "Prüfe, ob ein Proxy-Host dieses Zertifikat verwendet..."
HOSTS="$(api_get "/api/nginx/proxy-hosts")" || fail "NPM-Proxy-Host-Liste konnte nicht gelesen werden."
USERS="$(jq --argjson id "$CERT_ID" '[.[] | select(.certificate_id == $id) | {id, domain_names}]' <<<"$HOSTS")"
HOST_IDS="$(jq -r --argjson id "$CERT_ID" '.[] | select(.certificate_id == $id) | .id' <<<"$HOSTS")"

ACME_DIR="$ACME_HOME/${DOMAIN}_ecc"
EXPORT_FILE="$CERT_EXPORT_DIR/${DOMAIN}.cer"

if [[ ! -d "$ACME_DIR" ]]; then
  echo "Hinweis: Kein ACME-Verzeichnis gefunden: $ACME_DIR"
fi
if [[ ! -f "$EXPORT_FILE" ]]; then
  echo "Hinweis: Kein Dashboard-Export gefunden: $EXPORT_FILE"
fi

echo
echo "Folgende Einträge werden entfernt:"
echo "  Domain:             $DOMAIN"
echo "  NPM-Zertifikats-ID: $CERT_ID"
echo "  ACME-Verzeichnis:   $ACME_DIR"
echo "  Dashboard-Export:   $EXPORT_FILE"
if [[ -n "$HOST_IDS" ]]; then
  echo "  Proxy-Hosts:        bleiben erhalten; HTTPS-Zuordnung wird entfernt"
  echo "$USERS" | jq .
else
  echo "  Proxy-Hosts:        keine Zuordnung zu diesem Zertifikat"
fi
echo
echo "ACHTUNG: Die Löschung kann nicht rückgängig gemacht werden."
read -r -p "Zum endgültigen Löschen exakt '$DOMAIN' eingeben: " CONFIRM
[[ "$CONFIRM" == "$DOMAIN" ]] || fail "Bestätigung stimmt nicht überein. Abbruch."

if [[ -n "$HOST_IDS" ]]; then
  echo "Entferne die Zertifikatszuordnung von den betroffenen Proxy-Hosts..."
  while IFS= read -r HOST_ID; do
    [[ -n "$HOST_ID" ]] || continue
    HOST="$(api_get "/api/nginx/proxy-hosts/$HOST_ID")" \
      || fail "Proxy-Host $HOST_ID konnte nicht gelesen werden."
    CURRENT_CERT_ID="$(jq -r '.certificate_id // 0' <<<"$HOST")"
    if [[ "$CURRENT_CERT_ID" != "$CERT_ID" ]]; then
      echo "Proxy-Host $HOST_ID verwendet das Zertifikat nicht mehr; überspringe ihn."
      continue
    fi

    CONFIG="$(jq -c '{
      domain_names,
      forward_scheme,
      forward_host,
      forward_port,
      access_list_id,
      certificate_id: 0,
      ssl_forced: false,
      caching_enabled,
      block_exploits,
      advanced_config,
      allow_websocket_upgrade,
      http2_support: false,
      hsts_enabled: false,
      hsts_subdomains: false,
      locations,
      enabled,
      trust_forwarded_proto
    }' <<<"$HOST")"
    UPDATED_HOST="$(curl -fsS -X PUT \
      "${AUTH[@]}" \
      -H "Content-Type: application/json" \
      --data-binary "$CONFIG" \
      "$NPM_URL/api/nginx/proxy-hosts/$HOST_ID")" \
      || fail "SSL-Zuordnung von Proxy-Host $HOST_ID konnte nicht entfernt werden. Zertifikat und Dateien wurden behalten."
    jq -e --argjson id "$HOST_ID" \
      '.id == $id and .certificate_id == 0 and .ssl_forced == false' \
      <<<"$UPDATED_HOST" >/dev/null \
      || fail "NPM hat das Entfernen der SSL-Zuordnung für Proxy-Host $HOST_ID nicht bestätigt. Zertifikat und Dateien wurden behalten."
    echo "Proxy-Host $HOST_ID bleibt bestehen; SSL-Zertifikat wurde gelöst."
  done <<<"$HOST_IDS"
fi

if [[ -d "$ACME_DIR" ]]; then
  echo "Trage Zertifikat aus der acme.sh-Erneuerungsverwaltung aus..."
  "$ACME" --home "$ACME_HOME" --config-home "$ACME_HOME" --remove -d "$DOMAIN" --ecc || fail "acme.sh konnte das Zertifikat nicht austragen. NPM und Dateien wurden nicht gelöscht."
fi

echo "Lösche NPM-Zertifikat $CERT_ID..."
DELETE_RESULT="$(curl -fsS -X DELETE "${AUTH[@]}" "$NPM_URL/api/nginx/certificates/$CERT_ID")" \
  || fail "NPM-Löschung fehlgeschlagen. ACME ist bereits ausgetragen; Dateien wurden vorsichtshalber behalten."
[[ "$DELETE_RESULT" == "true" ]] || fail "NPM hat die Löschung nicht bestätigt (Antwort: $DELETE_RESULT). Dateien wurden behalten."

if [[ -d "$ACME_DIR" ]]; then
  rm -rf -- "$ACME_DIR"
fi
if [[ -f "$EXPORT_FILE" ]]; then
  rm -f -- "$EXPORT_FILE"
fi

echo
echo "Erfolgreich entfernt: $DOMAIN"
echo "  NPM-Zertifikat: ID $CERT_ID gelöscht"
echo "  acme.sh: Erneuerung ausgetragen"
echo "  ACME-Dateien: entfernt"
echo "  Dashboard-Export: entfernt"
echo "  Proxy-Hosts: erhalten; HTTPS für diese Zertifikatszuordnung deaktiviert"
