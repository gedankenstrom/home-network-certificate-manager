#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if [[ $# -ne 2 ]]; then
    echo "Verwendung: $0 DOMAIN CERT_ID" >&2
    exit 1
fi

DOMAIN="$1"
CERT_ID="$2"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
NPM_URL="${NPM_URL:-http://127.0.0.1:81}"
ACME_HOME="${ACME_HOME:-$HOME/.acme.sh}"
TOKEN_FILE="${NPM_TOKEN_FILE:-$HOME/.config/npm-deploy/token}"
CERT_EXPORT_DIR="${CERT_EXPORT_DIR:-$PROJECT_DIR/certs}"
DOMAIN_SUFFIX="${MANAGED_DOMAIN_SUFFIX:-example.internal}"
SUFFIX_REGEX="${DOMAIN_SUFFIX//./\\.}"
LABEL_REGEX='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
DOMAIN_REGEX="^${LABEL_REGEX}(\\.${LABEL_REGEX})*\\.${SUFFIX_REGEX}$"
DOMAIN="${DOMAIN,,}"

if [[ ! "$DOMAIN_SUFFIX" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$ ||
      ! "$DOMAIN" =~ $DOMAIN_REGEX ||
      ! "$CERT_ID" =~ ^[0-9]+$ ||
      "$CERT_ID" -eq 0 ]]; then
    echo "FEHLER: Ungültige Domain oder Zertifikats-ID." >&2
    exit 1
fi

ACME_DIR="${ACME_HOME}/${DOMAIN}_ecc"
CERT_MANAGER_DIR="$CERT_EXPORT_DIR"

CERT="${ACME_DIR}/${DOMAIN}.cer"
KEY="${ACME_DIR}/${DOMAIN}.key"
INTERMEDIATE="${ACME_DIR}/ca.cer"
TMP_CERT="${CERT_MANAGER_DIR}/.${DOMAIN}.cer.tmp.$$"

for FILE in "$CERT" "$KEY" "$INTERMEDIATE" "$TOKEN_FILE"; do
    if [[ ! -s "$FILE" ]]; then
        echo "FEHLER: Datei fehlt oder ist leer: $FILE" >&2
        exit 1
    fi
done

if [[ ! -d "$CERT_MANAGER_DIR" ]]; then
    echo "FEHLER: Zertifikatsordner fehlt: $CERT_MANAGER_DIR" >&2
    exit 1
fi

TOKEN=$(<"$TOKEN_FILE")
trap 'unset TOKEN; rm -f -- "${TMP_CERT:-}"' EXIT
AUTH=(-H "Authorization: Bearer ${TOKEN}")

echo "Importiere Zertifikat ${CERT_ID}..."
RESPONSE=$(curl --fail-with-body -sS -X POST \
    "${NPM_URL}/api/nginx/certificates/${CERT_ID}/upload" \
    "${AUTH[@]}" \
    -F "certificate=@${CERT}" \
    -F "certificate_key=@${KEY}" \
    -F "intermediate_certificate=@${INTERMEDIATE}")

echo "$RESPONSE" | jq -e \
    '.certificate and .certificate_key and .intermediate_certificate' \
    >/dev/null

echo "Zertifikat erfolgreich importiert."

HOSTS=$(curl --fail-with-body -sS \
    "${NPM_URL}/api/nginx/proxy-hosts" "${AUTH[@]}")

HOST_ID=$(jq -er --arg domain "$DOMAIN" '
    [.[] | select(.domain_names | index($domain))]
    | if length == 1 then .[0].id
      else error("Domain nicht eindeutig gefunden") end
' <<< "$HOSTS")

HOST=$(curl --fail-with-body -sS \
    "${NPM_URL}/api/nginx/proxy-hosts/${HOST_ID}" "${AUTH[@]}")

CONFIG=$(jq -c --argjson cert_id "$CERT_ID" '{
    domain_names,
    forward_scheme,
    forward_host,
    forward_port,
    access_list_id,
    certificate_id: $cert_id,
    ssl_forced,
    caching_enabled,
    block_exploits,
    advanced_config,
    allow_websocket_upgrade,
    http2_support,
    hsts_enabled,
    hsts_subdomains,
    locations,
    enabled,
    trust_forwarded_proto
}' <<< "$HOST")

UPDATED=$(curl --fail-with-body -sS -X PUT \
    "${NPM_URL}/api/nginx/proxy-hosts/${HOST_ID}" \
    "${AUTH[@]}" \
    -H "Content-Type: application/json" \
    --data "$CONFIG")

jq -e --argjson id "$HOST_ID" --argjson cert_id "$CERT_ID" \
    '.id == $id and .certificate_id == $cert_id and .enabled == true' \
    <<< "$UPDATED" >/dev/null

echo "${DOMAIN}: Zertifikat ${CERT_ID} importiert und Proxy-Host ${HOST_ID} aktualisiert."

# Nur das öffentliche Serverzertifikat in den Certificate Manager exportieren.
# Private Schlüssel und ACME-Zugangsdaten werden nicht kopiert.
install -m 644 "$CERT" "$TMP_CERT"
mv -f -- "$TMP_CERT" "${CERT_MANAGER_DIR}/${DOMAIN}.cer"

echo "${DOMAIN}: Öffentliches Zertifikat für das Dashboard aktualisiert."
