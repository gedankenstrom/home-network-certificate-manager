#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if [[ $# -ne 1 ]]; then
    echo "Verwendung: $0 DOMAIN" >&2
    exit 1
fi

DOMAIN="${1,,}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
NPM_URL="${NPM_URL:-http://127.0.0.1:81}"
TOKEN_FILE="${NPM_TOKEN_FILE:-$HOME/.config/npm-deploy/token}"
ACME="${ACME_BIN:-$HOME/.acme.sh/acme.sh}"
DEPLOY="${DEPLOY_SCRIPT:-$SCRIPT_DIR/deploy.sh}"
ACME_HOME="${ACME_HOME:-$HOME/.acme.sh}"
ACME_SERVER_URL="${ACME_SERVER_URL:-}"
ACME_DNS_API="${ACME_DNS_API:-dns_technitium}"
ACME_DNS_SLEEP="${ACME_DNS_SLEEP:-60}"
ACME_KEY_LENGTH="${ACME_KEY_LENGTH:-ec-384}"
ACME_CERT_DAYS="${ACME_CERT_DAYS:--30}"
ACME_DIR="${ACME_HOME}/${DOMAIN}_ecc"

python3 "$PROJECT_DIR/backend/domain_policy.py" "$DOMAIN" || {
    echo "FEHLER: Domain liegt außerhalb der erlaubten DNS-Zonen." >&2
    exit 1
}
if [[ -z "$ACME_SERVER_URL" ]]; then
    echo "FEHLER: ACME_SERVER_URL muss konfiguriert sein." >&2
    exit 1
fi

# Serialize ACME changes with scheduled renewals and deletions.
exec 9>"$ACME_HOME/.management.lock"
flock -x 9
python3 "$PROJECT_DIR/bin/pki-maintenance-gate.py" --check-normal

for FILE in "$TOKEN_FILE" "$ACME" "$DEPLOY"; do
    [[ -s "$FILE" ]] || {
        echo "FEHLER: Datei fehlt: $FILE" >&2
        exit 1
    }
done

TOKEN=$(<"$TOKEN_FILE")
trap 'unset TOKEN' EXIT
AUTH=(-H "Authorization: Bearer ${TOKEN}")

echo "Suche Proxy-Host für ${DOMAIN}..."

HOSTS=$(curl --fail-with-body -sS \
    "${NPM_URL}/api/nginx/proxy-hosts" "${AUTH[@]}")

HOST_COUNT=$(jq --arg d "$DOMAIN" \
    '[.[] | select(.domain_names | index($d))] | length' <<< "$HOSTS")

if [[ "$HOST_COUNT" != "1" ]]; then
    echo "FEHLER: Proxy-Host nicht eindeutig gefunden." >&2
    exit 1
fi

HOST_ID=$(jq -er --arg d "$DOMAIN" \
    '.[] | select(.domain_names | index($d)) | .id' <<< "$HOSTS")

echo "Proxy-Host-ID: $HOST_ID"

if [[ ! -s "${ACME_DIR}/${DOMAIN}.cer" ||
      ! -s "${ACME_DIR}/${DOMAIN}.key" ||
      ! -s "${ACME_DIR}/ca.cer" ]]; then
    echo "Stelle Zertifikat über Smallstep aus..."

    CA_ARGS=()
    if [[ -n "${CA_BUNDLE:-}" ]]; then
        [[ -r "$CA_BUNDLE" ]] || { echo "FEHLER: CA-Bundle fehlt." >&2; exit 1; }
        CA_ARGS=(--ca-bundle "$CA_BUNDLE")
    fi
    "$ACME" --home "$ACME_HOME" --config-home "$ACME_HOME" "${CA_ARGS[@]}" --issue \
        --server "$ACME_SERVER_URL" \
        --dns "$ACME_DNS_API" \
        --dnssleep "$ACME_DNS_SLEEP" \
        --keylength "$ACME_KEY_LENGTH" \
        --days "$ACME_CERT_DAYS" \
        -d "$DOMAIN"
else
    echo "Vorhandenes ACME-Zertifikat wird verwendet."
fi

echo "Prüfe NPM-Zertifikatseintrag..."

CERTS=$(curl --fail-with-body -sS \
    "${NPM_URL}/api/nginx/certificates" "${AUTH[@]}")

CERT_COUNT=$(jq --arg d "$DOMAIN" \
    '[.[] | select(.provider == "other" and
      (.domain_names | index($d)))] | length' <<< "$CERTS")

if [[ "$CERT_COUNT" == "1" ]]; then
    CERT_ID=$(jq -er --arg d "$DOMAIN" \
        '.[] | select(.provider == "other" and
        (.domain_names | index($d))) | .id' <<< "$CERTS")
    echo "Vorhandenes NPM-Zertifikat: $CERT_ID"

elif [[ "$CERT_COUNT" == "0" ]]; then
    echo "Erstelle neuen NPM-Zertifikatseintrag..."

    CREATED=$(curl --fail-with-body -sS -X POST \
        "${NPM_URL}/api/nginx/certificates" \
        "${AUTH[@]}" \
        -H "Content-Type: application/json" \
        --data "$(jq -n --arg d "$DOMAIN" '{
            provider: "other",
            nice_name: $d,
            domain_names: [$d]
        }')")

    CERT_ID=$(jq -er '.id | select(type == "number" and . > 0)' \
        <<< "$CREATED")
    echo "Neuer Zertifikatseintrag: $CERT_ID"
else
    echo "FEHLER: Mehrere passende NPM-Zertifikate gefunden." >&2
    exit 1
fi

echo "Richte automatische Erneuerung und Deployment ein..."

"$ACME" --home "$ACME_HOME" --config-home "$ACME_HOME" --install-cert \
    -d "$DOMAIN" \
    --ecc \
    --cert-file "${ACME_DIR}/${DOMAIN}.cer" \
    --key-file "${ACME_DIR}/${DOMAIN}.key" \
    --ca-file "${ACME_DIR}/ca.cer" \
    --fullchain-file "${ACME_DIR}/fullchain.cer" \
    --reloadcmd "${DEPLOY} ${DOMAIN} ${CERT_ID}"

echo

echo "Aktiviere Force SSL für ${DOMAIN}..."

UPDATE_PAYLOAD=$(jq -n --argjson id "$CERT_ID" '{
    certificate_id: $id,
    ssl_forced: true
}')

UPDATED_HOST=$(curl --fail-with-body -sS -X PUT \
    "${NPM_URL}/api/nginx/proxy-hosts/${HOST_ID}" \
    "${AUTH[@]}" \
    -H "Content-Type: application/json" \
    --data-binary "$UPDATE_PAYLOAD")

if [[ "$(jq -r '.ssl_forced' <<< "$UPDATED_HOST")" != "true" ||
      "$(jq -r '.certificate_id' <<< "$UPDATED_HOST")" != "$CERT_ID" ]]; then
    echo "FEHLER: NPM hat die SSL-Einstellungen nicht bestätigt." >&2
    exit 1
fi

echo "Force SSL erfolgreich aktiviert."

echo "${DOMAIN}: Einrichtung abgeschlossen."
echo "Proxy-Host-ID: ${HOST_ID}"
echo "Zertifikats-ID: ${CERT_ID}"
