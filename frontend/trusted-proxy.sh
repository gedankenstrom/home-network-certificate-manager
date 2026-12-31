#!/bin/sh
# Resolve the configured reverse proxy at startup. Unknown peers remain untrusted.
set -eu
file=/etc/nginx/hnc-trusted-proxies.conf
: > "$file"
bootstrap=/etc/nginx/hnc-http-bootstrap.conf
: > "$bootstrap"
if [ "${DASHBOARD_HTTP_BOOTSTRAP:-false}" = true ]; then
    echo 'http 1;' > "$bootstrap"
    echo 'auth_request /_hnc_transport_check;' > /etc/nginx/hnc-transport-check.conf
else
    : > /etc/nginx/hnc-transport-check.conf
fi
if [ -n "${HNC_TRUSTED_PROXY_CIDRS:-}" ]; then
    printf '%s\n' "$HNC_TRUSTED_PROXY_CIDRS" | tr ', ' '\n\n' | awk '
      NF { if ($0 !~ /^[0-9.]+(\/[0-9]+)?$/) exit 1; print $0 " 1;" }
    ' > "$file" || { echo 'Invalid trusted proxy CIDR' >&2; exit 1; }
else
    getent hosts "${NPM_HOST:-nginx-proxy-manager}" 2>/dev/null | awk '
      $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $1 " 1;" }
    ' > "$file" || true
    if [ ! -s "$file" ]; then
        nslookup "${NPM_HOST:-nginx-proxy-manager}" 2>/dev/null | awk '
          /^Name:/ { answer=1; next }
          answer && /^Address/ {
            for (i=1; i<=NF; i++)
              if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(#[0-9]+)?$/) {
                sub(/#.*/, "", $i); print $i " 1;"
              }
          }
        ' > "$file" || true
    fi
fi
if [ ! -s "$file" ]; then
    echo 'No trusted reverse proxy found; forwarded HTTPS is disabled.' >&2
fi
