#!/usr/bin/env bash
# Keep the bearer token out of curl's process arguments and never follow redirects.
python3 "$PROJECT_DIR/backend/secure_http.py" "$NPM_URL" || return 1
npm_curl() {
  if [[ ! ${TOKEN:-} =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo 'Ungültiges NPM-Token.' >&2
    return 1
  fi
  printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
    curl -q --config - --proto '=http,https' --max-redirs 0 "$@"
}
