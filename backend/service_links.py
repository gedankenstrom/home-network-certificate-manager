"""Public service links shown in the dashboard and setup output."""
from urllib.parse import urlsplit

LINKS = (
    ("Dashboard", "DASHBOARD_PUBLIC_URL"),
    ("Nginx Proxy Manager", "NPM_PUBLIC_URL"),
    ("Technitium DNS", "TECHNITIUM_PUBLIC_URL"),
)


def valid_public_url(value):
    if not isinstance(value, str) or not value or any(
        c.isspace() or ord(c) < 32 or c in "\\\"'$#`<>" for c in value
    ):
        return False
    try:
        parts = urlsplit(value)
        return bool(
            parts.scheme in ("http", "https") and parts.hostname
            and parts.username is None and parts.password is None
            and not parts.query and not parts.fragment
            and (parts.port is None or 1 <= parts.port <= 65535)
        )
    except ValueError:
        return False


def public_links(values):
    return [{"name": name, "url": values[key]} for name, key in LINKS
            if valid_public_url(values.get(key, ""))]
