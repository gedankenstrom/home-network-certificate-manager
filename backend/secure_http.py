"""HTTP requests carrying credentials must never follow redirects."""
import urllib.request
import urllib.parse
import ipaddress
import os


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def open_no_redirect(request, timeout, context=None, use_proxy=True):
    handlers = [NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    if not use_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def require_secure_service_url(url):
    """Allow plaintext credentials only on loopback or by explicit host opt-in."""
    parsed = urllib.parse.urlsplit(url)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Ungültige Dienstadresse.")
    if parsed.scheme == "https":
        return
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = parsed.hostname.lower() == "localhost"
    if parsed.scheme == "http" and (loopback or os.environ.get("HNC_ALLOW_INSECURE_SERVICE_HTTP") == "1"):
        return
    raise ValueError("Zugangsdaten erfordern HTTPS oder eine lokale Loopback-Adresse.")


if __name__ == "__main__":
    import sys
    try:
        require_secure_service_url(sys.argv[1])
    except (ValueError, IndexError) as error:
        sys.exit(str(error))
