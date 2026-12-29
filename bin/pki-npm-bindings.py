"""Validate exclusive NPM certificate assignments before a migration or rollback."""
import re

DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def identifier(value):
    if type(value) is not int or value <= 0:
        raise ValueError("Ungültige NPM-ID.")
    return value


def bindings(domains, proxies, certificates, other_hosts):
    if (not isinstance(domains, list) or not 1 <= len(domains) <= 100
            or not all(isinstance(d, str) and DOMAIN.fullmatch(d) for d in domains)
            or len(set(domains)) != len(domains)):
        raise ValueError("Ungültiger Zertifikatsbestand.")
    collections = [proxies, certificates, *other_hosts]
    if not all(isinstance(items, list) and all(isinstance(item, dict) for item in items)
               for items in collections):
        raise ValueError("Ungültige NPM-Antwort.")
    result = {}
    for domain in domains:
        hosts = [p for p in proxies if domain in (p.get("domain_names") or [])]
        if len(hosts) != 1 or hosts[0].get("domain_names") != [domain]:
            raise ValueError("Proxy-Host ist nicht eindeutig einer Domain zugeordnet.")
        host_id = identifier(hosts[0].get("id"))
        cert_id = identifier(hosts[0].get("certificate_id"))
        certs = [c for c in certificates if c.get("id") == cert_id]
        if len(certs) != 1 or certs[0].get("domain_names") != [domain]:
            raise ValueError("NPM-Zertifikat ist nicht eindeutig einer Domain zugeordnet.")
        references = [p for items in [proxies, *other_hosts] for p in items
                      if p.get("certificate_id") == cert_id]
        if len(references) != 1 or references[0] is not hosts[0]:
            raise ValueError("NPM-Zertifikat wird mehrfach verwendet.")
        result[domain] = {"proxy_id": host_id, "certificate_id": cert_id}
    return result


def check(expected, actual):
    if expected != actual:
        raise ValueError("NPM-Zuordnung hat sich seit der Planung geändert.")


def read_bindings(domains, get, in_scope=None):
    proxies = get("/api/nginx/proxy-hosts")
    certs = get("/api/nginx/certificates")
    if in_scope is not None:
        if not isinstance(certs, list) or not all(isinstance(cert, dict) for cert in certs):
            raise ValueError("Ungültige NPM-Zertifikatsliste.")
        for cert in certs:
            names = cert.get("domain_names") or []
            if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
                raise ValueError("Ungültige NPM-Domainliste.")
            if any(in_scope(name.lower().rstrip(".").removeprefix("*.")) for name in names) and not all(name in domains for name in names):
                raise ValueError("NPM enthält Zertifikate im verwalteten Bereich ohne Erneuerungsplan.")
    others = [get("/api/nginx/" + endpoint)
              for endpoint in ("redirection-hosts", "dead-hosts", "streams")]
    return bindings(domains, proxies, certs, others)
