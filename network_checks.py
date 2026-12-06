"""Optional DNS, SSL certificate and domain age lookups, protected against SSRF.

The suspicious web page is never requested. Only public IP addresses are contacted.
"""
import ipaddress
import json
import re
import socket
import ssl
import urllib.request
from datetime import datetime, timezone

TIMEOUT = 5


def _unavailable(reason):
    return {"status": "unavailable", "reason": reason}


def _is_public(address):
    ip = ipaddress.ip_address(address.split("%")[0])
    return ip.is_global and not ip.is_multicast


def resolve_public(host):
    """Return the host's IP addresses, refusing anything private or local."""
    try:
        info = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise ValueError("The domain name could not be resolved.")
    addresses = sorted({item[4][0] for item in info})
    if not addresses or not all(_is_public(a) for a in addresses):
        raise ValueError("Blocked: the address points to a private or local network.")
    return addresses


def ssl_info(host, address):
    try:
        context = ssl.create_default_context()
        # Connect to the checked IP, so DNS cannot change between check and use.
        with socket.create_connection((address, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        issuer = dict(item[0] for item in cert["issuer"])
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        return {"status": "ok", "issuer": issuer.get("organizationName", "Unknown"),
                "expires": expires.date().isoformat(),
                "days_left": (expires - datetime.now(timezone.utc)).days}
    except ssl.SSLCertVerificationError as exc:
        return {"status": "warning", "reason": f"Certificate not trusted: {exc.verify_message}"}
    except (OSError, ValueError, KeyError):
        return _unavailable("No HTTPS certificate could be read on port 443.")


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def domain_age(domain):
    """Registration date from the public RDAP service (not offered for every ending)."""
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        return _unavailable("Domain age cannot be looked up for this name.")
    try:
        opener = urllib.request.build_opener(_HttpsOnly)
        request = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                         headers={"Accept": "application/rdap+json"})
        with opener.open(request, timeout=TIMEOUT) as response:
            data = json.loads(response.read(500_000))
        date = next(e["eventDate"] for e in data["events"] if e["eventAction"] == "registration")
        created = datetime.fromisoformat(date.replace("Z", "+00:00"))
        return {"status": "ok", "registered": created.date().isoformat(),
                "age_days": (datetime.now(timezone.utc) - created).days}
    except (OSError, ValueError, KeyError, TypeError, StopIteration):
        return _unavailable("The registry did not provide a registration date.")


def run_checks(host, domain):
    try:
        host = host.encode("idna").decode()
        domain = domain.encode("idna").decode()
        addresses = resolve_public(host)
    except UnicodeError:
        raise ValueError("That domain name is not valid.")
    return {"host": host,
            "dns": {"status": "ok", "addresses": addresses[:8]},
            "ssl": ssl_info(host, addresses[0]),
            "age": domain_age(domain)}
