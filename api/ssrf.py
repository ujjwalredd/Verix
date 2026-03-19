"""
SSRF (Server-Side Request Forgery) prevention for outbound federation calls.

Any endpoint that accepts a user-supplied URL and makes a server-side HTTP
request to it is an SSRF vector. An attacker can use it to:
  - Probe internal services not exposed to the internet
  - Hit cloud metadata endpoints (169.254.169.254) to steal IAM credentials
  - Port-scan the internal network
  - Access localhost services (databases, admin UIs, etc.)

This module provides two levels of protection:

  validate_peer_url(url)
    Raises ValueError if the URL fails any policy check. Use this for
    input validation before storing a peer URL.

  resolve_safe_url(url) → (hostname, resolved_ip, port, scheme)
    Validates the URL AND returns the resolved IP for DNS-pinned connections.
    Callers MUST connect to resolved_ip (not re-resolve) to prevent DNS
    rebinding — an attack where the attacker changes DNS between the
    validation check and the actual HTTP connection.

DNS rebinding explained
-----------------------
A naive SSRF check resolves the hostname, validates the IP, then passes
the hostname to requests/httpx which resolves it AGAIN independently.
An attacker with DNS control can serve a public IP on the first resolution
(passes the check) and a private IP on the second (the actual request hits
an internal service). resolve_safe_url() eliminates this window by returning
the pre-validated IP so callers never re-resolve.

Development mode
----------------
Set FEDERATION_ALLOW_PRIVATE_IPS=true in .env to allow localhost and RFC 1918
addresses. Never set this in production.
"""

import ipaddress
import socket
from urllib.parse import urlparse


# Cloud metadata endpoints that must always be blocked regardless of config
_BLOCKED_HOSTNAMES = {
    "169.254.169.254",          # AWS / GCP / Azure / OpenStack IMDS
    "metadata.google.internal", # GCP metadata
    "metadata.internal",        # Generic internal metadata alias
    "instance-data",            # Some cloud flavors
}

_ALLOWED_SCHEMES = {"http", "https"}


def resolve_safe_url(url: str) -> tuple[str, str, int, str]:
    """
    Validate a URL against SSRF policy and return connection parameters.

    Returns (hostname, resolved_ip, port, scheme).
    Raises ValueError on any violation.

    The hostname is resolved EXACTLY ONCE here. Callers must connect directly
    to resolved_ip using urllib3/httpx rather than passing the hostname URL
    to requests (which would re-resolve via DNS, creating a rebinding window).

    Checks performed (in order):
      1. URL is parseable
      2. Scheme is http or https
      3. Hostname is present and non-empty
      4. Hostname is not a known cloud metadata endpoint
      5. ALL resolved IPs are public (non-private, non-loopback, etc.)
      6. Returns the first resolved IP for pinned connection

    Check 5 is skipped when FEDERATION_ALLOW_PRIVATE_IPS=true (dev only).
    """
    from api.config import settings

    try:
        parsed = urlparse(url)
    except Exception as exc:
        raise ValueError(f"Unparseable URL: {exc}") from exc

    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise ValueError(
            f"URL scheme {parsed.scheme!r} is not allowed. Use http or https."
        )

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL must contain a hostname.")

    hostname_lower = hostname.lower()

    # Always block known metadata endpoints — regardless of dev mode
    if hostname_lower in _BLOCKED_HOSTNAMES:
        raise ValueError(
            f"Hostname {hostname!r} is a cloud metadata endpoint and is blocked."
        )

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    allow_private = getattr(settings, "FEDERATION_ALLOW_PRIVATE_IPS", False)

    # Resolve hostname — done ONCE here (not again at connection time)
    try:
        addr_infos = socket.getaddrinfo(hostname, None)
        if not addr_infos:
            raise ValueError(f"Hostname {hostname!r} did not resolve.")
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve hostname {hostname!r}: {exc}") from exc

    first_ip: str | None = None

    for info in addr_infos:
        raw_ip = info[4][0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue

        if not allow_private:
            # Reject if ANY resolved IP is restricted — prevents split-horizon DNS tricks
            if ip.is_loopback:
                raise ValueError(
                    f"Hostname {hostname!r} resolves to loopback address {ip}. "
                    "Set FEDERATION_ALLOW_PRIVATE_IPS=true for local development."
                )
            if ip.is_private:
                raise ValueError(
                    f"Hostname {hostname!r} resolves to a private IP address {ip}. "
                    "Federation peers must be publicly reachable."
                )
            if ip.is_link_local:
                raise ValueError(
                    f"Hostname {hostname!r} resolves to a link-local address {ip}."
                )
            if ip.is_reserved:
                raise ValueError(
                    f"Hostname {hostname!r} resolves to a reserved IP address {ip}."
                )

        if first_ip is None:
            first_ip = raw_ip

    if first_ip is None:
        raise ValueError(f"Hostname {hostname!r} did not resolve to any usable IP.")

    return hostname, first_ip, port, parsed.scheme


def validate_peer_url(url: str) -> None:
    """
    Validate that a URL is safe to use as a federation peer endpoint.

    Raises ValueError with a descriptive message on any violation.
    Never raises on valid, public URLs.

    For making the actual HTTP request, use resolve_safe_url() instead —
    it returns the pre-resolved IP so you can connect without re-resolving
    (DNS rebinding protection).
    """
    resolve_safe_url(url)  # raises on any violation; we discard the return value
