from __future__ import annotations

import ipaddress
from urllib.parse import urljoin, urlsplit, urlunsplit


class TargetSecurityError(ValueError):
    """Raised when a configured target or redirect is outside the local app."""


LOOPBACK_HOSTNAMES = {"localhost", "ip6-localhost"}


def _is_loopback(hostname: str | None) -> bool:
    if not hostname:
        return False
    lowered = hostname.rstrip(".").lower()
    if lowered in LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


class LocalTarget:
    """Validated origin for the explicitly configured loopback application."""

    def __init__(self, base_url: str):
        parsed = urlsplit(base_url)
        if parsed.scheme not in {"http", "https"}:
            raise TargetSecurityError("Target must use HTTP or HTTPS")
        if parsed.username or parsed.password:
            raise TargetSecurityError("Target credentials are not permitted")
        if not _is_loopback(parsed.hostname):
            raise TargetSecurityError("Target host must be a loopback address")
        if parsed.query or parsed.fragment:
            raise TargetSecurityError("Target must not contain a query or fragment")
        if parsed.path not in {"", "/"}:
            raise TargetSecurityError("Target must be the application origin, without a path prefix")
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise TargetSecurityError("Target port is invalid") from exc
        if not 1 <= port <= 65535:
            raise TargetSecurityError("Target port is invalid")
        self.scheme = parsed.scheme
        self.hostname = parsed.hostname.lower() if parsed.hostname else ""
        self.port = port
        host = f"[{self.hostname}]" if ":" in self.hostname else self.hostname
        self.origin = urlunsplit((self.scheme, f"{host}:{self.port}", "", "", ""))

    def url_for(self, path: str) -> str:
        if not path.startswith("/") or ".." in path.split("/"):
            raise TargetSecurityError("Request path must be an absolute local path without traversal")
        return urljoin(self.origin + "/", path.lstrip("/"))

    def validate_redirect(self, redirect_url: str) -> str:
        parsed = urlsplit(redirect_url)
        if not _is_loopback(parsed.hostname):
            raise TargetSecurityError("External redirects are not permitted")
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            raise TargetSecurityError("Redirect port is invalid") from exc
        if (parsed.scheme, parsed.hostname.lower(), port) != (self.scheme, self.hostname, self.port):
            raise TargetSecurityError("Redirect must remain on the configured local application origin")
        return redirect_url
