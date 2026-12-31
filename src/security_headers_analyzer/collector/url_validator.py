"""SSRF-safe target validation.

The scanner is a network capability, so it refuses non-public destinations by default,
resolves *every* A/AAAA record and requires all of them to be acceptable, and hands the
validated IP addresses to the HTTP client so the connection goes to the address we checked
(defence against DNS rebinding).
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Sequence[str]]

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIXTOFOUR = ipaddress.ip_network("2002::/16")
# Cloud services that hand out credentials to whoever asks from inside the network and are not
# link-local, so that the general rules below would let some of them through.
_METADATA = frozenset(
    ipaddress.ip_address(ip)
    for ip in (
        "100.100.100.200",  # Alibaba Cloud
        "168.63.129.16",  # Azure platform service (a public address)
        "192.0.0.192",  # Oracle Cloud
        "fd00:ec2::254",  # AWS
        "fd20:ce::254",  # Google Cloud
    )
)
DEFAULT_PORTS = {"http": 80, "https": 443}


class UnsafeTargetError(ValueError):
    """The target URL is invalid or points somewhere the scanner refuses to connect."""


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str  # IDNA/ASCII hostname or IP literal, without brackets
    port: int
    path: str  # path plus query
    ips: tuple[str, ...]

    @property
    def host_header(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    def pinned_url(self, ip: str) -> str:
        """URL that connects to a validated IP; the real name travels in Host and SNI."""
        literal = f"[{ip}]" if ":" in ip else ip
        return f"{self.scheme}://{literal}:{self.port}{self.path}"


def default_resolver(host: str, port: int) -> list[str]:
    seen: list[str] = []
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        ip = str(info[4][0]).split("%")[0]
        if ip not in seen:
            seen.append(ip)
    return seen


def effective_address(addr: IPAddress) -> IPAddress:
    """Unwrap IPv4-mapped, NAT64 and 6to4 forms so the embedded IPv4 gets checked."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return addr.ipv4_mapped
        if addr in _NAT64:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        if addr in _SIXTOFOUR:
            return ipaddress.IPv4Address((int(addr) >> 80) & 0xFFFFFFFF)
    return addr


def _address_reason(addr: IPAddress, *, allow_private: bool) -> str | None:
    # Never allowed, even with allow_private: these are not "internal apps".
    if addr in _METADATA:
        return "cloud metadata endpoint"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_link_local:
        return "link-local address (includes cloud metadata endpoints)"
    if addr.is_loopback:
        return None if allow_private else "loopback address"
    if addr.is_reserved:
        return "reserved address"
    if not addr.is_global and not allow_private:
        return "private, loopback or otherwise non-public address"
    return None


def blocked_reason(addr: IPAddress, *, allow_private: bool) -> str | None:
    """Return why an address must not be contacted, or None if it is acceptable.

    IPv4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::/96, needed on IPv6-only networks) forms
    are judged by the IPv4 address they carry. 6to4 tunnel addresses (2002::/16) are refused by
    default: the tunnel hides the real destination and the form is deprecated.
    """
    inner = effective_address(addr)
    reason = _address_reason(inner, allow_private=allow_private)
    if reason:
        return reason
    if inner is not addr and addr in _SIXTOFOUR and not allow_private:
        return "6to4 tunnel address"
    return None


def validate_url(
    url: str,
    *,
    allow_private: bool = False,
    resolver: Resolver = default_resolver,
) -> ValidatedTarget:
    try:
        parts = urlsplit(url.strip())
        port_value = parts.port
    except ValueError as exc:
        raise UnsafeTargetError(f"invalid URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise UnsafeTargetError(f"unsupported scheme {scheme!r}; only http and https are allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("URLs with embedded credentials are not allowed")
    host = (parts.hostname or "").strip().lower()
    if not host:
        raise UnsafeTargetError("URL has no host")
    if any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise UnsafeTargetError("host contains whitespace or control characters")

    port = port_value or DEFAULT_PORTS[scheme]
    if not 0 < port < 65536:
        raise UnsafeTargetError("port out of range")

    try:
        ip_literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is None:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise UnsafeTargetError("host is not a valid domain name") from exc
        try:
            candidates = list(resolver(host, port))
        except OSError as exc:
            raise UnsafeTargetError(f"could not resolve {host}: {exc}") from exc
    else:
        candidates = [str(ip_literal)]

    if not candidates:
        raise UnsafeTargetError(f"{host} did not resolve to any address")

    accepted: list[str] = []
    for raw in candidates:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise UnsafeTargetError(f"resolver returned an invalid address: {raw!r}") from exc
        reason = blocked_reason(addr, allow_private=allow_private)
        if reason:
            raise UnsafeTargetError(f"{host} resolves to {raw}: {reason}")
        accepted.append(str(addr))

    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return ValidatedTarget(
        url=f"{scheme}://{parts.netloc.split('@')[-1]}{path}",
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        ips=tuple(accepted),
    )
