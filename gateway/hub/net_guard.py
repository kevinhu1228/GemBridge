#!/usr/bin/env python3
"""
DNS-Pinned Network Security & Validation Guard (`gateway/hub/net_guard.py`).

Pure Python 3.11+ stdlib leaf module enforcing two-tier SSRF protection for
GemBridge MCP Hub's Streamable HTTP transport and OAuth 2.1 PKCE client:

1. Unconditional Denylist (always blocked after unwrapping IPv4-mapped IPv6, fail-closed on DNS error):
   - Link-local & cloud metadata IPs: 169.254.0.0/16, fe80::/10, fd00:ec2::254, 100.100.100.200/32
   - Unspecified / multicast / reserved / 0.0.0.0/8
   - Self-loop protection: loopback targeting GemBridge's own `self_bind_port`, or `self_public_url` origin
2. Two-Tier Trust Boundary:
   - User-configured primary MCP server URLs:
     * https:// public FQDNs must resolve strictly to PUBLIC IPs (blocks DNS rebinding into LAN/loopback)
       unless `allow_private_network=True` is explicitly set.
     * https:// literal private/overlay IPs and local/tailnet suffixes (*.ts.net, *.local, *.lan,
       *.home.arpa, *.internal, localhost) allow Tailscale/LAN/loopback (excluding self_bind_port).
     * http:// allows loopback (excluding self_bind_port) and WireGuard-encrypted Tailscale overlay
       (100.64.0.0/10 minus 100.100.100.200, fd7a:115c:a1e0::/48, *.ts.net) by default; plaintext
       RFC1918 LAN http:// requires explicit `allow_private_http=True`; public http:// is always blocked.
   - Remote-supplied OAuth metadata / redirect URLs:
     * Public primary server -> strictly https:// resolving to PUBLIC IPs only.
     * Private/tailnet/loopback primary server -> same-origin with primary OR https:// PUBLIC IdP
       (never pivots to a different private/loopback host or port).
3. DNS Pinning:
   - Resolves DNS once, validates EVERY returned IP, and connects via `PinnedHTTP(S)Connection`
     to the validated literal IP while preserving `Host` header and TLS `server_hostname` (SNI + cert check).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
import errno
import http.client
import ipaddress
import re
import socket
import ssl
import time
from typing import Any
import urllib.parse
import zlib


VALID_TRANSPORTS = ("stdio", "http")
MAX_HTTP_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB cap
MAX_HTTP_URL_CHARS = 2048
MAX_HTTP_HEADERS = 50
REDACTED_PLACEHOLDER = "[REDACTED_SECRET]"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}$")
_FORBIDDEN_CUSTOM_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "te",
        "upgrade",
        "keep-alive",
        "trailer",
        "proxy-connection",
        "x-gembridge-via",
        "x-gembridge-hop",
    }
)
_PROTOCOL_MANAGED_HEADERS = frozenset(
    {
        "content-type",
        "accept",
        "accept-encoding",
        "mcp-session-id",
        "mcp-protocol-version",
        "x-gembridge-via",
        "x-gembridge-hop",
    }
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {"key", "api_key", "apikey", "token", "access_token", "refresh_token", "secret", "auth", "password", "sig"}
)

_ZERO_V4_NET = ipaddress.ip_network("0.0.0.0/8")
_TAILSCALE_V4_NET = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_TUN_FAKEIP_V4_NET = ipaddress.ip_network("198.18.0.0/15")
_TUN_FAKEIP_GATEWAY_IPS = frozenset(
    {
        ipaddress.ip_address("198.18.0.0"),
        ipaddress.ip_address("198.18.0.1"),
    }
)
_ALIBABA_IMDS_IP = ipaddress.ip_address("100.100.100.200")
_AWS_IMDS_V6_IP = ipaddress.ip_address("fd00:ec2::254")
_RFC1918_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ULA_V6_NET = ipaddress.ip_network("fc00::/7")


def url_origin(url: str) -> tuple[str, str, int]:
    """Return canonical `(scheme, hostname_lower, port)` tuple for a URL."""
    parts = urllib.parse.urlsplit((url or "").strip())
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").strip().lower().strip("[]").rstrip(".")
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def strip_url_query_fragment(url: str) -> str:
    """Return URL without query string or fragment (safe for RFC 8707 `resource` derivation)."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    parts = urllib.parse.urlsplit(cleaned)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def unwrap_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse IP literal (stripping brackets / IPv6 zone ID) and unwrap IPv4-mapped IPv6 (`::ffff:x.x.x.x`)."""
    cleaned = (raw or "").strip().strip("[]").split("%", 1)[0]
    ip = ipaddress.ip_address(cleaned)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Classify an unwrapped IP into: `denied` | `loopback` | `tailscale` | `private_lan` | `tun_fakeip` | `public`."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip == _ALIBABA_IMDS_IP
        or ip == _AWS_IMDS_V6_IP
        or ip in _TUN_FAKEIP_GATEWAY_IPS
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
    ):
        return "denied"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _ZERO_V4_NET:
        return "denied"
    if ip.is_loopback:
        return "loopback"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_V4_NET:
        return "tailscale"
    if isinstance(ip, ipaddress.IPv6Address) and ip in _TAILSCALE_V6_NET:
        return "tailscale"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TUN_FAKEIP_V4_NET:
        return "tun_fakeip"
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _RFC1918_V4_NETS):
        return "private_lan"
    if isinstance(ip, ipaddress.IPv6Address) and ip in _ULA_V6_NET:
        return "private_lan"
    if ip.is_reserved:
        return "denied"
    if ip.is_private:
        return "private_lan"
    if ip.is_global:
        return "public"
    return "denied"


def classify_host_literal(host: str) -> tuple[bool, str]:
    """
    Classify a hostname lexically (without DNS) as `(is_explicit_local_or_overlay, bucket)`.
    `bucket` is one of: `denied` | `loopback` | `tailscale` | `private_lan` | `public`.
    Raw RFC 2544 TUN fake-IP literals (`198.18.0.0/15`) are always treated as `denied`.
    """
    h = (host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return False, "denied"
    try:
        ip = unwrap_ip(h)
        bucket = classify_ip(ip)
        if bucket == "tun_fakeip":
            return False, "denied"
        return bucket in ("loopback", "tailscale", "private_lan"), bucket
    except ValueError:
        pass
    if h in _LOOPBACK_HOSTS or h.endswith(".localhost"):
        return True, "loopback"
    if h.endswith(".ts.net"):
        return True, "tailscale"
    if h.endswith((".local", ".lan", ".home.arpa", ".internal")) or "." not in h:
        return True, "private_lan"
    return False, "public"


def is_loopback_url(url: str) -> bool:
    """Return True when the URL targets localhost / 127.0.0.0/8 / ::1."""
    try:
        _, host, _ = url_origin(url)
    except ValueError:
        return False
    _, bucket = classify_host_literal(host)
    return bucket == "loopback"


def is_private_lan_http_url(url: str) -> bool:
    """Return True when URL uses plaintext `http://` targeting a non-Tailscale private LAN host."""
    try:
        scheme, host, _ = url_origin(url)
    except ValueError:
        return False
    if scheme != "http":
        return False
    _, bucket = classify_host_literal(host)
    return bucket == "private_lan"


def _is_sensitive_query_key(key: str) -> bool:
    kl = key.strip().lower()
    return (
        kl in _SENSITIVE_QUERY_KEYS
        or kl.endswith("_key")
        or kl.endswith("_token")
        or kl.endswith("_secret")
    )


def redact_url_secrets(url: str) -> tuple[str, list[str]]:
    """Mask secret-bearing query parameter values in URLs and return extracted secret values."""
    cleaned = (url or "").strip()
    if not cleaned or "?" not in cleaned:
        return cleaned, []
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned, []
    if not parts.query:
        return cleaned, []
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    secrets_found: list[str] = []
    masked_pairs: list[tuple[str, str]] = []
    changed = False
    for k, v in pairs:
        if _is_sensitive_query_key(k) and v:
            changed = True
            if len(v) >= 6:
                secrets_found.append(v)
            masked_pairs.append((k, REDACTED_PLACEHOLDER))
        else:
            masked_pairs.append((k, v))
    if not changed:
        return cleaned, []
    new_query = urllib.parse.urlencode(masked_pairs, doseq=True)
    masked_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))
    return masked_url, secrets_found


def restore_redacted_url_secrets(new_url: str, prev_url: str) -> str:
    """
    When editing an existing HTTP server via /ui, preserve secret query parameter values
    if the submitted URL kept the same `(scheme, netloc, path)` and still carries the
    `[REDACTED_SECRET]` placeholder for those keys.
    """
    cand = (new_url or "").strip()
    prev = (prev_url or "").strip()
    if not cand or not prev or "?" not in cand or "?" not in prev:
        return cand
    if REDACTED_PLACEHOLDER not in cand and urllib.parse.quote(REDACTED_PLACEHOLDER, safe="") not in cand:
        return cand
    try:
        p_new = urllib.parse.urlsplit(cand)
        p_prev = urllib.parse.urlsplit(prev)
    except ValueError:
        return cand
    if (
        (p_new.scheme or "").lower() != (p_prev.scheme or "").lower()
        or (p_new.netloc or "").lower() != (p_prev.netloc or "").lower()
        or p_new.path != p_prev.path
    ):
        return cand

    prev_map: dict[str, list[str]] = {}
    for k, v in urllib.parse.parse_qsl(p_prev.query, keep_blank_values=True):
        prev_map.setdefault(k, []).append(v)

    new_pairs = urllib.parse.parse_qsl(p_new.query, keep_blank_values=True)
    restored: list[tuple[str, str]] = []
    changed = False
    for k, v in new_pairs:
        if v == REDACTED_PLACEHOLDER and _is_sensitive_query_key(k) and prev_map.get(k):
            restored.append((k, prev_map[k].pop(0)))
            changed = True
        else:
            restored.append((k, v))
    if not changed:
        return cand
    return urllib.parse.urlunsplit(
        (p_new.scheme, p_new.netloc, p_new.path, urllib.parse.urlencode(restored, doseq=True), p_new.fragment)
    )


def validate_http_url(
    url: str,
    *,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
) -> str:
    """
    Validate an MCP Streamable HTTP endpoint URL statically:
    - `https://` allowed for public, Tailscale, LAN, or loopback (except self-loop & metadata/denied IPs)
    - `http://` allowed for loopback & WireGuard Tailscale (`100.64.0.0/10` minus `.200`, `fd7a:115c:a1e0::/48`, `*.ts.net`),
      or RFC1918/LAN when `allow_private_http=True`; public `http://` is always rejected
    - Blocks embedded credentials, control chars, cloud metadata literals, and self-loop port/origin.
    """
    _ = allow_private_network  # enforced at DNS-resolution time in resolve_and_pin_host
    if not isinstance(url, str):
        raise ValueError("Server 'url' must be a string")
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_HTTP_URL_CHARS or any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server 'url' must be a non-empty single-line URL (<=2048 chars)")
    parts = urllib.parse.urlsplit(cleaned)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"Unsupported MCP URL scheme {scheme!r}: must be 'https' or allowed local/overlay 'http'")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise ValueError("Server 'url' must not embed username/password credentials; use headers or OAuth")
    host = (parts.hostname or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        raise ValueError("Server 'url' must include a valid hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("Invalid port in server 'url'") from exc
    if port is not None and not (1 <= int(port) <= 65535):
        raise ValueError("Invalid port in server 'url'")
    eff_port = int(port) if port is not None else (443 if scheme == "https" else 80)

    _, bucket = classify_host_literal(host)
    if bucket == "denied":
        raise ValueError(f"Refusing blocked metadata/link-local/reserved MCP URL host: {host}")

    if bucket == "loopback" and self_bind_port is not None and eff_port == int(self_bind_port):
        raise ValueError(
            f"Refusing self-loop MCP URL targeting GemBridge's own control port ({self_bind_port})"
        )
    if self_public_url:
        pub = str(self_public_url).strip()
        if pub.startswith(("https://", "http://")) and "YOUR-HOST" not in pub:
            try:
                if url_origin(cleaned) == url_origin(pub):
                    raise ValueError("Refusing self-loop MCP URL matching this gateway's public URL")
            except ValueError as exc:
                if "self-loop" in str(exc):
                    raise

    if scheme == "http":
        if bucket in ("loopback", "tailscale"):
            pass
        elif bucket == "private_lan":
            if not allow_private_http:
                raise ValueError(
                    "Plaintext 'http://' to private LAN hosts is disabled by default; "
                    "use 'https://', Tailscale (100.64.x.x / *.ts.net), or opt in via allow_private_http=true"
                )
        else:
            raise ValueError(
                "Plaintext 'http://' MCP URLs are restricted to loopback or Tailscale overlay; use 'https://'"
            )
    return cleaned


def validate_http_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Validate custom HTTP headers map against injection and forbidden hop-by-hop/federation keys."""
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ValueError("Server 'headers' must be an object mapping header names to string values")
    if len(headers) > MAX_HTTP_HEADERS:
        raise ValueError(f"Server 'headers' cannot exceed {MAX_HTTP_HEADERS} entries")
    cleaned: dict[str, str] = {}
    seen_lower: dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str):
            raise ValueError("HTTP header names must be strings")
        ks = k.strip()
        if not _HEADER_NAME_RE.fullmatch(ks):
            raise ValueError(f"Invalid HTTP header name: {k!r}")
        kl = ks.lower()
        if kl in _FORBIDDEN_CUSTOM_HEADERS:
            raise ValueError(f"Forbidden HTTP header override: {ks!r}")
        vs = "" if v is None else str(v)
        if any(ch in vs for ch in ("\x00", "\r", "\n")) or len(vs) > 8192:
            raise ValueError(f"Invalid HTTP header value for {ks!r}")
        if kl in seen_lower:
            cleaned.pop(seen_lower[kl], None)
        seen_lower[kl] = ks
        cleaned[ks] = vs
    return cleaned


def resolve_and_pin_hosts(
    url: str,
    *,
    target_role: str = "mcp",
    primary_url: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
) -> tuple[list[str], int, str, str]:
    """
    Validate `url`, perform a SINGLE DNS lookup (fail-closed), verify EVERY returned IP
    against the two-tier SSRF policy, and return `(pinned_ips, port, host, scheme)` with
    deduplicated validated addresses ordered `[IPv4..., IPv6...]`.
    """
    role = str(target_role or "mcp").strip().lower()
    if role == "oauth":
        cleaned = _validate_oauth_static(
            url,
            primary_url=primary_url,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
    else:
        cleaned = validate_http_url(
            url,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )

    scheme, host, port = url_origin(cleaned)
    explicit_local, host_bucket = classify_host_literal(host)

    # Resolve once (fail-closed on DNS error!)
    resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    is_ip_literal = False
    try:
        ip_lit = unwrap_ip(host)
        is_ip_literal = True
        resolved_ips.append(ip_lit)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc
        seen_ip: set[str] = set()
        for info in infos:
            addr_raw = info[4][0]
            try:
                ip_obj = unwrap_ip(addr_raw)
            except ValueError:
                continue
            key = str(ip_obj)
            if key not in seen_ip:
                seen_ip.add(key)
                resolved_ips.append(ip_obj)
        if not resolved_ips:
            raise ValueError(f"DNS resolution returned no usable addresses for {host!r}")

    # Determine allowed IP buckets for this (role, primary_url, scheme, host)
    if role == "oauth":
        same_origin_as_primary = bool(primary_url) and (url_origin(cleaned) == url_origin(primary_url))
        primary_is_private = False
        if primary_url:
            _, p_host, _ = url_origin(primary_url)
            primary_is_private, _ = classify_host_literal(p_host)
            if allow_private_network:
                primary_is_private = True

        if same_origin_as_primary and primary_is_private:
            if scheme == "http":
                allowed_buckets = {"loopback", "tailscale"} | ({"private_lan"} if allow_private_http else set())
            else:
                allowed_buckets = {"public", "tailscale", "private_lan", "loopback"}
        else:
            # Remote OAuth endpoints (or cross-origin IdPs for private servers) MUST be public HTTPS only!
            # Local TUN virtual-DNS proxies (Clash/Mihomo/Sing-box) map public HTTPS FQDNs to RFC 2544 fake-IPs.
            if scheme != "https":
                raise ValueError(f"Remote OAuth endpoint must use https://: {cleaned}")
            allowed_buckets = {"public"} if is_ip_literal else {"public", "tun_fakeip"}
    else:
        if scheme == "http":
            allowed_buckets = {"loopback", "tailscale"} | ({"private_lan"} if allow_private_http else set())
        elif explicit_local or allow_private_network:
            allowed_buckets = {"public", "tailscale", "private_lan", "loopback"}
        else:
            # Public HTTPS FQDN without explicit private-network opt-in -> PUBLIC IPs (or local TUN fake-IP) ONLY
            allowed_buckets = {"public"} if is_ip_literal else {"public", "tun_fakeip"}

    # Verify EVERY resolved IP (prevents dual-A-record / mixed public+private SSRF)
    for ip_obj in resolved_ips:
        bucket = classify_ip(ip_obj)
        if bucket == "denied":
            raise ValueError(f"Refusing blocked metadata/link-local/reserved IP {ip_obj} for {host!r}")
        if bucket == "loopback" and self_bind_port is not None and port == int(self_bind_port):
            raise ValueError(
                f"Refusing self-loop target {ip_obj}:{port} matching GemBridge's own control port"
            )
        if bucket not in allowed_buckets:
            raise ValueError(
                f"Blocked SSRF target {host!r} -> {ip_obj} ({bucket}) under {role}/{scheme} policy"
            )

    # Order IPv4 first, IPv6 second (preserving within-family DNS order)
    v4_ips = [str(ip) for ip in resolved_ips if isinstance(ip, ipaddress.IPv4Address)]
    v6_ips = [str(ip) for ip in resolved_ips if not isinstance(ip, ipaddress.IPv4Address)]
    return [*v4_ips, *v6_ips], port, host, scheme


def resolve_and_pin_host(
    url: str,
    *,
    target_role: str = "mcp",
    primary_url: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
) -> tuple[str, int, str, str]:
    """
    Validate `url`, perform a SINGLE DNS lookup (fail-closed), verify EVERY returned IP
    against the two-tier SSRF policy, and return `(pinned_ip, port, host, scheme)`.
    """
    pinned_ips, port, host, scheme = resolve_and_pin_hosts(
        url,
        target_role=target_role,
        primary_url=primary_url,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    return pinned_ips[0], port, host, scheme


def _validate_oauth_static(
    url: str,
    *,
    primary_url: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
) -> str:
    """Static pre-check for OAuth discovery/token/DCR/authorize URLs."""
    same_origin = bool(primary_url) and (url_origin(url) == url_origin(primary_url))
    cleaned = validate_http_url(
        url,
        allow_private_http=(allow_private_http and same_origin),
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    scheme, host, _ = url_origin(cleaned)
    if not same_origin:
        if scheme != "https":
            raise ValueError(f"Cross-origin OAuth endpoint must use https://: {cleaned}")
        is_local, bucket = classify_host_literal(host)
        if is_local or bucket != "public":
            raise ValueError(f"Refusing private/loopback cross-origin OAuth endpoint target: {host}")
    return cleaned


def validate_oauth_endpoint_url(
    url: str,
    *,
    primary_url: str = "",
    allow_loopback: bool = False,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    resolve_dns: bool = True,
) -> str:
    """Validate an OAuth endpoint URL (with optional immediate DNS + SSRF enforcement)."""
    eff_primary = primary_url
    if not eff_primary and allow_loopback:
        # Backward-compat helper for direct unit tests passing allow_loopback=True without primary_url
        eff_primary = url
    cleaned = _validate_oauth_static(
        url,
        primary_url=eff_primary,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    if resolve_dns:
        resolve_and_pin_host(
            cleaned,
            target_role="oauth",
            primary_url=eff_primary,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
    return cleaned


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection that dials a pre-validated literal IP while sending the original Host header."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        timeout: float = 30.0,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = self._create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS/1.1 connection that dials a pre-validated literal IP while verifying TLS against `self.host`."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        timeout: float = 30.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = self._create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


_RETRYABLE_CONNECT_ERRNOS: frozenset[int] = frozenset(
    {
        errno.ECONNREFUSED,
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.EADDRNOTAVAIL,
        errno.ETIMEDOUT,
        *(
            code
            for code in (
                getattr(errno, "WSAECONNREFUSED", 0),
                getattr(errno, "WSAENETUNREACH", 0),
                getattr(errno, "WSAEHOSTUNREACH", 0),
                getattr(errno, "WSAEADDRNOTAVAIL", 0),
                getattr(errno, "WSAETIMEDOUT", 0),
            )
            if code
        ),
    }
)


def _is_retryable_connect_error(exc: BaseException) -> bool:
    """Return True strictly for pre-request TCP connect errors (NEVER for TLS/SSLError)."""
    if isinstance(exc, ssl.SSLError):
        return False
    if isinstance(exc, (ConnectionRefusedError, TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in _RETRYABLE_CONNECT_ERRNOS:
        return True
    return False


def open_pinned_connection(
    pinned_ip: str,
    port: int,
    host: str,
    scheme: str,
    *,
    timeout_sec: float,
    ssl_ctx: ssl.SSLContext | None = None,
) -> http.client.HTTPConnection:
    """Create a DNS-pinned `HTTPConnection` or `HTTPSConnection`."""
    eff_t = max(0.5, float(timeout_sec))
    if scheme == "https":
        ctx = ssl_ctx if ssl_ctx is not None else ssl.create_default_context()
        return PinnedHTTPSConnection(host, port=port, pinned_ip=pinned_ip, timeout=eff_t, context=ctx)
    return PinnedHTTPConnection(host, port=port, pinned_ip=pinned_ip, timeout=eff_t)


def open_pinned_connection_with_fallback(
    pinned_ips: Sequence[str],
    port: int,
    host: str,
    scheme: str,
    *,
    timeout_sec: float,
    deadline: float | None = None,
    ssl_ctx: ssl.SSLContext | None = None,
    bind_conn: Callable[[http.client.HTTPConnection | None], None] | None = None,
    is_aborted: Callable[[], bool] | None = None,
) -> tuple[http.client.HTTPConnection, str]:
    """
    Explicitly connect to the first reachable pre-validated IP before any HTTP bytes are sent.

    Fails closed immediately on `ssl.SSLError` (cert/TLS mismatch is never retried on another IP).
    Retries remaining validated candidates ONLY on TCP connect failures, capping per-IP connect
    timeout to `min(5.0, max(0.5, rem / 2.0))` when fallback candidates remain and restoring the
    remaining total deadline on the connected socket.
    """
    candidates = [str(ip).strip() for ip in pinned_ips if str(ip).strip()]
    if not candidates:
        raise ValueError(f"No validated IP addresses available for {host!r}")

    eff_total = max(0.5, float(timeout_sec))
    eff_deadline = deadline if deadline is not None else (time.monotonic() + eff_total)
    last_exc: BaseException | None = None

    for idx, cand_ip in enumerate(candidates):
        if is_aborted is not None and is_aborted():
            raise RuntimeError("Pinned HTTP connection cancelled")
        rem = eff_deadline - time.monotonic()
        if rem <= 0:
            if last_exc is not None:
                raise last_exc
            raise TimeoutError(f"Timed out connecting to {host!r} after {eff_total:.1f}s")

        has_more = (idx + 1) < len(candidates)
        connect_timeout = min(5.0, max(0.5, rem / 2.0)) if has_more else max(0.5, rem)
        conn = open_pinned_connection(
            cand_ip,
            port,
            host,
            scheme,
            timeout_sec=connect_timeout,
            ssl_ctx=ssl_ctx,
        )
        if bind_conn is not None:
            bind_conn(conn)
        try:
            conn.connect()
        except BaseException as exc:
            try:
                conn.close()
            except Exception:
                pass
            if isinstance(exc, ssl.SSLError):
                raise
            if is_aborted is not None and is_aborted():
                raise
            last_exc = exc
            if not has_more or not _is_retryable_connect_error(exc):
                raise
            continue

        if is_aborted is not None and is_aborted():
            try:
                conn.close()
            except Exception:
                pass
            raise RuntimeError("Pinned HTTP connection cancelled")

        rem_after = max(0.5, eff_deadline - time.monotonic())
        conn.timeout = rem_after
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.settimeout(rem_after)
            except OSError:
                pass
        return conn, cand_ip

    if last_exc is not None:
        raise last_exc
    raise TimeoutError(f"Timed out connecting to {host!r}")


def decompress_gzip_bounded(data: bytes, max_bytes: int = MAX_HTTP_RESPONSE_BYTES) -> bytes:
    """Decompress gzip bytes with a strict output cap to prevent zip-bomb OOM."""
    if not data:
        return b""
    cap = max(0, int(max_bytes))
    out = bytearray()
    remaining = data
    try:
        while remaining:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            chunk = remaining
            while chunk:
                budget = cap - len(out)
                piece = dec.decompress(chunk, budget + 1)
                out.extend(piece)
                if len(out) > cap:
                    raise ValueError(f"Decompressed MCP HTTP gzip response exceeded {cap} bytes limit")
                nxt = dec.unconsumed_tail
                if not piece and nxt == chunk:
                    raise ValueError("Malformed gzip MCP HTTP response stream")
                chunk = nxt
            tail = dec.flush(cap - len(out) + 1)
            out.extend(tail)
            if len(out) > cap:
                raise ValueError(f"Decompressed MCP HTTP gzip response exceeded {cap} bytes limit")
            if not dec.eof:
                raise ValueError("Truncated or invalid gzip MCP HTTP response")
            remaining = dec.unused_data
    except zlib.error as exc:
        raise ValueError(f"Invalid gzip MCP HTTP response: {exc}") from exc
    return bytes(out)


def read_bounded_response(
    fp: Any,
    limit: int = MAX_HTTP_RESPONSE_BYTES,
    *,
    content_encoding: str | None = None,
) -> bytes:
    """Read at most `limit` bytes from an HTTPResponse, safely decompressing gzip within `limit`."""
    raw = fp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"MCP HTTP response exceeded {limit} bytes limit")
    if content_encoding is None:
        getheader = getattr(fp, "getheader", None)
        encoding = str(getheader("Content-Encoding") or "").strip().lower() if callable(getheader) else ""
    else:
        encoding = str(content_encoding or "").strip().lower()
    if raw and encoding:
        tokens = [tok.strip() for tok in encoding.split(",") if tok.strip()]
        if any(tok in ("gzip", "x-gzip") for tok in tokens):
            return decompress_gzip_bounded(raw, limit)
    return raw
