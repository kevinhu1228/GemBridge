#!/usr/bin/env python3
"""
Local Control Center (`GET /ui` + `/_local/api/*`) for GemBridge.

Security invariants:
- Strictly refuses ANY request that arrived through a proxy/tunnel (X-Forwarded-*,
  Forwarded, CF-*, Tailscale-*, Via, X-Real-IP, True-Client-IP, CDN-Loop) -> 404.
- Default mode is strictly loopback-only (`127.0.0.1` / `::1`, zero-login UX).
- Opt-in LAN mode (`TASK_GATEWAY_UI_ALLOW_LAN=1`) restricts non-loopback peers to
  validated private/Tailscale CIDRs + strict Host/Origin DNS-rebinding guards,
  requires master `TASK_GATEWAY_TOKEN` login into a per-app HttpOnly SameSite=Strict
  session cookie with per-session CSRF, dedicated login rate limiting, and instant
  invalidation on token rotation or logout.
- Never embeds raw TASK_GATEWAY_TOKEN in HTML or GET /_local/api/overview.
- Zero external fonts, scripts, or CDNs (per-render nonce CSP for <script>).
"""

from __future__ import annotations

import asyncio
import collections
from dataclasses import dataclass
import functools
import hashlib
import hmac
import html
import importlib.resources
import inspect
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import threading
import time
from typing import Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

try:
    from gateway import __version__ as _PKG_VERSION
    from gateway import config as _cfg
    from gateway.brand import BRAND_MARK_SVG as _BRAND_MARK_SVG
    from gateway.brand import FAVICON_HTML_HEAD_TAGS as _FAVICON_HTML_HEAD_TAGS
    from gateway.oauth_i18n import render_hub_oauth_callback_html
except Exception:
    try:
        from . import __version__ as _PKG_VERSION  # type: ignore[no-redef]
        from . import config as _cfg  # type: ignore[no-redef]
        from .brand import BRAND_MARK_SVG as _BRAND_MARK_SVG  # type: ignore[no-redef]
        from .brand import FAVICON_HTML_HEAD_TAGS as _FAVICON_HTML_HEAD_TAGS  # type: ignore[no-redef]
        from .oauth_i18n import render_hub_oauth_callback_html  # type: ignore[no-redef]
    except Exception:
        _PKG_VERSION = "0.12.5"
        _cfg = None  # type: ignore[assignment]
        _BRAND_MARK_SVG = ""
        _FAVICON_HTML_HEAD_TAGS = ""
        render_hub_oauth_callback_html = None  # type: ignore[assignment]

UI_DEFAULT_VERSION = str(_PKG_VERSION or "0.12.5")

_PROXY_HEADERS = (
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
    "cf-connecting-ip",
    "cf-ray",
    "tailscale-user-login",
    "tailscale-funnel-request",
    "via",
    "x-real-ip",
    "true-client-ip",
    "cdn-loop",
    "x-nginx-proxy",
    "x-original-forwarded-for",
    "fly-client-ip",
    "fastly-client-ip",
    "x-envoy-external-address",
)
_PROXY_HEADER_SET = frozenset(_PROXY_HEADERS)
_PROXY_HEADER_PREFIXES = ("x-forwarded-", "cf-", "tailscale-")

UI_SESSION_COOKIE_NAME = "gembridge_ui_sess"
UI_SESSION_TTL_SEC = 12 * 3600
UI_MAX_SESSIONS = 32
UI_LOGIN_WINDOW_S = 300.0
UI_LOGIN_MAX_FAILS = 8
UI_LOGIN_MAX_TRACKED_IPS = 256
_MAX_LOGIN_JSON_BYTES = 4096

_LAN_HOST_IP_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)
_SAFE_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_BRACKET_HOST_RE = re.compile(r"^\[([^\]]+)\](?::([0-9]{1,5}))?$")

_NO_STORE = {"Cache-Control": "no-store"}
_MAX_UI_JSON_BYTES = 1024 * 1024  # 1 MiB cap for local UI JSON POST bodies
_ACTIVE_UI_CSRF = ""

UI_SSE_MAX_SUBSCRIBERS = 16
UI_SSE_QUEUE_MAXSIZE = 8
UI_SSE_KEEPALIVE_SEC = 15.0
UI_SSE_DEBOUNCE_SEC = 0.15


def _strip_weak_etag(tag: str) -> str:
    s = tag.strip()
    if len(s) >= 2 and s[:2] in ("W/", "w/"):
        s = s[2:].strip()
    return s


def _etag_matches_if_none_match(etag: str, raw_header: str | None) -> bool:
    """RFC 9110 weak ETag match supporting '*', comma-separated tags, strong '\"...\"', and weak 'W/\"...\"'."""
    if not raw_header:
        return False
    cand_norm = _strip_weak_etag(etag)
    if not cand_norm:
        return False
    for part in raw_header.split(","):
        tok = part.strip()
        if not tok:
            continue
        if tok == "*":
            return True
        if _strip_weak_etag(tok) == cand_norm:
            return True
    return False


class UiEventBroadcaster:
    """Thread-safe bounded SSE notification broadcaster for `/ui` (`GET /_local/api/events`)."""

    def __init__(
        self,
        *,
        max_subscribers: int = UI_SSE_MAX_SUBSCRIBERS,
        queue_maxsize: int = UI_SSE_QUEUE_MAXSIZE,
    ) -> None:
        self.max_subscribers = max(1, int(max_subscribers))
        self.queue_maxsize = max(1, int(queue_maxsize))
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None]]] = []

    def _prune_closed_locked(self) -> None:
        if not self._subscribers:
            return
        self._subscribers = [(lp, q) for lp, q in self._subscribers if not lp.is_closed()]

    @staticmethod
    def _push_drop_oldest(q: asyncio.Queue[str | None], item: str | None) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass

    def _enqueue_on_loop(
        self,
        lp: asyncio.AbstractEventLoop,
        q: asyncio.Queue[str | None],
        item: str | None,
    ) -> None:
        if lp.is_closed():
            return
        try:
            lp.call_soon_threadsafe(self._push_drop_oldest, q, item)
        except RuntimeError:
            pass

    def subscribe(self) -> asyncio.Queue[str | None]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=self.queue_maxsize)
        evicted: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None]]] = []
        with self._lock:
            self._prune_closed_locked()
            while len(self._subscribers) >= self.max_subscribers:
                evicted.append(self._subscribers.pop(0))
            self._subscribers.append((loop, q))
        for ev_lp, ev_q in evicted:
            self._enqueue_on_loop(ev_lp, ev_q, None)
        return q

    def unsubscribe(self, q: asyncio.Queue[str | None]) -> None:
        with self._lock:
            self._subscribers = [(lp, sub_q) for lp, sub_q in self._subscribers if sub_q is not q]

    def subscriber_count(self) -> int:
        with self._lock:
            self._prune_closed_locked()
            return len(self._subscribers)

    def notify(self, reason: str = "state") -> int:
        clean_reason = str(reason or "state").strip()[:64] or "state"
        with self._lock:
            self._prune_closed_locked()
            targets = list(self._subscribers)
        for lp, q in targets:
            self._enqueue_on_loop(lp, q, clean_reason)
        return len(targets)

    def close_all(self) -> None:
        with self._lock:
            targets = list(self._subscribers)
            self._subscribers.clear()
        for lp, q in targets:
            self._enqueue_on_loop(lp, q, None)


def get_active_ui_csrf() -> str:
    """Return the active per-process UI CSRF token generated by build_local_ui_routes."""
    return _ACTIVE_UI_CSRF


def has_proxy_headers(request: Request) -> bool:
    """Return True if ANY reverse-proxy, Funnel, or Cloudflare Tunnel header is present."""
    for hk, _hv in request.headers.items():
        low = hk.lower()
        if low in _PROXY_HEADER_SET or low.startswith(_PROXY_HEADER_PREFIXES):
            return True
    return False


def _parse_peer_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    s = (raw or "").strip()
    if not s or len(s) > 64:
        return None
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _parse_host_header(raw_host: str) -> tuple[str, int | None, bool] | None:
    """Parse HTTP Host header into `(canonical_host, port_or_None, is_ip_literal)` safely."""
    s = (raw_host or "").strip()
    if not s or len(s) > 260:
        return None
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in (",", "/", "@", "\\", "*") for ch in s):
        return None
    low = s.lower()
    if low.startswith("["):
        m = _BRACKET_HOST_RE.fullmatch(low)
        if not m:
            return None
        ip_raw, port_raw = m.group(1), m.group(2)
        try:
            addr = ipaddress.ip_address(ip_raw)
        except ValueError:
            return None
        if not isinstance(addr, ipaddress.IPv6Address):
            return None
        port: int | None = None
        if port_raw is not None:
            port = int(port_raw)
            if not (1 <= port <= 65535):
                return None
        return f"[{addr}]", port, True
    if low.count(":") > 1:
        return None
    port = None
    host_part = low
    if ":" in low:
        host_part, port_raw = low.split(":", 1)
        if not port_raw.isdigit():
            return None
        port = int(port_raw)
        if not (1 <= port <= 65535):
            return None
    host_part = host_part.rstrip(".")
    if not host_part:
        return None
    try:
        addr4 = ipaddress.ip_address(host_part)
        if isinstance(addr4, ipaddress.IPv4Address):
            return str(addr4), port, True
        return None
    except ValueError:
        pass
    if not _SAFE_HOSTNAME_RE.fullmatch(host_part):
        return None
    return host_part, port, False


def _detect_local_hostnames() -> frozenset[str]:
    names: set[str] = set()
    try:
        hn = (socket.gethostname() or "").strip().lower().rstrip(".")
        if hn and _SAFE_HOSTNAME_RE.fullmatch(hn) and hn != "localhost":
            names.add(hn)
            short = hn.split(".", 1)[0]
            if short and _SAFE_HOSTNAME_RE.fullmatch(short) and short != "localhost":
                names.add(short)
                names.add(f"{short}.local")
    except OSError:
        pass
    return frozenset(names)


def _extract_bearer_token(auth_header: str) -> str:
    s = (auth_header or "").strip()
    if len(s) >= 7 and s[:6].lower() == "bearer" and s[6].isspace():
        return s[7:].strip()
    return ""


def _token_fingerprint(tok: str) -> bytes:
    return hashlib.sha256(tok.encode("utf-8")).digest()


@dataclass
class _UiSession:
    csrf: str
    token_fp: bytes
    peer_ip: str
    created_at: float
    expires_at: float


class UiAccessGuard:
    """
    Unified per-instance access controller for `/ui` and ALL `/_local/api/*` routes.

    Enforces:
    1. Proxy/tunnel header kill-switch (-> 404 before peer classification).
    2. Peer IP classification (loopback zero-login vs opt-in private/Tailscale LAN CIDR).
    3. Strict Host & Origin/Referer/Sec-Fetch-Site DNS-rebinding & CSRF defenses.
    4. Per-instance in-memory LAN session cookies with instant token-rotation invalidation.
    5. Dedicated per-IP login failure rate-limit bucket isolated from API Bearer auth.
    """

    def __init__(
        self,
        *,
        bind_port: int,
        api_token: str | Callable[[], str],
        process_csrf: str,
        ui_allow_lan: bool = False,
        ui_allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        ui_allowed_hosts: tuple[str, ...] = (),
        session_ttl_sec: int = UI_SESSION_TTL_SEC,
        max_sessions: int = UI_MAX_SESSIONS,
    ) -> None:
        self.bind_port = int(bind_port)
        self._api_token = api_token
        self.process_csrf = process_csrf
        self.ui_allow_lan = bool(ui_allow_lan)
        if ui_allowed_cidrs:
            self.ui_allowed_cidrs = tuple(ui_allowed_cidrs)
        elif self.ui_allow_lan:
            self.ui_allowed_cidrs = _LAN_HOST_IP_NETS
        else:
            self.ui_allowed_cidrs = ()
        self.ui_allowed_hosts = frozenset(h.strip().lower().rstrip(".") for h in ui_allowed_hosts if h and h.strip())
        self._local_hostnames = _detect_local_hostnames()
        self.session_ttl_sec = max(60, int(session_ttl_sec))
        self.max_sessions = max(1, int(max_sessions))
        self._lock = threading.Lock()
        self._sessions: collections.OrderedDict[bytes, _UiSession] = collections.OrderedDict()
        self._login_fails: collections.OrderedDict[str, collections.deque[float]] = collections.OrderedDict()

    def get_api_token(self) -> str:
        tok = self._api_token() if callable(self._api_token) else self._api_token
        return str(tok or "").strip()

    def _validate_lan_host(self, raw_host: str) -> str | None:
        parsed = _parse_host_header(raw_host)
        if parsed is None:
            return None
        host_canon, port, is_ip = parsed
        if port is not None and port != self.bind_port:
            return None
        if is_ip:
            ip_text = host_canon[1:-1] if host_canon.startswith("[") else host_canon
            addr = _parse_peer_ip(ip_text)
            if addr is None:
                return None
            # Reject loopback, wildcard (0.0.0.0/::), multicast, link-local, or public IPs for LAN peers.
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
                return None
            if not any(addr.version == net.version and addr in net for net in _LAN_HOST_IP_NETS):
                return None
        else:
            if host_canon == "localhost":
                return None
            if host_canon not in self._local_hostnames and host_canon not in self.ui_allowed_hosts:
                return None
        return f"{host_canon}:{port}" if port is not None else host_canon

    def classify_request(self, request: Request) -> tuple[str, str, str] | None:
        """
        Return `(mode, peer_ip, validated_host)` or `None` (caller must return 404).
        `mode` is `"loopback"` or `"lan"`.
        """
        if has_proxy_headers(request):
            return None
        peer_raw = request.client.host if request.client else ""
        peer_addr = _parse_peer_ip(peer_raw)
        if peer_addr is None:
            return None
        peer_str = str(peer_addr)
        raw_host = (request.headers.get("host") or "").strip()

        if peer_addr.is_loopback:
            host_low = raw_host.lower()
            allowed_hosts = {
                "127.0.0.1",
                f"127.0.0.1:{self.bind_port}",
                "localhost",
                f"localhost:{self.bind_port}",
                "[::1]",
                f"[::1]:{self.bind_port}",
            }
            if host_low not in allowed_hosts:
                return None
            return "loopback", peer_str, host_low

        if not self.ui_allow_lan:
            return None
        if not any(peer_addr.version == net.version and peer_addr in net for net in self.ui_allowed_cidrs):
            return None
        validated_host = self._validate_lan_host(raw_host)
        if validated_host is None:
            return None
        return "lan", peer_str, validated_host

    def validate_origin(self, request: Request, mode: str, validated_host: str) -> bool:
        sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch == "cross-site":
            return False
        if mode == "loopback":
            return _is_valid_local_origin(request, self.bind_port)
        scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
        expected = f"{scheme}://{validated_host}"
        origin = (request.headers.get("origin") or "").strip().rstrip("/").lower()
        if origin:
            return origin == expected
        referer = (request.headers.get("referer") or "").strip().lower()
        return referer == expected or referer.startswith(expected + "/")

    def get_valid_session(self, request: Request) -> _UiSession | None:
        raw_sid = (request.cookies.get(UI_SESSION_COOKIE_NAME) or "").strip()
        if not raw_sid or len(raw_sid) > 256:
            return None
        cur_tok = self.get_api_token()
        if not cur_tok:
            return None
        cur_fp = _token_fingerprint(cur_tok)
        sid_key = hashlib.sha256(raw_sid.encode("utf-8")).digest()
        now = time.monotonic()
        with self._lock:
            sess = self._sessions.get(sid_key)
            if sess is None:
                return None
            if now >= sess.expires_at or not hmac.compare_digest(sess.token_fp, cur_fp):
                self._sessions.pop(sid_key, None)
                return None
            self._sessions.move_to_end(sid_key)
            return sess

    def create_session(self, peer_ip: str, api_token_val: str) -> tuple[str, _UiSession]:
        raw_sid = secrets.token_urlsafe(32)
        sid_key = hashlib.sha256(raw_sid.encode("utf-8")).digest()
        now = time.monotonic()
        sess = _UiSession(
            csrf=secrets.token_urlsafe(32),
            token_fp=_token_fingerprint(api_token_val),
            peer_ip=peer_ip,
            created_at=now,
            expires_at=now + self.session_ttl_sec,
        )
        with self._lock:
            expired = [k for k, v in self._sessions.items() if now >= v.expires_at]
            for k in expired:
                self._sessions.pop(k, None)
            while len(self._sessions) >= self.max_sessions:
                self._sessions.popitem(last=False)
            self._sessions[sid_key] = sess
        return raw_sid, sess

    def revoke_session(self, request: Request) -> bool:
        raw_sid = (request.cookies.get(UI_SESSION_COOKIE_NAME) or "").strip()
        if not raw_sid or len(raw_sid) > 256:
            return False
        sid_key = hashlib.sha256(raw_sid.encode("utf-8")).digest()
        with self._lock:
            return self._sessions.pop(sid_key, None) is not None

    def set_session_cookie(self, response: Response, request: Request, raw_sid: str) -> None:
        is_https = (request.url.scheme or "").lower() == "https"
        response.set_cookie(
            key=UI_SESSION_COOKIE_NAME,
            value=raw_sid,
            max_age=self.session_ttl_sec,
            path="/",
            httponly=True,
            samesite="strict",
            secure=is_https,
        )

    def clear_session_cookie(self, response: Response, request: Request) -> None:
        is_https = (request.url.scheme or "").lower() == "https"
        response.set_cookie(
            key=UI_SESSION_COOKIE_NAME,
            value="",
            max_age=0,
            path="/",
            httponly=True,
            samesite="strict",
            secure=is_https,
        )

    def _prune_login_fails_locked(self, now: float, peer_ip: str) -> collections.deque[float] | None:
        dq = self._login_fails.get(peer_ip)
        if dq is not None:
            while dq and (now - dq[0]) > UI_LOGIN_WINDOW_S:
                dq.popleft()
            if not dq:
                self._login_fails.pop(peer_ip, None)
                dq = None
            else:
                self._login_fails.move_to_end(peer_ip)
        while len(self._login_fails) > UI_LOGIN_MAX_TRACKED_IPS:
            self._login_fails.popitem(last=False)
        return dq

    def is_login_rate_limited(self, peer_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            dq = self._prune_login_fails_locked(now, peer_ip)
            if dq is not None and len(dq) >= UI_LOGIN_MAX_FAILS:
                retry_after = max(1, int(UI_LOGIN_WINDOW_S - (now - dq[0])) + 1)
                return True, retry_after
            return False, 0

    def record_login_failure(self, peer_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._login_fails.get(peer_ip)
            if dq is None:
                dq = collections.deque()
                self._login_fails[peer_ip] = dq
            dq.append(now)
            self._login_fails.move_to_end(peer_ip)
            self._prune_login_fails_locked(now, peer_ip)

    def clear_login_failures(self, peer_ip: str) -> None:
        with self._lock:
            self._login_fails.pop(peer_ip, None)

    def guard(
        self,
        request: Request,
        *,
        require_csrf: bool = False,
        allow_loopback_bearer: bool = False,
        allow_csrf: bool = True,
    ) -> tuple[Response | None, str, str]:
        """
        Enforce unified access policy for `/_local/api/*` endpoints.
        Returns `(blocked_response_or_None, peer_ip, mode)`.
        """
        cls = self.classify_request(request)
        if cls is None:
            return Response(status_code=404), "", ""
        mode, peer_str, validated_host = cls

        if mode == "loopback":
            if not require_csrf:
                return None, peer_str, mode
            if allow_loopback_bearer:
                tok = _extract_bearer_token(request.headers.get("authorization", ""))
                cur_tok = self.get_api_token()
                if tok and cur_tok and hmac.compare_digest(tok, cur_tok):
                    return None, peer_str, mode
            if allow_csrf:
                if not self.validate_origin(request, mode, validated_host):
                    return JSONResponse({"ok": False, "error": "Invalid local origin", "error_code": "csrf_invalid"}, status_code=403, headers=_NO_STORE), peer_str, mode
                got = (
                    request.headers.get("x-gembridge-ui-csrf")
                    or request.headers.get("x-gembridge-csrf")
                    or ""
                ).strip()
                if got and hmac.compare_digest(got, self.process_csrf):
                    return None, peer_str, mode
            return JSONResponse({"ok": False, "error": "Invalid UI CSRF token", "error_code": "csrf_invalid"}, status_code=403, headers=_NO_STORE), peer_str, mode

        # Non-loopback LAN peer: authenticate session FIRST (401), then Origin + per-session CSRF (403).
        sess = self.get_valid_session(request)
        if sess is None:
            resp = JSONResponse(
                {"ok": False, "error": "Authentication required", "error_code": "auth_required", "auth_required": True},
                status_code=401,
                headers=_NO_STORE,
            )
            if request.cookies.get(UI_SESSION_COOKIE_NAME):
                self.clear_session_cookie(resp, request)
            return resp, peer_str, mode
        if not require_csrf:
            return None, peer_str, mode
        if allow_csrf:
            if not self.validate_origin(request, mode, validated_host):
                return JSONResponse({"ok": False, "error": "Invalid UI origin", "error_code": "csrf_invalid"}, status_code=403, headers=_NO_STORE), peer_str, mode
            got = (
                request.headers.get("x-gembridge-ui-csrf")
                or request.headers.get("x-gembridge-csrf")
                or ""
            ).strip()
            if got and hmac.compare_digest(got, sess.csrf):
                return None, peer_str, mode
        return JSONResponse({"ok": False, "error": "Invalid UI CSRF token", "error_code": "csrf_invalid"}, status_code=403, headers=_NO_STORE), peer_str, mode


def is_strict_local_request(request: Request, bind_port: int) -> bool:
    """Return True ONLY for direct local loopback browser connections (never via Funnel/Cloudflare/proxy)."""
    if has_proxy_headers(request):
        return False
    peer_addr = _parse_peer_ip(request.client.host if request.client else "")
    if peer_addr is None or not peer_addr.is_loopback:
        return False
    host = (request.headers.get("host") or "").strip().lower()
    allowed_hosts = {
        "127.0.0.1",
        f"127.0.0.1:{bind_port}",
        "localhost",
        f"localhost:{bind_port}",
        "[::1]",
        f"[::1]:{bind_port}",
    }
    return host in allowed_hosts


def _is_valid_local_origin(request: Request, bind_port: int) -> bool:
    if (request.headers.get("sec-fetch-site") or "").strip().lower() == "cross-site":
        return False
    allowed_origins = {
        f"http://127.0.0.1:{bind_port}",
        f"http://localhost:{bind_port}",
        f"http://[::1]:{bind_port}",
    }
    origin = (request.headers.get("origin") or "").strip().rstrip("/").lower()
    if origin:
        return origin in allowed_origins
    referer = (request.headers.get("referer") or "").strip().lower()
    return any(referer.startswith(o + "/") or referer == o for o in allowed_origins)


def _load_locale_dir_from_path(locales_dir: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not locales_dir.is_dir():
        return out
    for p in sorted(locales_dir.glob("*.json")):
        if not p.is_file():
            continue
        parsed = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            out[p.stem] = parsed
    return out


def _load_locale_dir_from_resources() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    try:
        locales_res = importlib.resources.files("gateway").joinpath("ui_assets", "locales")
        if not locales_res.is_dir():
            return out
        entries = sorted(locales_res.iterdir(), key=lambda x: getattr(x, "name", ""))
        for entry in entries:
            name = getattr(entry, "name", "")
            if not name.endswith(".json") or not entry.is_file():
                continue
            parsed = json.loads(entry.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                out[name[:-5]] = parsed
    except (FileNotFoundError, NotADirectoryError, OSError):
        return {}
    return out


def _serialize_locales_js(locales: dict[str, Any]) -> str:
    """Serialize UI locale dict to a safe inline JS statement immune to </script> breakout."""
    raw_json = json.dumps(locales, ensure_ascii=False, separators=(",", ":"))
    safe_json = (
        raw_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return f"const I18N_LOCALES = {safe_json};"


@functools.lru_cache(maxsize=1)
def _load_ui_assets() -> tuple[str, str, str, str, dict[str, dict[str, Any]]]:
    """Load modular UI assets & locales/*.json from adjacent ui_assets/ first, falling back to importlib.resources."""
    names = ("console.html", "console.css", "i18n.js", "app.js")
    local_dir = Path(__file__).resolve().parent / "ui_assets"
    if (local_dir / "console.html").is_file():
        texts = tuple((local_dir / n).read_text(encoding="utf-8") for n in names)
        locales = _load_locale_dir_from_path(local_dir / "locales")
        if not locales:
            locales = _load_locale_dir_from_resources()
        return (*texts, locales)  # type: ignore[return-value]
    pkg_dir = importlib.resources.files("gateway").joinpath("ui_assets")
    texts = tuple(pkg_dir.joinpath(n).read_text(encoding="utf-8") for n in names)
    locales = _load_locale_dir_from_resources()
    return (*texts, locales)  # type: ignore[return-value]


@functools.lru_cache(maxsize=1)
def _get_assembled_template() -> str:
    """Assemble static HTML/CSS/JS shell once, keeping only per-render CSRF, auth hidden attr & CSP nonce placeholders."""
    html_tmpl, css_text, i18n_js, app_js, locales = _load_ui_assets()
    short_ver = "v" + UI_DEFAULT_VERSION.split("-", 1)[0]
    locales_js = _serialize_locales_js(locales)
    return (
        html_tmpl
        .replace("__FAVICON_HEAD_TAGS__", _FAVICON_HTML_HEAD_TAGS)
        .replace("__BRAND_MARK_SVG__", _BRAND_MARK_SVG)
        .replace("__CONSOLE_CSS__", css_text)
        .replace("__I18N_LOCALES_JS__", locales_js)
        .replace("__I18N_JS__", i18n_js)
        .replace("__APP_JS__", app_js)
        .replace("__SHORT_VERSION__", short_ver)
        .replace("__DEFAULT_VERSION_JSON__", json.dumps(UI_DEFAULT_VERSION))
    )


def _render_dashboard_html(
    ui_csrf: str,
    *,
    csp_nonce: str | None = None,
    auth_required: bool = False,
    access_mode: str = "loopback",
) -> str:
    """Render single-HTML console with active CSRF token, auth boot state, and per-render script CSP nonce."""
    nonce = csp_nonce if csp_nonce is not None else secrets.token_urlsafe(16)
    app_shell_hidden = " hidden" if auth_required else ""
    return (
        _get_assembled_template()
        .replace("__APP_SHELL_HIDDEN_ATTR__", app_shell_hidden)
        .replace("__UI_CSRF_JSON__", json.dumps(ui_csrf))
        .replace("__UI_AUTH_REQUIRED_JSON__", json.dumps(bool(auth_required)))
        .replace("__UI_ACCESS_MODE_JSON__", json.dumps("lan" if access_mode == "lan" else "loopback"))
        .replace("__CSP_NONCE__", nonce)
    )


_JSONC_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/')
_JSONC_COMMA_RE = re.compile(r'"(?:\\.|[^"\\])*"|,\s*(?=[}\]])')


def _strip_jsonc(text: str) -> str:
    """Strip // comments, /* */ comments, and trailing commas outside JSON string literals."""
    no_comments = _JSONC_COMMENT_RE.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)
    return _JSONC_COMMA_RE.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", no_comments)


def _prepare_raw_hub_upsert_payload(
    raw_json: str,
    *,
    req_mode: str = "",
    req_ro: bool | None = None,
) -> tuple[dict[str, Any], bool]:
    """
    Parse pasted JSON/JSONC into a validated hub_upsert dict without brittle client-side parsing.
    Returns `(normalized_payload_dict, is_multi_server_doc)`.
    """
    raw = raw_json.strip()
    if not raw:
        raise ValueError("Empty JSON payload")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        try:
            parsed = json.loads(_strip_jsonc(raw))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON/JSONC: {exc.msg} (line {exc.lineno}, col {exc.colno})") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JSON payload must be an object")

    if (
        isinstance(parsed.get("mcpServers"), dict)
        or isinstance(parsed.get("servers"), dict)
        or isinstance(parsed.get("mcp_servers"), dict)
    ):
        return parsed, True

    # Single server object {name, command/url, ...}
    if (
        isinstance(parsed.get("command"), str)
        or any(isinstance(parsed.get(k), str) and parsed.get(k).strip() for k in ("url", "serverUrl", "httpUrl"))
        or isinstance(parsed.get("name"), str)
    ):
        single = dict(parsed)
        single.setdefault("preserve_existing_env", False)
        single.setdefault("preserve_existing_headers", False)
        if req_mode in ("direct", "catalog") and "mode" not in single:
            single["mode"] = req_mode
        if isinstance(req_ro, bool) and "read_only" not in single:
            single["read_only"] = req_ro
        return single, False

    # Bare map of server entries: {"memory": {"command": "npx", ...}} or {"monid": {"url": "https://..."}}
    if any(
        isinstance(v, dict)
        and (
            isinstance(v.get("command"), str)
            or any(isinstance(v.get(k), str) and v.get(k).strip() for k in ("url", "serverUrl", "httpUrl"))
        )
        for v in parsed.values()
    ):
        return {"mcpServers": parsed}, True

    return parsed, False


async def _invoke_cb(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Invoke a sync or async callback safely without blocking the event loop."""
    if inspect.iscoroutinefunction(fn):
        return await fn(*args, **kwargs)
    res = await asyncio.to_thread(fn, *args, **kwargs)
    if inspect.isawaitable(res):
        return await res
    return res


async def _read_json_object(
    request: Request,
    *,
    max_bytes: int = _MAX_UI_JSON_BYTES,
) -> tuple[dict[str, Any] | None, Response | None]:
    cl_hdr = request.headers.get("content-length")
    if cl_hdr:
        try:
            if int(cl_hdr) > max_bytes:
                return None, JSONResponse(
                    {"ok": False, "error": f"Request body exceeds {max_bytes} bytes", "error_code": "body_invalid"},
                    status_code=413,
                    headers=_NO_STORE,
                )
        except ValueError:
            pass

    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            return None, JSONResponse(
                {"ok": False, "error": f"Request body exceeds {max_bytes} bytes", "error_code": "body_invalid"},
                status_code=413,
                headers=_NO_STORE,
            )
        buf.extend(chunk)

    if not buf or not bytes(buf).strip():
        return {}, None
    try:
        obj = json.loads(buf.decode("utf-8"))
    except Exception:
        return None, JSONResponse({"ok": False, "error": "Invalid JSON body", "error_code": "body_invalid"}, status_code=400, headers=_NO_STORE)
    if not isinstance(obj, dict):
        return None, JSONResponse({"ok": False, "error": "JSON body must be an object", "error_code": "body_invalid"}, status_code=400, headers=_NO_STORE)
    return obj, None


def _result_response(res: Any, *, default_error_status: int = 400) -> JSONResponse:
    if isinstance(res, dict):
        out = dict(res)
        explicit_status = out.pop("status_code", None)
        ok = bool(out.setdefault("ok", True))
        status = int(explicit_status) if isinstance(explicit_status, int) else (200 if ok else default_error_status)
        return JSONResponse(out, status_code=status, headers=_NO_STORE)
    return JSONResponse({"ok": True, "result": res}, status_code=200, headers=_NO_STORE)


def build_local_ui_routes(
    *,
    bind_port: int,
    api_token: str | Callable[[], str],
    get_overview: Callable[[], dict[str, Any]],
    set_writes_paused: Callable[[bool], bool],
    cancel_job: Callable[[str], Awaitable[dict[str, Any]]],
    get_job_output: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    revoke_all_oauth: Callable[[], int],
    audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
    update_config: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    browse_fs: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    write_proc: Callable[[str, str, bool], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    stop_proc: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    diff_checkpoint: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    restore_checkpoint: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_discover: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_upsert: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_import: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_toggle: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_refresh: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_delete: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_batch: Callable[[dict[str, Any]], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_oauth_start: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_oauth_clear: Callable[[str], Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
    hub_oauth_callback: Callable[[str, str, str, str, str], Awaitable[tuple[int, str]] | tuple[int, str]] | None = None,
    ui_allow_lan: bool = False,
    ui_allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
    ui_allowed_hosts: tuple[str, ...] = (),
    guard_out: list[UiAccessGuard] | None = None,
    ui_events: UiEventBroadcaster | None = None,
    shutdown_event: asyncio.Event | None = None,
    sse_keepalive_sec: float = UI_SSE_KEEPALIVE_SEC,
    sse_debounce_sec: float = UI_SSE_DEBOUNCE_SEC,
) -> list[Route]:
    """Build Local Control Center & local/LAN control API routes."""
    global _ACTIVE_UI_CSRF
    ui_csrf = secrets.token_urlsafe(32)
    _ACTIVE_UI_CSRF = ui_csrf
    broadcaster = ui_events if ui_events is not None else UiEventBroadcaster()
    keepalive_s = max(0.05, float(sse_keepalive_sec))
    debounce_s = max(0.0, float(sse_debounce_sec))
    # Eagerly warm asset assembly cache so missing/corrupt assets fail fast at startup.
    _get_assembled_template()

    ui_guard = UiAccessGuard(
        bind_port=bind_port,
        api_token=api_token,
        process_csrf=ui_csrf,
        ui_allow_lan=ui_allow_lan,
        ui_allowed_cidrs=ui_allowed_cidrs,
        ui_allowed_hosts=ui_allowed_hosts,
    )
    if guard_out is not None:
        guard_out.clear()
        guard_out.append(ui_guard)

    def _guard_local(request: Request, *, require_csrf: bool = False) -> tuple[Response | None, str, str]:
        _ = ui_csrf  # keep closure variable visible for _extract_local_ui_csrf multi-app isolation
        return ui_guard.guard(request, require_csrf=require_csrf, allow_loopback_bearer=False)

    def _not_configured(feature: str) -> JSONResponse:
        return JSONResponse(
            {"ok": False, "error": f"Feature not enabled on this gateway instance: {feature}"},
            status_code=501,
            headers=_NO_STORE,
        )

    async def handle_ui(request: Request) -> Response:
        cls = ui_guard.classify_request(request)
        if cls is None:
            return Response(status_code=404)
        mode, _peer_str, _validated_host = cls
        csp_nonce = secrets.token_urlsafe(16)
        clear_stale_cookie = False
        if mode == "loopback":
            rendered_csrf = ui_csrf
            auth_required = False
        else:
            sess = ui_guard.get_valid_session(request)
            if sess is not None:
                rendered_csrf = sess.csrf
                auth_required = False
            else:
                rendered_csrf = ""
                auth_required = True
                clear_stale_cookie = bool(request.cookies.get(UI_SESSION_COOKIE_NAME))
        rendered_html = _render_dashboard_html(
            rendered_csrf,
            csp_nonce=csp_nonce,
            auth_required=auth_required,
            access_mode=mode,
        )
        resp = HTMLResponse(
            rendered_html,
            status_code=200,
            headers={
                "Cache-Control": "no-store",
                "Vary": "Cookie",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": (
                    f"default-src 'self'; "
                    f"script-src 'self' 'nonce-{csp_nonce}'; "
                    f"style-src 'self' 'unsafe-inline'; "
                    f"img-src 'self' data:; "
                    f"form-action 'self'; "
                    f"frame-ancestors 'none'; "
                    f"base-uri 'none'"
                ),
            },
        )
        if clear_stale_cookie:
            ui_guard.clear_session_cookie(resp, request)
        return resp

    async def handle_auth_login(request: Request) -> Response:
        cls = ui_guard.classify_request(request)
        if cls is None:
            return Response(status_code=404)
        mode, peer_str, validated_host = cls
        if not ui_guard.validate_origin(request, mode, validated_host):
            return JSONResponse({"ok": False, "error": "Invalid UI origin", "error_code": "csrf_invalid"}, status_code=403, headers=_NO_STORE)
        body, err = await _read_json_object(request, max_bytes=_MAX_LOGIN_JSON_BYTES)
        if err is not None:
            return err
        if mode == "loopback":
            return JSONResponse({"ok": True, "mode": "loopback", "csrf": ui_csrf}, headers=_NO_STORE)

        limited, retry_after = ui_guard.is_login_rate_limited(peer_str)
        if limited:
            audit_event(peer_str, "POST", "/_local/api/auth/login", 429, {"reason": "ui_auth_rate_limited"})
            return JSONResponse(
                {
                    "ok": False,
                    "error": "Too many failed login attempts. Try again later.",
                    "error_code": "rate_limited",
                },
                status_code=429,
                headers={**_NO_STORE, "Retry-After": str(retry_after)},
            )

        cur_tok = ui_guard.get_api_token()
        if not cur_tok:
            audit_event(peer_str, "POST", "/_local/api/auth/login", 503, {"reason": "token_not_configured"})
            return JSONResponse(
                {
                    "ok": False,
                    "error": "LAN UI login unavailable until TASK_GATEWAY_TOKEN is configured on the host.",
                    "error_code": "setup_required",
                },
                status_code=503,
                headers=_NO_STORE,
            )

        raw_tok = (body or {}).get("token")
        cand_tok = raw_tok.strip() if isinstance(raw_tok, str) else ""
        if not cand_tok or not hmac.compare_digest(cand_tok, cur_tok):
            ui_guard.record_login_failure(peer_str)
            audit_event(peer_str, "POST", "/_local/api/auth/login", 401, {"reason": "invalid_token"})
            return JSONResponse(
                {"ok": False, "error": "Invalid access token", "error_code": "invalid_token"},
                status_code=401,
                headers=_NO_STORE,
            )

        ui_guard.clear_login_failures(peer_str)
        raw_sid, sess = ui_guard.create_session(peer_str, cur_tok)
        audit_event(peer_str, "POST", "/_local/api/auth/login", 200, {"mode": "lan"})
        resp = JSONResponse(
            {"ok": True, "mode": "lan", "csrf": sess.csrf, "expires_in": ui_guard.session_ttl_sec},
            status_code=200,
            headers=_NO_STORE,
        )
        ui_guard.set_session_cookie(resp, request, raw_sid)
        return resp

    async def handle_auth_logout(request: Request) -> Response:
        blocked, peer_str, mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        revoked = ui_guard.revoke_session(request) if mode == "lan" else False
        audit_event(peer_str, "POST", "/_local/api/auth/logout", 200, {"mode": mode, "revoked": revoked})
        resp = JSONResponse({"ok": True}, status_code=200, headers=_NO_STORE)
        ui_guard.clear_session_cookie(resp, request)
        return resp

    async def handle_overview(request: Request) -> Response:
        blocked, _peer_str, _mode = _guard_local(request, require_csrf=False)
        if blocked is not None:
            return blocked
        data = await _invoke_cb(get_overview)
        raw_bytes = json.dumps(
            data,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        etag = f'"{hashlib.sha256(raw_bytes).hexdigest()[:32]}"'
        if _etag_matches_if_none_match(etag, request.headers.get("if-none-match")):
            return Response(
                status_code=304,
                headers={"ETag": etag, "Cache-Control": "no-store"},
            )
        return Response(
            content=raw_bytes,
            status_code=200,
            media_type="application/json",
            headers={"ETag": etag, "Cache-Control": "no-store"},
        )

    async def handle_events(request: Request) -> Response:
        blocked, _peer_str, mode = _guard_local(request, require_csrf=False)
        if blocked is not None:
            return blocked
        if (request.headers.get("sec-fetch-site") or "").strip().lower() == "cross-site":
            return JSONResponse(
                {"ok": False, "error": "Cross-site event stream forbidden", "error_code": "csrf_invalid"},
                status_code=403,
                headers=_NO_STORE,
            )

        q = broadcaster.subscribe()

        async def _event_stream():
            try:
                yield ": connected\n\n"
                while True:
                    if shutdown_event is not None and shutdown_event.is_set():
                        break
                    if await request.is_disconnected():
                        break
                    if mode == "lan" and ui_guard.get_valid_session(request) is None:
                        break
                    get_task = asyncio.create_task(q.get())
                    wait_tasks: list[asyncio.Task[Any]] = [get_task]
                    shut_task: asyncio.Task[Any] | None = None
                    if shutdown_event is not None:
                        shut_task = asyncio.create_task(shutdown_event.wait())
                        wait_tasks.append(shut_task)
                    done: set[asyncio.Task[Any]] = set()
                    try:
                        done, pending = await asyncio.wait(
                            wait_tasks,
                            timeout=keepalive_s,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        for t in pending:
                            t.cancel()
                        if pending:
                            await asyncio.gather(*pending, return_exceptions=True)
                    except BaseException:
                        for t in wait_tasks:
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(*wait_tasks, return_exceptions=True)
                        raise

                    if shut_task is not None and shut_task in done:
                        break
                    if get_task not in done:
                        if await request.is_disconnected():
                            break
                        if mode == "lan" and ui_guard.get_valid_session(request) is None:
                            break
                        yield ": ping\n\n"
                        continue

                    reason = get_task.result()
                    if reason is None:
                        break

                    # Coalesce burst mutations (~150ms) into a single SSE refresh event
                    if debounce_s > 0.0:
                        deadline = time.monotonic() + debounce_s
                        while True:
                            rem = deadline - time.monotonic()
                            if rem <= 0.0:
                                break
                            if shutdown_event is not None and shutdown_event.is_set():
                                reason = None
                                break
                            try:
                                next_reason = await asyncio.wait_for(q.get(), timeout=rem)
                            except asyncio.TimeoutError:
                                break
                            if next_reason is None:
                                reason = None
                                break
                            reason = next_reason
                        if reason is None:
                            break

                    payload = json.dumps({"reason": reason}, separators=(",", ":"))
                    yield f"event: refresh\ndata: {payload}\n\n"
            except asyncio.CancelledError:
                raise
            finally:
                broadcaster.unsubscribe(q)

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store, no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    async def handle_pause(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        paused = bool((body or {}).get("paused", False))
        cur = await _invoke_cb(set_writes_paused, paused)
        audit_event(peer_str, "POST", "/_local/api/pause", 200, {"writes_paused": bool(cur)})
        broadcaster.notify("pause")
        return JSONResponse({"ok": True, "writes_paused": bool(cur)}, headers=_NO_STORE)

    async def handle_token(request: Request) -> Response:
        blocked, peer_str, mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        tok = api_token() if callable(api_token) else api_token
        audit_event(peer_str, "POST", "/_local/api/token", 200, {"action": "copied_local", "mode": mode})
        return JSONResponse({"ok": True, "token": tok}, headers=_NO_STORE)

    async def handle_job_output(request: Request) -> Response:
        blocked, _peer_str, _mode = _guard_local(request, require_csrf=False)
        if blocked is not None:
            return blocked
        if get_job_output is None:
            return _not_configured("get_job_output")
        jid = (request.path_params.get("job_id") or "").strip()
        if not jid:
            return JSONResponse({"ok": False, "error": "Missing job_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(get_job_output, jid)
        return _result_response(res, default_error_status=404)

    async def handle_cancel_job(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        jid = (request.path_params.get("job_id") or "").strip()
        if not jid:
            return JSONResponse({"ok": False, "error": "Missing job_id"}, status_code=400, headers=_NO_STORE)
        try:
            sig = inspect.signature(cancel_job)
            accepts_peer = (
                len(sig.parameters) >= 2
                and any(
                    p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.POSITIONAL_ONLY)
                    for p in list(sig.parameters.values())[1:2]
                )
            )
        except (TypeError, ValueError):
            accepts_peer = False
        res = await (_invoke_cb(cancel_job, jid, peer_str) if accepts_peer else _invoke_cb(cancel_job, jid))
        resp = _result_response(res, default_error_status=404)
        if resp.status_code < 400:
            broadcaster.notify("job")
        return resp

    async def handle_revoke_oauth(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        revoked = await _invoke_cb(revoke_all_oauth)
        audit_event(peer_str, "POST", "/_local/api/oauth/revoke", 200, {"revoked_tokens": revoked})
        broadcaster.notify("oauth")
        return JSONResponse({"ok": True, "revoked_tokens": revoked}, headers=_NO_STORE)

    async def handle_update_config(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if update_config is None:
            return _not_configured("update_config")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(update_config, payload)
        except ValueError as exc:
            audit_event(peer_str, "POST", "/_local/api/config", 400, {"keys": sorted(payload.keys()), "error": str(exc)})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        except OSError as exc:
            audit_event(peer_str, "POST", "/_local/api/config", 500, {"keys": sorted(payload.keys()), "error": str(exc)})
            return JSONResponse({"ok": False, "error": f"Filesystem error while saving config: {exc}"}, status_code=500, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        audit_meta: dict[str, Any] = {"keys": sorted(payload.keys())}
        if "security_profile" in payload:
            audit_meta["security_profile"] = str(payload["security_profile"])
        audit_event(peer_str, "POST", "/_local/api/config", resp.status_code, audit_meta)
        if resp.status_code < 400:
            broadcaster.notify("config")
        return resp

    async def handle_browse_fs(request: Request) -> Response:
        blocked, _peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if browse_fs is None:
            return _not_configured("browse_fs")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        raw_path = str((body or {}).get("path") or "")
        try:
            res = await _invoke_cb(browse_fs, raw_path)
        except (ValueError, OSError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        return _result_response(res, default_error_status=400)

    async def handle_write_proc(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if write_proc is None:
            return _not_configured("write_proc")
        proc_id = (request.path_params.get("proc_id") or "").strip()
        if not proc_id:
            return JSONResponse({"ok": False, "error": "Missing proc_id"}, status_code=400, headers=_NO_STORE)
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        text = str(payload.get("input") if "input" in payload else payload.get("data", ""))
        send_ctrl_c = bool(payload.get("send_ctrl_c", False))
        try:
            res = await _invoke_cb(write_proc, proc_id, text, send_ctrl_c)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/procs/{proc_id}/write", resp.status_code, {"proc_id": proc_id, "ctrl_c": send_ctrl_c})
        if resp.status_code < 400:
            broadcaster.notify("proc")
        return resp

    async def handle_stop_proc(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if stop_proc is None:
            return _not_configured("stop_proc")
        proc_id = (request.path_params.get("proc_id") or "").strip()
        if not proc_id:
            return JSONResponse({"ok": False, "error": "Missing proc_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(stop_proc, proc_id)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/procs/{proc_id}/stop", resp.status_code, {"proc_id": proc_id})
        if resp.status_code < 400:
            broadcaster.notify("proc")
        return resp

    async def handle_diff_checkpoint(request: Request) -> Response:
        blocked, _peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if diff_checkpoint is None:
            return _not_configured("diff_checkpoint")
        cp_id = (request.path_params.get("cp_id") or "").strip()
        if not cp_id:
            return JSONResponse({"ok": False, "error": "Missing cp_id"}, status_code=400, headers=_NO_STORE)
        res = await _invoke_cb(diff_checkpoint, cp_id)
        return _result_response(res, default_error_status=404)

    async def handle_restore_checkpoint(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if restore_checkpoint is None:
            return _not_configured("restore_checkpoint")
        cp_id = (request.path_params.get("cp_id") or "").strip()
        if not cp_id:
            return JSONResponse({"ok": False, "error": "Missing cp_id"}, status_code=400, headers=_NO_STORE)
        try:
            res = await _invoke_cb(restore_checkpoint, cp_id)
        except ValueError as exc:
            audit_event(peer_str, "POST", f"/_local/api/checkpoints/{cp_id}/restore", 400, {"cp_id": cp_id, "error": str(exc)})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/checkpoints/{cp_id}/restore", resp.status_code, {"cp_id": cp_id})
        if resp.status_code < 400:
            broadcaster.notify("checkpoint")
        return resp

    async def handle_hub_discover(request: Request) -> Response:
        blocked, _peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_discover is None:
            return _not_configured("hub_discover")
        res = await _invoke_cb(hub_discover)
        if isinstance(res, list):
            return JSONResponse({"ok": True, "sources": res}, headers=_NO_STORE)
        return _result_response(res, default_error_status=400)

    async def handle_hub_import(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_import is None:
            return _not_configured("hub_import")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(hub_import, payload)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        names = payload.get("names") if isinstance(payload.get("names"), list) else []
        audit_event(peer_str, "POST", "/_local/api/hub/import", resp.status_code, {"names": [str(x) for x in names[:20]]})
        if resp.status_code < 400:
            broadcaster.notify("hub")
        return resp

    async def handle_hub_upsert(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_upsert is None:
            return _not_configured("hub_upsert")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        req_mode = str(payload.get("mode") or "").strip().lower()
        req_ro = payload.get("read_only") if isinstance(payload.get("read_only"), bool) else None
        is_multi_raw = False
        try:
            if isinstance(payload.get("raw_json"), str):
                upsert_payload, is_multi_raw = _prepare_raw_hub_upsert_payload(
                    payload["raw_json"],
                    req_mode=req_mode,
                    req_ro=req_ro,
                )
            else:
                upsert_payload = payload
            res = await _invoke_cb(hub_upsert, upsert_payload)
            if (
                is_multi_raw
                and hub_toggle is not None
                and isinstance(res, dict)
                and res.get("ok", True)
                and isinstance(res.get("servers"), list)
                and (req_mode == "catalog" or req_ro is True)
            ):
                patch: dict[str, Any] = {}
                if req_mode in ("direct", "catalog"):
                    patch["mode"] = req_mode
                if isinstance(req_ro, bool):
                    patch["read_only"] = req_ro
                if patch:
                    updated_servers: list[Any] = []
                    for srv in res["servers"]:
                        srv_name = str(srv.get("name") or "") if isinstance(srv, dict) else ""
                        if srv_name:
                            t_res = await _invoke_cb(hub_toggle, srv_name, patch)
                            if isinstance(t_res, dict) and isinstance(t_res.get("server"), dict):
                                updated_servers.append(t_res["server"])
                                continue
                        updated_servers.append(srv)
                    res = {**res, "servers": updated_servers}
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        audit_name = str(payload.get("name") or "")
        if not audit_name and isinstance(res, dict):
            if isinstance(res.get("server"), dict):
                audit_name = str(res["server"].get("name") or "")
            elif isinstance(res.get("servers"), list):
                audit_name = ",".join(
                    str(s.get("name") or "") for s in res["servers"][:5] if isinstance(s, dict)
                )
        audit_event(peer_str, "POST", "/_local/api/hub/upsert", resp.status_code, {"name": audit_name, "mode": req_mode})
        if resp.status_code < 400:
            broadcaster.notify("hub")
        return resp

    async def handle_hub_toggle(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_toggle is None:
            return _not_configured("hub_toggle")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(hub_toggle, name, payload)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/hub/{name}/toggle", resp.status_code, {"name": name, "keys": sorted(payload.keys())})
        if resp.status_code < 400:
            broadcaster.notify("hub")
        return resp

    async def handle_hub_refresh(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_refresh is None:
            return _not_configured("hub_refresh")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        try:
            res = await _invoke_cb(hub_refresh, name)
        except ValueError as exc:
            audit_event(peer_str, "POST", f"/_local/api/hub/{name}/refresh", 400, {"name": name, "error": type(exc).__name__})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/hub/{name}/refresh", resp.status_code, {"name": name})
        broadcaster.notify("hub")
        return resp

    async def handle_hub_delete(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_delete is None:
            return _not_configured("hub_delete")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        try:
            res = await _invoke_cb(hub_delete, name)
        except ValueError as exc:
            audit_event(peer_str, "POST", f"/_local/api/hub/{name}/delete", 400, {"name": name, "error": type(exc).__name__})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/hub/{name}/delete", resp.status_code, {"name": name})
        if resp.status_code < 400:
            broadcaster.notify("hub")
        return resp

    async def handle_hub_batch(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_batch is None:
            return _not_configured("hub_batch")
        body, err = await _read_json_object(request)
        if err is not None:
            return err
        payload = body or {}
        try:
            res = await _invoke_cb(hub_batch, payload)
        except ValueError as exc:
            audit_event(peer_str, "POST", "/_local/api/hub/batch", 400, {"action": str(payload.get("action", ""))[:40], "error": type(exc).__name__})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        audit_event(peer_str, "POST", "/_local/api/hub/batch", resp.status_code, {"action": str(payload.get("action", ""))[:40]})
        if resp.status_code < 400:
            broadcaster.notify("hub")
        return resp

    async def handle_hub_oauth_start(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_oauth_start is None:
            return _not_configured("hub_oauth_start")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        try:
            res = await _invoke_cb(hub_oauth_start, name)
        except ValueError as exc:
            audit_event(peer_str, "POST", f"/_local/api/hub/{name}/oauth/start", 400, {"name": name, "error": type(exc).__name__})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=400)
        audit_event(peer_str, "POST", f"/_local/api/hub/{name}/oauth/start", resp.status_code, {"name": name})
        if resp.status_code < 400:
            broadcaster.notify("hub_oauth")
        return resp

    async def handle_hub_oauth_clear(request: Request) -> Response:
        blocked, peer_str, _mode = _guard_local(request, require_csrf=True)
        if blocked is not None:
            return blocked
        if hub_oauth_clear is None:
            return _not_configured("hub_oauth_clear")
        name = (request.path_params.get("name") or "").strip()
        if not name:
            return JSONResponse({"ok": False, "error": "Missing server name"}, status_code=400, headers=_NO_STORE)
        try:
            res = await _invoke_cb(hub_oauth_clear, name)
        except ValueError as exc:
            audit_event(peer_str, "POST", f"/_local/api/hub/{name}/oauth/clear", 400, {"name": name, "error": type(exc).__name__})
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_NO_STORE)
        resp = _result_response(res, default_error_status=404)
        audit_event(peer_str, "POST", f"/_local/api/hub/{name}/oauth/clear", resp.status_code, {"name": name})
        if resp.status_code < 400:
            broadcaster.notify("hub_oauth")
        return resp

    async def handle_hub_oauth_callback(request: Request) -> Response:
        # Must pass proxy-header 404 kill-switch, loopback/CIDR, and exact bind_port Host check.
        # Authenticated via 192-bit single-use PKCE `state` (external IdP redirects omit SameSite=Strict cookies).
        cls = ui_guard.classify_request(request)
        if cls is None:
            return Response(status_code=404)
        _mode, peer_str, _validated_host = cls
        if hub_oauth_callback is None:
            return _not_configured("hub_oauth_callback")
        qp = request.query_params
        state = str(qp.get("state") or "").strip()
        code = str(qp.get("code") or "").strip()
        err = str(qp.get("error") or "").strip()
        err_desc = str(qp.get("error_description") or "").strip()
        iss = str(qp.get("iss") or "").strip()
        try:
            res = await _invoke_cb(hub_oauth_callback, state, code, err, err_desc, iss)
            status_code, msg = int(res[0]), str(res[1])
        except Exception as exc:
            status_code, msg = 502, f"OAuth callback error ({type(exc).__name__})."
        audit_event(peer_str, "GET", "/_local/oauth/callback", status_code, {"ok": status_code == 200})
        broadcaster.notify("hub_oauth")
        if callable(render_hub_oauth_callback_html):
            body = render_hub_oauth_callback_html(
                status_code,
                msg,
                accept_language=request.headers.get("accept-language"),
            )
        else:
            body = (
                "<!doctype html><html><meta charset='utf-8'><title>GemBridge MCP OAuth</title>"
                "<body style='font-family:system-ui,sans-serif;padding:2rem;max-width:520px;margin:auto;color:#111'>"
                f"<h2>{html.escape(msg)}</h2></body></html>"
            )
        return HTMLResponse(
            body,
            status_code=status_code,
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "Vary": "Accept-Language",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            },
        )

    return [
        Route("/ui", handle_ui, methods=["GET"]),
        Route("/_local/oauth/callback", handle_hub_oauth_callback, methods=["GET"]),
        Route("/_local/api/auth/login", handle_auth_login, methods=["POST"]),
        Route("/_local/api/auth/logout", handle_auth_logout, methods=["POST"]),
        Route("/_local/api/overview", handle_overview, methods=["GET"]),
        Route("/_local/api/events", handle_events, methods=["GET"]),
        Route("/_local/api/pause", handle_pause, methods=["POST"]),
        Route("/_local/api/token", handle_token, methods=["POST"]),
        Route("/_local/api/jobs/{job_id}/output", handle_job_output, methods=["GET"]),
        Route("/_local/api/jobs/{job_id}/cancel", handle_cancel_job, methods=["POST"]),
        Route("/_local/api/oauth/revoke", handle_revoke_oauth, methods=["POST"]),
        Route("/_local/api/config", handle_update_config, methods=["POST"]),
        Route("/_local/api/fs/browse", handle_browse_fs, methods=["POST"]),
        Route("/_local/api/procs/{proc_id}/write", handle_write_proc, methods=["POST"]),
        Route("/_local/api/procs/{proc_id}/stop", handle_stop_proc, methods=["POST"]),
        Route("/_local/api/checkpoints/{cp_id}/diff", handle_diff_checkpoint, methods=["POST"]),
        Route("/_local/api/checkpoints/{cp_id}/restore", handle_restore_checkpoint, methods=["POST"]),
        Route("/_local/api/hub/discover", handle_hub_discover, methods=["POST"]),
        Route("/_local/api/hub/import", handle_hub_import, methods=["POST"]),
        Route("/_local/api/hub/upsert", handle_hub_upsert, methods=["POST"]),
        Route("/_local/api/hub/batch", handle_hub_batch, methods=["POST"]),
        Route("/_local/api/hub/{name}/toggle", handle_hub_toggle, methods=["POST"]),
        Route("/_local/api/hub/{name}/refresh", handle_hub_refresh, methods=["POST"]),
        Route("/_local/api/hub/{name}/delete", handle_hub_delete, methods=["POST"]),
        Route("/_local/api/hub/{name}/oauth/start", handle_hub_oauth_start, methods=["POST"]),
        Route("/_local/api/hub/{name}/oauth/clear", handle_hub_oauth_clear, methods=["POST"]),
    ]
