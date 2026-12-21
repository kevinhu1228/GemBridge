#!/usr/bin/env python3
"""
OAuth 2.1 (PKCE S256 + DCR + RFC 9728 / RFC 8414 Metadata) module for GemBridge.

Provides the SQLite-backed OAuth 2.1 authorization server and discovery metadata
used by browser-based MCP clients (Gemini Web, Claude Web, etc.), with zero
runtime dependencies beyond Starlette + Python stdlib:

- Dynamic Client Registration (RFC 7591) with per-IP rate limiting and strict
  redirect_uri scheme/authority validation.
- Authorization Code + mandatory PKCE (S256), CSRF binding, and 2-minute
  single-use pairing codes (`XXXX-XXXX`).
- Refresh token rotation with bounded multi-tab grace window and OAuth 2.1
  §4.3.1 post-grace token family revocation.
- Hashed SQLite WAL persistence bound to the active TASK_GATEWAY_TOKEN
  fingerprint (rotating TASK_GATEWAY_TOKEN immediately invalidates all tokens).
"""

from __future__ import annotations

import asyncio
import atexit
import base64
import collections
import concurrent.futures
import functools
import hashlib
import hmac
import html
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, unquote_plus, urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from . import config as cfg
from .brand import BRAND_MARK_SVG, FAVICON_HTML_HEAD_TAGS
from .oauth_i18n import (
    HTML_LANG_ATTR,
    OAUTH_LANG_LABELS,
    SUPPORTED_OAUTH_LANGS,
    get_oauth_consent_strings,
    localize_alias_error,
    render_rich_html,
    resolve_oauth_lang,
)

def _default_refresh_grace_s() -> float:
    raw = os.environ.get("TASK_GATEWAY_OAUTH_REFRESH_GRACE_SEC", "").strip()
    if raw:
        try:
            return max(0.0, min(300.0, float(raw)))
        except ValueError:
            pass
    return 30.0


OAUTH_ACCESS_TTL_S = 86400  # 24 hours
OAUTH_REFRESH_TTL_S = 30 * 86400  # 30 days
OAUTH_REFRESH_GRACE_S = _default_refresh_grace_s()  # multi-tab refresh rotation grace window
OAUTH_ROTATED_REPLAY_RETENTION_S = 86400.0  # keep rotated rows 24h for family replay detection
OAUTH_CODE_TTL_S = 300  # 5 minutes
OAUTH_CSRF_TTL_S = 600  # 10 minutes
OAUTH_PAIRING_TTL_S = 120  # 2 minutes
MAX_ACTIVE_PAIRING_CODES = 5
PAIRING_CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_PAIRING_CODE_RE = re.compile(r"^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{8}$")
MAX_OAUTH_CLIENTS = 200
MAX_OAUTH_TOKENS = 500
MAX_DCR_PER_IP_5M = 20
MAX_FORM_BODY_BYTES = 32 * 1024
SUPPORTED_TOKEN_AUTH_METHODS: tuple[str, ...] = ("none", "client_secret_post", "client_secret_basic")
_CONFIDENTIAL_TOKEN_AUTH_METHODS: frozenset[str] = frozenset({"client_secret_post", "client_secret_basic"})

RESERVED_ALIASES = frozenset(
    {
        "human",
        "chief",
        "system",
        "admin",
        "local-ui",
        "local_ui",
        "overseer",
        "root",
        "coordinator",
    }
)
_UNICODE_WORD_CHARS = (
    r"A-Za-z0-9"
    r"\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f"
    r"\u3040-\u309f\u30a0-\u30ff"
    r"\u3400-\u4dbf\u4e00-\u9fff"
    r"\uac00-\ud7a3"
)
_CLIENT_ALIAS_RE = re.compile(rf"^[{_UNICODE_WORD_CHARS}._\-]{{1,32}}$")
_SLUG_STRIP_RE = re.compile(
    r"[^a-z0-9"
    r"\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f"
    r"\u3040-\u309f\u30a0-\u30ff"
    r"\u3400-\u4dbf\u4e00-\u9fff"
    r"\uac00-\ud7a3]+"
)
_LAST_SEEN_TOUCH_INTERVAL_S = 60.0
_ACCESS_TOKEN_CACHE_TTL_S = 300.0
_MAX_ACCESS_TOKEN_CACHE = 256
_MAX_LAST_SEEN_TRACKED = 512

_CONTROL_EXECUTOR_LOCK = threading.Lock()
_CONTROL_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_CONTROL_EXECUTOR_ATEXIT_REGISTERED = False


def _shutdown_control_executor() -> None:
    global _CONTROL_EXECUTOR
    with _CONTROL_EXECUTOR_LOCK:
        ex = _CONTROL_EXECUTOR
        _CONTROL_EXECUTOR = None
    if ex is not None:
        try:
            ex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


def get_control_executor() -> concurrent.futures.ThreadPoolExecutor:
    """Return the lazily created shared control-plane ThreadPoolExecutor (zero import-time threads)."""
    global _CONTROL_EXECUTOR, _CONTROL_EXECUTOR_ATEXIT_REGISTERED
    with _CONTROL_EXECUTOR_LOCK:
        if _CONTROL_EXECUTOR is None or getattr(_CONTROL_EXECUTOR, "_shutdown", False):
            _CONTROL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
                max_workers=4,
                thread_name_prefix="gembridge-ctrl",
            )
            if not _CONTROL_EXECUTOR_ATEXIT_REGISTERED:
                atexit.register(_shutdown_control_executor)
                _CONTROL_EXECUTOR_ATEXIT_REGISTERED = True
        return _CONTROL_EXECUTOR


async def run_in_control_executor(
    fn: Callable[..., Any],
    *args: Any,
    executor: concurrent.futures.Executor | None = None,
) -> Any:
    """Run a short blocking control-plane callable on the dedicated control-plane executor."""
    loop = asyncio.get_running_loop()
    target_executor = executor if executor is not None else get_control_executor()
    return await loop.run_in_executor(target_executor, fn, *args)

PROFILE_RANK: dict[str, int] = {"readonly": 0, "standard": 1, "power": 2}
VALID_GRANT_PROFILES: frozenset[str] = frozenset({"inherit", "power", "standard", "readonly"})

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,253}$")
_SAFE_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,31}$")
_FORBIDDEN_REDIRECT_SCHEMES = frozenset(
    {
        "javascript",
        "data",
        "vbscript",
        "file",
        "blob",
        "about",
        "ms-msdt",
        "search-ms",
        "smb",
        "ftp",
        "ftps",
        "sftp",
        "cmd",
        "shell",
        "rlogin",
        "telnet",
        "ldap",
        "ldaps",
        "mailto",
        "tel",
        "sms",
        "ws",
        "wss",
        "gopher",
        "jar",
        "ms-officecmd",
        "ms-word",
        "ms-excel",
        "ms-powerpoint",
        "mhtml",
    }
)


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def normalize_grant_profile(raw: Any, *, default: str = "inherit", strict: bool = False) -> str:
    """Normalize an OAuth grant max_profile value (fail-closed to 'readonly' when strict=False)."""
    if raw is None:
        return default
    if not isinstance(raw, str):
        if strict:
            raise ValueError(f"Invalid grant profile: {raw!r}. Expected one of: inherit, power, standard, readonly.")
        return "readonly"
    val = raw.strip().lower()
    if not val:
        return default
    if val in VALID_GRANT_PROFILES:
        return val
    if strict:
        raise ValueError(f"Invalid grant profile: {raw!r}. Expected one of: inherit, power, standard, readonly.")
    return "readonly"


def compute_effective_profile(
    global_profile: str,
    grant_max_profile: str = "inherit",
    endpoint_cap: str = "power",
    token_resource: str = "",
) -> str:
    """Compute monotonic min(global_profile, grant_max_profile, endpoint_cap) fail-closed."""
    g_raw = global_profile.strip().lower() if isinstance(global_profile, str) else ""
    g_prof = g_raw if g_raw in PROFILE_RANK else "readonly"

    if grant_max_profile is None:
        raw_grant = "inherit"
    elif isinstance(grant_max_profile, str):
        raw_grant = grant_max_profile.strip().lower() or "inherit"
    else:
        raw_grant = ""
    grant_cap = "power" if raw_grant == "inherit" else (raw_grant if raw_grant in PROFILE_RANK else "readonly")

    if endpoint_cap is None:
        raw_ep = "power"
    elif isinstance(endpoint_cap, str):
        raw_ep = endpoint_cap.strip().lower() or "power"
    else:
        raw_ep = ""
    ep_cap = raw_ep if raw_ep in PROFILE_RANK else "readonly"

    if str(token_resource or "").strip().rstrip("/").lower().endswith("/mcp/ro"):
        ep_cap = "readonly"

    return min((g_prof, grant_cap, ep_cap), key=lambda p: PROFILE_RANK[p])


def _normalize_and_validate_oauth_resource(raw_resource: str, base_url: str) -> str:
    """Validate and canonicalize RFC 8707 OAuth resource ('', {base}/mcp, or {base}/mcp/ro)."""
    if raw_resource is None:
        return ""
    if not isinstance(raw_resource, str):
        raise ValueError("Invalid resource parameter.")
    raw = raw_resource.strip()
    if not raw:
        return ""
    if len(raw) > 512 or any(ord(ch) < 32 or ord(ch) == 127 or ch in (" ", "\\") for ch in raw):
        raise ValueError("Invalid characters in resource parameter.")

    base = str(base_url or "").strip().rstrip("/")
    base_p = urlparse(base)
    base_path = (base_p.path or "").rstrip("/")

    if raw.startswith("/") and not raw.startswith("//"):
        p = urlparse(raw)
        if p.netloc or p.query or p.fragment:
            raise ValueError("Invalid resource path.")
        norm_path = (p.path or "").rstrip("/")
        if norm_path == "/mcp":
            return f"{base}/mcp"
        if norm_path == "/mcp/ro":
            return f"{base}/mcp/ro"
        raise ValueError("resource must target /mcp or /mcp/ro on this gateway.")

    p = urlparse(raw)
    if p.query or p.fragment or p.username is not None or p.password is not None or "@" in (p.netloc or ""):
        raise ValueError("Invalid resource URL.")
    scheme = (p.scheme or "").lower()
    base_scheme = (base_p.scheme or "").lower()
    if scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Invalid resource URL scheme or host.")
    try:
        r_port = p.port
        b_port = base_p.port
    except ValueError as exc:
        raise ValueError("Invalid port in resource URL.") from exc
    if (scheme == "https" and r_port == 443) or (scheme == "http" and r_port == 80):
        r_port = None
    if (base_scheme == "https" and b_port == 443) or (base_scheme == "http" and b_port == 80):
        b_port = None
    if scheme != base_scheme or (p.hostname or "").lower() != (base_p.hostname or "").lower() or r_port != b_port:
        raise ValueError("resource origin does not match this gateway.")

    norm_path = (p.path or "").rstrip("/")
    if norm_path == f"{base_path}/mcp":
        return f"{base}/mcp"
    if norm_path == f"{base_path}/mcp/ro":
        return f"{base}/mcp/ro"
    raise ValueError("resource must target /mcp or /mcp/ro on this gateway.")


def validate_client_alias(raw: str) -> str:
    """Validate optional client alias (1..32 safe chars, excluding reserved identities)."""
    if not isinstance(raw, str):
        raise ValueError("Client alias must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("Client alias must not contain control characters.")
    s = raw.strip()
    if not s:
        return ""
    if ".." in s or len(s) > 32 or not _CLIENT_ALIAS_RE.match(s):
        raise ValueError("Client alias must be 1-32 characters (letters, digits, CJK/Kana/Hangul, '.', '_', '-').")
    if s.lower() in RESERVED_ALIASES:
        raise ValueError(f"Client alias '{s}' is reserved and cannot be used.")
    return s


def _slugify_client_name(client_name: str) -> str:
    raw = (client_name or "").strip().lower()
    slug = _SLUG_STRIP_RE.sub("-", raw).strip("-")
    if not slug:
        return "client"
    slug = slug[:24].rstrip("-")
    return slug or "client"


def _auto_grant_alias(client_name: str, family_or_client_id: str) -> str:
    slug = _slugify_client_name(client_name or "client")
    ident = str(family_or_client_id or "").strip()
    if ident.startswith("fam_") and len(ident) >= 8:
        suffix = ident[4:8]
    else:
        alnum = re.sub(r"[^A-Za-z0-9]", "", ident)
        suffix = (alnum[-4:] if len(alnum) >= 4 else alnum) or "0000"
    cand = f"{slug}-{suffix}"
    if len(cand) > 32:
        cand = f"{slug[: max(1, 31 - len(suffix))].rstrip('-') or 'client'}-{suffix}"
    if cand.lower() in RESERVED_ALIASES or not _CLIENT_ALIAS_RE.match(cand):
        return f"client-{suffix[:4]}"
    return cand


def _validate_redirect_uri(uri: str) -> bool:
    if not isinstance(uri, str):
        return False
    s = uri.strip()
    if not s or len(s) > 512 or any(ord(ch) < 32 or ord(ch) == 127 or ch in (" ", "\\") for ch in s):
        return False
    parsed = urlparse(s)
    if parsed.fragment:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False
    scheme = (parsed.scheme or "").lower()
    if not scheme or scheme in _FORBIDDEN_REDIRECT_SCHEMES or not _SAFE_SCHEME_RE.match(scheme):
        return False
    if scheme == "https":
        try:
            _ = parsed.port
        except ValueError:
            return False
        return bool(parsed.hostname)
    if scheme == "http":
        try:
            _ = parsed.port
        except ValueError:
            return False
        host = (parsed.hostname or "").lower()
        return host in ("localhost", "127.0.0.1", "::1")
    # Native app custom schemes (e.g., vscode://, cursor://)
    return bool(parsed.netloc or parsed.path)


class OAuthStore:
    """SQLite-backed OAuth 2.1 store (hashed codes/tokens, bound to gateway token fingerprint)."""

    def __init__(
        self,
        db_path: Path,
        api_token: str,
        *,
        refresh_grace_sec: float | None = None,
    ) -> None:
        self.db_path = db_path
        self.api_token_fp = _sha256_hex(api_token)
        eff_grace = OAUTH_REFRESH_GRACE_S if refresh_grace_sec is None else refresh_grace_sec
        self.refresh_grace_sec = max(0.0, float(eff_grace))
        # Strict lock hierarchy: `_db_lock` (SQLite write transactions) may acquire
        # `_cache_lock` (memory-only, microsecond critical sections), NEVER the reverse.
        self._cache_lock = threading.Lock()
        self._db_lock = threading.Lock()
        # Backward-compatible alias for in-memory cache/touch metadata lock.
        self._lock = self._cache_lock
        self._dcr_hits: dict[str, collections.deque[float]] = {}
        # In-memory bounded grace cache (guarded by _db_lock):
        # old_refresh_hash -> (expires_at, client_id, api_token_fp, family_id, token_resp)
        self._grace_cache: dict[str, tuple[float, str, str, str, dict[str, Any]]] = {}
        # Throttled last_seen_at write tracker (guarded by _cache_lock): family_id -> unix ts
        self._last_seen_touch: dict[str, float] = {}
        self._pending_last_seen: dict[str, float] = {}
        self._last_seen_flushing = False
        self._last_seen_thread: threading.Thread | None = None
        self._closed = False
        self._mutation_seq = 0
        # Bounded positive access-token cache (guarded by _cache_lock):
        # access_hash -> (cache_until, hard_expires_at, api_token_fp, info)
        self._access_cache: collections.OrderedDict[str, tuple[float, float, str, dict[str, Any]]] = collections.OrderedDict()
        self._on_revoke_callbacks: list[Callable[..., Any]] = []
        self._init_db()

    def get_mutation_seq(self) -> int:
        """Return the monotonic mutation sequence counter (memory-only, never touches SQLite)."""
        with self._cache_lock:
            return self._mutation_seq

    def add_on_revoke_callback(self, cb: Callable[..., Any]) -> None:
        if not callable(cb):
            return
        with self._cache_lock:
            if cb not in self._on_revoke_callbacks:
                self._on_revoke_callbacks.append(cb)

    def _fire_on_revoke(self, family_id: str | None = None) -> None:
        with self._cache_lock:
            cbs = list(self._on_revoke_callbacks)
        for cb in cbs:
            try:
                cb(family_id)
            except TypeError:
                try:
                    cb()
                except Exception:
                    pass
            except Exception:
                pass

    def set_api_token(self, api_token: str) -> None:
        new_fp = _sha256_hex(api_token)
        with self._db_lock:
            with self._cache_lock:
                self.api_token_fp = new_fp
                self._mutation_seq += 1
                self._access_cache.clear()
                self._last_seen_touch.clear()
                self._pending_last_seen.clear()
            self._grace_cache.clear()
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM pairing_codes")
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            with self._cache_lock:
                self._mutation_seq += 1
                self._access_cache.clear()
        self._fire_on_revoke()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(4):
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=10.0)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA busy_timeout=10000;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA temp_store=MEMORY;")
                return conn
            except sqlite3.OperationalError as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                msg = str(exc).lower()
                if attempt < 3 and ("locked" in msg or "busy" in msg):
                    time.sleep(0.03 * (attempt + 1))
                    continue
                raise
            except Exception:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                raise
        raise RuntimeError("unreachable")

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA wal_autocheckpoint=1000;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
                    client_secret_hash TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS oauth_csrf (
                    csrf_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    binding_hash TEXT NOT NULL DEFAULT '',
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    api_token_fp TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    alias TEXT NOT NULL DEFAULT '',
                    max_profile TEXT NOT NULL DEFAULT 'inherit'
                );
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    access_hash TEXT PRIMARY KEY,
                    refresh_hash TEXT UNIQUE NOT NULL,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    api_token_fp TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    access_expires_at REAL NOT NULL,
                    refresh_expires_at REAL NOT NULL,
                    rotated_at REAL NOT NULL DEFAULT 0,
                    family_id TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS oauth_grants (
                    family_id TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    alias TEXT NOT NULL DEFAULT '',
                    client_name TEXT NOT NULL DEFAULT '',
                    redirect_host TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    max_profile TEXT NOT NULL DEFAULT 'inherit'
                );
                CREATE TABLE IF NOT EXISTS pairing_codes (
                    code_hash TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL,
                    alias TEXT NOT NULL DEFAULT '',
                    max_profile TEXT NOT NULL DEFAULT 'inherit'
                );
                """
            )
            clcols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_clients)").fetchall()}
            if "token_endpoint_auth_method" not in clcols:
                conn.execute("ALTER TABLE oauth_clients ADD COLUMN token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'")
            if "client_secret_hash" not in clcols:
                conn.execute("ALTER TABLE oauth_clients ADD COLUMN client_secret_hash TEXT NOT NULL DEFAULT ''")
            cols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_csrf)").fetchall()}
            if "binding_hash" not in cols:
                conn.execute("ALTER TABLE oauth_csrf ADD COLUMN binding_hash TEXT NOT NULL DEFAULT ''")
            ccols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_codes)").fetchall()}
            if "alias" not in ccols:
                conn.execute("ALTER TABLE oauth_codes ADD COLUMN alias TEXT NOT NULL DEFAULT ''")
            if "max_profile" not in ccols:
                conn.execute("ALTER TABLE oauth_codes ADD COLUMN max_profile TEXT NOT NULL DEFAULT 'inherit'")
            gcols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_grants)").fetchall()}
            if "max_profile" not in gcols:
                conn.execute("ALTER TABLE oauth_grants ADD COLUMN max_profile TEXT NOT NULL DEFAULT 'inherit'")
            if "redirect_host" not in gcols:
                conn.execute("ALTER TABLE oauth_grants ADD COLUMN redirect_host TEXT NOT NULL DEFAULT ''")
            pcols = {row[1] for row in conn.execute("PRAGMA table_info(pairing_codes)").fetchall()}
            if "alias" not in pcols:
                conn.execute("ALTER TABLE pairing_codes ADD COLUMN alias TEXT NOT NULL DEFAULT ''")
            if "max_profile" not in pcols:
                conn.execute("ALTER TABLE pairing_codes ADD COLUMN max_profile TEXT NOT NULL DEFAULT 'inherit'")
            tcols = {row[1] for row in conn.execute("PRAGMA table_info(oauth_tokens)").fetchall()}
            if "rotated_at" not in tcols:
                conn.execute("ALTER TABLE oauth_tokens ADD COLUMN rotated_at REAL NOT NULL DEFAULT 0")
            if "family_id" not in tcols:
                conn.execute("ALTER TABLE oauth_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT ''")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_oauth_grants_client ON oauth_grants(client_id)")

            # Backfill oauth_grants for existing tokens that have a non-empty family_id.
            # Legacy tokens with empty family_id are safely resolved as oauth-client:<client_id>.
            missing_rows = conn.execute(
                """
                SELECT t.family_id,
                       t.client_id,
                       MIN(t.created_at) AS first_created,
                       MAX(t.created_at) AS last_created,
                       COALESCE(c.client_name, '') AS client_name,
                       COALESCE(c.redirect_uris_json, '[]') AS redirect_uris_json
                FROM oauth_tokens t
                LEFT JOIN oauth_clients c ON c.client_id = t.client_id
                WHERE t.family_id != ''
                  AND t.family_id NOT IN (SELECT family_id FROM oauth_grants)
                GROUP BY t.family_id
                """
            ).fetchall()
            for r in missing_rows:
                fid = str(r["family_id"] or "").strip()
                if not fid:
                    continue
                cname = str(r["client_name"] or "")
                rhost = ""
                try:
                    uris = json.loads(str(r["redirect_uris_json"] or "[]"))
                    if isinstance(uris, list) and uris and isinstance(uris[0], str):
                        rhost = _redirect_display_host(uris[0])
                except Exception:
                    rhost = ""
                alias = _auto_grant_alias(cname, fid)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO oauth_grants
                      (family_id, client_id, alias, client_name, redirect_host, created_at, last_seen_at)
                    VALUES (?,?,?,?,?,?,?)
                    """,
                    (
                        fid,
                        str(r["client_id"] or ""),
                        alias,
                        cname,
                        rhost,
                        float(r["first_created"] or time.time()),
                        float(r["last_created"] or time.time()),
                    ),
                )
            conn.commit()
        finally:
            conn.close()
        if os.name != "nt":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def allow_dcr(self, ip: str) -> bool:
        now = time.monotonic()
        with self._cache_lock:
            dq = self._dcr_hits.get(ip)
            if dq is None:
                dq = collections.deque()
                self._dcr_hits[ip] = dq
            while dq and now - dq[0] > 300.0:
                dq.popleft()
            if len(dq) >= MAX_DCR_PER_IP_5M:
                return False
            dq.append(now)
            if len(self._dcr_hits) > 1024:
                oldest = next(iter(self._dcr_hits))
                self._dcr_hits.pop(oldest, None)
            return True

    def register_client(
        self,
        client_name: str,
        redirect_uris: list[str],
        *,
        token_endpoint_auth_method: str = "none",
    ) -> dict[str, Any]:
        auth_method = str(token_endpoint_auth_method or "none").strip()
        if auth_method not in SUPPORTED_TOKEN_AUTH_METHODS:
            raise ValueError(f"Unsupported token_endpoint_auth_method: {auth_method!r}")
        client_id = f"lagk_cli_{secrets.token_hex(12)}"
        client_secret = ""
        client_secret_hash = ""
        if auth_method in _CONFIDENTIAL_TOKEN_AUTH_METHODS:
            client_secret = f"lagk_cs_{secrets.token_hex(32)}"
            client_secret_hash = _sha256_hex(client_secret)
        now = time.time()
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO oauth_clients
                      (client_id, client_name, redirect_uris_json, created_at, token_endpoint_auth_method, client_secret_hash)
                    VALUES (?,?,?,?,?,?)
                    """,
                    (
                        client_id,
                        client_name[:120],
                        json.dumps(redirect_uris, ensure_ascii=False),
                        now,
                        auth_method,
                        client_secret_hash,
                    ),
                )
                conn.execute(
                    """
                    DELETE FROM oauth_clients
                    WHERE client_id NOT IN (SELECT DISTINCT client_id FROM oauth_tokens)
                      AND client_id NOT IN (
                          SELECT client_id FROM oauth_clients ORDER BY created_at DESC LIMIT ?
                      )
                    """,
                    (MAX_OAUTH_CLIENTS,),
                )
                conn.commit()
            finally:
                conn.close()
        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_name": client_name[:120],
            "client_id_issued_at": int(now),
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        }
        if client_secret:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0
        return resp

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        if not client_id:
            return None
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM oauth_clients WHERE client_id=?", (client_id,)).fetchone()
            if not row:
                return None
            return {
                "client_id": row["client_id"],
                "client_name": row["client_name"],
                "redirect_uris": json.loads(row["redirect_uris_json"]),
                "token_endpoint_auth_method": str(row["token_endpoint_auth_method"] or "none"),
                "client_secret_hash": str(row["client_secret_hash"] or ""),
            }
        finally:
            conn.close()

    def get_refresh_token_client_id(self, refresh_token: str) -> str:
        if not refresh_token:
            return ""
        rh = _sha256_hex(refresh_token)
        conn = self._connect()
        try:
            row = conn.execute("SELECT client_id FROM oauth_tokens WHERE refresh_hash=?", (rh,)).fetchone()
            return str(row["client_id"] or "") if row else ""
        finally:
            conn.close()

    def verify_client_credentials(
        self,
        *,
        client_id: str,
        client_secret: str,
        auth_scheme: str,
        refresh_token: str = "",
    ) -> tuple[bool, str, str]:
        """Verify confidential client credentials for /oauth/token (RFC 6749 §2.3 / RFC 7591).

        Returns (ok, error_code, error_description).
        """
        client = self.get_client(client_id) if client_id else None
        owner_client = None
        if refresh_token:
            owner_cid = self.get_refresh_token_client_id(refresh_token)
            if owner_cid:
                if owner_cid == client_id and client is not None:
                    owner_client = client
                else:
                    owner_client = self.get_client(owner_cid)

        # If a refresh token belongs to a confidential client, caller MUST authenticate as that client.
        if owner_client is not None and owner_client["token_endpoint_auth_method"] in _CONFIDENTIAL_TOKEN_AUTH_METHODS:
            target = owner_client
            if not client_id or client_id != target["client_id"]:
                return False, "invalid_client", "Confidential client authentication required."
        elif client is None:
            if auth_scheme in ("basic", "post"):
                return False, "invalid_client", "Unknown client_id."
            return True, "", ""
        else:
            target = client

        reg_method = str(target.get("token_endpoint_auth_method") or "none")
        secret_hash = str(target.get("client_secret_hash") or "")
        if reg_method in _CONFIDENTIAL_TOKEN_AUTH_METHODS:
            if reg_method == "client_secret_basic" and auth_scheme != "basic":
                return False, "invalid_client", "Client must authenticate using client_secret_basic."
            if reg_method == "client_secret_post" and auth_scheme != "post":
                return False, "invalid_client", "Client must authenticate using client_secret_post."
            if not client_secret or not secret_hash:
                return False, "invalid_client", "Missing client_secret."
            if not hmac.compare_digest(_sha256_hex(client_secret), secret_hash):
                return False, "invalid_client", "Invalid client_secret."
        return True, "", ""

    def create_pairing_code(
        self,
        ttl_sec: int = OAUTH_PAIRING_TTL_S,
        alias: str = "",
        max_profile: str = "inherit",
    ) -> dict[str, Any]:
        ttl = max(1, min(600, int(ttl_sec)))
        clean_alias = validate_client_alias(alias)
        clean_profile = normalize_grant_profile(max_profile, default="inherit", strict=True)
        raw_chars = "".join(secrets.choice(PAIRING_CODE_ALPHABET) for _ in range(8))
        formatted = f"{raw_chars[:4]}-{raw_chars[4:]}"
        now = time.time()
        expires_at = int(math.ceil(now + ttl))
        code_hash = _sha256_hex(raw_chars)
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM pairing_codes WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT OR REPLACE INTO pairing_codes (code_hash, expires_at, alias, max_profile) VALUES (?, ?, ?, ?)",
                    (code_hash, expires_at, clean_alias, clean_profile),
                )
                conn.execute(
                    """
                    DELETE FROM pairing_codes
                    WHERE code_hash NOT IN (
                        SELECT code_hash FROM pairing_codes ORDER BY expires_at DESC, rowid DESC LIMIT ?
                    )
                    """,
                    (MAX_ACTIVE_PAIRING_CODES,),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        return {
            "code": formatted,
            "expires_at": expires_at,
            "ttl_sec": ttl,
            "alias": clean_alias,
            "max_profile": clean_profile,
        }

    def consume_pairing_code_with_meta(self, raw: str) -> tuple[bool, str, str]:
        if not isinstance(raw, str):
            return False, "", "inherit"
        cleaned = re.sub(r"[\s\-]+", "", raw).upper()
        if not _PAIRING_CODE_RE.match(cleaned):
            return False, "", "inherit"
        now = time.time()
        code_hash = _sha256_hex(cleaned)
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT expires_at, alias, max_profile FROM pairing_codes WHERE code_hash = ?",
                    (code_hash,),
                ).fetchone()
                conn.execute("DELETE FROM pairing_codes WHERE code_hash = ? OR expires_at < ?", (code_hash, now))
                conn.commit()
                if not row or float(row["expires_at"]) < now:
                    return False, "", "inherit"
                stored_alias = str(row["alias"] or "").strip()
                try:
                    stored_alias = validate_client_alias(stored_alias)
                except ValueError:
                    stored_alias = ""
                stored_profile = normalize_grant_profile(row["max_profile"], default="inherit", strict=False)
                return True, stored_alias, stored_profile
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def consume_pairing_code_with_alias(self, raw: str) -> tuple[bool, str]:
        ok, alias, _ = self.consume_pairing_code_with_meta(raw)
        return ok, alias

    def consume_pairing_code(self, raw: str) -> bool:
        ok, _, _ = self.consume_pairing_code_with_meta(raw)
        return ok

    def create_csrf(
        self,
        client_id: str,
        redirect_uri: str = "",
        code_challenge: str = "",
        resource: str = "",
    ) -> str:
        raw = secrets.token_urlsafe(24)
        now = time.time()
        binding_hash = _sha256_hex(f"{client_id}\n{redirect_uri}\n{code_challenge}\n{resource}")
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM oauth_csrf WHERE expires_at < ?", (now,))
                conn.execute(
                    "INSERT INTO oauth_csrf (csrf_hash, client_id, binding_hash, expires_at) VALUES (?,?,?,?)",
                    (_sha256_hex(raw), client_id, binding_hash, now + OAUTH_CSRF_TTL_S),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        return raw

    def consume_csrf(
        self,
        raw: str,
        client_id: str,
        redirect_uri: str = "",
        code_challenge: str = "",
        resource: str = "",
    ) -> bool:
        if not raw or not client_id:
            return False
        now = time.time()
        h = _sha256_hex(raw)
        expected_binding = _sha256_hex(f"{client_id}\n{redirect_uri}\n{code_challenge}\n{resource}")
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT client_id, binding_hash, expires_at FROM oauth_csrf WHERE csrf_hash=?",
                    (h,),
                ).fetchone()
                conn.execute("DELETE FROM oauth_csrf WHERE csrf_hash=? OR expires_at < ?", (h, now))
                conn.commit()
                if not row:
                    return False
                return (
                    row["client_id"] == client_id
                    and hmac.compare_digest(str(row["binding_hash"]), expected_binding)
                    and float(row["expires_at"]) >= now
                )
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _record_last_seen_touch_locked(self, family_id: str, now: float) -> None:
        if not family_id:
            return
        self._last_seen_touch[family_id] = now
        if len(self._last_seen_touch) > _MAX_LAST_SEEN_TRACKED:
            oldest = sorted(self._last_seen_touch.items(), key=lambda kv: kv[1])[: len(self._last_seen_touch) - _MAX_LAST_SEEN_TRACKED]
            for k, _ in oldest:
                self._last_seen_touch.pop(k, None)

    def _put_access_cache_locked(self, access_hash: str, cache_until: float, hard_exp: float, info: dict[str, Any]) -> None:
        if self._closed or cache_until <= 0.0 or hard_exp <= 0.0:
            return
        self._access_cache[access_hash] = (cache_until, hard_exp, self.api_token_fp, dict(info))
        self._access_cache.move_to_end(access_hash)
        while len(self._access_cache) > _MAX_ACCESS_TOKEN_CACHE:
            self._access_cache.popitem(last=False)

    def _evict_access_cache_family_locked(self, family_id: str) -> None:
        if not family_id:
            return
        for k in [k for k, v in self._access_cache.items() if v[3].get("family_id") == family_id]:
            self._access_cache.pop(k, None)
        self._pending_last_seen.pop(family_id, None)

    def _schedule_last_seen_flush_locked(self, family_id: str, now: float) -> None:
        if not family_id or self._closed:
            return
        prev = self._pending_last_seen.get(family_id, 0.0)
        if now > prev:
            self._pending_last_seen[family_id] = now
        if not self._last_seen_flushing:
            self._last_seen_flushing = True
            t = threading.Thread(target=self._last_seen_flush_worker, name="gembridge-oauth-touch", daemon=True)
            self._last_seen_thread = t
            t.start()

    def flush_pending_last_seen(self) -> int:
        with self._cache_lock:
            if self._closed or not self._pending_last_seen:
                if self._closed:
                    self._pending_last_seen.clear()
                return 0
            batch = dict(self._pending_last_seen)
            self._pending_last_seen.clear()
        if not batch or not self.db_path.exists():
            return 0
        try:
            with self._db_lock:
                conn = self._connect()
                try:
                    for fid, ts in batch.items():
                        conn.execute(
                            "UPDATE oauth_grants SET last_seen_at = MAX(last_seen_at, ?) WHERE family_id = ?",
                            (ts, fid),
                        )
                    conn.commit()
                    return len(batch)
                finally:
                    conn.close()
        except (sqlite3.Error, OSError):
            return 0

    def close(self) -> None:
        self.flush_pending_last_seen()
        with self._cache_lock:
            self._closed = True
            self._mutation_seq += 1
            self._access_cache.clear()
            self._last_seen_touch.clear()
            self._pending_last_seen.clear()
            t = self._last_seen_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=1.0)

    def _last_seen_flush_worker(self) -> None:
        try:
            while True:
                self.flush_pending_last_seen()
                with self._cache_lock:
                    if self._closed or not self._pending_last_seen:
                        self._last_seen_flushing = False
                        return
        except Exception:
            with self._cache_lock:
                self._last_seen_flushing = False

    def _upsert_or_touch_grant_locked(
        self,
        conn: sqlite3.Connection,
        family_id: str,
        client_id: str,
        now: float,
        *,
        alias: str = "",
        redirect_uri: str = "",
        max_profile: str | None = None,
    ) -> bool:
        if not family_id:
            return False
        with self._cache_lock:
            self._record_last_seen_touch_locked(family_id, now)
        existing = conn.execute(
            "SELECT family_id, max_profile FROM oauth_grants WHERE family_id = ?",
            (family_id,),
        ).fetchone()
        if existing is not None:
            profile_changed = False
            if max_profile is not None:
                clean_profile = normalize_grant_profile(max_profile, default="inherit", strict=False)
                prev_profile = normalize_grant_profile(existing["max_profile"], default="inherit", strict=False)
                conn.execute(
                    "UPDATE oauth_grants SET last_seen_at = ?, max_profile = ? WHERE family_id = ?",
                    (now, clean_profile, family_id),
                )
                if clean_profile != prev_profile:
                    profile_changed = True
            else:
                conn.execute(
                    "UPDATE oauth_grants SET last_seen_at = ? WHERE family_id = ?",
                    (now, family_id),
                )
            with self._cache_lock:
                self._record_last_seen_touch_locked(family_id, now)
                if profile_changed:
                    self._mutation_seq += 1
                    self._evict_access_cache_family_locked(family_id)
            return profile_changed
        crow = conn.execute(
            "SELECT client_name, redirect_uris_json FROM oauth_clients WHERE client_id = ?",
            (client_id,),
        ).fetchone()
        client_name = str(crow["client_name"] or "") if crow else ""
        rhost = _redirect_display_host(redirect_uri) if redirect_uri else ""
        if not rhost and crow:
            try:
                uris = json.loads(str(crow["redirect_uris_json"] or "[]"))
                if isinstance(uris, list) and uris and isinstance(uris[0], str):
                    rhost = _redirect_display_host(uris[0])
            except Exception:
                rhost = ""
        clean_alias = ""
        if alias:
            try:
                clean_alias = validate_client_alias(alias)
            except ValueError:
                clean_alias = ""
        grant_alias = clean_alias or _auto_grant_alias(client_name, family_id)
        insert_profile = normalize_grant_profile(max_profile, default="inherit", strict=False)
        update_profile_flag = 1 if max_profile is not None else 0
        conn.execute(
            """
            INSERT INTO oauth_grants
              (family_id, client_id, alias, client_name, redirect_host, created_at, last_seen_at, max_profile)
            VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(family_id) DO UPDATE SET
              client_id=excluded.client_id,
              alias=CASE WHEN excluded.alias != '' THEN excluded.alias ELSE oauth_grants.alias END,
              client_name=CASE WHEN excluded.client_name != '' THEN excluded.client_name ELSE oauth_grants.client_name END,
              redirect_host=CASE WHEN excluded.redirect_host != '' THEN excluded.redirect_host ELSE oauth_grants.redirect_host END,
              last_seen_at=excluded.last_seen_at,
              max_profile=CASE WHEN ? THEN excluded.max_profile ELSE oauth_grants.max_profile END
            """,
            (family_id, client_id, grant_alias, client_name, rhost, now, now, insert_profile, update_profile_flag),
        )
        profile_changed = False
        with self._cache_lock:
            self._record_last_seen_touch_locked(family_id, now)
            if max_profile is not None and any(v[3].get("family_id") == family_id for v in self._access_cache.values()):
                self._mutation_seq += 1
                self._evict_access_cache_family_locked(family_id)
                profile_changed = True
        return profile_changed

    def create_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        scope: str,
        alias: str = "",
        max_profile: str = "inherit",
    ) -> str:
        clean_alias = validate_client_alias(alias)
        clean_profile = normalize_grant_profile(max_profile, default="inherit", strict=False)
        raw = secrets.token_urlsafe(32)
        now = time.time()
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM oauth_codes WHERE expires_at < ?", (now,))
                conn.execute(
                    """
                    INSERT INTO oauth_codes
                      (code_hash, client_id, redirect_uri, code_challenge, resource, scope, api_token_fp, expires_at, alias, max_profile)
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        _sha256_hex(raw),
                        client_id,
                        redirect_uri,
                        code_challenge,
                        resource,
                        scope,
                        self.api_token_fp,
                        now + OAUTH_CODE_TTL_S,
                        clean_alias,
                        clean_profile,
                    ),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        return raw

    def exchange_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any] | None:
        if not code or not code_verifier or not (43 <= len(code_verifier) <= 128):
            return None
        try:
            computed = _pkce_s256(code_verifier)
        except UnicodeEncodeError:
            return None

        now = time.time()
        h = _sha256_hex(code)
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT * FROM oauth_codes WHERE code_hash=?", (h,)).fetchone()
                conn.execute("DELETE FROM oauth_codes WHERE code_hash=? OR expires_at < ?", (h, now))
                if not row:
                    conn.commit()
                    return None
                if float(row["expires_at"]) < now:
                    conn.commit()
                    return None
                if row["api_token_fp"] != self.api_token_fp:
                    conn.commit()
                    return None
                if not client_id or row["client_id"] != client_id:
                    conn.commit()
                    return None
                if not redirect_uri or row["redirect_uri"] != redirect_uri:
                    conn.commit()
                    return None
                if not hmac.compare_digest(computed, row["code_challenge"]):
                    conn.commit()
                    return None

                access_token = f"lagk_at_{secrets.token_hex(32)}"
                refresh_token = f"lagk_rt_{secrets.token_hex(32)}"
                family_id = f"fam_{secrets.token_hex(12)}"
                conn.execute(
                    """
                    INSERT INTO oauth_tokens
                      (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at, rotated_at, family_id)
                    VALUES (?,?,?,?,?,?,?,?,?,0,?)
                    """,
                    (
                        _sha256_hex(access_token),
                        _sha256_hex(refresh_token),
                        row["client_id"],
                        row["scope"],
                        row["resource"],
                        self.api_token_fp,
                        now,
                        now + OAUTH_ACCESS_TTL_S,
                        now + OAUTH_REFRESH_TTL_S,
                        family_id,
                    ),
                )
                code_max_profile = normalize_grant_profile(row["max_profile"], default="inherit", strict=False)
                profile_changed = self._upsert_or_touch_grant_locked(
                    conn,
                    family_id,
                    str(row["client_id"]),
                    now,
                    alias=str(row["alias"] or ""),
                    redirect_uri=str(row["redirect_uri"] or ""),
                    max_profile=code_max_profile,
                )
                pruned_deleted = self._prune_tokens_locked(conn, now)
                conn.commit()
                if profile_changed or pruned_deleted > 0:
                    self._post_commit_reconcile_cache_locked(
                        conn,
                        family_id=family_id if profile_changed else "",
                        check_pruned=pruned_deleted > 0,
                    )
                return {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": OAUTH_ACCESS_TTL_S,
                    "refresh_token": refresh_token,
                    "scope": row["scope"] or "mcp:tools",
                }
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def refresh(
        self,
        *,
        refresh_token: str,
        client_id: str = "",
        grace_sec: float | None = None,
    ) -> dict[str, Any] | None:
        if not refresh_token:
            return None
        rh = _sha256_hex(refresh_token)
        eff_grace = self.refresh_grace_sec if grace_sec is None else max(0.0, float(grace_sec))
        revoked_family = False

        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = time.time()
                row = conn.execute("SELECT * FROM oauth_tokens WHERE refresh_hash=?", (rh,)).fetchone()
                if not row:
                    conn.commit()
                    return None
                if float(row["refresh_expires_at"]) < now or row["api_token_fp"] != self.api_token_fp:
                    old_ah = str(row["access_hash"] or "")
                    conn.execute("DELETE FROM oauth_tokens WHERE refresh_hash=?", (rh,))
                    self._grace_cache.pop(rh, None)
                    conn.commit()
                    with self._cache_lock:
                        self._mutation_seq += 1
                        self._access_cache.pop(old_ah, None)
                    return None
                # Verify client_id BEFORE modifying or deleting the refresh token
                if client_id and row["client_id"] != client_id:
                    conn.commit()
                    return None

                family_id = str(row["family_id"] or "").strip()
                rotated_at = float(row["rotated_at"] or 0.0)
                if rotated_at > 0.0:
                    if eff_grace > 0.0 and (now - rotated_at) <= eff_grace:
                        cached = self._grace_cache.get(rh)
                        if (
                            cached is not None
                            and cached[0] >= now
                            and cached[1] == str(row["client_id"])
                            and cached[2] == self.api_token_fp
                        ):
                            if family_id:
                                self._upsert_or_touch_grant_locked(conn, family_id, str(row["client_id"]), now)
                            conn.commit()
                            return dict(cached[4])
                        # Cache miss (e.g. gateway restart within grace window): mint a fresh pair
                        # in the same family without extending the original rotated_at deadline.
                        if not family_id:
                            family_id = f"fam_{secrets.token_hex(12)}"
                            conn.execute("UPDATE oauth_tokens SET family_id=? WHERE refresh_hash=?", (family_id, rh))
                        new_access = f"lagk_at_{secrets.token_hex(32)}"
                        new_refresh = f"lagk_rt_{secrets.token_hex(32)}"
                        conn.execute(
                            """
                            INSERT INTO oauth_tokens
                              (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at, rotated_at, family_id)
                            VALUES (?,?,?,?,?,?,?,?,?,0,?)
                            """,
                            (
                                _sha256_hex(new_access),
                                _sha256_hex(new_refresh),
                                row["client_id"],
                                row["scope"],
                                row["resource"],
                                self.api_token_fp,
                                now,
                                now + OAUTH_ACCESS_TTL_S,
                                now + OAUTH_REFRESH_TTL_S,
                                family_id,
                            ),
                        )
                        result = {
                            "access_token": new_access,
                            "token_type": "Bearer",
                            "expires_in": OAUTH_ACCESS_TTL_S,
                            "refresh_token": new_refresh,
                            "scope": row["scope"] or "mcp:tools",
                        }
                        self._grace_cache[rh] = (
                            rotated_at + eff_grace,
                            str(row["client_id"]),
                            self.api_token_fp,
                            family_id,
                            dict(result),
                        )
                        self._upsert_or_touch_grant_locked(conn, family_id, str(row["client_id"]), now)
                        pruned_deleted = self._prune_tokens_locked(conn, now)
                        conn.commit()
                        if pruned_deleted > 0:
                            self._post_commit_reconcile_cache_locked(conn, check_pruned=True)
                        return result

                    # Post-grace refresh token replay detected -> revoke entire token family (OAuth 2.1 §4.3.1)
                    old_ah = str(row["access_hash"] or "")
                    cid_s = str(row["client_id"])
                    if family_id:
                        with self._cache_lock:
                            self._mutation_seq += 1
                            self._last_seen_touch.pop(family_id, None)
                            self._evict_access_cache_family_locked(family_id)
                        conn.execute("DELETE FROM oauth_tokens WHERE family_id=?", (family_id,))
                        conn.execute("DELETE FROM oauth_grants WHERE family_id=?", (family_id,))
                        for k in [k for k, v in self._grace_cache.items() if v[3] == family_id]:
                            self._grace_cache.pop(k, None)
                    else:
                        with self._cache_lock:
                            self._mutation_seq += 1
                            for k in [
                                k for k, v in self._access_cache.items()
                                if k == old_ah or (v[3].get("client_id") == cid_s and v[2] == self.api_token_fp)
                            ]:
                                self._access_cache.pop(k, None)
                        conn.execute(
                            "DELETE FROM oauth_tokens WHERE refresh_hash=? OR (client_id=? AND api_token_fp=?)",
                            (rh, row["client_id"], self.api_token_fp),
                        )
                        for k in [k for k, v in self._grace_cache.items() if v[1] == cid_s and v[2] == self.api_token_fp]:
                            self._grace_cache.pop(k, None)
                    self._grace_cache.pop(rh, None)
                    conn.commit()
                    with self._cache_lock:
                        self._mutation_seq += 1
                        if family_id:
                            self._last_seen_touch.pop(family_id, None)
                            self._evict_access_cache_family_locked(family_id)
                        else:
                            for k in [
                                k for k, v in self._access_cache.items()
                                if k == old_ah or (v[3].get("client_id") == cid_s and v[2] == self.api_token_fp)
                            ]:
                                self._access_cache.pop(k, None)
                    revoked_family = True
                else:
                    if not family_id:
                        family_id = f"fam_{secrets.token_hex(12)}"
                    new_access = f"lagk_at_{secrets.token_hex(32)}"
                    new_refresh = f"lagk_rt_{secrets.token_hex(32)}"
                    conn.execute(
                        """
                        INSERT INTO oauth_tokens
                          (access_hash, refresh_hash, client_id, scope, resource, api_token_fp, created_at, access_expires_at, refresh_expires_at, rotated_at, family_id)
                        VALUES (?,?,?,?,?,?,?,?,?,0,?)
                        """,
                        (
                            _sha256_hex(new_access),
                            _sha256_hex(new_refresh),
                            row["client_id"],
                            row["scope"],
                            row["resource"],
                            self.api_token_fp,
                            now,
                            now + OAUTH_ACCESS_TTL_S,
                            now + OAUTH_REFRESH_TTL_S,
                            family_id,
                        ),
                    )
                    result = {
                        "access_token": new_access,
                        "token_type": "Bearer",
                        "expires_in": OAUTH_ACCESS_TTL_S,
                        "refresh_token": new_refresh,
                        "scope": row["scope"] or "mcp:tools",
                    }
                    # Keep rotated row as a replay-detection tombstone with shared family_id and
                    # clamp access_expires_at (using now - 1.0 when grace_sec=0 so coarse Windows clocks
                    # immediately fail `access_expires_at < now`).
                    rotated_access_exp = (now + eff_grace) if eff_grace > 0.0 else (now - 1.0)
                    conn.execute(
                        "UPDATE oauth_tokens SET rotated_at=?, family_id=?, access_expires_at=MIN(access_expires_at, ?) WHERE refresh_hash=?",
                        (now, family_id, rotated_access_exp, rh),
                    )
                    old_ah = str(row["access_hash"] or "")
                    if eff_grace > 0.0:
                        self._grace_cache[rh] = (
                            now + eff_grace,
                            str(row["client_id"]),
                            self.api_token_fp,
                            family_id,
                            dict(result),
                        )
                        if len(self._grace_cache) > 128:
                            stale = [k for k, v in self._grace_cache.items() if v[0] < now]
                            for k in stale:
                                self._grace_cache.pop(k, None)
                    else:
                        with self._cache_lock:
                            self._mutation_seq += 1
                            self._access_cache.pop(old_ah, None)
                        self._grace_cache.pop(rh, None)
                    self._upsert_or_touch_grant_locked(conn, family_id, str(row["client_id"]), now)
                    pruned_deleted = self._prune_tokens_locked(conn, now)
                    conn.commit()
                    with self._cache_lock:
                        self._mutation_seq += 1
                        if eff_grace > 0.0:
                            if old_ah in self._access_cache:
                                cu, he, cfp, cinf = self._access_cache[old_ah]
                                grace_deadline = now + eff_grace
                                self._access_cache[old_ah] = (min(cu, grace_deadline), min(he, grace_deadline), cfp, cinf)
                        else:
                            self._access_cache.pop(old_ah, None)
                    if pruned_deleted > 0:
                        self._post_commit_reconcile_cache_locked(conn, check_pruned=True)
                    return result
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        if revoked_family:
            self._fire_on_revoke(family_id or None)
        return None

    def resolve_access_token_fast(self, token: str) -> tuple[bool, dict[str, Any] | None]:
        """O(1) non-blocking memory lookup for verified access tokens; invalidated synchronously on rotation/revocation."""
        if not token or not isinstance(token, str) or not token.startswith("lagk_at_"):
            return True, None
        now = time.time()
        h = _sha256_hex(token)
        with self._cache_lock:
            if self._closed:
                return False, None
            cached = self._access_cache.get(h)
            if cached is None:
                return False, None
            cache_until, hard_exp, cached_fp, info = cached
            if not self._closed and now <= cache_until and now <= hard_exp and hmac.compare_digest(cached_fp, self.api_token_fp):
                self._access_cache.move_to_end(h)
                fid = str(info.get("family_id") or "")
                if fid:
                    last_touch = self._last_seen_touch.get(fid, 0.0)
                    if (now - last_touch) > _LAST_SEEN_TOUCH_INTERVAL_S:
                        self._record_last_seen_touch_locked(fid, now)
                        self._schedule_last_seen_flush_locked(fid, now)
                return True, dict(info)
            self._access_cache.pop(h, None)
            return False, None

    def resolve_access_token(self, token: str) -> dict[str, Any] | None:
        """Resolve access token via bounded memory cache with SQLite fallback and instant in-process invalidation."""
        handled, fast_res = self.resolve_access_token_fast(token)
        if handled:
            return fast_res
        now = time.time()
        h = _sha256_hex(token)
        with self._cache_lock:
            seq_before = self._mutation_seq
            cur_fp = self.api_token_fp
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT t.access_expires_at,
                       t.api_token_fp,
                       t.rotated_at,
                       t.client_id,
                       t.family_id,
                       t.resource,
                       COALESCE(g.max_profile, 'inherit') AS max_profile,
                       g.alias AS grant_alias,
                       g.client_name AS grant_client_name,
                       g.redirect_host AS grant_redirect_host,
                       c.client_name AS client_name,
                       c.redirect_uris_json AS client_redirect_uris_json
                FROM oauth_tokens t
                LEFT JOIN oauth_grants g ON t.family_id != '' AND g.family_id = t.family_id
                LEFT JOIN oauth_clients c ON c.client_id = t.client_id
                WHERE t.access_hash = ?
                """,
                (h,),
            ).fetchone()
            if not row:
                return None
            rotated_at = float(row["rotated_at"] or 0.0)
            if rotated_at > 0.0 and (self.refresh_grace_sec <= 0.0 or (now - rotated_at) > self.refresh_grace_sec):
                return None
            if float(row["access_expires_at"]) < now:
                return None
            if not hmac.compare_digest(str(row["api_token_fp"]), cur_fp):
                return None

            access_exp = float(row["access_expires_at"])
            hard_exp = min(access_exp, rotated_at + self.refresh_grace_sec) if rotated_at > 0.0 else access_exp
            client_id = str(row["client_id"] or "")
            family_id = str(row["family_id"] or "").strip()
            client_name = str(row["grant_client_name"] or row["client_name"] or "").strip()
            redirect_host = str(row["grant_redirect_host"] or "").strip().lower()
            if not redirect_host:
                raw_uris_json = str(row["client_redirect_uris_json"] or "").strip()
                if raw_uris_json:
                    try:
                        parsed_uris = json.loads(raw_uris_json)
                        if isinstance(parsed_uris, list):
                            for u_item in parsed_uris:
                                if isinstance(u_item, str) and u_item.strip():
                                    redirect_host = _redirect_display_host(u_item.strip()).strip().lower()
                                    if redirect_host:
                                        break
                    except Exception:
                        pass
            if family_id:
                principal_id = f"oauth:{family_id}"
                raw_alias = str(row["grant_alias"] or "").strip()
                alias = raw_alias or _auto_grant_alias(client_name, family_id)
            else:
                principal_id = f"oauth-client:{client_id}"
                alias = _auto_grant_alias(client_name, client_id)
            res = {
                "principal_id": principal_id,
                "family_id": family_id,
                "client_id": client_id,
                "alias": alias,
                "client_name": client_name,
                "redirect_host": redirect_host,
                "auth_kind": "oauth",
                "resource": str(row["resource"] or ""),
                "max_profile": normalize_grant_profile(row["max_profile"], default="readonly", strict=False),
            }
            with self._cache_lock:
                if not hmac.compare_digest(str(row["api_token_fp"]), self.api_token_fp):
                    return None
                if not self._closed:
                    if family_id:
                        last_touch = self._last_seen_touch.get(family_id, 0.0)
                        if (now - last_touch) > _LAST_SEEN_TOUCH_INTERVAL_S:
                            self._record_last_seen_touch_locked(family_id, now)
                            self._schedule_last_seen_flush_locked(family_id, now)
                    if self._mutation_seq == seq_before:
                        self._put_access_cache_locked(h, min(hard_exp, now + _ACCESS_TOKEN_CACHE_TTL_S), hard_exp, res)
            return res
        finally:
            conn.close()

    def verify_access_token(self, token: str) -> bool:
        return bool(self.resolve_access_token(token))

    def _evict_dead_cache_keys_locked(self, conn: sqlite3.Connection) -> None:
        """Evict cached access_hashes that no longer exist in `oauth_tokens` and bump `_mutation_seq`."""
        with self._cache_lock:
            cached_keys = list(self._access_cache.keys())
        dead_keys: list[str] = []
        if cached_keys:
            placeholders = ",".join("?" for _ in cached_keys)
            live_rows = conn.execute(
                f"SELECT access_hash FROM oauth_tokens WHERE access_hash IN ({placeholders})",
                cached_keys,
            ).fetchall()
            live_set = {str(r[0]) for r in live_rows}
            dead_keys = [k for k in cached_keys if k not in live_set]
        with self._cache_lock:
            self._mutation_seq += 1
            for k in dead_keys:
                self._access_cache.pop(k, None)

    def _post_commit_reconcile_cache_locked(
        self,
        conn: sqlite3.Connection,
        *,
        family_id: str = "",
        check_pruned: bool = False,
    ) -> None:
        """Post-commit invalidation so concurrent WAL snapshot readers cannot repopulate stale entries."""
        if check_pruned:
            self._evict_dead_cache_keys_locked(conn)
        if family_id:
            with self._cache_lock:
                self._mutation_seq += 1
                self._evict_access_cache_family_locked(family_id)

    def _prune_tokens_locked(self, conn: sqlite3.Connection, now: float) -> int:
        replay_cutoff = now - max(self.refresh_grace_sec, OAUTH_ROTATED_REPLAY_RETENTION_S)
        c1 = conn.execute(
            "DELETE FROM oauth_tokens WHERE refresh_expires_at < ? OR api_token_fp != ? OR (rotated_at > 0 AND rotated_at < ?)",
            (now, self.api_token_fp, replay_cutoff),
        )
        c2 = conn.execute(
            """
            DELETE FROM oauth_tokens
            WHERE access_hash NOT IN (
                SELECT access_hash FROM oauth_tokens ORDER BY (rotated_at = 0) DESC, created_at DESC LIMIT ?
            )
            """,
            (MAX_OAUTH_TOKENS,),
        )
        conn.execute(
            """
            DELETE FROM oauth_grants
            WHERE family_id NOT IN (
                SELECT DISTINCT family_id FROM oauth_tokens WHERE family_id != ''
            )
            """
        )
        deleted = max(0, int(c1.rowcount or 0)) + max(0, int(c2.rowcount or 0))
        if deleted > 0:
            self._evict_dead_cache_keys_locked(conn)
        return deleted

    def _list_grants_conn(self, conn: sqlite3.Connection, now: float) -> list[dict[str, Any]]:
        with self._cache_lock:
            cur_fp = self.api_token_fp
        rows = conn.execute(
            """
            SELECT g.family_id,
                   g.client_id,
                   g.alias,
                   g.client_name,
                   g.redirect_host,
                   g.created_at,
                   g.last_seen_at,
                   g.max_profile,
                   (SELECT COUNT(*) FROM oauth_tokens t
                    WHERE t.family_id = g.family_id
                      AND t.access_expires_at >= ?
                      AND t.api_token_fp = ?
                      AND t.rotated_at = 0) AS active_tokens
            FROM oauth_grants g
            WHERE EXISTS (
                SELECT 1 FROM oauth_tokens t
                WHERE t.family_id = g.family_id
                  AND t.refresh_expires_at >= ?
                  AND t.api_token_fp = ?
                  AND t.rotated_at = 0
            )
            ORDER BY g.last_seen_at DESC, g.created_at DESC
            LIMIT 100
            """,
            (now, cur_fp, now, cur_fp),
        ).fetchall()
        with self._cache_lock:
            touch_snap = dict(self._last_seen_touch)
        grants: list[dict[str, Any]] = []
        for r in rows:
            fid = str(r["family_id"])
            cname = str(r["client_name"] or "")
            alias = str(r["alias"] or "").strip() or _auto_grant_alias(cname, fid)
            grants.append(
                {
                    "family_id": fid,
                    "client_id": str(r["client_id"]),
                    "alias": alias,
                    "client_name": cname,
                    "redirect_host": str(r["redirect_host"] or ""),
                    "created_at": float(r["created_at"]),
                    "last_seen_at": max(float(r["last_seen_at"]), float(touch_snap.get(fid, 0.0))),
                    "active_tokens": int(r["active_tokens"]),
                    "max_profile": normalize_grant_profile(r["max_profile"], default="inherit", strict=False),
                }
            )
        return grants

    def list_grants(self) -> list[dict[str, Any]]:
        now = time.time()
        conn = self._connect()
        try:
            return self._list_grants_conn(conn, now)
        finally:
            conn.close()

    def set_grant_alias(self, family_id: str, alias: str) -> dict[str, Any]:
        fid = (family_id or "").strip()
        if not fid:
            raise ValueError("family_id is required.")
        clean_alias = validate_client_alias(alias)
        now = time.time()
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    """
                    SELECT g.family_id, g.client_id, g.alias, g.client_name, g.redirect_host, g.created_at, g.last_seen_at, g.max_profile,
                           (SELECT COUNT(*) FROM oauth_tokens t
                            WHERE t.family_id = g.family_id
                              AND t.access_expires_at >= ?
                              AND t.api_token_fp = ?
                              AND t.rotated_at = 0) AS active_tokens
                    FROM oauth_grants g
                    WHERE g.family_id = ?
                    """,
                    (now, self.api_token_fp, fid),
                ).fetchone()
                if not row:
                    conn.rollback()
                    raise KeyError(f"Unknown OAuth grant: {fid}")
                cname = str(row["client_name"] or "")
                final_alias = clean_alias or _auto_grant_alias(cname, fid)
                conn.execute("UPDATE oauth_grants SET alias = ? WHERE family_id = ?", (final_alias, fid))
                conn.commit()
                with self._cache_lock:
                    self._mutation_seq += 1
                    for k in [k for k, v in self._access_cache.items() if v[3].get("family_id") == fid]:
                        self._access_cache.pop(k, None)
                    last_touch = float(self._last_seen_touch.get(fid, 0.0))
                return {
                    "family_id": fid,
                    "client_id": str(row["client_id"]),
                    "alias": final_alias,
                    "client_name": cname,
                    "redirect_host": str(row["redirect_host"] or ""),
                    "created_at": float(row["created_at"]),
                    "last_seen_at": max(float(row["last_seen_at"]), last_touch),
                    "active_tokens": int(row["active_tokens"]),
                    "max_profile": normalize_grant_profile(row["max_profile"], default="inherit", strict=False),
                }
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def set_grant_max_profile(self, family_id: str, max_profile: str) -> bool:
        clean_profile = normalize_grant_profile(max_profile, default="inherit", strict=True)
        fid = (family_id or "").strip()
        if not fid:
            return False
        now = time.time()
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    """
                    UPDATE oauth_grants
                    SET max_profile = ?
                    WHERE family_id = ?
                      AND EXISTS (
                          SELECT 1 FROM oauth_tokens t
                          WHERE t.family_id = oauth_grants.family_id
                            AND t.refresh_expires_at >= ?
                            AND t.api_token_fp = ?
                            AND t.rotated_at = 0
                      )
                    """,
                    (clean_profile, fid, now, self.api_token_fp),
                )
                conn.commit()
                updated = int(cur.rowcount or 0) > 0
                if updated:
                    with self._cache_lock:
                        self._mutation_seq += 1
                        for k in [k for k, v in self._access_cache.items() if v[3].get("family_id") == fid]:
                            self._access_cache.pop(k, None)
                return updated
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def revoke_grant(self, family_id: str) -> int:
        fid = (family_id or "").strip()
        if not fid:
            return 0
        with self._db_lock:
            with self._cache_lock:
                self._mutation_seq += 1
                self._last_seen_touch.pop(fid, None)
                self._evict_access_cache_family_locked(fid)
            for k in [k for k, v in self._grace_cache.items() if v[3] == fid]:
                self._grace_cache.pop(k, None)
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute("DELETE FROM oauth_tokens WHERE family_id = ?", (fid,))
                gcur = conn.execute("DELETE FROM oauth_grants WHERE family_id = ?", (fid,))
                conn.commit()
                deleted_tokens = int(cur.rowcount or 0)
                deleted_grants = int(gcur.rowcount or 0)
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            with self._cache_lock:
                self._mutation_seq += 1
                self._last_seen_touch.pop(fid, None)
                self._evict_access_cache_family_locked(fid)
        if deleted_tokens > 0 or deleted_grants > 0:
            self._fire_on_revoke(fid)
        return deleted_tokens

    def list_clients_summary(self) -> dict[str, Any]:
        now = time.time()
        with self._cache_lock:
            cur_fp = self.api_token_fp
        conn = self._connect()
        try:
            active_tokens = int(
                conn.execute(
                    "SELECT COUNT(*) FROM oauth_tokens WHERE access_expires_at >= ? AND api_token_fp = ? AND rotated_at = 0",
                    (now, cur_fp),
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT c.client_id, c.client_name, c.created_at,
                       (SELECT COUNT(*) FROM oauth_tokens t
                        WHERE t.client_id = c.client_id AND t.access_expires_at >= ? AND t.api_token_fp = ? AND t.rotated_at = 0) AS active_tokens
                FROM oauth_clients c
                ORDER BY active_tokens DESC, c.created_at DESC
                LIMIT 20
                """,
                (now, cur_fp),
            ).fetchall()
            clients = [
                {
                    "client_id": str(r["client_id"]),
                    "client_name": str(r["client_name"]),
                    "active_tokens": int(r["active_tokens"]),
                }
                for r in rows
            ]
            grants = self._list_grants_conn(conn, now)
            return {"active_tokens": active_tokens, "clients": clients, "grants": grants}
        finally:
            conn.close()

    def revoke_all_tokens(self) -> int:
        with self._db_lock:
            with self._cache_lock:
                self._mutation_seq += 1
                self._access_cache.clear()
                self._last_seen_touch.clear()
                self._pending_last_seen.clear()
            self._grace_cache.clear()
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute("DELETE FROM oauth_tokens")
                conn.execute("DELETE FROM oauth_grants")
                conn.execute("DELETE FROM oauth_codes")
                conn.execute("DELETE FROM pairing_codes")
                conn.commit()
                deleted = int(cur.rowcount or 0)
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            with self._cache_lock:
                self._mutation_seq += 1
                self._access_cache.clear()
                self._last_seen_touch.clear()
                self._pending_last_seen.clear()
        self._fire_on_revoke()
        return deleted


def _cors_headers(request: Request, *, allow_methods: str = "GET, POST, DELETE, OPTIONS") -> dict[str, str]:
    origin = (request.headers.get("origin") or "").strip()
    allow_origin = origin if origin and not any(ch in origin for ch in ("\r", "\n")) else "*"
    hdrs = {
        "Access-Control-Allow-Origin": allow_origin,
        "Access-Control-Allow-Methods": allow_methods,
        "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, X-GemBridge-Client",
        "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate",
        "Access-Control-Max-Age": "600",
    }
    if allow_origin != "*":
        hdrs["Vary"] = "Origin"
    return hdrs


def _preflight_handler(allow_methods: str) -> Callable[[Request], Awaitable[Response]]:
    async def _handle_options(request: Request) -> Response:
        hdrs = _cors_headers(request, allow_methods=allow_methods)
        hdrs["Cache-Control"] = "no-store"
        return Response(status_code=204, headers=hdrs)

    return _handle_options


def _no_store_json(
    payload: dict[str, Any],
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    *,
    request: Request | None = None,
    allow_methods: str = "GET, POST, DELETE, OPTIONS",
) -> JSONResponse:
    h: dict[str, str] = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    if request is not None:
        h.update(_cors_headers(request, allow_methods=allow_methods))
    if headers:
        h.update(headers)
    return JSONResponse(payload, status_code=status_code, headers=h)


def _is_loopback_host_header(host_val: str) -> bool:
    raw = (host_val or "").strip().lower()
    if not raw:
        return True
    if raw.startswith("["):
        end = raw.find("]")
        host_only = raw[1:end] if end != -1 else raw
    else:
        host_only = raw.rsplit(":", 1)[0] if raw.count(":") == 1 else raw
    if host_only in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host_only).is_loopback
    except ValueError:
        return False


def _resolve_public_base_url(
    request: Request,
    *,
    public_url: str,
    bind_port: int,
    trusted_proxy_hops: int,
) -> str:
    # 1. Explicit configured public origin always wins over reverse-proxy headers
    #    so misconfigured/minimal local or remote proxies cannot override OAuth issuer/resource.
    raw_cfg_url = str(public_url or "").strip().rstrip("/")
    if raw_cfg_url:
        try:
            norm_cfg = cfg.normalize_public_url(raw_cfg_url)
            if norm_cfg:
                return norm_cfg
        except ValueError:
            if raw_cfg_url.startswith(("https://", "http://")) and "YOUR-HOST" not in raw_cfg_url and "YOUR-TAILNET" not in raw_cfg_url:
                return raw_cfg_url

    # 2. Only when no explicit public_url is configured, accept non-loopback forwarded headers
    #    from a trusted loopback reverse proxy.
    peer = request.client.host if request.client else ""
    if trusted_proxy_hops > 0 and peer in ("127.0.0.1", "::1"):
        xf_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
        xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if (
            xf_proto in ("https", "http")
            and xf_host
            and _SAFE_HOST_RE.match(xf_host)
            and not _is_loopback_host_header(xf_host)
        ):
            return f"{xf_proto}://{xf_host}"

    # 3. Direct request fallback.
    host = (request.headers.get("host") or f"127.0.0.1:{bind_port}").strip()
    if not _SAFE_HOST_RE.match(host):
        host = f"127.0.0.1:{bind_port}"
    scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
    return f"{scheme}://{host}"


def _extract_basic_client_credentials(request: Request) -> tuple[bool, bool, str, str]:
    """Parse RFC 6749 §2.3.1 HTTP Basic client credentials.

    Returns (present, valid, client_id, client_secret).
    """
    auth = request.headers.get("authorization", "")
    if len(auth) < 6 or auth[:6].lower() != "basic ":
        return False, True, "", ""
    token = auth[6:].strip()
    if not token:
        return True, False, "", ""
    try:
        raw_bytes = base64.b64decode(token.encode("ascii"), validate=True)
        decoded = raw_bytes.decode("utf-8")
    except Exception:
        return True, False, "", ""
    if ":" not in decoded:
        return True, False, "", ""
    raw_cid, raw_sec = decoded.split(":", 1)
    return True, True, unquote_plus(raw_cid), unquote_plus(raw_sec)


def _extract_basic_client_id(request: Request) -> str:
    present, valid, cid, _sec = _extract_basic_client_credentials(request)
    return cid if (present and valid) else ""


async def _read_bounded_bytes(request: Request, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"Request body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _redirect_display_host(uri: str) -> str:
    parsed = urlparse(uri)
    scheme = (parsed.scheme or "").lower()
    if scheme in ("http", "https") and parsed.hostname:
        try:
            port = parsed.port
        except ValueError:
            port = None
        return f"{parsed.hostname}:{port}" if port else parsed.hostname
    return parsed.netloc or uri


def _consent_headers() -> dict[str, str]:
    # Do NOT set `form-action 'self'` here: Chromium enforces `form-action` on the
    # entire 302 redirect chain after POST /oauth/authorize (blocking callbacks to
    # external OAuth hosts like oauth-redirect.googleusercontent.com -> gemini.google.com).
    # Redirect targets are already strictly pinned server-side to registered redirect_uris.
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Vary": "Accept-Language",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
    }


def _workspace_display_label(workspace_root: Path | str) -> str:
    name = workspace_root.name.strip() if isinstance(workspace_root, Path) else Path(str(workspace_root)).name.strip()
    return f".../{name}" if name else "configured-workspace"


def build_protected_resource_metadata(base_url: str, resource_path: str = "/mcp") -> dict[str, Any]:
    base = str(base_url or "").strip().rstrip("/")
    rpath = "/" + str(resource_path or "/mcp").strip().strip("/")
    if rpath == "/":
        rpath = "/mcp"
    return {
        "resource": f"{base}{rpath}",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    }


def build_auth_server_metadata(base_url: str) -> dict[str, Any]:
    return {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/oauth/authorize",
        "token_endpoint": f"{base_url}/oauth/token",
        "registration_endpoint": f"{base_url}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp:tools"],
    }


_SWITCHER_PARAM_KEYS: tuple[str, ...] = (
    "response_type",
    "client_id",
    "redirect_uri",
    "code_challenge",
    "code_challenge_method",
    "state",
    "scope",
    "resource",
)


def _render_consent_html(
    *,
    client_name: str,
    redirect_host: str,
    workspace_root: str,
    hidden_fields: dict[str, str],
    error_msg: str = "",
    client_alias: str = "",
    allow_shell: bool = False,
    read_only: bool = False,
    allow_desktop_handoff: bool = False,
    bind_port: int = 8787,
    tool_count: int | None = None,
    lang: str = "en",
) -> str:
    eff_lang = resolve_oauth_lang(lang, None)
    html_lang = HTML_LANG_ATTR[eff_lang]
    s = get_oauth_consent_strings(eff_lang)

    hidden_out = dict(hidden_fields)
    hidden_out["lang"] = eff_lang
    hidden_html = "\n".join(
        f'<input type="hidden" name="{html.escape(k, quote=True)}" value="{html.escape(v, quote=True)}">'
        for k, v in hidden_out.items()
    )
    err_html = f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    ui_url = f"http://127.0.0.1:{int(bind_port)}/ui"

    base_link_params = [
        (k, str(hidden_fields[k]))
        for k in _SWITCHER_PARAM_KEYS
        if k in hidden_fields and str(hidden_fields[k]) != ""
    ]
    lang_links: list[str] = []
    for code in SUPPORTED_OAUTH_LANGS:
        href = "/oauth/authorize?" + urlencode(base_link_params + [("lang", code)])
        label = OAUTH_LANG_LABELS[code]
        if code == eff_lang:
            lang_links.append(
                f'<a class="lang-link active" aria-current="true" href="{html.escape(href, quote=True)}">{html.escape(label)}</a>'
            )
        else:
            lang_links.append(
                f'<a class="lang-link" href="{html.escape(href, quote=True)}">{html.escape(label)}</a>'
            )
    lang_bar_html = (
        f'<nav class="lang-bar" aria-label="{html.escape(s["lang_nav_aria"], quote=True)}">'
        + "".join(lang_links)
        + "</nav>"
    )

    if tool_count is None:
        from .mcp_server import list_effective_tool_names

        tool_cnt = len(
            list_effective_tool_names(
                allow_shell=allow_shell,
                read_only=read_only,
                allow_desktop_handoff=allow_desktop_handoff,
            )
        )
    else:
        tool_cnt = int(tool_count)
    if read_only:
        badge_text = s["badge_readonly"].replace("{count}", str(tool_cnt))
        profile_badge = f'<span class="badge warn">{html.escape(badge_text)}</span>'
        scope_bullets = (
            f"<li><strong>{html.escape(s['scope_ro_1_strong'])}</strong> {html.escape(s['scope_ro_1_rest'])}</li>"
            f"<li>{html.escape(s['scope_ro_2'])}</li>"
            f"<li>{html.escape(s['scope_ro_3'])}</li>"
        )
    else:
        badge_key = "badge_power" if allow_shell else "badge_standard"
        badge_text = s[badge_key].replace("{count}", str(tool_cnt))
        profile_badge = f'<span class="badge">{html.escape(badge_text)}</span>'
        shell_bullet = (
            f'<li class="warn-li"><strong>{html.escape(s["scope_shell_on_strong"])}</strong> '
            f"{html.escape(s['scope_shell_on_rest'])}</li>"
            if allow_shell
            else f"<li>{html.escape(s['scope_shell_off'])}</li>"
        )
        desktop_bullet = (
            f'<li class="warn-li"><strong>{html.escape(s["scope_desktop_on_strong"])}</strong> '
            f"{html.escape(s['scope_desktop_on_rest'])}</li>"
            if allow_desktop_handoff
            else ("" if allow_shell else f"<li>{html.escape(s['scope_desktop_off'])}</li>")
        )
        scope_bullets = (
            f"<li>{html.escape(s['scope_rw_1'])}</li>"
            f"<li>{html.escape(s['scope_rw_2'])}</li>"
            + shell_bullet
            + desktop_bullet
        )

    ws_display = s["workspace_fallback"] if workspace_root == "configured-workspace" else workspace_root
    token_label_html = render_rich_html(s["token_label"], {"code_fmt": "<code>XXXX-XXXX</code>"})
    ui_link_html = f'<a href="{html.escape(ui_url, quote=True)}" target="_blank" rel="noopener">{html.escape(ui_url)}</a>'
    token_hint_html = render_rich_html(
        s["token_hint"],
        {
            "ui_link": ui_link_html,
            "pair_cmd": "<code>gembridge pair</code>",
            "token_cmd": "<code>gembridge token</code>",
        },
    )

    return f"""<!DOCTYPE html>
<html lang="{html.escape(html_lang, quote=True)}" translate="no">
<head>
<meta charset="utf-8">
<meta name="google" content="notranslate">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{html.escape(s["page_title"])}</title>
{FAVICON_HTML_HEAD_TAGS}
<style>
  :root {{
    --bg: #fafafa;
    --card: #ffffff;
    --subtle: #f4f4f5;
    --border: rgba(9, 9, 11, 0.11);
    --border-strong: rgba(9, 9, 11, 0.20);
    --text: #09090b;
    --text-2: #3f3f46;
    --muted: #71717a;
    --accent: #18181b;
    --accent-fg: #fafafa;
    --accent-hover: #27272a;
    --link: #2563eb;
    --warn-text: #a16207;
    --warn-bg: #fefce8;
    --warn-border: #fde68a;
    --err-bg: #fff1f2;
    --err-border: #fecdd3;
    --err-text: #be123c;
    --mono: "Cascadia Code", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0c0d10;
      --card: #13151a;
      --subtle: #191c22;
      --border: rgba(255, 255, 255, 0.09);
      --border-strong: rgba(255, 255, 255, 0.18);
      --text: #f4f4f5;
      --text-2: #d4d4d8;
      --muted: #8b919e;
      --accent: #f4f4f5;
      --accent-fg: #09090b;
      --accent-hover: #ffffff;
      --link: #60a5fa;
      --warn-text: #fbbf24;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-border: rgba(251, 191, 36, 0.28);
      --err-bg: rgba(244, 63, 94, 0.12);
      --err-border: rgba(251, 113, 133, 0.30);
      --err-text: #fb7185;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    -webkit-font-smoothing: antialiased;
  }}
  .card {{
    width: 100%;
    max-width: 468px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 24px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.08);
  }}
  .head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 10px;
  }}
  .lang-bar {{
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin: 0 0 12px;
  }}
  .lang-link {{
    font-size: 0.72rem;
    line-height: 1.25;
    padding: 3px 7px;
    border-radius: 5px;
    border: 1px solid var(--border);
    background: var(--subtle);
    color: var(--text-2);
    text-decoration: none;
  }}
  .lang-link:hover {{
    border-color: var(--border-strong);
    color: var(--text);
  }}
  .lang-link.active {{
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
    font-weight: 600;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--text);
  }}
  .mark {{
    width: 20px;
    height: 20px;
    border-radius: 5px;
    background: var(--accent);
    color: var(--accent-fg);
    display: inline-grid;
    place-items: center;
    font-family: var(--mono);
    font-size: 0.72rem;
    font-weight: 700;
  }}
  .mark svg {{
    width: 12px;
    height: 12px;
    display: block;
  }}
  .badge {{
    font-family: var(--mono);
    font-size: 0.72rem;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid var(--border);
    background: var(--subtle);
    color: var(--text-2);
  }}
  .badge.warn {{
    background: var(--warn-bg);
    border-color: var(--warn-border);
    color: var(--warn-text);
  }}
  h1 {{
    font-size: 1.15rem;
    font-weight: 650;
    letter-spacing: -0.02em;
    margin: 8px 0 4px;
  }}
  .sub {{
    color: var(--muted);
    font-size: 0.86rem;
    margin: 0 0 14px;
    line-height: 1.45;
  }}
  .meta {{
    background: var(--subtle);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 10px 12px;
    font-size: 0.82rem;
    margin-bottom: 14px;
  }}
  .meta-row {{
    display: flex;
    gap: 8px;
    margin: 3px 0;
    word-break: break-all;
  }}
  .k {{ color: var(--muted); min-width: 72px; flex-shrink: 0; }}
  .v {{ color: var(--text); font-family: var(--mono); }}
  ul {{
    margin: 0 0 16px;
    padding-left: 18px;
    color: var(--text-2);
    font-size: 0.83rem;
    line-height: 1.5;
  }}
  li {{ margin: 4px 0; }}
  .warn-li {{ color: var(--warn-text); }}
  .err {{
    background: var(--err-bg);
    border: 1px solid var(--err-border);
    color: var(--err-text);
    border-radius: 7px;
    padding: 9px 11px;
    font-size: 0.83rem;
    margin-bottom: 14px;
  }}
  label {{
    display: block;
    font-size: 0.83rem;
    font-weight: 550;
    color: var(--text);
    margin-bottom: 6px;
  }}
  .hint {{
    font-size: 0.78rem;
    color: var(--muted);
    margin: 0 0 8px;
    line-height: 1.45;
  }}
  .hint a {{
    color: var(--link);
    text-decoration: none;
  }}
  .hint a:hover {{ text-decoration: underline; }}
  code {{
    font-family: var(--mono);
    font-size: 0.8rem;
    background: var(--subtle);
    padding: 1px 4px;
    border-radius: 4px;
  }}
  input[type=password],
  input[type=text] {{
    width: 100%;
    padding: 9px 11px;
    border-radius: 7px;
    border: 1px solid var(--border-strong);
    background: var(--bg);
    color: var(--text);
    font-family: var(--mono);
    font-size: 0.88rem;
    margin-bottom: 14px;
  }}
  input[type=password]:focus,
  input[type=text]:focus {{
    outline: 2px solid var(--link);
    outline-offset: 1px;
  }}
  .row {{ display: flex; gap: 8px; }}
  button {{
    flex: 1;
    padding: 9px 14px;
    border-radius: 7px;
    font-family: var(--sans);
    font-weight: 600;
    cursor: pointer;
    font-size: 0.88rem;
    border: 1px solid transparent;
  }}
  .approve {{
    background: var(--accent);
    color: var(--accent-fg);
  }}
  .approve:hover {{ background: var(--accent-hover); }}
  .deny {{
    background: transparent;
    color: var(--text-2);
    border-color: var(--border-strong);
  }}
  .deny:hover {{ background: var(--subtle); }}
</style>
</head>
<body>
  <div class="card">
    <div class="head">
      <div class="brand"><span class="mark" aria-hidden="true">{BRAND_MARK_SVG}</span> GemBridge</div>
      {profile_badge}
    </div>
    {lang_bar_html}
    <h1>{html.escape(s["heading"])}</h1>
    <p class="sub">{html.escape(s["subtitle"])}</p>
    <div class="meta">
      <div class="meta-row"><span class="k">{html.escape(s["meta_client"])}</span><span class="v">{html.escape(client_name)}</span></div>
      <div class="meta-row"><span class="k">{html.escape(s["meta_callback"])}</span><span class="v">{html.escape(redirect_host)}</span></div>
      <div class="meta-row"><span class="k">{html.escape(s["meta_workspace"])}</span><span class="v">{html.escape(ws_display)}</span></div>
    </div>
    <ul>
      {scope_bullets}
    </ul>
    {err_html}
    <form method="post" action="/oauth/authorize">
      {hidden_html}
      <label for="gateway_token">{token_label_html}</label>
      <p class="hint">{token_hint_html}</p>
      <input id="gateway_token" name="gateway_token" type="password" autocomplete="off" required autofocus placeholder="{html.escape(s['token_placeholder'], quote=True)}">
      <label for="client_alias">{html.escape(s["alias_label"])}</label>
      <p class="hint">{html.escape(s["alias_hint"])}</p>
      <input id="client_alias" name="client_alias" type="text" maxlength="32" autocomplete="off" value="{html.escape(client_alias, quote=True)}" placeholder="{html.escape(s['alias_placeholder'], quote=True)}">
      <div class="row">
        <button type="submit" name="approve" value="1" class="approve">{html.escape(s["btn_approve"])}</button>
        <button type="submit" name="deny" value="1" class="deny" formnovalidate>{html.escape(s["btn_deny"])}</button>
      </div>
    </form>
  </div>
</body>
</html>"""


def build_oauth_routes(
    *,
    oauth_store: OAuthStore,
    workspace_root: Path,
    public_url_configured: str,
    bind_port: int,
    trusted_proxy_hops: int,
    api_token: str | Callable[[], str],
    record_auth_failure: Callable[[str], None],
    is_ip_rate_limited: Callable[[str], bool],
    record_oauth_auth_failure: Callable[[str], None] | None = None,
    is_oauth_ip_rate_limited: Callable[[str], bool] | None = None,
    clear_auth_failures: Callable[[str], None] | None = None,
    client_ip: Callable[[Request], str],
    audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
    allow_shell: bool = False,
    read_only: bool = False,
    get_runtime_state: Callable[[], dict[str, Any]] | None = None,
    tool_count_fn: Callable[[bool, bool, bool], int] | None = None,
    control_executor: concurrent.futures.Executor | None = None,
) -> list[Route]:
    """Build Starlette routes for RFC 9728 / RFC 8414 discovery and OAuth 2.1 PKCE / DCR."""
    oauth_record_fail = record_oauth_auth_failure or record_auth_failure
    oauth_is_limited = is_oauth_ip_rate_limited or is_ip_rate_limited

    def _runtime_state() -> dict[str, Any]:
        raw: dict[str, Any] = {}
        if get_runtime_state is not None:
            try:
                res = get_runtime_state()
                if isinstance(res, dict):
                    raw = res
            except Exception:
                raw = {}
        eff_ws_raw = raw.get("workspace_root", workspace_root)
        eff_ws = eff_ws_raw if isinstance(eff_ws_raw, Path) else Path(str(eff_ws_raw))
        eff_pub = str(
            raw["public_url"]
            if "public_url" in raw
            else raw.get("public_url_configured", public_url_configured)
        )
        eff_ro = bool(raw.get("read_only", read_only))
        eff_shell = False if eff_ro else bool(raw.get("allow_shell", allow_shell))
        eff_desktop = False if eff_ro else bool(raw.get("allow_desktop_handoff", False))
        return {
            "workspace_root": eff_ws,
            "public_url": eff_pub,
            "allow_shell": eff_shell,
            "allow_desktop_handoff": eff_desktop,
            "read_only": eff_ro,
        }

    def _public_base_url(request: Request) -> str:
        return _resolve_public_base_url(
            request,
            public_url=str(_runtime_state().get("public_url") or ""),
            bind_port=bind_port,
            trusted_proxy_hops=trusted_proxy_hops,
        )

    def _consent_tool_count(st: dict[str, Any]) -> int | None:
        if tool_count_fn is None:
            return None
        return int(
            tool_count_fn(
                bool(st["allow_shell"]),
                bool(st["read_only"]),
                bool(st.get("allow_desktop_handoff", False)),
            )
        )

    async def handle_protected_resource_metadata(request: Request) -> JSONResponse:
        base = _public_base_url(request)
        return _no_store_json(
            build_protected_resource_metadata(base, "/mcp"),
            request=request,
            allow_methods="GET, OPTIONS",
        )

    async def handle_protected_resource_metadata_ro(request: Request) -> JSONResponse:
        base = _public_base_url(request)
        return _no_store_json(
            build_protected_resource_metadata(base, "/mcp/ro"),
            request=request,
            allow_methods="GET, OPTIONS",
        )

    async def handle_auth_server_metadata(request: Request) -> JSONResponse:
        base = _public_base_url(request)
        return _no_store_json(
            build_auth_server_metadata(base),
            request=request,
            allow_methods="GET, OPTIONS",
        )

    async def handle_oauth_register(request: Request) -> JSONResponse:
        ip = client_ip(request)
        if not oauth_store.allow_dcr(ip):
            audit_event(ip, "POST", "/oauth/register", 429, {"reason": "dcr_rate_limited"})
            return _no_store_json(
                {"error": "invalid_request", "error_description": "Too many client registrations"},
                status_code=429,
                request=request,
                allow_methods="POST, OPTIONS",
            )
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict):
                return _no_store_json(
                    {"error": "invalid_client_metadata", "error_description": "JSON object required"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
        except Exception as exc:
            return _no_store_json(
                {"error": "invalid_client_metadata", "error_description": str(exc)},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )

        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or len(uris) > 10:
            return _no_store_json(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list (max 10)"},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )
        clean_uris: list[str] = []
        for u in uris:
            if not _validate_redirect_uri(u):
                return _no_store_json(
                    {"error": "invalid_redirect_uri", "error_description": f"Disallowed redirect_uri: {str(u)[:80]}"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            clean_uris.append(u.strip())

        raw_auth_method = body.get("token_endpoint_auth_method")
        if raw_auth_method is None or (isinstance(raw_auth_method, str) and not raw_auth_method.strip()):
            auth_method = "none"
        elif isinstance(raw_auth_method, str) and raw_auth_method.strip() in SUPPORTED_TOKEN_AUTH_METHODS:
            auth_method = raw_auth_method.strip()
        else:
            return _no_store_json(
                {
                    "error": "invalid_client_metadata",
                    "error_description": "Unsupported token_endpoint_auth_method. Supported: none, client_secret_post, client_secret_basic.",
                },
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )

        client_name = str(body.get("client_name") or "Remote MCP Client").strip() or "Remote MCP Client"
        if auth_method == "none":
            reg = await run_in_control_executor(
                oauth_store.register_client, client_name, clean_uris, executor=control_executor
            )
        else:
            reg = await run_in_control_executor(
                functools.partial(
                    oauth_store.register_client,
                    client_name,
                    clean_uris,
                    token_endpoint_auth_method=auth_method,
                ),
                executor=control_executor,
            )
        audit_event(
            ip,
            "POST",
            "/oauth/register",
            201,
            {
                "client_id": reg["client_id"],
                "client_name": reg["client_name"],
                "token_endpoint_auth_method": reg.get("token_endpoint_auth_method", "none"),
            },
        )
        return _no_store_json(reg, status_code=201, request=request, allow_methods="POST, OPTIONS")

    async def _validate_authorize_params(params: dict[str, str], base_url: str) -> tuple[dict[str, Any] | None, str, str]:
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        if response_type != "code":
            return None, "", "Only response_type=code is supported."
        client = await run_in_control_executor(oauth_store.get_client, client_id, executor=control_executor)
        if not client:
            return None, "", "Unknown client_id (register first via POST /oauth/register)."
        if redirect_uri not in client["redirect_uris"]:
            return None, "", "redirect_uri does not match registered client."
        if code_challenge_method != "S256" or not (43 <= len(code_challenge) <= 128):
            return None, "", "PKCE S256 code_challenge is mandatory."
        try:
            norm_resource = _normalize_and_validate_oauth_resource(params.get("resource", ""), base_url)
        except ValueError as exc:
            return None, "", str(exc)
        return client, norm_resource, ""

    def _effective_consent_state(st: dict[str, Any], norm_resource: str) -> dict[str, Any]:
        if norm_resource.rstrip("/").lower().endswith("/mcp/ro"):
            return {
                **st,
                "read_only": True,
                "allow_shell": False,
                "allow_desktop_handoff": False,
            }
        return st

    async def handle_oauth_authorize_get(request: Request) -> Response:
        ip = client_ip(request)
        base = _public_base_url(request)
        qp = {k: v for k, v in request.query_params.items()}
        client, norm_resource, err = await _validate_authorize_params(qp, base)
        if err or client is None:
            audit_event(ip, "GET", "/oauth/authorize", 400, {"error": err})
            return _no_store_json({"error": "invalid_request", "error_description": err}, status_code=400)
        csrf_resource = norm_resource or f"{base}/mcp"
        csrf = await run_in_control_executor(
            oauth_store.create_csrf,
            client["client_id"],
            qp["redirect_uri"],
            qp["code_challenge"],
            csrf_resource,
            executor=control_executor,
        )
        lang = resolve_oauth_lang(qp.get("lang"), request.headers.get("accept-language"))
        hidden = {
            "csrf": csrf,
            "response_type": "code",
            "client_id": client["client_id"],
            "redirect_uri": qp["redirect_uri"],
            "code_challenge": qp["code_challenge"],
            "code_challenge_method": "S256",
            "state": qp.get("state", ""),
            "scope": qp.get("scope", "mcp:tools") or "mcp:tools",
            "resource": norm_resource,
            "lang": lang,
        }
        rhost = _redirect_display_host(qp["redirect_uri"])
        st = _effective_consent_state(_runtime_state(), norm_resource)
        page = _render_consent_html(
            client_name=client["client_name"],
            redirect_host=rhost,
            workspace_root=_workspace_display_label(st["workspace_root"]),
            hidden_fields=hidden,
            allow_shell=bool(st["allow_shell"]),
            read_only=bool(st["read_only"]),
            allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
            bind_port=bind_port,
            tool_count=_consent_tool_count(st),
            lang=lang,
        )
        audit_event(ip, "GET", "/oauth/authorize", 200, {"client_id": client["client_id"], "redirect_host": rhost})
        return HTMLResponse(page, status_code=200, headers=_consent_headers())

    async def handle_oauth_authorize_post(request: Request) -> Response:
        ip = client_ip(request)
        base = _public_base_url(request)
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            parsed_qs = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
            form = {k: (v[0] if v else "") for k, v in parsed_qs.items()}
        except Exception as exc:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"reason": "bad_form"})
            return _no_store_json({"error": "invalid_request", "error_description": str(exc)}, status_code=400)

        client, norm_resource, err = await _validate_authorize_params(form, base)
        if err or client is None:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"reason": "bad_params", "error": err})
            return _no_store_json({"error": "invalid_request", "error_description": err}, status_code=400)

        redirect_uri = form["redirect_uri"]
        state = form.get("state", "")
        raw_alias = form.get("client_alias", "")
        lang = resolve_oauth_lang(
            form.get("lang") or request.query_params.get("lang"),
            request.headers.get("accept-language"),
        )
        consent_strings = get_oauth_consent_strings(lang)
        rhost = _redirect_display_host(redirect_uri)
        st = _effective_consent_state(_runtime_state(), norm_resource)

        csrf_resource = norm_resource or f"{base}/mcp"
        csrf_ok = await run_in_control_executor(
            oauth_store.consume_csrf,
            form.get("csrf", ""),
            client["client_id"],
            redirect_uri,
            form["code_challenge"],
            csrf_resource,
            executor=control_executor,
        )
        if not csrf_ok:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"client_id": client["client_id"], "reason": "csrf_invalid_or_expired"})
            fresh_csrf = await run_in_control_executor(
                oauth_store.create_csrf,
                client["client_id"],
                redirect_uri,
                form["code_challenge"],
                csrf_resource,
                executor=control_executor,
            )
            hidden = {
                "csrf": fresh_csrf,
                "response_type": "code",
                "client_id": client["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": form["code_challenge"],
                "code_challenge_method": "S256",
                "state": state,
                "scope": form.get("scope", "mcp:tools") or "mcp:tools",
                "resource": norm_resource,
                "lang": lang,
            }
            page = _render_consent_html(
                client_name=client["client_name"],
                redirect_host=rhost,
                workspace_root=_workspace_display_label(st["workspace_root"]),
                hidden_fields=hidden,
                error_msg=consent_strings["err_csrf_expired"],
                client_alias=raw_alias.strip()[:32],
                allow_shell=bool(st["allow_shell"]),
                read_only=bool(st["read_only"]),
                allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
                bind_port=bind_port,
                tool_count=_consent_tool_count(st),
                lang=lang,
            )
            return HTMLResponse(page, status_code=400, headers=_consent_headers())

        def _redirect_with(extra: dict[str, str]) -> RedirectResponse:
            sep = "&" if "?" in redirect_uri else "?"
            q = {k: v for k, v in extra.items() if v}
            return RedirectResponse(f"{redirect_uri}{sep}{urlencode(q)}", status_code=302, headers={"Cache-Control": "no-store"})

        if form.get("deny") == "1" or form.get("decision") == "deny":
            audit_event(ip, "POST", "/oauth/authorize", 302, {"client_id": client["client_id"], "decision": "denied"})
            return _redirect_with({"error": "access_denied", "state": state})

        if oauth_is_limited(ip):
            audit_event(ip, "POST", "/oauth/authorize", 429, {"reason": "auth_rate_limited"})
            return _no_store_json({"error": "temporarily_unavailable", "error_description": "Too many failed token attempts"}, status_code=429)

        try:
            clean_form_alias = validate_client_alias(raw_alias)
        except ValueError as exc:
            audit_event(ip, "POST", "/oauth/authorize", 400, {"client_id": client["client_id"], "reason": "invalid_client_alias"})
            new_csrf = await run_in_control_executor(
                oauth_store.create_csrf,
                client["client_id"],
                redirect_uri,
                form["code_challenge"],
                csrf_resource,
                executor=control_executor,
            )
            hidden = {
                "csrf": new_csrf,
                "response_type": "code",
                "client_id": client["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": form["code_challenge"],
                "code_challenge_method": "S256",
                "state": state,
                "scope": form.get("scope", "mcp:tools") or "mcp:tools",
                "resource": norm_resource,
                "lang": lang,
            }
            page = _render_consent_html(
                client_name=client["client_name"],
                redirect_host=rhost,
                workspace_root=_workspace_display_label(st["workspace_root"]),
                hidden_fields=hidden,
                error_msg=localize_alias_error(lang, raw_alias, exc),
                client_alias=raw_alias.strip()[:32],
                allow_shell=bool(st["allow_shell"]),
                read_only=bool(st["read_only"]),
                allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
                bind_port=bind_port,
                tool_count=_consent_tool_count(st),
                lang=lang,
            )
            return HTMLResponse(page, status_code=400, headers=_consent_headers())

        submitted = form.get("gateway_token", "").strip()
        eff_api_token = api_token() if callable(api_token) else api_token
        auth_method = ""
        pairing_alias = ""
        pairing_max_profile = "inherit"
        if submitted and eff_api_token and hmac.compare_digest(submitted, eff_api_token):
            auth_method = "gateway_token"
        elif submitted:
            pairing_ok, pairing_alias, pairing_max_profile = await run_in_control_executor(
                oauth_store.consume_pairing_code_with_meta, submitted, executor=control_executor
            )
            if pairing_ok:
                auth_method = "pairing_code"
        if not auth_method:
            oauth_record_fail(ip)
            audit_event(ip, "POST", "/oauth/authorize", 401, {"client_id": client["client_id"], "reason": "bad_gateway_token"})
            new_csrf = await run_in_control_executor(
                oauth_store.create_csrf,
                client["client_id"],
                redirect_uri,
                form["code_challenge"],
                csrf_resource,
                executor=control_executor,
            )
            hidden = {
                "csrf": new_csrf,
                "response_type": "code",
                "client_id": client["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": form["code_challenge"],
                "code_challenge_method": "S256",
                "state": state,
                "scope": form.get("scope", "mcp:tools") or "mcp:tools",
                "resource": norm_resource,
                "lang": lang,
            }
            page = _render_consent_html(
                client_name=client["client_name"],
                redirect_host=rhost,
                workspace_root=_workspace_display_label(st["workspace_root"]),
                hidden_fields=hidden,
                error_msg=consent_strings["err_invalid_token"],
                client_alias=clean_form_alias,
                allow_shell=bool(st["allow_shell"]),
                read_only=bool(st["read_only"]),
                allow_desktop_handoff=bool(st.get("allow_desktop_handoff", False)),
                bind_port=bind_port,
                tool_count=_consent_tool_count(st),
                lang=lang,
            )
            return HTMLResponse(page, status_code=401, headers=_consent_headers())

        effective_alias = clean_form_alias or pairing_alias
        code = await run_in_control_executor(
            functools.partial(
                oauth_store.create_code,
                client_id=client["client_id"],
                redirect_uri=redirect_uri,
                code_challenge=form["code_challenge"],
                resource=norm_resource,
                scope=form.get("scope", "mcp:tools") or "mcp:tools",
                alias=effective_alias,
                max_profile=pairing_max_profile,
            ),
            executor=control_executor,
        )
        audit_detail: dict[str, Any] = {
            "client_id": client["client_id"],
            "decision": "approved",
            "auth_method": auth_method,
        }
        if effective_alias:
            audit_detail["alias"] = effective_alias
        if pairing_max_profile != "inherit":
            audit_detail["max_profile"] = pairing_max_profile
        if norm_resource:
            audit_detail["resource"] = norm_resource
        audit_event(ip, "POST", "/oauth/authorize", 302, audit_detail)
        return _redirect_with({"code": code, "state": state})

    async def handle_oauth_token(request: Request) -> JSONResponse:
        ip = client_ip(request)
        try:
            raw = await _read_bounded_bytes(request, MAX_FORM_BODY_BYTES)
            ct = (request.headers.get("content-type") or "").lower()
            if "application/json" in ct:
                obj = json.loads(raw.decode("utf-8"))
                params = {str(k): ("" if v is None else str(v)) for k, v in obj.items()} if isinstance(obj, dict) else {}
            else:
                parsed = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
                params = {k: (v[0] if v else "") for k, v in parsed.items()}
        except Exception as exc:
            return _no_store_json(
                {"error": "invalid_request", "error_description": str(exc)},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )

        grant_type = params.get("grant_type", "")
        basic_present, basic_valid, basic_cid, basic_sec = _extract_basic_client_credentials(request)
        body_cid = params.get("client_id", "")
        body_sec = params.get("client_secret", "")
        if basic_present and not basic_valid:
            return _no_store_json(
                {"error": "invalid_client", "error_description": "Malformed Basic Authorization header"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="gembridge"'},
                request=request,
                allow_methods="POST, OPTIONS",
            )
        if basic_present and body_sec:
            return _no_store_json(
                {"error": "invalid_request", "error_description": "Multiple client authentication methods must not be used"},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )
        if basic_present and body_cid and body_cid != basic_cid:
            return _no_store_json(
                {"error": "invalid_request", "error_description": "Conflicting client_id between Authorization header and request body"},
                status_code=400,
                request=request,
                allow_methods="POST, OPTIONS",
            )
        if basic_present:
            cid, csec, auth_scheme = basic_cid, basic_sec, "basic"
        elif body_sec:
            cid, csec, auth_scheme = body_cid, body_sec, "post"
        else:
            cid, csec, auth_scheme = body_cid, "", "none"

        if grant_type == "authorization_code":
            if oauth_is_limited(ip):
                return _no_store_json(
                    {"error": "invalid_request", "error_description": "Rate limited"},
                    status_code=429,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            cred_ok, cred_err, cred_desc = await run_in_control_executor(
                functools.partial(
                    oauth_store.verify_client_credentials,
                    client_id=cid,
                    client_secret=csec,
                    auth_scheme=auth_scheme,
                ),
                executor=control_executor,
            )
            if not cred_ok:
                oauth_record_fail(ip)
                audit_event(ip, "POST", "/oauth/token", 401, {"grant_type": grant_type, "result": "invalid_client", "client_id": cid[:48]})
                hdrs = {"WWW-Authenticate": 'Basic realm="gembridge"'} if (basic_present or "client_secret_basic" in cred_desc) else None
                return _no_store_json(
                    {"error": cred_err or "invalid_client", "error_description": cred_desc or "Client authentication failed"},
                    status_code=401,
                    headers=hdrs,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            tok = await run_in_control_executor(
                functools.partial(
                    oauth_store.exchange_code,
                    code=params.get("code", ""),
                    client_id=cid,
                    redirect_uri=params.get("redirect_uri", ""),
                    code_verifier=params.get("code_verifier", ""),
                ),
                executor=control_executor,
            )
            if not tok:
                oauth_record_fail(ip)
                audit_event(ip, "POST", "/oauth/token", 400, {"grant_type": grant_type, "result": "invalid_grant"})
                return _no_store_json(
                    {"error": "invalid_grant", "error_description": "Invalid, expired, or mismatched authorization code / PKCE verifier"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            if callable(clear_auth_failures):
                clear_auth_failures(ip)
            audit_event(ip, "POST", "/oauth/token", 200, {"grant_type": grant_type, "client_id": cid})
            return _no_store_json(tok, status_code=200, request=request, allow_methods="POST, OPTIONS")

        if is_ip_rate_limited(ip):
            return _no_store_json(
                {"error": "invalid_request", "error_description": "Rate limited"},
                status_code=429,
                request=request,
                allow_methods="POST, OPTIONS",
            )

        if grant_type == "refresh_token":
            cred_ok, cred_err, cred_desc = await run_in_control_executor(
                functools.partial(
                    oauth_store.verify_client_credentials,
                    client_id=cid,
                    client_secret=csec,
                    auth_scheme=auth_scheme,
                    refresh_token=params.get("refresh_token", ""),
                ),
                executor=control_executor,
            )
            if not cred_ok:
                record_auth_failure(ip)
                audit_event(ip, "POST", "/oauth/token", 401, {"grant_type": grant_type, "result": "invalid_client", "client_id": cid[:48]})
                hdrs = {"WWW-Authenticate": 'Basic realm="gembridge"'} if (basic_present or "client_secret_basic" in cred_desc) else None
                return _no_store_json(
                    {"error": cred_err or "invalid_client", "error_description": cred_desc or "Client authentication failed"},
                    status_code=401,
                    headers=hdrs,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            tok = await run_in_control_executor(
                functools.partial(
                    oauth_store.refresh,
                    refresh_token=params.get("refresh_token", ""),
                    client_id=cid,
                ),
                executor=control_executor,
            )
            if not tok:
                record_auth_failure(ip)
                audit_event(ip, "POST", "/oauth/token", 400, {"grant_type": grant_type, "result": "invalid_grant"})
                return _no_store_json(
                    {"error": "invalid_grant", "error_description": "Invalid or revoked refresh_token"},
                    status_code=400,
                    request=request,
                    allow_methods="POST, OPTIONS",
                )
            audit_event(ip, "POST", "/oauth/token", 200, {"grant_type": grant_type, "client_id": cid})
            return _no_store_json(tok, status_code=200, request=request, allow_methods="POST, OPTIONS")

        return _no_store_json(
            {"error": "unsupported_grant_type", "error_description": f"Unsupported grant_type: {grant_type}"},
            status_code=400,
            request=request,
            allow_methods="POST, OPTIONS",
        )

    return [
        Route("/.well-known/oauth-protected-resource", handle_protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-protected-resource/mcp", handle_protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-protected-resource/mcp/ro", handle_protected_resource_metadata_ro, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp/ro", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-authorization-server", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-authorization-server/mcp", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server/mcp", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/oauth-authorization-server/mcp/ro", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server/mcp/ro", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/.well-known/openid-configuration", handle_auth_server_metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", _preflight_handler("GET, OPTIONS"), methods=["OPTIONS"]),
        Route("/oauth/register", handle_oauth_register, methods=["POST"]),
        Route("/oauth/register", _preflight_handler("POST, OPTIONS"), methods=["OPTIONS"]),
        Route("/oauth/authorize", handle_oauth_authorize_get, methods=["GET"]),
        Route("/oauth/authorize", handle_oauth_authorize_post, methods=["POST"]),
        Route("/oauth/authorize", _preflight_handler("GET, POST, OPTIONS"), methods=["OPTIONS"]),
        Route("/oauth/token", handle_oauth_token, methods=["POST"]),
        Route("/oauth/token", _preflight_handler("POST, OPTIONS"), methods=["OPTIONS"]),
    ]
