#!/usr/bin/env python3
"""
Remote MCP OAuth 2.1 PKCE + Dynamic Client Registration Store (`gateway/hub/oauth_client.py`).

Pure Python 3.11+ stdlib:
- RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata + RFC 7591 DCR.
- DNS-pinned OAuth HTTP requests via `net_guard.resolve_and_pin_host` + `PinnedHTTP(S)Connection`
  (zero DNS rebinding TOCTOU; OAuth POST endpoints forbid redirects `allow_redirects=False`).
- First-class `complete_pkce_callback(...)` hosted on GemBridge's existing `/_local/oauth/callback`
  route (zero extra sockets, works over `ssh -L 8787:127.0.0.1:8787`), with hardened
  `ThreadingHTTPServer` fallback (exact `Host: 127.0.0.1:<port>` check + per-socket timeout) for
  standalone `McpHub` usage without `local_ui`.
- Origin-bound tokens, RFC 8707 query-stripped `resource`, RFC 9207 `iss` check, DCR client reuse,
  single-flight per-server refresh locking, and owner-only atomic persistence (`mcp_hub_oauth.json`).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import re
import secrets
import ssl
import sys
import threading
import time
from typing import Any, Callable
import urllib.parse

from ..mcp_discovery import _atomic_write_json
from ..oauth_i18n import render_hub_oauth_callback_html
from .net_guard import (
    open_pinned_connection,
    open_pinned_connection_with_fallback,
    read_bounded_response,
    resolve_and_pin_host,
    resolve_and_pin_hosts,
    strip_url_query_fragment,
    url_origin,
    validate_http_url,
)

log = logging.getLogger("gembridge.mcp_oauth_client")

REMOTE_OAUTH_FILENAME = "mcp_hub_oauth.json"
DEFAULT_OAUTH_TIMEOUT_SEC = 180.0
MAX_PENDING_OAUTH_FLOWS = 16
MAX_OAUTH_JSON_BYTES = 1024 * 1024


def _resolve_atomic_write_json() -> Callable[[Path, dict[str, Any]], None]:
    facade = sys.modules.get("gateway.mcp_hub")
    if facade is not None:
        fn = getattr(facade, "_atomic_write_json", None)
        if callable(fn):
            return fn
    return _atomic_write_json


def parse_www_authenticate(header_val: str) -> dict[str, str]:
    """Parse Bearer challenge parameters from WWW-Authenticate header (quoted & unquoted tokens)."""
    out: dict[str, str] = {}
    if not header_val or "bearer" not in header_val.lower():
        return out
    for m in re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|([^\s,]+))', header_val):
        val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        out[m.group(1).lower()] = val
    return out


def _merge_query_params(base_url: str, extra: dict[str, str]) -> str:
    parts = urllib.parse.urlsplit(base_url)
    existing = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    existing_keys = {k for k, _ in existing}
    merged = list(existing) + [(k, v) for k, v in extra.items() if k not in existing_keys]
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(merged), parts.fragment))


def _oauth_pinned_request(
    url: str,
    *,
    method: str,
    primary_url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    allow_redirects: bool = False,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    timeout_sec: float = 15.0,
    ssl_ctx: ssl.SSLContext | None = None,
) -> tuple[int, bytes, str]:
    """Execute one DNS-pinned OAuth HTTP request with strict redirect & SSRF enforcement."""
    cur_url = url
    deadline = time.monotonic() + max(1.0, float(timeout_sec))
    max_hops = 3 if allow_redirects else 1

    for _hop in range(max_hops):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"OAuth HTTP request timed out after {timeout_sec:.1f}s")
        pinned_ips, port, host, scheme = resolve_and_pin_hosts(
            cur_url,
            target_role="oauth",
            primary_url=primary_url,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
        parts = urllib.parse.urlsplit(cur_url)
        path_q = parts.path or "/"
        if parts.query:
            path_q = f"{path_q}?{parts.query}"

        conn, _chosen_ip = open_pinned_connection_with_fallback(
            pinned_ips,
            port,
            host,
            scheme,
            timeout_sec=rem,
            deadline=deadline,
            ssl_ctx=ssl_ctx,
        )
        try:
            conn.request(method, path_q, body=body, headers=headers)
            resp = conn.getresponse()
            status = int(getattr(resp, "status", 200) or 200)
            location = str(resp.getheader("Location") or "").strip()
            reason = str(resp.reason or f"HTTP {status}")
            if status in (301, 302, 303, 307, 308):
                if not allow_redirects or not location:
                    raise RuntimeError(f"Blocked redirect (HTTP {status}) on OAuth {method} request")
                joined = urllib.parse.urljoin(cur_url, location)
                old_scheme = url_origin(cur_url)[0]
                new_scheme = url_origin(joined)[0]
                if old_scheme == "https" and new_scheme != "https":
                    raise RuntimeError("Blocked HTTPS->HTTP redirect downgrade on OAuth discovery")
                cur_url = joined
                continue
            raw = read_bounded_response(resp, limit=MAX_OAUTH_JSON_BYTES if status < 400 else 2048)
            return status, raw, reason
        finally:
            try:
                conn.close()
            except Exception:
                pass
    raise RuntimeError("Too many redirects on OAuth discovery request")


def _http_get_json(
    url: str,
    *,
    primary_url: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    timeout_sec: float = 15.0,
) -> dict[str, Any] | None:
    try:
        status, raw, _ = _oauth_pinned_request(
            url,
            method="GET",
            primary_url=primary_url,
            headers={"Accept": "application/json", "User-Agent": "gembridge-hub/0.10"},
            allow_redirects=True,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
            timeout_sec=timeout_sec,
        )
        if status >= 400:
            return None
        data = json.loads(raw.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _http_post_json(
    url: str,
    body: dict[str, Any],
    *,
    primary_url: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    status, raw, reason = _oauth_pinned_request(
        url,
        method="POST",
        primary_url=primary_url,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "gembridge-hub/0.10",
        },
        body=encoded,
        allow_redirects=False,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
        timeout_sec=timeout_sec,
    )
    if status >= 400:
        detail = raw.decode("utf-8", errors="replace").strip()[:200]
        raise RuntimeError(f"OAuth registration failed (HTTP {status}): {detail or reason}")
    data = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise RuntimeError("OAuth endpoint did not return a JSON object")
    return data


def _http_post_form(
    url: str,
    form: dict[str, str],
    *,
    primary_url: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    basic_auth: tuple[str, str] | None = None,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    encoded = urllib.parse.urlencode(form).encode("utf-8")
    req_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "User-Agent": "gembridge-hub/0.10",
    }
    if basic_auth is not None:
        cid, csec = basic_auth
        raw_creds = f"{urllib.parse.quote(cid, safe='')}:{urllib.parse.quote(csec, safe='')}".encode("utf-8")
        req_headers["Authorization"] = f"Basic {base64.b64encode(raw_creds).decode('ascii')}"
    status, raw, reason = _oauth_pinned_request(
        url,
        method="POST",
        primary_url=primary_url,
        headers=req_headers,
        body=encoded,
        allow_redirects=False,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
        timeout_sec=timeout_sec,
    )
    if status >= 400:
        detail = raw.decode("utf-8", errors="replace").strip()[:200]
        raise RuntimeError(f"OAuth token request failed (HTTP {status}): {detail or reason}")
    data = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise RuntimeError("Token endpoint returned non-object JSON")
    return data


def _probe_www_authenticate(
    server_url: str,
    *,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    timeout_sec: float = 5.0,
) -> str:
    try:
        probe_deadline = time.monotonic() + max(0.5, float(timeout_sec))
        pinned_ips, port, host, scheme = resolve_and_pin_hosts(
            server_url,
            target_role="mcp",
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
        parts = urllib.parse.urlsplit(server_url)
        path_q = parts.path or "/"
        if parts.query:
            path_q = f"{path_q}?{parts.query}"
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
            },
            separators=(",", ":"),
        ).encode("utf-8")
        conn, _chosen_ip = open_pinned_connection_with_fallback(
            pinned_ips,
            port,
            host,
            scheme,
            timeout_sec=timeout_sec,
            deadline=probe_deadline,
        )
        try:
            conn.request(
                "POST",
                path_q,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "User-Agent": "gembridge-hub/0.10",
                },
            )
            resp = conn.getresponse()
            return str(resp.getheader("WWW-Authenticate") or "").strip()
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception:
        return ""


def discover_oauth_metadata(
    server_url: str,
    *,
    www_authenticate: str = "",
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
) -> dict[str, Any]:
    """Discover RFC 9728 Protected Resource + RFC 8414 Authorization Server metadata."""
    target = validate_http_url(
        server_url,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    parts = urllib.parse.urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    path_suffix = parts.path.rstrip("/")

    wa = www_authenticate or _probe_www_authenticate(
        target,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    wa_params = parse_www_authenticate(wa)
    wa_prm_url = (wa_params.get("resource_metadata") or "").strip()
    wa_scopes = [s for s in (wa_params.get("scope") or "").split() if s]

    prm_candidates_raw: list[str] = []
    if wa_prm_url:
        prm_candidates_raw.append(wa_prm_url)
    if path_suffix:
        prm_candidates_raw.append(f"{origin}/.well-known/oauth-protected-resource{path_suffix}")
    prm_candidates_raw.append(f"{origin}/.well-known/oauth-protected-resource")
    prm_candidates = list(dict.fromkeys(prm_candidates_raw))

    prm: dict[str, Any] | None = None
    for cand in prm_candidates:
        prm = _http_get_json(
            cand,
            primary_url=target,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
        if prm:
            break

    auth_servers = prm.get("authorization_servers") if isinstance(prm, dict) else None
    issuer = str(auth_servers[0]).rstrip("/") if (isinstance(auth_servers, list) and auth_servers) else origin
    resolve_and_pin_host(
        issuer,
        target_role="oauth",
        primary_url=target,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )

    iss_parts = urllib.parse.urlsplit(issuer)
    iss_origin = f"{iss_parts.scheme}://{iss_parts.netloc}"
    iss_path = iss_parts.path.rstrip("/")
    as_candidates: list[str] = []
    if iss_path:
        as_candidates.extend(
            [
                f"{iss_origin}/.well-known/oauth-authorization-server{iss_path}",
                f"{iss_origin}/.well-known/openid-configuration{iss_path}",
            ]
        )
    as_candidates.extend(
        [
            f"{issuer}/.well-known/oauth-authorization-server",
            f"{issuer}/.well-known/openid-configuration",
        ]
    )

    as_meta: dict[str, Any] | None = None
    for cand in dict.fromkeys(as_candidates):
        as_meta = _http_get_json(
            cand,
            primary_url=target,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
        if as_meta and as_meta.get("authorization_endpoint") and as_meta.get("token_endpoint"):
            break
    if not as_meta or not as_meta.get("authorization_endpoint") or not as_meta.get("token_endpoint"):
        raise RuntimeError(f"Remote MCP server at {strip_url_query_fragment(server_url)} does not expose OAuth discovery endpoints")

    auth_ep = str(as_meta["authorization_endpoint"]).strip()
    token_ep = str(as_meta["token_endpoint"]).strip()
    reg_ep = str(as_meta.get("registration_endpoint") or "").strip()

    for ep in (auth_ep, token_ep):
        resolve_and_pin_host(
            ep,
            target_role="oauth",
            primary_url=target,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
    if reg_ep:
        resolve_and_pin_host(
            reg_ep,
            target_role="oauth",
            primary_url=target,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )

    prm_scopes_raw = (prm or {}).get("scopes_supported")
    prm_scopes = [str(s) for s in prm_scopes_raw if isinstance(s, str) and s.strip()] if isinstance(prm_scopes_raw, list) else []
    scopes = wa_scopes or prm_scopes

    # RFC 8707: NEVER include query string or fragment in resource parameter
    raw_resource = str((prm or {}).get("resource") or "").strip()
    safe_resource = strip_url_query_fragment(raw_resource or target)

    return {
        "issuer": str(as_meta.get("issuer") or issuer).rstrip("/"),
        "resource": safe_resource,
        "authorization_endpoint": auth_ep,
        "token_endpoint": token_ep,
        "registration_endpoint": reg_ep,
        "scopes": scopes,
        "allow_private_http": allow_private_http,
        "allow_private_network": allow_private_network,
    }


@dataclass
class _PendingPkceFlow:
    server_name: str
    server_url: str
    state: str
    code_verifier: str
    redirect_uri: str
    client_id: str
    client_secret: str
    auth_method: str
    meta: dict[str, Any]
    expires_at: float
    on_complete: Callable[[], None] | None = None
    on_error: Callable[[str], None] | None = None


class RemoteOAuthStore:
    """Owner-only persistent store for external remote MCP OAuth 2.1 PKCE tokens."""

    def __init__(
        self,
        home_dir: Path,
        *,
        self_bind_port: int | None = None,
        self_public_url: str | Callable[[], str] = "",
    ) -> None:
        self.path = Path(home_dir) / REMOTE_OAUTH_FILENAME
        self._self_bind_port = self_bind_port
        self._self_public_url_src = self_public_url
        self._lock = threading.RLock()
        self._refresh_locks: dict[str, threading.Lock] = {}
        self._tokens: dict[str, dict[str, Any]] = {}
        self._dcr_cache: dict[tuple[str, str], tuple[str, str, str]] = {}
        self._pending_flows: dict[str, _PendingPkceFlow] = {}
        self._active_servers: dict[str, tuple[ThreadingHTTPServer, threading.Event]] = {}
        self._load()

    def _get_self_public_url(self) -> str:
        src = self._self_public_url_src
        if callable(src):
            try:
                return str(src() or "")
            except Exception:
                return ""
        return str(src or "")

    def _get_refresh_lock(self, server_name: str) -> threading.Lock:
        with self._lock:
            lk = self._refresh_locks.get(server_name)
            if lk is None:
                lk = threading.Lock()
                self._refresh_locks[server_name] = lk
            return lk

    def _load(self) -> None:
        with self._lock:
            if not self.path.is_file():
                self._tokens = {}
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8-sig"))
                servers = raw.get("servers") if isinstance(raw, dict) else None
                if isinstance(servers, dict):
                    self._tokens = {
                        str(k): dict(v) for k, v in servers.items() if isinstance(k, str) and isinstance(v, dict)
                    }
            except Exception:
                self._tokens = {}

    def _save_locked(self) -> None:
        _resolve_atomic_write_json()(self.path, {"version": 1, "servers": self._tokens})

    @staticmethod
    def _origin_matches(rec: dict[str, Any], expected_url: str) -> bool:
        if not expected_url:
            return True
        rec_url = str(rec.get("url") or "").strip()
        if not rec_url:
            return False
        return url_origin(rec_url) == url_origin(expected_url)

    @staticmethod
    def _cancel_server_pair(pair: tuple[ThreadingHTTPServer, threading.Event]) -> None:
        httpd, done_ev = pair
        done_ev.set()
        try:
            httpd.server_close()
        except Exception:
            pass

    def _prune_pending_locked(self) -> None:
        now = time.monotonic()
        expired = [st for st, fl in self._pending_flows.items() if now >= fl.expires_at]
        for st in expired:
            self._pending_flows.pop(st, None)
        while len(self._pending_flows) > MAX_PENDING_OAUTH_FLOWS:
            oldest_key = min(self._pending_flows, key=lambda k: self._pending_flows[k].expires_at)
            self._pending_flows.pop(oldest_key, None)

    def close_all(self) -> None:
        """Cancel all pending OAuth flows and loopback fallback callback listeners."""
        with self._lock:
            pairs = list(self._active_servers.values())
            self._active_servers.clear()
            self._pending_flows.clear()
        for pair in pairs:
            self._cancel_server_pair(pair)

    def has_token(self, server_name: str, *, expected_url: str = "") -> bool:
        with self._lock:
            rec = self._tokens.get(server_name)
            if not isinstance(rec, dict) or not rec.get("access_token"):
                return False
            if not self._origin_matches(rec, expected_url):
                return False
            exp = rec.get("expires_at")
            if isinstance(exp, (int, float)) and time.time() >= float(exp) and not str(rec.get("refresh_token") or "").strip():
                return False
            return True

    def collect_secrets(self, server_name: str | None = None) -> list[str]:
        out: list[str] = []
        with self._lock:
            records = (
                [self._tokens[server_name]]
                if (server_name and server_name in self._tokens)
                else list(self._tokens.values())
            )
            for rec in records:
                for key in ("access_token", "refresh_token", "client_secret"):
                    val = rec.get(key)
                    if isinstance(val, str) and len(val) >= 8:
                        out.append(val)
        return out

    def clear_server(self, server_name: str) -> bool:
        with self._lock:
            pair = self._active_servers.pop(server_name, None)
            stale_states = [st for st, fl in self._pending_flows.items() if fl.server_name == server_name]
            for st in stale_states:
                self._pending_flows.pop(st, None)
            existed = server_name in self._tokens
            self._tokens.pop(server_name, None)
            if existed:
                self._save_locked()
        if pair is not None:
            self._cancel_server_pair(pair)
        return existed

    def set_token_record(self, server_name: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._tokens[server_name] = dict(record)
            self._save_locked()

    def get_valid_access_token(
        self, server_name: str, *, expected_url: str = "", allow_refresh: bool = True
    ) -> str | None:
        """Return valid access token for `expected_url`, refreshing transparently when near expiry."""
        with self._lock:
            rec = dict(self._tokens.get(server_name) or {})
        if not rec or not self._origin_matches(rec, expected_url):
            return None
        token = str(rec.get("access_token") or "").strip()
        if not token:
            return None
        expires_at = rec.get("expires_at")
        if expires_at is None:
            return token
        now = time.time()
        if now < (float(expires_at) - 60.0):
            return token
        if allow_refresh:
            refreshed = self.refresh_access_token(server_name, failed_token=token)
            if refreshed:
                return refreshed
        if now < float(expires_at):
            return token
        return None

    def refresh_access_token(self, server_name: str, *, failed_token: str = "") -> str | None:
        r_lock = self._get_refresh_lock(server_name)
        with r_lock:
            with self._lock:
                rec = dict(self._tokens.get(server_name) or {})
            cur_tok = str(rec.get("access_token") or "").strip()
            exp = rec.get("expires_at")
            if failed_token and cur_tok and cur_tok != failed_token:
                if exp is None or time.time() < (float(exp) - 30.0):
                    return cur_tok
            refresh_tok = str(rec.get("refresh_token") or "").strip()
            token_ep = str(rec.get("token_endpoint") or "").strip()
            client_id = str(rec.get("client_id") or "").strip()
            if not refresh_tok or not token_ep or not client_id:
                return None
            primary_url = str(rec.get("url") or token_ep)
            form: dict[str, str] = {
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": client_id,
            }
            if rec.get("resource"):
                form["resource"] = strip_url_query_fragment(str(rec["resource"]))
            auth_method = str(rec.get("token_endpoint_auth_method") or "none").strip()
            c_sec = str(rec.get("client_secret") or "")
            basic_auth: tuple[str, str] | None = None
            if c_sec:
                if auth_method == "client_secret_basic":
                    basic_auth = (client_id, c_sec)
                else:
                    form["client_secret"] = c_sec
            try:
                resp = _http_post_form(
                    token_ep,
                    form,
                    primary_url=primary_url,
                    allow_private_http=bool(rec.get("allow_private_http", False)),
                    allow_private_network=bool(rec.get("allow_private_network", False)),
                    self_bind_port=self._self_bind_port,
                    self_public_url=self._get_self_public_url(),
                    basic_auth=basic_auth,
                )
            except Exception as exc:
                log.warning("OAuth refresh failed for MCP server '%s': %s", server_name, type(exc).__name__)
                return None
            new_access = str(resp.get("access_token") or "").strip()
            if not new_access:
                return None
            expires_in = resp.get("expires_in")
            new_exp = (time.time() + float(expires_in)) if isinstance(expires_in, (int, float)) else None
            rec["access_token"] = new_access
            if resp.get("refresh_token"):
                rec["refresh_token"] = str(resp["refresh_token"])
            rec["expires_at"] = new_exp
            rec["updated_at"] = time.time()
            self.set_token_record(server_name, rec)
            return new_access

    def complete_pkce_callback(
        self,
        state: str,
        *,
        code: str = "",
        error: str = "",
        error_description: str = "",
        iss: str = "",
    ) -> tuple[int, str]:
        """
        Validate single-use OAuth `state` + optional RFC 9207 `iss`, exchange `code` + PKCE
        `code_verifier` at `token_endpoint` BEFORE returning HTTP 200, persist token atomically,
        and fire `on_complete`. Returns `(http_status, safe_user_message)`.
        """
        got_state = str(state or "").strip()
        if not got_state or len(got_state) > 256:
            return 400, "Invalid OAuth state parameter."

        matched_flow: _PendingPkceFlow | None = None
        with self._lock:
            self._prune_pending_locked()
            matched_key = ""
            for k in list(self._pending_flows.keys()):
                if secrets.compare_digest(k, got_state):
                    matched_key = k
                    break
            if matched_key:
                matched_flow = self._pending_flows.pop(matched_key, None)

        if matched_flow is None:
            return 400, "Invalid or expired OAuth state parameter."

        if iss and matched_flow.meta.get("issuer"):
            if str(iss).strip().rstrip("/") != str(matched_flow.meta["issuer"]).strip().rstrip("/"):
                msg = "OAuth issuer mismatch in authorization response."
                if callable(matched_flow.on_error):
                    try:
                        matched_flow.on_error(msg)
                    except Exception:
                        pass
                return 400, msg

        if error:
            desc = str(error_description or error).strip()[:200]
            if callable(matched_flow.on_error):
                try:
                    matched_flow.on_error(f"OAuth authorization failed: {desc}")
                except Exception:
                    pass
            return 400, f"Authorization failed: {desc}"

        got_code = str(code or "").strip()
        if not got_code:
            return 400, "Missing authorization code."

        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": got_code,
            "redirect_uri": matched_flow.redirect_uri,
            "client_id": matched_flow.client_id,
            "code_verifier": matched_flow.code_verifier,
            "resource": matched_flow.meta["resource"],
        }
        basic_auth: tuple[str, str] | None = None
        if matched_flow.client_secret:
            if matched_flow.auth_method == "client_secret_basic":
                basic_auth = (matched_flow.client_id, matched_flow.client_secret)
            else:
                form["client_secret"] = matched_flow.client_secret

        try:
            tok = _http_post_form(
                matched_flow.meta["token_endpoint"],
                form,
                primary_url=matched_flow.server_url,
                allow_private_http=bool(matched_flow.meta.get("allow_private_http", False)),
                allow_private_network=bool(matched_flow.meta.get("allow_private_network", False)),
                self_bind_port=self._self_bind_port,
                self_public_url=self._get_self_public_url(),
                basic_auth=basic_auth,
            )
            access_tok = str(tok.get("access_token") or "").strip()
            if not access_tok:
                raise RuntimeError("Token endpoint response did not include an access_token")
        except Exception as exc:
            err_msg = f"OAuth token exchange failed: {type(exc).__name__}"
            log.warning("OAuth PKCE token exchange error for %s: %s", matched_flow.server_name, type(exc).__name__)
            if callable(matched_flow.on_error):
                try:
                    matched_flow.on_error(err_msg)
                except Exception:
                    pass
            return 502, f"Token exchange failed ({type(exc).__name__}). Check GemBridge logs and retry."

        exp_in = tok.get("expires_in")
        expires_at = (time.time() + float(exp_in)) if isinstance(exp_in, (int, float)) else None
        self.set_token_record(
            matched_flow.server_name,
            {
                "url": strip_url_query_fragment(matched_flow.server_url),
                "resource": matched_flow.meta["resource"],
                "issuer": matched_flow.meta["issuer"],
                "redirect_uri": matched_flow.redirect_uri,
                "token_endpoint": matched_flow.meta["token_endpoint"],
                "token_endpoint_auth_method": matched_flow.auth_method,
                "client_id": matched_flow.client_id,
                "client_secret": matched_flow.client_secret,
                "access_token": access_tok,
                "refresh_token": str(tok.get("refresh_token") or ""),
                "expires_at": expires_at,
                "allow_private_http": bool(matched_flow.meta.get("allow_private_http", False)),
                "allow_private_network": bool(matched_flow.meta.get("allow_private_network", False)),
                "updated_at": time.time(),
            },
        )
        if callable(matched_flow.on_complete):
            try:
                matched_flow.on_complete()
            except Exception as exc:
                log.debug("OAuth post-login callback failed for %s: %s", matched_flow.server_name, exc)
        return 200, "GemBridge MCP authorization succeeded. You may close this tab and return to GemBridge."

    def start_pkce_flow(
        self,
        server_name: str,
        server_url: str,
        *,
        callback_base_url: str = "",
        allow_private_http: bool = False,
        allow_private_network: bool = False,
        on_complete: Callable[[], None] | None = None,
        on_error: Callable[[str], None] | None = None,
        timeout_sec: float = DEFAULT_OAUTH_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """
        Start an OAuth 2.1 PKCE browser flow with Dynamic Client Registration.

        When `callback_base_url` is set (e.g. `http://127.0.0.1:8787`), registers
        `<callback_base_url>/_local/oauth/callback` without spawning extra sockets.
        Otherwise starts a hardened ephemeral loopback `ThreadingHTTPServer` fallback.
        """
        meta = discover_oauth_metadata(
            server_url,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self._self_bind_port,
            self_public_url=self._get_self_public_url(),
        )
        state = secrets.token_urlsafe(24)  # 192 bits
        code_verifier = secrets.token_urlsafe(48)
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )

        # Cancel any prior pending flow / listener for this server cleanly
        with self._lock:
            prev_pair = self._active_servers.pop(server_name, None)
            for st in [k for k, fl in self._pending_flows.items() if fl.server_name == server_name]:
                self._pending_flows.pop(st, None)
        if prev_pair is not None:
            self._cancel_server_pair(prev_pair)

        use_gateway_callback = bool(callback_base_url and callback_base_url.strip())
        httpd: ThreadingHTTPServer | None = None
        done_event = threading.Event()
        expected_hosts: set[str] = set()

        try:
            if use_gateway_callback:
                redirect_uri = f"{callback_base_url.strip().rstrip('/')}/_local/oauth/callback"
            else:
                store_ref = self

                class _CallbackHandler(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                        return

                    def setup(self) -> None:
                        super().setup()
                        try:
                            self.connection.settimeout(5.0)
                        except OSError:
                            pass

                    def do_GET(self) -> None:  # noqa: N802
                        host_hdr = str(self.headers.get("Host") or "").strip().lower()
                        if not host_hdr or host_hdr not in expected_hosts:
                            self._reply(400, "Invalid Host header.")
                            return
                        parsed = urllib.parse.urlsplit(self.path)
                        if parsed.path != "/callback":
                            self.send_response(404)
                            self.end_headers()
                            return
                        qs = urllib.parse.parse_qs(parsed.query)
                        got_state = (qs.get("state") or [""])[0]
                        got_err = (qs.get("error") or [""])[0]
                        got_desc = (qs.get("error_description") or [""])[0]
                        got_code = (qs.get("code") or [""])[0]
                        got_iss = (qs.get("iss") or [""])[0]
                        status_code, msg = store_ref.complete_pkce_callback(
                            got_state,
                            code=got_code,
                            error=got_err,
                            error_description=got_desc,
                            iss=got_iss,
                        )
                        self._reply(status_code, msg)
                        if status_code in (200, 502) or got_err:
                            done_event.set()

                    def _reply(self, code: int, msg: str) -> None:
                        accept_lang = self.headers.get("Accept-Language") if getattr(self, "headers", None) is not None else None
                        body = render_hub_oauth_callback_html(
                            code,
                            msg,
                            accept_language=accept_lang,
                        ).encode("utf-8")
                        self.send_response(code)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Vary", "Accept-Language")
                        self.send_header("X-Frame-Options", "DENY")
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header(
                            "Content-Security-Policy",
                            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'",
                        )
                        self.end_headers()
                        self.wfile.write(body)

                httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CallbackHandler)
                httpd.daemon_threads = True
                httpd.timeout = 0.5
                port = int(httpd.server_address[1])
                expected_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
                redirect_uri = f"http://127.0.0.1:{port}/callback"

            # Reuse cached DCR credentials for (issuer, redirect_uri) when available
            dcr_key = (meta["issuer"], redirect_uri)
            cached_dcr: tuple[str, str, str] | None = None
            with self._lock:
                cached_dcr = self._dcr_cache.get(dcr_key)
                if cached_dcr is None:
                    prev_rec = self._tokens.get(server_name)
                    if (
                        isinstance(prev_rec, dict)
                        and str(prev_rec.get("issuer") or "") == meta["issuer"]
                        and str(prev_rec.get("redirect_uri") or "") == redirect_uri
                        and str(prev_rec.get("client_id") or "").strip()
                    ):
                        cached_dcr = (
                            str(prev_rec["client_id"]).strip(),
                            str(prev_rec.get("client_secret") or "").strip(),
                            str(prev_rec.get("token_endpoint_auth_method") or "none").strip(),
                        )

            if cached_dcr is not None:
                client_id, client_secret, auth_method = cached_dcr
            else:
                reg_ep = meta.get("registration_endpoint") or ""
                if not reg_ep:
                    raise RuntimeError(f"OAuth server for {server_name} does not support Dynamic Client Registration")
                reg_resp = _http_post_json(
                    reg_ep,
                    {
                        "client_name": "GemBridge MCP Hub",
                        "redirect_uris": [redirect_uri],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                    primary_url=server_url,
                    allow_private_http=allow_private_http,
                    allow_private_network=allow_private_network,
                    self_bind_port=self._self_bind_port,
                    self_public_url=self._get_self_public_url(),
                )
                client_id = str(reg_resp.get("client_id") or "").strip()
                if not client_id:
                    raise RuntimeError("OAuth Dynamic Client Registration did not return a client_id")
                client_secret = str(reg_resp.get("client_secret") or "").strip()
                auth_method = str(
                    reg_resp.get("token_endpoint_auth_method") or ("client_secret_post" if client_secret else "none")
                ).strip()
                with self._lock:
                    self._dcr_cache[dcr_key] = (client_id, client_secret, auth_method)
        except Exception:
            if httpd is not None:
                try:
                    httpd.server_close()
                except Exception:
                    pass
            raise

        eff_timeout = max(15.0, float(timeout_sec))
        flow = _PendingPkceFlow(
            server_name=server_name,
            server_url=server_url,
            state=state,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            client_id=client_id,
            client_secret=client_secret,
            auth_method=auth_method,
            meta=meta,
            expires_at=time.monotonic() + eff_timeout,
            on_complete=on_complete,
            on_error=on_error,
        )
        with self._lock:
            self._prune_pending_locked()
            self._pending_flows[state] = flow
            if httpd is not None:
                self._active_servers[server_name] = (httpd, done_event)

        if httpd is not None:
            store_ref = self
            srv_ref = httpd

            def _worker() -> None:
                deadline = time.monotonic() + eff_timeout
                try:
                    while not done_event.is_set() and time.monotonic() < deadline:
                        try:
                            srv_ref.handle_request()
                        except (OSError, ValueError):
                            break
                finally:
                    with store_ref._lock:
                        cur = store_ref._active_servers.get(server_name)
                        if cur is not None and cur[0] is srv_ref:
                            store_ref._active_servers.pop(server_name, None)
                    try:
                        srv_ref.server_close()
                    except Exception:
                        pass

            t = threading.Thread(target=_worker, name=f"mcp-hub-oauth-{server_name}", daemon=True)
            t.start()

        scopes = meta.get("scopes") or []
        q_params: dict[str, str] = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "resource": meta["resource"],
        }
        if scopes:
            q_params["scope"] = " ".join(scopes[:20])
        authorize_url = _merge_query_params(meta["authorization_endpoint"], q_params)

        return {
            "ok": True,
            "server": server_name,
            "authorize_url": authorize_url,
            "redirect_uri": redirect_uri,
            "expires_in_sec": int(eff_timeout),
        }
