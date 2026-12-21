#!/usr/bin/env python3
"""
Remote Streamable HTTP MCP Transport (`gateway/hub/http_transport.py`).

Pure Python 3.11+ stdlib implementation of MCP Streamable HTTP:
- Per-instance bounded keep-alive connection pool (`_KeepAlivePool`) using DNS-pinned
  `PinnedHTTP(S)Connection` (zero global state bleed across apps, zero DNS rebinding).
- Strict wall-clock deadline shared across connect, headers, body/SSE streaming, and redirects.
- Chunk-safe incremental SSE reader handling single `data:` JSON lines > 64 KiB up to 16 MiB
  without truncating payloads, returning immediately on matching JSON-RPC `id`.
- Stale-socket retry strictly limited to reused pooled sockets on pre-response disconnects
  (NEVER retries `TimeoutError` or fresh connections on mutating POSTs).
- Cancellable socket abort handle so `job_cancel(hub_*)` unblocks worker threads in ms and
  sends best-effort `notifications/cancelled`.
- Serialized `404` session expiry re-handshake, single-flight `401` OAuth refresh, best-effort
  `DELETE` session teardown, and `X-GemBridge-Via` / `X-GemBridge-Hop` federation loop headers.
"""

from __future__ import annotations

import asyncio
import collections
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import functools
import http.client
import json
import logging
import socket
import ssl
import threading
import time
from typing import Any, Callable
import urllib.parse

from ..mcp_discovery import (
    HUB_CLIENT_NAME,
    HUB_CLIENT_VERSION,
    HUB_MCP_PROTOCOL_VERSION,
    _is_bridged_tool_readonly,
)
from .net_guard import (
    MAX_HTTP_RESPONSE_BYTES,
    _PROTOCOL_MANAGED_HEADERS,
    open_pinned_connection,
    open_pinned_connection_with_fallback,
    read_bounded_response,
    resolve_and_pin_host,
    resolve_and_pin_hosts,
    url_origin,
    validate_http_headers,
    validate_http_url,
)
from .oauth_client import RemoteOAuthStore
from .transport import HubAuthRequiredError, _ServerRuntime

log = logging.getLogger("gembridge.mcp_http")


def _same_id(a: Any, b: Any) -> bool:
    if a == b:
        return True
    if a is not None and b is not None and str(a) == str(b):
        return True
    return False


def _match_jsonrpc_message(obj: Any, expected_id: int | str | None) -> dict[str, Any] | None:
    if isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                if expected_id is not None and _same_id(item.get("id"), expected_id) and ("result" in item or "error" in item):
                    return item
                if expected_id is None and ("result" in item or "error" in item):
                    return item
        return None
    if not isinstance(obj, dict):
        return None
    if expected_id is not None:
        if _same_id(obj.get("id"), expected_id) and ("result" in obj or "error" in obj):
            return obj
        return None
    if "result" in obj or "error" in obj:
        return obj
    return None


def parse_sse_jsonrpc(raw_bytes: bytes, expected_id: int | str | None = None) -> dict[str, Any] | None:
    """Extract the matching JSON-RPC response object from buffered `text/event-stream` bytes."""
    text = raw_bytes.decode("utf-8", errors="replace")
    data_lines: list[str] = []
    candidates: list[dict[str, Any]] = []

    def _flush() -> dict[str, Any] | None:
        if not data_lines:
            return None
        chunk = "\n".join(data_lines).strip()
        data_lines.clear()
        if not chunk:
            return None
        try:
            obj = json.loads(chunk)
        except json.JSONDecodeError:
            return None
        matched = _match_jsonrpc_message(obj, expected_id)
        if matched is not None:
            return matched
        if isinstance(obj, dict):
            candidates.append(obj)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    candidates.append(item)
        return None

    for line in text.splitlines():
        if line == "":
            hit = _flush()
            if hit is not None:
                return hit
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    hit = _flush()
    if hit is not None:
        return hit

    if expected_id is not None:
        return None
    for obj in reversed(candidates):
        if "result" in obj or "error" in obj or "jsonrpc" in obj:
            return obj
    return candidates[-1] if candidates else None


@dataclass
class HttpRpcResult:
    status: int
    payload: dict[str, Any] | None = None
    session_id: str = ""
    protocol_version: str = ""
    www_authenticate: str = ""
    error_text: str = ""


class _AbortHandle:
    """Thread-safe socket abort handle allowing asyncio cancellation to unblock blocking reads immediately."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._aborted = False
        self._conn: http.client.HTTPConnection | None = None

    @property
    def aborted(self) -> bool:
        with self._lock:
            return self._aborted

    def bind(self, conn: http.client.HTTPConnection | None) -> None:
        close_now = False
        with self._lock:
            self._conn = conn
            if self._aborted and conn is not None:
                close_now = True
        if close_now and conn is not None:
            self._close_conn_sock(conn)

    def abort(self) -> None:
        with self._lock:
            self._aborted = True
            conn = self._conn
        if conn is not None:
            self._close_conn_sock(conn)

    @staticmethod
    def _close_conn_sock(conn: http.client.HTTPConnection) -> None:
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        try:
            conn.close()
        except Exception:
            pass


def _read_sse_response(
    resp: http.client.HTTPResponse,
    conn: http.client.HTTPConnection,
    *,
    expected_id: int | str | None,
    deadline: float,
    timeout_sec: float,
    abort_handle: _AbortHandle | None = None,
) -> tuple[dict[str, Any] | None, bool]:
    """
    Stream-parse `text/event-stream` incrementally until a matching JSON-RPC result arrives.

    Handles single SSE `data:` lines exceeding 64 KiB cleanly by accumulating partial line
    segments until `\n` within `MAX_HTTP_RESPONSE_BYTES`. Returns `(payload, can_reuse_conn)`.
    """
    total_bytes = 0
    data_lines: list[str] = []
    partial_line = bytearray()

    def _flush() -> dict[str, Any] | None:
        if not data_lines:
            return None
        chunk = "\n".join(data_lines).strip()
        data_lines.clear()
        if not chunk:
            return None
        try:
            obj = json.loads(chunk)
        except json.JSONDecodeError:
            return None
        return _match_jsonrpc_message(obj, expected_id)

    def _process_complete_line(raw_bytes: bytes) -> dict[str, Any] | None:
        line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            return _flush()
        if line.startswith(":"):
            return None
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
        return None

    while True:
        if abort_handle is not None and abort_handle.aborted:
            raise RuntimeError("MCP HTTP SSE request cancelled")
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"Timed out waiting for SSE response after {timeout_sec:.1f}s")
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.settimeout(max(0.2, rem))
            except OSError:
                pass
        raw_chunk = resp.readline(65536)
        if not raw_chunk:
            if partial_line:
                hit = _process_complete_line(bytes(partial_line))
                partial_line.clear()
                if hit is not None:
                    return hit, True
            hit = _flush()
            if hit is not None:
                return hit, True
            if expected_id is not None:
                raise RuntimeError("MCP HTTP SSE stream ended without a matching JSON-RPC response")
            return None, True

        total_bytes += len(raw_chunk)
        if total_bytes > MAX_HTTP_RESPONSE_BYTES:
            raise ValueError(f"MCP HTTP SSE response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes limit")

        if raw_chunk.endswith(b"\n"):
            if partial_line:
                partial_line.extend(raw_chunk)
                full_line = bytes(partial_line)
                partial_line.clear()
            else:
                full_line = raw_chunk
            hit = _process_complete_line(full_line)
            if hit is not None:
                # Server may keep SSE stream open after sending result; drop socket cleanly instead of poisoning keep-alive
                return hit, False
        else:
            partial_line.extend(raw_chunk)


class _KeepAlivePool:
    """Per-instance bounded keep-alive pool keyed by `(scheme, host, port, pinned_ip)`."""

    def __init__(
        self,
        *,
        max_idle_per_origin: int = 6,
        max_origins: int = 32,
        max_age_sec: float = 45.0,
    ) -> None:
        self._lock = threading.Lock()
        self._max_idle = max(1, int(max_idle_per_origin))
        self._max_origins = max(1, int(max_origins))
        self._max_age_sec = max(1.0, float(max_age_sec))
        self._idle: collections.OrderedDict[
            tuple[str, str, int, str], list[tuple[http.client.HTTPConnection, float]]
        ] = collections.OrderedDict()
        self._ssl_ctx = ssl.create_default_context()

    def checkout(
        self,
        origin_key: tuple[str, str, int, str],
        timeout_sec: float,
    ) -> tuple[http.client.HTTPConnection, bool]:
        scheme, host, port, pinned_ip = origin_key
        now = time.monotonic()
        with self._lock:
            bucket = self._idle.get(origin_key)
            if bucket is not None:
                self._idle.move_to_end(origin_key)
                while bucket:
                    conn, ts = bucket.pop()
                    if (now - ts) <= self._max_age_sec and getattr(conn, "sock", None) is not None:
                        conn.timeout = max(0.5, float(timeout_sec))
                        try:
                            conn.sock.settimeout(conn.timeout)
                        except OSError:
                            pass
                        if not bucket:
                            self._idle.pop(origin_key, None)
                        return conn, True
                    try:
                        conn.close()
                    except Exception:
                        pass
                self._idle.pop(origin_key, None)
        conn = open_pinned_connection(
            pinned_ip,
            port,
            host,
            scheme,
            timeout_sec=timeout_sec,
            ssl_ctx=self._ssl_ctx,
        )
        return conn, False

    def checkout_idle_any(
        self,
        scheme: str,
        host: str,
        port: int,
        pinned_ips: Sequence[str],
        timeout_sec: float,
    ) -> tuple[http.client.HTTPConnection | None, str]:
        """Return `(conn, chosen_ip)` for the first validated candidate IP with a fresh pooled socket."""
        now = time.monotonic()
        expired: list[http.client.HTTPConnection] = []
        found: tuple[http.client.HTTPConnection, str] | None = None
        with self._lock:
            for cand_ip in pinned_ips:
                origin_key = (scheme, host, port, cand_ip)
                bucket = self._idle.get(origin_key)
                if bucket is None:
                    continue
                while bucket:
                    conn, ts = bucket.pop()
                    if (now - ts) <= self._max_age_sec and getattr(conn, "sock", None) is not None:
                        conn.timeout = max(0.5, float(timeout_sec))
                        try:
                            conn.sock.settimeout(conn.timeout)
                        except OSError:
                            pass
                        if bucket:
                            self._idle.move_to_end(origin_key)
                        else:
                            self._idle.pop(origin_key, None)
                        found = (conn, cand_ip)
                        break
                    expired.append(conn)
                if found is not None:
                    break
                self._idle.pop(origin_key, None)
        for old_c in expired:
            try:
                old_c.close()
            except Exception:
                pass
        return found if found is not None else (None, "")

    def checkin(self, origin_key: tuple[str, str, int, str], conn: http.client.HTTPConnection) -> None:
        if getattr(conn, "sock", None) is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        now = time.monotonic()
        evicted: list[http.client.HTTPConnection] = []
        with self._lock:
            # Prune expired sockets across buckets opportunistically
            for k in list(self._idle.keys()):
                b = self._idle[k]
                fresh = [(c, ts) for c, ts in b if (now - ts) <= self._max_age_sec and getattr(c, "sock", None) is not None]
                for c, ts in b:
                    if (now - ts) > self._max_age_sec or getattr(c, "sock", None) is None:
                        evicted.append(c)
                if fresh:
                    self._idle[k] = fresh
                else:
                    self._idle.pop(k, None)

            if origin_key not in self._idle and len(self._idle) >= self._max_origins:
                _, old_bucket = self._idle.popitem(last=False)
                evicted.extend(c for c, _ in old_bucket)

            bucket = self._idle.setdefault(origin_key, [])
            self._idle.move_to_end(origin_key)
            if len(bucket) >= self._max_idle:
                old_c, _ = bucket.pop(0)
                evicted.append(old_c)
            bucket.append((conn, now))
        for old_c in evicted:
            try:
                old_c.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in buckets:
            for conn, _ in bucket:
                try:
                    conn.close()
                except Exception:
                    pass


_STALE_KEEPALIVE_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
)


def _send_http_once(
    pool: _KeepAlivePool,
    target_url: str,
    *,
    method: str,
    body_bytes: bytes | None,
    req_headers: dict[str, str],
    expected_id: int | str | None,
    deadline: float,
    timeout_sec: float,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    abort_handle: _AbortHandle | None = None,
) -> tuple[HttpRpcResult, str]:
    """Execute one DNS-pinned HTTP request with safe keep-alive pooling and shared deadline."""
    if abort_handle is not None and abort_handle.aborted:
        raise RuntimeError("MCP HTTP request cancelled")
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError(f"MCP HTTP request timed out after {timeout_sec:.1f}s")

    pinned_ips, port, host, scheme = resolve_and_pin_hosts(
        target_url,
        target_role="mcp",
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    parts = urllib.parse.urlsplit(target_url)
    path_q = parts.path or "/"
    if parts.query:
        path_q = f"{path_q}?{parts.query}"

    bind_fn = abort_handle.bind if abort_handle is not None else None
    aborted_fn = (lambda: abort_handle.aborted) if abort_handle is not None else None

    pooled_conn, chosen_ip = pool.checkout_idle_any(scheme, host, port, pinned_ips, rem)
    if pooled_conn is not None:
        conn = pooled_conn
        from_pool = True
        if bind_fn is not None:
            bind_fn(conn)
    else:
        from_pool = False
        conn, chosen_ip = open_pinned_connection_with_fallback(
            pinned_ips,
            port,
            host,
            scheme,
            timeout_sec=rem,
            deadline=deadline,
            ssl_ctx=pool._ssl_ctx,
            bind_conn=bind_fn,
            is_aborted=aborted_fn,
        )
    origin_key = (scheme, host, port, chosen_ip)
    reusable = False
    try:
        try:
            conn.request(method, path_q, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
        except _STALE_KEEPALIVE_ERRORS:
            # Retry ONCE strictly when socket came from idle pool (NEVER retry TimeoutError or fresh sockets!)
            if not from_pool or (abort_handle is not None and abort_handle.aborted):
                raise
            try:
                conn.close()
            except Exception:
                pass
            rem2 = deadline - time.monotonic()
            if rem2 <= 0:
                raise TimeoutError(f"MCP HTTP request timed out after {timeout_sec:.1f}s")
            retry_ips = [ip for ip in pinned_ips if ip != chosen_ip] + [chosen_ip]
            conn, chosen_ip = open_pinned_connection_with_fallback(
                retry_ips,
                port,
                host,
                scheme,
                timeout_sec=rem2,
                deadline=deadline,
                ssl_ctx=pool._ssl_ctx,
                bind_conn=bind_fn,
                is_aborted=aborted_fn,
            )
            origin_key = (scheme, host, port, chosen_ip)
            conn.request(method, path_q, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()

        status = int(getattr(resp, "status", 200) or 200)
        resp_sid = str(resp.getheader("Mcp-Session-Id") or "").strip()
        resp_pv = str(resp.getheader("MCP-Protocol-Version") or "").strip()
        www_auth = str(resp.getheader("WWW-Authenticate") or "").strip()
        location = str(resp.getheader("Location") or "").strip()
        ctype = str(resp.getheader("Content-Type") or "").lower()
        conn_hdr = str(resp.getheader("Connection") or "").lower()

        if status in (301, 302, 303, 307, 308):
            # Never reuse socket across redirects (prevents framing desync on large redirect bodies)
            reusable = False
            return (
                HttpRpcResult(
                    status=status,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                    error_text=location or str(resp.reason or f"HTTP {status}"),
                ),
                location,
            )

        if "text/event-stream" in ctype and status < 400 and expected_id is not None:
            parsed, can_reuse = _read_sse_response(
                resp,
                conn,
                expected_id=expected_id,
                deadline=deadline,
                timeout_sec=timeout_sec,
                abort_handle=abort_handle,
            )
            reusable = (
                can_reuse
                and "close" not in conn_hdr
                and not getattr(resp, "will_close", True)
                and bool(resp.isclosed())
            )
            return (
                HttpRpcResult(
                    status=status,
                    payload=parsed,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                ),
                "",
            )

        rem_body = deadline - time.monotonic()
        if rem_body <= 0:
            raise TimeoutError(f"MCP HTTP response body timed out after {timeout_sec:.1f}s")
        sock = getattr(conn, "sock", None)
        if sock is not None:
            try:
                sock.settimeout(max(0.2, rem_body))
            except OSError:
                pass
        content_enc = str(resp.getheader("Content-Encoding") or "").strip()
        raw = read_bounded_response(
            resp,
            limit=MAX_HTTP_RESPONSE_BYTES if status < 400 else 8192,
            content_encoding=content_enc,
        )
        reusable = (
            "close" not in conn_hdr
            and not getattr(resp, "will_close", True)
            and bool(resp.isclosed())
        )

        if status >= 400:
            snippet = raw.decode("utf-8", errors="replace").strip()[:512]
            return (
                HttpRpcResult(
                    status=status,
                    payload=None,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                    error_text=snippet or str(resp.reason or f"HTTP {status}"),
                ),
                "",
            )

        if status in (202, 204) or not raw.strip():
            return (
                HttpRpcResult(
                    status=status,
                    payload=None,
                    session_id=resp_sid,
                    protocol_version=resp_pv,
                    www_authenticate=www_auth,
                ),
                "",
            )

        if "text/event-stream" in ctype:
            parsed = parse_sse_jsonrpc(raw, expected_id=expected_id)
        else:
            try:
                decoded = json.loads(raw.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Invalid JSON response from MCP HTTP server: {exc}") from exc
            if isinstance(decoded, list):
                match = next(
                    (x for x in decoded if isinstance(x, dict) and _same_id(x.get("id"), expected_id)),
                    None,
                )
                parsed = match or (decoded[-1] if decoded and isinstance(decoded[-1], dict) else None)
            elif isinstance(decoded, dict):
                parsed = decoded
            else:
                raise RuntimeError("MCP HTTP JSON response must be a JSON object")

        return (
            HttpRpcResult(
                status=status,
                payload=parsed,
                session_id=resp_sid,
                protocol_version=resp_pv,
                www_authenticate=www_auth,
            ),
            "",
        )
    finally:
        if abort_handle is not None:
            abort_handle.bind(None)
        if reusable and (abort_handle is None or not abort_handle.aborted):
            pool.checkin(origin_key, conn)
        else:
            try:
                conn.close()
            except Exception:
                pass


def send_http_jsonrpc(
    url: str,
    body: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    session_id: str = "",
    protocol_version: str = "",
    timeout_sec: float = 30.0,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    federation_headers: dict[str, str] | None = None,
    pool: _KeepAlivePool | None = None,
    abort_handle: _AbortHandle | None = None,
) -> HttpRpcResult:
    """Execute one Streamable HTTP JSON-RPC POST request (DNS-pinned, cross-origin redirects blocked)."""
    target_url = validate_http_url(
        url,
        allow_private_http=allow_private_http,
        allow_private_network=allow_private_network,
        self_bind_port=self_bind_port,
        self_public_url=self_public_url,
    )
    req_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "gembridge-hub/0.10",
    }
    if headers:
        for k, v in validate_http_headers(headers).items():
            if k.lower() not in _PROTOCOL_MANAGED_HEADERS:
                req_headers[k] = v
    if session_id:
        req_headers["Mcp-Session-Id"] = session_id
    if protocol_version:
        req_headers["MCP-Protocol-Version"] = protocol_version
    if federation_headers:
        for fk, fv in federation_headers.items():
            if fv:
                req_headers[fk] = fv

    encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expected_id = body.get("id")
    eff_timeout = max(0.5, float(timeout_sec))
    deadline = time.monotonic() + eff_timeout
    owned_pool = pool is None
    eff_pool = pool if pool is not None else _KeepAlivePool(max_idle_per_origin=1, max_origins=1)

    cur_url = target_url
    try:
        for _hop in range(3):
            res, location = _send_http_once(
                eff_pool,
                cur_url,
                method="POST",
                body_bytes=encoded,
                req_headers=req_headers,
                expected_id=expected_id,
                deadline=deadline,
                timeout_sec=eff_timeout,
                allow_private_http=allow_private_http,
                allow_private_network=allow_private_network,
                self_bind_port=self_bind_port,
                self_public_url=self_public_url,
                abort_handle=abort_handle,
            )
            if not location:
                return res
            joined = urllib.parse.urljoin(cur_url, location)
            if url_origin(cur_url) != url_origin(joined):
                return HttpRpcResult(
                    status=res.status,
                    session_id=res.session_id,
                    www_authenticate=res.www_authenticate,
                    error_text="Blocked cross-origin redirect on authenticated MCP HTTP request",
                )
            cur_url = validate_http_url(
                joined,
                allow_private_http=allow_private_http,
                allow_private_network=allow_private_network,
                self_bind_port=self_bind_port,
                self_public_url=self_public_url,
            )

        return HttpRpcResult(status=308, error_text="Too many redirects on MCP HTTP request")
    finally:
        if owned_pool:
            eff_pool.close_all()


def send_http_delete_session(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    session_id: str = "",
    timeout_sec: float = 3.0,
    allow_private_http: bool = False,
    allow_private_network: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
    pool: _KeepAlivePool | None = None,
) -> None:
    """Best-effort MCP Streamable HTTP session teardown (`DELETE`)."""
    if not session_id:
        return
    try:
        target_url = validate_http_url(
            url,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
    except ValueError:
        return
    req_headers: dict[str, str] = {"User-Agent": "gembridge-hub/0.10", "Mcp-Session-Id": session_id}
    if headers:
        try:
            for k, v in validate_http_headers(headers).items():
                if k.lower() not in _PROTOCOL_MANAGED_HEADERS:
                    req_headers[k] = v
        except ValueError:
            pass
    eff_t = max(0.5, float(timeout_sec))
    owned_pool = pool is None
    eff_pool = pool if pool is not None else _KeepAlivePool(max_idle_per_origin=1, max_origins=1)
    try:
        _send_http_once(
            eff_pool,
            target_url,
            method="DELETE",
            body_bytes=None,
            req_headers=req_headers,
            expected_id=None,
            deadline=time.monotonic() + eff_t,
            timeout_sec=eff_t,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
    except Exception:
        pass
    finally:
        if owned_pool:
            eff_pool.close_all()


class HttpTransport:
    """Per-hub Streamable HTTP MCP transport implementing BaseTransport."""

    kind = "http"

    def __init__(
        self,
        *,
        oauth_store: RemoteOAuthStore,
        init_timeout_sec: float,
        get_server_cfg: Callable[[str], dict[str, Any] | None],
        record_crash: Callable[[_ServerRuntime, int, str], None],
        ensure_reaper_running: Callable[[], None],
        get_federation_headers: Callable[[], dict[str, str]],
        self_bind_port: int | None = None,
        self_public_url: str | Callable[[], str] = "",
    ) -> None:
        self._oauth_store = oauth_store
        self._init_timeout_sec = init_timeout_sec
        self._get_server_cfg = get_server_cfg
        self._record_crash = record_crash
        self._ensure_reaper_running = ensure_reaper_running
        self._get_federation_headers = get_federation_headers
        self._self_bind_port = self_bind_port
        self._self_public_url_src = self_public_url
        # Strictly per-instance keep-alive pool & dedicated bounded HTTP executor (multi-app isolated!)
        self._pool = _KeepAlivePool()
        self._executor_lock = threading.Lock()
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=16,
            thread_name_prefix="gembridge-hub-http",
        )
        self._active_aborts: set[_AbortHandle] = set()

    async def _run_blocking(self, func: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        with self._executor_lock:
            executor = self._executor
        if executor is None:
            return await asyncio.to_thread(func, *args, **kwargs)
        call = (
            functools.partial(func, *args, **kwargs)
            if kwargs
            else (functools.partial(func, *args) if args else func)
        )
        try:
            return await loop.run_in_executor(executor, call)
        except RuntimeError:
            return await asyncio.to_thread(func, *args, **kwargs)

    def _get_self_public_url(self) -> str:
        src = self._self_public_url_src
        if callable(src):
            try:
                return str(src() or "")
            except Exception:
                return ""
        return str(src or "")

    def is_running(self, rt: _ServerRuntime) -> bool:
        return rt.initialized

    def should_stop_after_probe(self, cfg: dict[str, Any]) -> bool:
        _ = cfg
        # Keep probed HTTP sessions warm until idle timeout so first tool call avoids double handshake
        return False

    def can_retry_stale_error(
        self,
        exc: BaseException,
        cfg: dict[str, Any],
        tool_def: dict[str, Any] | None,
    ) -> bool:
        if not _is_bridged_tool_readonly(cfg, tool_def):
            return False
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, EOFError, http.client.RemoteDisconnected)):
            return True
        return False

    def _build_http_headers(
        self,
        server_name: str,
        server_cfg: dict[str, Any],
        *,
        allow_refresh: bool = True,
    ) -> dict[str, str]:
        headers = dict(server_cfg.get("headers") or {})
        has_auth = any(k.strip().lower() == "authorization" for k in headers)
        if not has_auth:
            tok = self._oauth_store.get_valid_access_token(
                server_name,
                expected_url=str(server_cfg.get("url") or ""),
                allow_refresh=allow_refresh,
            )
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
        return headers

    @staticmethod
    def _has_explicit_auth_header(server_cfg: dict[str, Any]) -> bool:
        return any(k.strip().lower() == "authorization" for k in (server_cfg.get("headers") or {}))

    async def _handshake(
        self,
        rt: _ServerRuntime,
        cfg: dict[str, Any],
        *,
        timeout_sec: float,
    ) -> None:
        rt.transport = "http"
        rt.http_session_id = ""
        rt.protocol_version = ""
        rt.http_url = str(cfg.get("url") or "")
        rt.http_headers_snapshot = dict(cfg.get("headers") or {})
        rt.initialized = False
        init_resp = await self._send_rpc_internal(
            rt,
            cfg,
            "initialize",
            {
                "protocolVersion": HUB_MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": HUB_CLIENT_NAME, "version": HUB_CLIENT_VERSION},
            },
            timeout_sec=timeout_sec,
            allow_session_retry=False,
        )
        if "error" in init_resp:
            err_obj = init_resp["error"]
            err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
            raise RuntimeError(f"MCP initialize error: {err_msg}")
        res = init_resp.get("result") if isinstance(init_resp.get("result"), dict) else {}
        rt.server_info = res.get("serverInfo") if isinstance(res.get("serverInfo"), dict) else {}
        rt.protocol_version = str(res.get("protocolVersion") or rt.protocol_version or HUB_MCP_PROTOCOL_VERSION)
        try:
            await self.send_notification(rt, cfg, "notifications/initialized")
        except Exception:
            pass
        rt.auth_required = False
        rt.initialized = True
        rt.last_used = time.monotonic()

    async def start_and_handshake(
        self,
        rt: _ServerRuntime,
        cfg: dict[str, Any],
        *,
        gen: int,
        timeout_sec: float,
    ) -> None:
        rt.started_at = time.time()
        rt.last_used = time.monotonic()
        self._ensure_reaper_running()
        try:
            await self._handshake(rt, cfg, timeout_sec=timeout_sec)
        except HubAuthRequiredError:
            rt.initialized = False
            rt.http_session_id = ""
            raise
        except Exception as exc:
            self._record_crash(rt, gen, f"HTTP handshake failed: {exc}")
            rt.initialized = False
            rt.http_session_id = ""
            raise

    async def _send_rpc_internal(
        self,
        rt: _ServerRuntime,
        cfg: dict[str, Any],
        method: str,
        params: dict[str, Any] | None,
        *,
        timeout_sec: float,
        allow_session_retry: bool = True,
    ) -> dict[str, Any]:
        gen = rt.generation
        sent_sid = rt.http_session_id
        req_id = rt.next_id
        rt.next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params

        allow_priv_http = bool(cfg.get("allow_private_http", False))
        allow_priv_net = bool(cfg.get("allow_private_network", False))
        self_pub = self._get_self_public_url()
        fed_hdrs = self._get_federation_headers()
        abort_handle = _AbortHandle()
        with self._executor_lock:
            self._active_aborts.add(abort_handle)

        async def _post_once(hdrs_in: dict[str, str], sid_in: str) -> HttpRpcResult:
            return await self._run_blocking(
                send_http_jsonrpc,
                cfg["url"],
                msg,
                headers=hdrs_in,
                session_id=sid_in,
                protocol_version=rt.protocol_version,
                timeout_sec=timeout_sec,
                allow_private_http=allow_priv_http,
                allow_private_network=allow_priv_net,
                self_bind_port=self._self_bind_port,
                self_public_url=self_pub,
                federation_headers=fed_hdrs,
                pool=self._pool,
                abort_handle=abort_handle,
            )

        try:
            hdrs = await self._run_blocking(self._build_http_headers, rt.name, cfg)
            used_auth = hdrs.get("Authorization") or hdrs.get("authorization") or ""
            used_tok = used_auth[7:].strip() if used_auth.lower().startswith("bearer ") else ""
            res = await _post_once(hdrs, sent_sid)

            if res.status == 401 and not self._has_explicit_auth_header(cfg):
                refreshed = await self._run_blocking(
                    self._oauth_store.refresh_access_token, rt.name, failed_token=used_tok
                )
                if refreshed:
                    hdrs = dict(cfg.get("headers") or {})
                    hdrs["Authorization"] = f"Bearer {refreshed}"
                    res = await _post_once(hdrs, sent_sid)

            if res.status == 404 and allow_session_retry and method != "initialize" and sent_sid:
                # Serialize re-handshake once under lifecycle_lock; guard against caller-1 failure leaving initialized=False
                async with rt.lifecycle_lock:
                    if rt.generation == gen and not rt.stopping and (rt.http_session_id == sent_sid or not rt.initialized):
                        rt.http_session_id = ""
                        rt.initialized = False
                        await self._handshake(rt, cfg, timeout_sec=min(timeout_sec, self._init_timeout_sec))
                sent_sid = rt.http_session_id
                hdrs = await self._run_blocking(self._build_http_headers, rt.name, cfg)
                used_auth2 = hdrs.get("Authorization") or hdrs.get("authorization") or ""
                used_tok2 = used_auth2[7:].strip() if used_auth2.lower().startswith("bearer ") else ""
                res = await _post_once(hdrs, sent_sid)
                if res.status == 401 and not self._has_explicit_auth_header(cfg):
                    refreshed2 = await self._run_blocking(
                        self._oauth_store.refresh_access_token, rt.name, failed_token=used_tok2
                    )
                    if refreshed2:
                        hdrs = dict(cfg.get("headers") or {})
                        hdrs["Authorization"] = f"Bearer {refreshed2}"
                        res = await _post_once(hdrs, sent_sid)
        except asyncio.CancelledError:
            abort_handle.abort()
            if rt.http_session_id:
                try:
                    # Best-effort async cancellation notification without blocking task cancellation
                    loop = asyncio.get_running_loop()
                    loop.create_task(
                        self.send_notification(
                            rt,
                            cfg,
                            "notifications/cancelled",
                            {"requestId": req_id, "reason": "Hub job cancelled"},
                        )
                    )
                except Exception:
                    pass
            raise
        finally:
            with self._executor_lock:
                self._active_aborts.discard(abort_handle)

        if rt.generation == gen and not rt.stopping:
            if res.session_id:
                rt.http_session_id = res.session_id
            if res.protocol_version:
                rt.protocol_version = res.protocol_version

        if res.status == 401:
            rt.auth_required = True
            raise HubAuthRequiredError(
                f"MCP HTTP server '{rt.name}' requires authentication (HTTP 401): configure headers or sign in with OAuth",
                server_name=rt.name,
                www_authenticate=res.www_authenticate,
            )
        if res.status >= 400:
            raise RuntimeError(f"MCP HTTP server '{rt.name}' returned HTTP {res.status}: {res.error_text}")
        if not isinstance(res.payload, dict):
            raise RuntimeError(
                f"MCP HTTP server '{rt.name}' returned HTTP {res.status} without a JSON-RPC response payload"
            )

        rt.auth_required = False
        rt.last_used = time.monotonic()
        return res.payload

    async def send_rpc(
        self,
        rt: _ServerRuntime,
        cfg: dict[str, Any],
        method: str,
        params: dict[str, Any] | None,
        *,
        timeout_sec: float,
    ) -> dict[str, Any]:
        return await self._send_rpc_internal(rt, cfg, method, params, timeout_sec=timeout_sec)

    async def send_notification(
        self,
        rt: _ServerRuntime,
        cfg: dict[str, Any],
        method: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        msg_h: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg_h["params"] = params
        abort_handle = _AbortHandle()
        with self._executor_lock:
            self._active_aborts.add(abort_handle)
        try:
            hdrs = await self._run_blocking(self._build_http_headers, rt.name, cfg, allow_refresh=False)
            await self._run_blocking(
                send_http_jsonrpc,
                cfg["url"],
                msg_h,
                headers=hdrs,
                session_id=rt.http_session_id,
                protocol_version=rt.protocol_version,
                timeout_sec=min(5.0, self._init_timeout_sec),
                allow_private_http=bool(cfg.get("allow_private_http", False)),
                allow_private_network=bool(cfg.get("allow_private_network", False)),
                self_bind_port=self._self_bind_port,
                self_public_url=self._get_self_public_url(),
                federation_headers=self._get_federation_headers(),
                pool=self._pool,
                abort_handle=abort_handle,
            )
        except Exception:
            pass
        finally:
            with self._executor_lock:
                self._active_aborts.discard(abort_handle)

    async def stop(self, rt: _ServerRuntime) -> None:
        http_sid = rt.http_session_id
        http_url = rt.http_url
        http_hdrs_snap = dict(rt.http_headers_snapshot)
        refresh_task = rt.tools_refresh_task

        rt.stopping = True
        rt.initialized = False
        rt.http_session_id = ""
        rt.http_url = ""
        rt.http_headers_snapshot = {}
        rt.tools_refresh_pending = False
        rt.tools_refresh_task = None

        try:
            cur_task = asyncio.current_task()
            if refresh_task is not None and refresh_task is not cur_task:
                if not refresh_task.done():
                    refresh_task.cancel()
                await asyncio.gather(refresh_task, return_exceptions=True)

            if http_sid:
                cfg_snap = self._get_server_cfg(rt.name) or {}
                if not http_url:
                    http_url = str(cfg_snap.get("url") or "").strip()
                    http_hdrs_snap = dict(cfg_snap.get("headers") or {})
                if http_url:
                    allow_priv_http = bool(cfg_snap.get("allow_private_http", False))
                    allow_priv_net = bool(cfg_snap.get("allow_private_network", False))
                    self_pub = self._get_self_public_url()

                    def _teardown_sync() -> None:
                        hdrs = self._build_http_headers(
                            rt.name,
                            {"url": http_url, "headers": http_hdrs_snap},
                            allow_refresh=False,
                        )
                        send_http_delete_session(
                            http_url,
                            headers=hdrs,
                            session_id=http_sid,
                            allow_private_http=allow_priv_http,
                            allow_private_network=allow_priv_net,
                            self_bind_port=self._self_bind_port,
                            self_public_url=self_pub,
                            pool=self._pool,
                        )

                    try:
                        await self._run_blocking(_teardown_sync)
                    except Exception:
                        pass
        finally:
            rt.stopping = False

    async def close_all(self) -> None:
        with self._executor_lock:
            executor = self._executor
            self._executor = None
            aborts = list(self._active_aborts)
            self._active_aborts.clear()
        for ah in aborts:
            try:
                ah.abort()
            except Exception:
                pass
        await asyncio.to_thread(self._pool.close_all)
        if executor is not None:
            await asyncio.to_thread(executor.shutdown, wait=True, cancel_futures=True)
