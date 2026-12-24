"""MCP Streamable HTTP transport handlers, SSE notification hub, and session/rate-limit helpers."""

from __future__ import annotations

import asyncio
import collections
import contextlib
import json
import logging
import os
import re
import threading
import time
from typing import TYPE_CHECKING, Any, Callable

from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from ..oauth_server import (
    _cors_headers,
    _no_store_json,
    _read_bounded_bytes,
    _resolve_public_base_url,
    _sha256_hex,
)
from .dispatch import (
    SUPPORTED_MCP_VERSIONS,
    _lookup_session_protocol_version,
    forget_session_protocol_version,
    handle_jsonrpc_message,
)
from .schemas import _compact_json, get_tool_write_lane

if TYPE_CHECKING:
    from . import MCPServerRuntime


log = logging.getLogger("gembridge.mcp")

SSE_MAX_GLOBAL_STREAMS = 64
SSE_MAX_SESSION_STREAMS = 8
SSE_PING_INTERVAL_S = 15.0
MAX_ISSUED_SESSIONS = 1024
UNAUTH_DELETE_RATE_WINDOW_S = 60.0
UNAUTH_DELETE_MAX_PER_WINDOW = 30

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SERVER_ISSUED_SESSION_ID_RE = re.compile(r"^lagk_mcp_[0-9a-f]{24,32}$")
_SAFE_CLIENT_HDR_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
MAX_SESSION_CLIENT_NAMES = 256
DEFAULT_MAX_CONCURRENT_WRITES = 2
DEFAULT_WRITE_QUEUE_TIMEOUT_SEC = 30.0
_DISCONNECT_POLL_INTERVAL_S = 0.25
MAX_FEDERATION_HOPS = 2


def _check_federation_loop(
    rt: MCPServerRuntime,
    request: Request,
    *,
    ep_path: str,
) -> tuple[JSONResponse | None, list[str], int]:
    """Reject federated GemBridge-to-GemBridge cycles (own instance_id in X-GemBridge-Via or hop > 2)."""
    raw_via = (request.headers.get("x-gembridge-via") or "").strip()
    via_ids = [tok.strip() for tok in raw_via.split(",") if tok.strip()][:16]
    raw_hop = (request.headers.get("x-gembridge-hop") or "").strip()
    hop = 0
    if raw_hop:
        try:
            hop = int(raw_hop)
        except ValueError:
            hop = MAX_FEDERATION_HOPS + 1
    own_id = str(getattr(rt, "instance_id", "") or "").strip()
    if hop < 0 or hop > MAX_FEDERATION_HOPS or (own_id and own_id in via_ids):
        ip = rt.client_ip(request)
        rt.audit_event(
            ip,
            "POST",
            ep_path,
            508,
            {"reason": "federation_loop_detected", "hop": hop, "via_count": len(via_ids)},
        )
        return (
            _no_store_json(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32000,
                        "message": f"Federation loop detected (hop={hop}, max={MAX_FEDERATION_HOPS})",
                    },
                },
                status_code=508,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            ),
            via_ids,
            hop,
        )
    return None, via_ids, hop


def _max_concurrent_writes() -> int:
    raw = os.environ.get("TASK_GATEWAY_MAX_CONCURRENT_WRITES", "").strip()
    if not raw:
        return DEFAULT_MAX_CONCURRENT_WRITES
    try:
        return max(1, min(16, int(raw)))
    except ValueError:
        return DEFAULT_MAX_CONCURRENT_WRITES


def _write_queue_timeout_sec() -> float:
    raw = os.environ.get("TASK_GATEWAY_WRITE_QUEUE_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_WRITE_QUEUE_TIMEOUT_SEC
    try:
        val = float(raw)
        if val != val:
            return DEFAULT_WRITE_QUEUE_TIMEOUT_SEC
        return max(0.1, min(120.0, val))
    except ValueError:
        return DEFAULT_WRITE_QUEUE_TIMEOUT_SEC


async def _acquire_sem_with_disconnect(
    sem: asyncio.Semaphore,
    request: Request | None,
    *,
    timeout_s: float,
    poll_interval: float = _DISCONNECT_POLL_INTERVAL_S,
) -> None:
    """Acquire semaphore with bounded timeout while polling client disconnect without leaking permits."""
    if request is not None and await request.is_disconnected():
        raise ClientDisconnect()
    acq_task = asyncio.create_task(sem.acquire())
    handed_off = False
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                if acq_task.done() and not acq_task.cancelled() and acq_task.exception() is None:
                    if request is not None and await request.is_disconnected():
                        raise ClientDisconnect()
                    handed_off = True
                    return
                raise asyncio.TimeoutError()
            step = min(poll_interval, remaining)
            done, _ = await asyncio.wait({acq_task}, timeout=step)
            if done:
                acq_task.result()
                if request is not None and await request.is_disconnected():
                    raise ClientDisconnect()
                handed_off = True
                return
            if request is not None and await request.is_disconnected():
                raise ClientDisconnect()
    finally:
        if not handed_off:
            if not acq_task.done():
                acq_task.cancel()
                try:
                    await acq_task
                except asyncio.CancelledError:
                    pass
            if acq_task.done() and not acq_task.cancelled() and acq_task.exception() is None:
                sem.release()


async def _call_jsonrpc_with_write_gate(
    rt: MCPServerRuntime,
    request: Request,
    payload: Any,
    *,
    ip: str,
    ep_path: str,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Serialize excess concurrent workspace writes per (principal, session, lane) while reads bypass."""
    if (
        isinstance(payload, dict)
        and payload.get("method") == "tools/call"
        and isinstance(payload.get("params"), dict)
    ):
        tool_name = str(payload["params"].get("name") or "").strip()
        lane = get_tool_write_lane(tool_name)
        if lane is not None:
            pk = rt._session_client_principal_key(request) or "anon"
            raw_sid = (request.headers.get("mcp-session-id") or "").strip()
            if raw_sid and _SAFE_SESSION_ID_RE.match(raw_sid):
                scope_key = f"{pk}:sid:{raw_sid}"
            else:
                scope_key = f"{pk}:ip:{ip}"
            max_w = _max_concurrent_writes()
            timeout_s = _write_queue_timeout_sec()
            sem = rt.get_write_semaphore(scope_key, lane, max_w)
            try:
                await _acquire_sem_with_disconnect(sem, request, timeout_s=timeout_s)
            except asyncio.TimeoutError:
                rt.audit_event(
                    ip,
                    "POST",
                    ep_path,
                    429,
                    {"reason": "write_queue_timeout", "tool": tool_name[:64], "lane": lane, "limit": max_w},
                )
                if "id" not in payload:
                    return None, None, None
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": payload.get("id"),
                        "error": {
                            "code": -32002,
                            "message": (
                                f"Write concurrency queue timed out after {timeout_s:.1f}s "
                                f"(max {max_w} concurrent writes per session). "
                                "Retry sequentially or prefer files_patch."
                            ),
                            "data": {
                                "tool": tool_name,
                                "lane": lane,
                                "max_concurrent_writes": max_w,
                                "retryable": True,
                            },
                        },
                    },
                    None,
                    None,
                )
            try:
                return await handle_jsonrpc_message(rt, request, payload)
            finally:
                sem.release()
    return await handle_jsonrpc_message(rt, request, payload)


class MCPNotificationHub:
    """Thread-safe bounded SSE notification broadcaster for `GET /mcp` clients."""

    def __init__(
        self,
        *,
        max_global: int = SSE_MAX_GLOBAL_STREAMS,
        max_per_session: int = SSE_MAX_SESSION_STREAMS,
        max_per_principal: int | None = None,
    ) -> None:
        self.max_global = max(1, int(max_global))
        self.max_per_session = max(1, int(max_per_session))
        self.max_per_principal = (
            max(1, int(max_per_principal)) if max_per_principal is not None else self.max_per_session
        )
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str, str]] = []

    def _prune_closed_locked(self) -> None:
        if not self._subscribers:
            return
        self._subscribers = [item for item in self._subscribers if not item[0].is_closed()]

    def subscribe(self, session_key: str, *, family_id: str = "") -> asyncio.Queue[str | None] | None:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=32)
        fid = str(family_id or "").strip()
        evicted: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str, str]] = []
        with self._lock:
            self._prune_closed_locked()
            sess_indices = [idx for idx, (_, _, sk, _) in enumerate(self._subscribers) if sk == session_key]
            excess_sess = len(sess_indices) - self.max_per_session + 1
            if excess_sess > 0:
                to_drop = set(sess_indices[:excess_sess])
                kept: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str, str]] = []
                for idx, item in enumerate(self._subscribers):
                    if idx in to_drop:
                        evicted.append(item)
                    else:
                        kept.append(item)
                self._subscribers = kept
            if fid:
                fam_indices = [idx for idx, (_, _, _, f) in enumerate(self._subscribers) if f == fid]
                excess_fam = len(fam_indices) - self.max_per_principal + 1
                if excess_fam > 0:
                    to_drop_fam = set(fam_indices[:excess_fam])
                    kept_fam: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str | None], str, str]] = []
                    for idx, item in enumerate(self._subscribers):
                        if idx in to_drop_fam:
                            evicted.append(item)
                        else:
                            kept_fam.append(item)
                    self._subscribers = kept_fam
            while len(self._subscribers) >= self.max_global:
                evicted.append(self._subscribers.pop(0))
            self._subscribers.append((loop, q, session_key, fid))
        for ev_loop, ev_q, _, _ in evicted:
            if ev_loop.is_closed():
                continue
            try:
                ev_loop.call_soon_threadsafe(self._enqueue, ev_q, None)
            except RuntimeError:
                pass
        return q

    def unsubscribe(self, queue: asyncio.Queue[str | None]) -> None:
        with self._lock:
            self._subscribers = [item for item in self._subscribers if item[1] is not queue]

    def active_count(self) -> int:
        with self._lock:
            self._prune_closed_locked()
            return len(self._subscribers)

    @staticmethod
    def _enqueue(q: asyncio.Queue[str | None], item: str | None) -> None:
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

    def notify_tools_changed(self) -> int:
        payload = _compact_json({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        with self._lock:
            self._prune_closed_locked()
            targets = list(self._subscribers)
        sent = 0
        for loop, q, _, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, payload)
                sent += 1
            except RuntimeError:
                pass
        return sent

    def notify_family_tools_changed(self, family_id: str) -> int:
        fid = str(family_id or "").strip()
        if not fid:
            return 0
        payload = _compact_json({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        with self._lock:
            self._prune_closed_locked()
            targets = [item for item in self._subscribers if item[3] == fid]
        sent = 0
        for loop, q, _, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, payload)
                sent += 1
            except RuntimeError:
                pass
        return sent

    def close_family(self, family_id: str) -> int:
        fid = str(family_id or "").strip()
        if not fid:
            return 0
        with self._lock:
            self._prune_closed_locked()
            targets = [item for item in self._subscribers if item[3] == fid]
            if targets:
                target_ids = {id(item[1]) for item in targets}
                self._subscribers = [item for item in self._subscribers if id(item[1]) not in target_ids]
        closed = 0
        for loop, q, _, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed

    def close_session(self, session_id: str, *, sid_only: bool = False) -> int:
        key = (session_id or "").strip()
        if not key:
            return 0
        if sid_only:
            if key.startswith("ip:"):
                return 0
            sid_key = key if key.startswith("sid:") else f"sid:{key}"
            accepted_keys = {sid_key}
        else:
            accepted_keys = {key}
            if not key.startswith(("sid:", "ip:")):
                accepted_keys.add(f"sid:{key}")
        with self._lock:
            targets = [item for item in self._subscribers if item[2] in accepted_keys]
            if targets:
                target_ids = {id(item[1]) for item in targets}
                self._subscribers = [item for item in self._subscribers if id(item[1]) not in target_ids]
        closed = 0
        for loop, q, _, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed

    def close_all(self) -> int:
        with self._lock:
            self._prune_closed_locked()
            targets = list(self._subscribers)
            self._subscribers.clear()
        closed = 0
        for loop, q, _, _ in targets:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue, q, None)
                closed += 1
            except RuntimeError:
                pass
        return closed


class _ManagedSSEResponse(StreamingResponse):
    """StreamingResponse guaranteeing hub unsubscription even if client aborts before first __anext__."""

    def __init__(
        self,
        *args: Any,
        on_cleanup: Callable[[], None],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._on_cleanup = on_cleanup
        self._cleaned = False

    def _run_cleanup(self) -> None:
        if not self._cleaned:
            self._cleaned = True
            try:
                self._on_cleanup()
            except Exception:
                pass

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._run_cleanup()

    def __del__(self) -> None:
        self._run_cleanup()


def extract_token_fp(request: Request) -> str:
    raw_auth = (request.headers.get("authorization") or "").strip()
    if len(raw_auth) >= 7 and raw_auth[:6].lower() == "bearer" and raw_auth[6].isspace():
        tok = raw_auth[7:].strip()
        if tok:
            return _sha256_hex(tok)[:16]
    return ""


def public_base_url(rt: MCPServerRuntime, request: Request) -> str:
    return _resolve_public_base_url(
        request,
        public_url=str(rt.capability_state().get("public_url") or ""),
        bind_port=rt.bind_port,
        trusted_proxy_hops=rt.trusted_proxy_hops,
    )


def _mcp_endpoint_path(request: Request) -> str:
    raw = str(getattr(getattr(request, "state", None), "mcp_endpoint_path", "") or "").strip()
    if raw in ("/mcp", "/mcp/ro"):
        return raw
    path = str(getattr(getattr(request, "url", None), "path", "") or "").rstrip("/")
    return "/mcp/ro" if path == "/mcp/ro" else "/mcp"


def _protected_resource_metadata_url(base: str, resource_path: str) -> str:
    if resource_path == "/mcp/ro":
        return f"{base}/.well-known/oauth-protected-resource/mcp/ro"
    return f"{base}/.well-known/oauth-protected-resource"


def mcp_auth_challenge(
    rt: MCPServerRuntime,
    request: Request,
    err_resp: JSONResponse,
    *,
    resource_path: str | None = None,
) -> JSONResponse:
    for k, v in _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS").items():
        err_resp.headers[k] = v
    if err_resp.status_code == 401:
        base = public_base_url(rt, request)
        rpath = resource_path or _mcp_endpoint_path(request)
        meta_url = _protected_resource_metadata_url(base, rpath)
        err_resp.headers["WWW-Authenticate"] = (
            f'Bearer realm="local-agent-gateway", resource_metadata="{meta_url}"'
        )
    return err_resp


def audit_unauth_discovery(
    rt: MCPServerRuntime,
    request: Request,
    *,
    resource_path: str | None = None,
) -> None:
    ip = rt.client_ip(request)
    now = time.monotonic()
    with rt._unauth_audit_lock:
        last = rt._unauth_audit_last.get(ip, 0.0)
        if now - last < 60.0:
            return
        if len(rt._unauth_audit_last) >= 256:
            cutoff = now - 60.0
            for k in [k for k, v in rt._unauth_audit_last.items() if v < cutoff]:
                rt._unauth_audit_last.pop(k, None)
            if len(rt._unauth_audit_last) >= 256:
                rt._unauth_audit_last.clear()
        rt._unauth_audit_last[ip] = now
    rt.audit_event(ip, request.method, resource_path or _mcp_endpoint_path(request), 401, {"reason": "unauth_discovery"})


def unauth_discovery_401(
    rt: MCPServerRuntime,
    request: Request,
    *,
    head_only: bool = False,
    resource_path: str | None = None,
) -> Response:
    rpath = resource_path or _mcp_endpoint_path(request)
    audit_unauth_discovery(rt, request, resource_path=rpath)
    base = public_base_url(rt, request)
    meta_url = _protected_resource_metadata_url(base, rpath)
    hdrs = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
    hdrs["WWW-Authenticate"] = (
        f'Bearer realm="local-agent-gateway", resource_metadata="{meta_url}"'
    )
    hdrs["Cache-Control"] = "no-store"
    if head_only:
        return Response(status_code=401, headers=hdrs)
    return JSONResponse(
        {
            "ok": False,
            "error": "Unauthorized",
            "hint": "Authenticate via OAuth 2.1 or Authorization: Bearer <TASK_GATEWAY_TOKEN>.",
        },
        status_code=401,
        headers=hdrs,
    )


def check_rfc8707_resource_binding(
    rt: MCPServerRuntime,
    request: Request,
    *,
    endpoint_path: str,
) -> JSONResponse | None:
    """Strictly reject valid /mcp/ro-bound tokens replayed against /mcp with HTTP 403 (never 401)."""
    req_state = getattr(request, "state", None)
    identity = getattr(req_state, "caller_identity", None) if req_state is not None else None
    token_res = str(getattr(identity, "resource", "") or "").strip().rstrip("/").lower()
    if token_res.endswith("/mcp/ro") and endpoint_path != "/mcp/ro":
        ip = rt.client_ip(request)
        rt.audit_event(
            ip,
            request.method,
            endpoint_path,
            403,
            {"reason": "rfc8707_resource_mismatch", "token_resource": token_res, "endpoint": endpoint_path},
        )
        return _no_store_json(
            {
                "ok": False,
                "code": "rfc8707_resource_mismatch",
                "error": "Access token is scoped to /mcp/ro and cannot be replayed on /mcp",
                "hint": "Connect to /mcp/ro or authorize a new OAuth grant against /mcp.",
            },
            status_code=403,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )
    return None


class _SafeMCPJSONResponse(JSONResponse):
    """JSONResponse using `_compact_json` so U+2028/U+2029 and lone surrogates never corrupt MCP wire frames."""

    def render(self, content: Any) -> bytes:
        return _compact_json(content).encode("utf-8")


def resolve_protocol_version_header(
    request: Request,
    negotiated: str | None = None,
    *,
    rt: MCPServerRuntime | None = None,
) -> str:
    if negotiated:
        return negotiated
    req_hdr = (request.headers.get("mcp-protocol-version") or "").strip()
    if req_hdr in SUPPORTED_MCP_VERSIONS:
        return req_hdr
    sess_ver = _lookup_session_protocol_version(rt, request)
    if sess_ver in SUPPORTED_MCP_VERSIONS:
        return sess_ver
    return SUPPORTED_MCP_VERSIONS[0]


def is_unauth_delete_rate_limited(rt: MCPServerRuntime, ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - UNAUTH_DELETE_RATE_WINDOW_S
    with rt._unauth_delete_rate_lock:
        dq = rt._unauth_delete_hits.get(ip)
        if dq is None:
            if len(rt._unauth_delete_hits) >= 1024:
                stale_ips = [k for k, v in rt._unauth_delete_hits.items() if not v or v[-1] < cutoff]
                for k in stale_ips:
                    rt._unauth_delete_hits.pop(k, None)
                if len(rt._unauth_delete_hits) >= 1024:
                    rt._unauth_delete_hits.clear()
            dq = collections.deque()
            rt._unauth_delete_hits[ip] = dq
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= UNAUTH_DELETE_MAX_PER_WINDOW:
            return True
        dq.append(now)
        return False


def audit_unauth_delete_noop(rt: MCPServerRuntime, ip: str, *, endpoint_path: str = "/mcp") -> None:
    now = time.monotonic()
    with rt._unauth_delete_audit_lock:
        last = rt._unauth_delete_audit_last.get(ip)
        if last is not None and now - last < 60.0:
            return
        if len(rt._unauth_delete_audit_last) >= 256:
            cutoff = now - 60.0
            for k in [k for k, v in rt._unauth_delete_audit_last.items() if v < cutoff]:
                rt._unauth_delete_audit_last.pop(k, None)
            if len(rt._unauth_delete_audit_last) >= 256:
                rt._unauth_delete_audit_last.clear()
        rt._unauth_delete_audit_last[ip] = now
    rt.audit_event(ip, "DELETE", endpoint_path, 204, {"unauth_teardown": True, "closed_streams": 0})


async def handle_mcp_post(rt: MCPServerRuntime, request: Request) -> Response:
    ep_path = _mcp_endpoint_path(request)
    # Unauthenticated discovery probes (missing Authorization header) return 401 + RFC 9728
    # WWW-Authenticate WITHOUT calling check_auth/record_auth_failure so clients never self-429.
    if not request.headers.get("authorization", "").strip():
        return unauth_discovery_401(rt, request, resource_path=ep_path)
    rt.attach_session_client_name(request)
    ok, err = await rt.run_check_auth(request)
    if not ok:
        assert err is not None
        return mcp_auth_challenge(rt, request, err, resource_path=ep_path)
    # Re-attach after auth so OAuth sessions resolve under `oauth:<family_id>` principal key.
    rt.attach_session_client_name(request)
    res_err = check_rfc8707_resource_binding(rt, request, endpoint_path=ep_path)
    if res_err is not None:
        return res_err
    loop_err, fed_via, fed_hop = _check_federation_loop(rt, request, ep_path=ep_path)
    if loop_err is not None:
        return loop_err
    if rt.capability_state().get("setup_required"):
        rt.audit_event(rt.client_ip(request), "POST", ep_path, 503, {"reason": "setup_required"})
        return _no_store_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32000,
                    "message": f"Gateway setup required: open http://127.0.0.1:{rt.bind_port}/ui to choose a workspace first.",
                },
            },
            status_code=503,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )
    ip = rt.client_ip(request)
    t0 = time.monotonic()
    try:
        raw_body = await _read_bounded_bytes(request, rt.max_body_bytes)
        if not raw_body.strip():
            raise ValueError("Empty JSON-RPC body")
        payload = json.loads(raw_body.decode("utf-8"))
    except ClientDisconnect:
        rt.audit_event(ip, "POST", ep_path, 499, {"reason": "client_disconnected", "stage": "body_read"})
        return Response(status_code=499)
    except Exception as exc:
        status = 413 if "exceeds" in str(exc).lower() else 400
        rt.audit_event(ip, "POST", ep_path, status, {"reason": "invalid_json_body"})
        return _no_store_json(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
            status_code=status,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )

    if await request.is_disconnected():
        rt.audit_event(ip, "POST", ep_path, 499, {"reason": "client_disconnected", "stage": "pre_exec"})
        return Response(status_code=499)

    out_headers: dict[str, str] = {"Cache-Control": "no-store"}
    out_headers.update(_cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS"))
    raw_sid = request.headers.get("mcp-session-id", "").strip()
    existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""

    fed_scope_fn = getattr(rt.mcp_hub, "federation_scope", None) if rt.mcp_hub is not None else None

    def _fed_ctx() -> Any:
        if callable(fed_scope_fn) and (fed_via or fed_hop > 0):
            return fed_scope_fn(fed_via, fed_hop)
        return contextlib.nullcontext()

    if isinstance(payload, list):
        if not payload or len(payload) > 20:
            rt.audit_event(ip, "POST", ep_path, 400, {"reason": "invalid_batch_size"})
            return _no_store_json(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch must contain 1..20 requests"}},
                status_code=400,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        responses: list[dict[str, Any]] = []
        neg_ver_batch: str | None = None
        try:
            with _fed_ctx():
                for idx, item in enumerate(payload):
                    if await request.is_disconnected():
                        elapsed_ms = int((time.monotonic() - t0) * 1000)
                        rt.audit_event(
                            ip,
                            "POST",
                            ep_path,
                            499,
                            {
                                "reason": "client_disconnected",
                                "stage": "batch",
                                "batch": len(payload),
                                "completed": idx,
                                "elapsed_ms": elapsed_ms,
                            },
                        )
                        return Response(status_code=499)
                    resp_obj, new_sid, neg_ver = await _call_jsonrpc_with_write_gate(
                        rt, request, item, ip=ip, ep_path=ep_path
                    )
                    if new_sid:
                        out_headers["Mcp-Session-Id"] = new_sid
                    if neg_ver:
                        neg_ver_batch = neg_ver
                    if resp_obj is not None:
                        responses.append(resp_obj)
        except ClientDisconnect:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            rt.audit_event(
                ip,
                "POST",
                ep_path,
                499,
                {"reason": "client_disconnected", "stage": "write_gate", "batch": len(payload), "elapsed_ms": elapsed_ms},
            )
            return Response(status_code=499)
        except Exception as exc:
            log.exception("Unhandled error in MCP batch request")
            rt.audit_event(ip, "POST", ep_path, 500, {"batch": len(payload), "error": type(exc).__name__})
            return _no_store_json(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"}},
                status_code=500,
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        if existing_sid and "Mcp-Session-Id" not in out_headers:
            out_headers["Mcp-Session-Id"] = existing_sid
        out_headers["MCP-Protocol-Version"] = resolve_protocol_version_header(request, neg_ver_batch, rt=rt)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        rt.audit_event(ip, "POST", ep_path, 202 if not responses else 200, {"batch": len(payload), "elapsed_ms": elapsed_ms})
        if not responses:
            return Response(status_code=202, headers=out_headers)
        return _SafeMCPJSONResponse(responses, status_code=200, headers=out_headers)

    method_name = payload.get("method", "unknown") if isinstance(payload, dict) else "invalid"

    # Streamable HTTP (MCP 2025-11-25) notifications/progress heartbeat streaming:
    # Activated strictly when the client supplies params._meta.progressToken on a single
    # tools/call request AND accepts text/event-stream (zero change for plain JSON callers).
    progress_token: str | int | None = None
    if (
        isinstance(payload, dict)
        and method_name == "tools/call"
        and "id" in payload
        and isinstance(payload.get("params"), dict)
    ):
        meta_obj = payload["params"].get("_meta")
        if isinstance(meta_obj, dict):
            raw_pt = meta_obj.get("progressToken")
            if isinstance(raw_pt, int) and not isinstance(raw_pt, bool):
                progress_token = raw_pt
            elif isinstance(raw_pt, str) and 1 <= len(raw_pt.strip()) <= 128:
                progress_token = raw_pt.strip()

    accept_hdr = (request.headers.get("accept") or "").lower()
    wants_sse = "text/event-stream" in accept_hdr
    is_sse_progress = bool(progress_token is not None and wants_sse)
    if hasattr(request, "state"):
        request.state.mcp_sse_progress = is_sse_progress
    if is_sse_progress:
        tool_label = str((payload.get("params") or {}).get("name") or "tool")[:64]
        if existing_sid:
            out_headers["Mcp-Session-Id"] = existing_sid
        out_headers["MCP-Protocol-Version"] = resolve_protocol_version_header(request, None, rt=rt)
        out_headers["X-Accel-Buffering"] = "no"
        out_headers["Connection"] = "keep-alive"

        raw_interval = (request.headers.get("x-gembridge-progress-interval") or "").strip()
        try:
            interval_s = max(0.05, min(10.0, float(raw_interval))) if raw_interval else 3.0
        except ValueError:
            interval_s = 3.0

        shutdown_event = rt.shutdown_event

        async def _sse_progress_stream():
            with _fed_ctx():
                task = asyncio.create_task(
                    _call_jsonrpc_with_write_gate(rt, request, payload, ip=ip, ep_path=ep_path)
                )
            step = 0
            try:
                while not task.done():
                    if shutdown_event is not None and shutdown_event.is_set():
                        task.cancel()
                        break
                    done_set, _ = await asyncio.wait({task}, timeout=interval_s)
                    if done_set:
                        break
                    if await request.is_disconnected():
                        task.cancel()
                        break
                    step += 1
                    elapsed_s = round(time.monotonic() - t0, 1)
                    note = {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": progress_token,
                            "progress": step,
                            "message": f"Running {tool_label} ({elapsed_s}s elapsed)...",
                        },
                    }
                    yield f"event: message\ndata: {_compact_json(note)}\n\n"

                if task.cancelled():
                    return
                try:
                    resp_obj_s, _new_sid_s, _neg_ver_s = await task
                except (asyncio.CancelledError, ClientDisconnect):
                    return
                except Exception as exc:
                    log.exception("Unhandled error in streaming MCP request method=%s", method_name)
                    rt.audit_event(ip, "POST", ep_path, 500, {"method": str(method_name)[:64], "stream": True, "error": type(exc).__name__})
                    err_frame = {
                        "jsonrpc": "2.0",
                        "id": payload.get("id"),
                        "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"},
                    }
                    yield f"event: message\ndata: {_compact_json(err_frame)}\n\n"
                    return

                elapsed_ms_s = int((time.monotonic() - t0) * 1000)
                rt.audit_event(
                    ip,
                    "POST",
                    ep_path,
                    200,
                    {"method": str(method_name)[:64], "tool": tool_label, "stream": True, "progress_ticks": step, "elapsed_ms": elapsed_ms_s},
                )
                if resp_obj_s is not None:
                    yield f"event: message\ndata: {_compact_json(resp_obj_s)}\n\n"
            finally:
                if not task.done():
                    task.cancel()
                    try:
                        await task
                    except BaseException:
                        pass

        return StreamingResponse(
            _sse_progress_stream(),
            status_code=200,
            headers=out_headers,
            media_type="text/event-stream",
        )

    try:
        with _fed_ctx():
            resp_obj, new_sid, neg_ver = await _call_jsonrpc_with_write_gate(
                rt, request, payload, ip=ip, ep_path=ep_path
            )
    except ClientDisconnect:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        rt.audit_event(
            ip,
            "POST",
            ep_path,
            499,
            {"method": str(method_name)[:64], "reason": "client_disconnected", "stage": "write_gate", "elapsed_ms": elapsed_ms},
        )
        return Response(status_code=499)
    except Exception as exc:
        log.exception("Unhandled error in MCP request method=%s", method_name)
        rt.audit_event(ip, "POST", ep_path, 500, {"method": str(method_name)[:64], "error": type(exc).__name__})
        req_id = payload.get("id") if isinstance(payload, dict) else None
        return _no_store_json(
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal MCP error: {type(exc).__name__}"}},
            status_code=500,
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )
    if new_sid:
        out_headers["Mcp-Session-Id"] = new_sid
    elif existing_sid:
        out_headers["Mcp-Session-Id"] = existing_sid
    out_headers["MCP-Protocol-Version"] = resolve_protocol_version_header(request, neg_ver, rt=rt)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    rt.audit_event(ip, "POST", ep_path, 202 if resp_obj is None else 200, {"method": str(method_name)[:64], "elapsed_ms": elapsed_ms})
    if resp_obj is None:
        return Response(status_code=202, headers=out_headers)
    return _SafeMCPJSONResponse(resp_obj, status_code=200, headers=out_headers)


async def handle_mcp_get(rt: MCPServerRuntime, request: Request) -> Response:
    ep_path = _mcp_endpoint_path(request)
    if not request.headers.get("authorization", "").strip():
        return unauth_discovery_401(rt, request, head_only=(request.method == "HEAD"), resource_path=ep_path)
    rt.attach_session_client_name(request)
    ok, err = await rt.run_check_auth(request)
    if not ok:
        assert err is not None
        return mcp_auth_challenge(rt, request, err, resource_path=ep_path)
    # Re-attach after auth so OAuth sessions resolve under `oauth:<family_id>` principal key.
    rt.attach_session_client_name(request)
    res_err = check_rfc8707_resource_binding(rt, request, endpoint_path=ep_path)
    if res_err is not None:
        return res_err
    loop_err, fed_via, fed_hop = _check_federation_loop(rt, request, ep_path=ep_path)
    if loop_err is not None:
        return loop_err

    cors = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
    if request.method == "HEAD":
        hdrs = dict(cors)
        hdrs["Cache-Control"] = "no-store"
        hdrs["MCP-Protocol-Version"] = resolve_protocol_version_header(request, rt=rt)
        return Response(status_code=200, headers=hdrs)

    accept = (request.headers.get("accept") or "").lower()
    if accept and "text/event-stream" not in accept and "*/*" not in accept:
        rt.audit_event(rt.client_ip(request), "GET", ep_path, 405, {"reason": "accept_not_sse"})
        hdrs = dict(cors)
        hdrs["Allow"] = "POST, GET, HEAD, DELETE, OPTIONS"
        hdrs["Cache-Control"] = "no-store"
        return Response(status_code=405, headers=hdrs)

    ip = rt.client_ip(request)
    raw_sid = request.headers.get("mcp-session-id", "").strip()
    existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
    session_key = f"sid:{existing_sid}" if existing_sid else f"ip:{ip}"
    family_id = str(getattr(getattr(getattr(request, "state", None), "caller_identity", None), "family_id", "") or "").strip()

    notify_hub = rt.notify_hub
    queue = notify_hub.subscribe(session_key, family_id=family_id)
    if queue is None:
        rt.audit_event(ip, "GET", ep_path, 429, {"reason": "sse_stream_cap_reached"})
        return _no_store_json(
            {"ok": False, "error": "Too many concurrent MCP SSE streams"},
            status_code=429,
            headers={"Retry-After": "5"},
            request=request,
            allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
        )

    sse_headers = dict(cors)
    sse_headers.update(
        {
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "MCP-Protocol-Version": resolve_protocol_version_header(request, rt=rt),
        }
    )
    if existing_sid:
        sse_headers["Mcp-Session-Id"] = existing_sid

    shutdown_event = rt.shutdown_event

    async def _sse_stream():
        try:
            yield ": connected\n\n"
            while True:
                if shutdown_event is not None and shutdown_event.is_set():
                    break
                if await request.is_disconnected():
                    break

                get_task = asyncio.create_task(queue.get())
                wait_tasks: list[asyncio.Task[Any]] = [get_task]
                sd_task: asyncio.Task[Any] | None = None
                if shutdown_event is not None:
                    sd_task = asyncio.create_task(shutdown_event.wait())
                    wait_tasks.append(sd_task)

                done: set[asyncio.Task[Any]] = set()
                pending: set[asyncio.Task[Any]] = set(wait_tasks)
                try:
                    done, pending = await asyncio.wait(
                        wait_tasks,
                        timeout=SSE_PING_INTERVAL_S,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                finally:
                    to_cancel = [t for t in pending if not t.done()]
                    for t in to_cancel:
                        t.cancel()
                    if to_cancel:
                        try:
                            await asyncio.gather(*to_cancel, return_exceptions=True)
                        except asyncio.CancelledError:
                            pass

                if not done:
                    if await request.is_disconnected():
                        break
                    yield ": ping\n\n"
                    continue

                if sd_task is not None and sd_task in done:
                    break

                if get_task in done:
                    item = get_task.result()
                    if item is None:
                        break
                    yield f"event: message\ndata: {item}\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            notify_hub.unsubscribe(queue)

    rt.audit_event(ip, "GET", ep_path, 200, {"stream": "sse"})
    return _ManagedSSEResponse(
        _sse_stream(),
        media_type="text/event-stream",
        headers=sse_headers,
        on_cleanup=lambda: notify_hub.unsubscribe(queue),
    )


async def handle_mcp_delete(rt: MCPServerRuntime, request: Request) -> Response:
    ep_path = _mcp_endpoint_path(request)
    if not request.headers.get("authorization", "").strip():
        raw_sid = request.headers.get("mcp-session-id", "").strip()
        if not _SERVER_ISSUED_SESSION_ID_RE.match(raw_sid):
            return unauth_discovery_401(rt, request, resource_path=ep_path)
        ip = rt.client_ip(request)
        if rt.is_ip_rate_limited(ip) or is_unauth_delete_rate_limited(rt, ip):
            return _no_store_json(
                {"ok": False, "error": "Too many requests"},
                status_code=429,
                headers={"Retry-After": "60"},
                request=request,
                allow_methods="POST, GET, HEAD, DELETE, OPTIONS",
            )
        closed = 0
        if rt.consume_issued_session(raw_sid):
            rt.forget_session_by_id(raw_sid)
            forget_session_protocol_version(rt, raw_sid)
            rt.notify_session_ended(None, raw_sid)
            closed = rt.notify_hub.close_session(f"sid:{raw_sid}", sid_only=True)
        if closed > 0:
            rt.audit_event(ip, "DELETE", ep_path, 204, {"unauth_teardown": True, "closed_streams": closed})
        else:
            audit_unauth_delete_noop(rt, ip, endpoint_path=ep_path)
        hdrs = _cors_headers(request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
        hdrs["Cache-Control"] = "no-store"
        return Response(status_code=204, headers=hdrs)
    rt.attach_session_client_name(request)
    ok, err = await rt.run_check_auth(request)
    if not ok:
        assert err is not None
        return mcp_auth_challenge(rt, request, err, resource_path=ep_path)
    # Re-attach after auth so OAuth sessions resolve under `oauth:<family_id>` principal key.
    rt.attach_session_client_name(request)
    res_err = check_rfc8707_resource_binding(rt, request, endpoint_path=ep_path)
    if res_err is not None:
        return res_err
    loop_err, fed_via, fed_hop = _check_federation_loop(rt, request, ep_path=ep_path)
    if loop_err is not None:
        return loop_err
    raw_sid = request.headers.get("mcp-session-id", "").strip()
    existing_sid = raw_sid if _SAFE_SESSION_ID_RE.match(raw_sid) else ""
    if existing_sid:
        pk = rt._session_client_principal_key(request)
        if _SERVER_ISSUED_SESSION_ID_RE.match(existing_sid) and rt.consume_issued_session(existing_sid):
            # Server-issued 96-bit session IDs act as session capability tokens and must clear across rotated tokens.
            rt.forget_session_by_id(existing_sid)
            forget_session_protocol_version(rt, existing_sid)
            rt.notify_session_ended(None, existing_sid)
        else:
            # Caller-supplied or unissued session IDs stay strictly principal-scoped to prevent cross-principal teardown.
            rt.forget_session_client_name(request, existing_sid)
            forget_session_protocol_version(rt, existing_sid, principal_key=pk)
            rt.notify_session_ended(pk, existing_sid)
    closed = rt.notify_hub.close_session(existing_sid) if existing_sid else 0
    rt.audit_event(rt.client_ip(request), "DELETE", ep_path, 200, {"session_id": existing_sid, "closed_streams": closed})
    return _no_store_json({"ok": True, "closed_streams": closed}, request=request, allow_methods="POST, GET, HEAD, DELETE, OPTIONS")
