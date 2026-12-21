#!/usr/bin/env python3
"""
Hardened Local Task REST Gateway (127.0.0.1:8787) for Tailscale Funnel + Cloud Agents.

Factory entry point & backward-compatible facade:
- Zero import-time side effects: `create_app(home_dir=..., env_overrides=...)` instantiates
  a completely isolated `GatewayContext` + `Starlette` ASGI app (`app.state.ctx = ctx`).
- Module-level `app` and legacy globals are lazily initialized via PEP 562 `__getattr__`
  for `uvicorn gateway.task_gateway:app` and direct `main()` callers.

Security & UX guarantees:
- Binds strictly to 127.0.0.1:<TASK_GATEWAY_PORT> (never 0.0.0.0).
- Every /v1/* and /jobs* endpoint (and /health when Authorization is supplied) requires
  Authorization: Bearer <TASK_GATEWAY_TOKEN> (strong non-placeholder token gate,
  constant-time compare, rightmost XFF validation, bounded 1024-key LRU rate limiter
  with zero-lockout 1/2s throttled valid-token recovery).
- Workspace guardrails under TASK_GATEWAY_WORKSPACE_ROOT: rejects NUL bytes, trailing
  dots/spaces, NTFS ADS colons, pre-resolve symlinks/junctions, hardlinks (st_nlink > 1),
  .git internals, sensitive filenames/paths, and root governance files.
- Structured allowlisted tools with subcommand/flag hardening, OS+toolchain env allowlist,
  safe PATH-only binary resolution, split sync/async concurrency pools with process-tree
  termination, streaming body/file limits, state-tracked secret redaction, and actionable hints.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import functools
import importlib
import ipaddress
import json
import math
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from typing import Any
import urllib.parse
import urllib.request

# Support direct script invocation (`python gateway/task_gateway.py`) as a real `gateway`
# package member without bare `sys.path.insert(0, str(SCRIPT_DIR))` module duplication.
if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    importlib.import_module("gateway")
    __package__ = "gateway"

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from . import brand
from . import config as cfg
from . import exec_policy
from . import file_ops
from . import jobs_store
from . import mcp_server
from . import rest_routes
from . import security
from . import ui_bridge
from .context import (
    AUTH_GLOBAL_RECOVERY_MAX_PER_SEC,
    AUTH_MAX_FAILS,
    AUTH_MAX_TRACKED_IPS,
    AUTH_RECOVERY_COOLDOWN_S,
    AUTH_WINDOW_S,
    BIND_HOST,
    DEFAULT_MAX_FILE_WRITE_BYTES,
    JOB_MAX_FINISHED_ROWS,
    JOB_RETENTION_DAYS,
    MAX_BATCH_READ_ITEMS,
    MAX_BATCH_READ_TOTAL_LINES,
    MAX_CONCURRENT_JOBS,
    MAX_CONCURRENT_SYNC,
    MAX_FILE_PATCH_BYTES,
    MAX_GLOB_RESULTS,
    MAX_IMAGE_READ_BYTES,
    MAX_JOB_TIMEOUT,
    MAX_LIVE_JOB_BUF_BYTES,
    MAX_LOCAL_HTTP_BODY_BYTES,
    MAX_MULTI_PATCH_FILES,
    MAX_OUTLINE_FILE_BYTES,
    MAX_OUTPUT_CHARS,
    MAX_PY_SEARCH_FILE_BYTES,
    MAX_PY_SEARCH_FILES,
    MAX_PY_SEARCH_LINE_CHARS,
    MAX_PY_SEARCH_PREVIEW_CHARS,
    MAX_PY_SEARCH_TIMEOUT_S,
    MAX_QUEUED_JOBS,
    MAX_READ_FILE_BYTES,
    MAX_READ_LINES,
    MAX_RECURSIVE_DELETE_ENTRIES,
    MAX_REQUEST_BODY_BYTES,
    MAX_SESSION_FILE_BYTES,
    MAX_SHELL_COMMAND_CHARS,
    MAX_SYNC_PROC_BUF_BYTES,
    MAX_SYNC_TIMEOUT,
    PY_SEARCH_SKIP_DIRS,
    SCRIPT_DIR,
    GatewayContext,
    RuntimeConfig,
    init_context,
)
from .exec_policy import (
    ALLOWED_ENV_KEYS,
    GIT_ALLOWED_SUBCOMMANDS,
    GIT_FORBIDDEN_LONG_FLAGS,
    GIT_PROTECTED_PUSH_BRANCHES,
    GIT_SENSITIVE_ADD_EXCLUDES,
    GIT_VALUE_SKIP_BY_SUBCMD,
    NEVER_PASSTHROUGH_PREFIXES,
    NPM_BUN_ALLOWED_SCRIPTS,
    PROXY_ENV_KEYS,
    SECRET_ENV_SUBSTRINGS,
    _append_bounded_bytes,
    _decode_bytes,
    _is_git_ref_protected_branch,
    _is_pure_sleep_command,
    _is_tool_call_readonly,
    _kill_proc_tree,
    _run_sync_proc,
    _truncate,
)
from .file_ops import (
    _PatchPlanError,
    _atomic_write_bytes,
    _decode_file_preserving_meta,
    _detect_image_mime,
    _parse_image_dimensions,
    _detect_shell_dialect_for_bin,
    _encode_file_preserving_meta,
    _expand_simple_braces,
    _extract_rg_match_path,
    _infer_service_from_process,
    _matches_search_glob,
    _stream_read_file_slice,
    _win_pid_to_image_map,
)
from .rest_routes import build_rest_routes
from .security import (
    ALWAYS_WRITE_PROTECTED_ROOT_FILES,
    DENIED_DIR_NAMES,
    DENIED_NAME_GLOBS,
    DENIED_REL_SUBPATHS,
    SAFE_SOURCE_CODE_EXTS,
    SECRET_CONFIG_EXTS,
    SECRET_CONFIG_GLOBS,
    STANDARD_WRITE_PROTECTED_ROOT_FILES,
    SUBDIR_GOVERNANCE_NAMES,
    SUBDIR_GOVERNANCE_SUBPATHS,
    WRITE_PROTECTED_ROOT_FILES,
    BodyTooLargeError,
    GatewayPermissionError,
    SafeGZipMiddleware,
    _SetupGateMiddleware,
    _extract_bearer_token,
    _is_link_or_junction,
    _is_os_protected_system_path,
    _normalize_ip,
    _read_json_body,
    _validate_raw_path_hygiene,
)
from .ui_bridge import _extract_local_ui_csrf, build_ui_bridge

_DEFAULT_LOCK = threading.Lock()
_DEFAULT_APP: Starlette | None = None
_DEFAULT_CTX: GatewayContext | None = None
_DEFAULT_HANDLERS: dict[str, Any] = {}

DEFAULT_FUNNEL_KEEPALIVE_SEC = 45.0
MIN_FUNNEL_KEEPALIVE_SEC = 15.0
MAX_FUNNEL_KEEPALIVE_SEC = 600.0
FUNNEL_DOH_CACHE_TTL_SEC = 300.0
_TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_FUNNEL_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "your-host.",
    "demo.",
    "example.",
    "test.",
    "box.",
    "box-",
    "my-gw.",
    "gw.",
)
_FUNNEL_DOH_ENDPOINTS: tuple[str, ...] = (
    "https://223.5.5.5/resolve?name={host}&type=1",
    "https://1.1.1.1/dns-query?name={host}&type=A",
)


def _resolve_funnel_keepalive_sec(
    ctx: GatewayContext,
    env_overrides: dict[str, str] | None = None,
) -> float:
    """Resolve `TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC` (default `45s`, `0` disables, clamped `15..600s`)."""
    raw: str | None = None
    if env_overrides and "TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC" in env_overrides:
        raw = env_overrides.get("TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC")
    if raw is None and "TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC" in os.environ:
        raw = os.environ.get("TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC")
    if raw is None and ctx.env_file.is_file():
        try:
            raw = cfg.parse_env_file(ctx.env_file).get("TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC")
        except Exception:
            raw = None
    s = str(raw if raw is not None else "").strip().lower()
    if not s:
        return DEFAULT_FUNNEL_KEEPALIVE_SEC
    if s in ("0", "off", "false", "no"):
        return 0.0
    try:
        val = float(s)
    except ValueError:
        return DEFAULT_FUNNEL_KEEPALIVE_SEC
    if not math.isfinite(val) or val <= 0.0:
        return 0.0
    return max(MIN_FUNNEL_KEEPALIVE_SEC, min(MAX_FUNNEL_KEEPALIVE_SEC, val))


def _extract_active_funnel_host(public_url: str) -> str:
    """Extract real `<node>.<tailnet>.ts.net` Funnel hostname, ignoring non-Funnel or placeholder URLs."""
    raw = str(public_url or "").strip().rstrip("/")
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError:
        return ""
    if (
        parsed.scheme.lower() != "https"
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
    ):
        return ""
    host = str(parsed.hostname or "").strip().lower().rstrip(".")
    if not host.endswith(".ts.net") or host.count(".") != 3:
        return ""
    if "your-host" in host or "your-tailnet" in host or host.startswith(_FUNNEL_PLACEHOLDER_PREFIXES):
        return ""
    labels = host.split(".")
    if any(not lbl or not all(ch.isalnum() or ch == "-" for ch in lbl) for lbl in labels):
        return ""
    return host


def _is_local_gateway_listening(bind_host: str, bind_port: int) -> bool:
    """Return True only when a live TCP listener is bound to the local gateway port."""
    probe_host = "127.0.0.1" if bind_host in ("", "0.0.0.0", "::") else bind_host
    try:
        with socket.create_connection((probe_host, int(bind_port)), timeout=0.35):
            return True
    except OSError:
        return False


def _resolve_public_funnel_ips(host: str, *, timeout_s: float = 4.5) -> list[str]:
    """Resolve public Tailscale Funnel ingress IPv4s via IP-literal DoH, bypassing MagicDNS `100.64.0.0/10`."""
    ssl_ctx = ssl.create_default_context()
    direct_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )
    fallback_opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
    )
    qhost = urllib.parse.quote(host, safe="")
    for tmpl in _FUNNEL_DOH_ENDPOINTS:
        url = tmpl.format(host=qhost)
        for opener in (direct_opener, fallback_opener):
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "Accept": "application/dns-json",
                        "User-Agent": "gembridge-funnel-keepalive",
                    },
                )
                with opener.open(req, timeout=timeout_s) as resp:
                    payload = json.loads(resp.read(32768).decode("utf-8", errors="replace"))
            except Exception:
                continue
            answers = payload.get("Answer")
            if not isinstance(answers, list):
                continue
            ips: list[str] = []
            for ans in answers:
                if not isinstance(ans, dict) or ans.get("type") != 1:
                    continue
                ip_txt = str(ans.get("data") or "").strip()
                try:
                    ip_obj = ipaddress.ip_address(ip_txt)
                except ValueError:
                    continue
                if (
                    isinstance(ip_obj, ipaddress.IPv4Address)
                    and ip_obj.is_global
                    and ip_obj not in _TAILSCALE_CGNAT_NET
                    and ip_txt not in ips
                ):
                    ips.append(ip_txt)
                if len(ips) >= 4:
                    break
            if ips:
                return ips
    return []


def _probe_funnel_ingress_ips(
    host: str,
    ips: list[str],
    *,
    timeout_s: float = 6.0,
    shutdown_event: threading.Event | None = None,
) -> int:
    """Send unauthenticated SNI `HEAD /health` through every public Funnel ingress IP to keep WireGuard warm."""
    if not host or not ips:
        return 0
    ssl_ctx = ssl.create_default_context()
    req_bytes = (
        f"HEAD /health HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: gembridge-funnel-keepalive\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    ok_count = 0
    for ip in ips:
        if shutdown_event is not None and shutdown_event.is_set():
            break
        raw_sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        try:
            raw_sock = socket.create_connection((ip, 443), timeout=timeout_s)
            tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
            raw_sock = None
            tls_sock.settimeout(timeout_s)
            tls_sock.sendall(req_bytes)
            first_line = tls_sock.recv(256).splitlines()[:1]
            if first_line and b" 200 " in first_line[0]:
                ok_count += 1
        except OSError:
            pass
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
    return ok_count


def _build_brand_routes() -> list[Route]:
    """Build public static favicon/brand icon routes with strong ETags and SVG sandboxing."""

    def _make_asset_handler(
        *,
        get_payload: Any,
        get_etag: Any,
        media_type: str,
        is_svg: bool = False,
    ) -> Any:
        async def _handler(request: Request) -> Response:
            payload = get_payload() if callable(get_payload) else get_payload
            etag = get_etag() if callable(get_etag) else get_etag
            headers = brand.build_favicon_headers(etag=etag, is_svg=is_svg)
            if brand.etag_matches_if_none_match(etag, request.headers.get("if-none-match")):
                return Response(status_code=304, headers=headers)
            if request.method == "HEAD":
                return Response(
                    status_code=200,
                    headers={
                        **headers,
                        "Content-Type": media_type,
                        "Content-Length": str(len(payload)),
                    },
                )
            return Response(
                content=payload,
                status_code=200,
                media_type=media_type,
                headers=headers,
            )

        return _handler

    return [
        Route(
            "/favicon.svg",
            _make_asset_handler(
                get_payload=brand.FAVICON_SVG_BYTES,
                get_etag=brand.FAVICON_SVG_ETAG,
                media_type="image/svg+xml; charset=utf-8",
                is_svg=True,
            ),
            methods=["GET", "HEAD"],
        ),
        Route(
            "/favicon.png",
            _make_asset_handler(
                get_payload=brand.get_favicon_png_bytes,
                get_etag=brand.get_favicon_png_etag,
                media_type="image/png",
            ),
            methods=["GET", "HEAD"],
        ),
        Route(
            "/favicon.ico",
            _make_asset_handler(
                get_payload=brand.get_favicon_ico_bytes,
                get_etag=brand.get_favicon_ico_etag,
                media_type="image/x-icon",
            ),
            methods=["GET", "HEAD"],
        ),
        Route(
            "/apple-touch-icon.png",
            _make_asset_handler(
                get_payload=brand.get_apple_touch_icon_png_bytes,
                get_etag=brand.get_apple_touch_icon_etag,
                media_type="image/png",
            ),
            methods=["GET", "HEAD"],
        ),
    ]


def create_app(
    home_dir: Path | str | None = None,
    *,
    env_overrides: dict[str, str] | None = None,
) -> Starlette:
    """
    Create a self-contained Task-Gateway Starlette ASGI application bound to an isolated
    `GatewayContext` (attached at `app.state.ctx`). Safe to call multiple times in-process.
    """
    ctx = init_context(home_dir=home_dir, env_overrides=env_overrides)
    rest_routes_list, mcp_handlers = build_rest_routes(ctx)
    ui_routes_list = build_ui_bridge(ctx)

    def _get_mcp_runtime_state_with_profile() -> dict[str, Any]:
        st = ui_bridge._get_mcp_runtime_state(ctx)
        st["security_profile"] = ctx.runtime.get_security_profile()
        st["writes_paused"] = ctx.is_writes_paused()
        return st

    def _get_mcp_capability_state_with_profile() -> dict[str, Any]:
        st = ui_bridge._get_mcp_capability_state(ctx)
        st["security_profile"] = ctx.runtime.get_security_profile()
        st["writes_paused"] = ctx.is_writes_paused()
        return st

    mcp_oauth_routes = mcp_server.build_mcp_and_oauth_routes(
        oauth_store=ctx.oauth_store,
        workspace_root=ctx.runtime.get_workspace_root(),
        public_url_configured=ctx.runtime.get_public_url(),
        bind_port=ctx.bind_port,
        trusted_proxy_hops=ctx.trusted_proxy_hops,
        api_token=ctx.runtime.get_api_token,
        check_auth=functools.partial(security._check_auth, ctx),
        check_auth_async=functools.partial(security._check_auth_async, ctx),
        record_auth_failure=functools.partial(security._record_auth_failure, ctx),
        is_ip_rate_limited=functools.partial(security._is_ip_rate_limited, ctx),
        record_oauth_auth_failure=functools.partial(security._record_oauth_auth_failure, ctx),
        is_oauth_ip_rate_limited=functools.partial(security._is_oauth_ip_rate_limited, ctx),
        clear_auth_failures=functools.partial(security._clear_auth_failures, ctx),
        client_ip=functools.partial(security._client_ip, ctx),
        audit_event=functools.partial(security.audit_event, ctx),
        max_body_bytes=ctx.max_request_body_bytes,
        allow_shell=ctx.runtime.is_allow_shell(),
        read_only=ctx.runtime.is_read_only(),
        get_runtime_state=_get_mcp_runtime_state_with_profile,
        get_capability_state=_get_mcp_capability_state_with_profile,
        mcp_hub=ctx.mcp_hub,
        instance_id=ctx.instance_id,
        shutdown_event=ctx.shutdown_event,
        notification_hub=ctx.notify_hub,
        on_tool_result=lambda _name, out_c, out_saved_c, schema_saved_c=0: ctx.record_mcp_tool_call(
            out_c, out_saved_c, schema_saved_c
        ),
        on_session_end=ctx.context_engine.purge_session if ctx.context_engine is not None else None,
        on_principal_revoke=ctx.context_engine.purge_principal if ctx.context_engine is not None else None,
        handlers=mcp_handlers,
    )

    @asynccontextmanager
    async def _lifespan(_app: Starlette):
        ctx.shutdown_event.clear()
        bind_loop = getattr(ctx.mcp_hub, "bind_loop", None)
        if callable(bind_loop):
            bind_loop(asyncio.get_running_loop())
        start_prewarm_fn = getattr(ctx.mcp_hub, "start_background_prewarm", None)
        prewarm_task = start_prewarm_fn() if callable(start_prewarm_fn) else None

        async def _prewarm_local_runtime() -> None:
            async def _warm_dialect() -> None:
                try:
                    await asyncio.to_thread(file_ops._get_shell_dialect, ctx)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

            async def _warm_rg() -> None:
                try:
                    await asyncio.to_thread(exec_policy._find_rg_exec, ctx)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

            await asyncio.gather(_warm_dialect(), _warm_rg(), return_exceptions=True)

        async def _funnel_keepalive_loop() -> None:
            cached_host = ""
            cached_ips: list[str] = []
            cache_exp = 0.0
            try:
                await asyncio.wait_for(ctx.shutdown_event.wait(), timeout=1.5)
                return
            except asyncio.TimeoutError:
                pass
            while not ctx.shutdown_event.is_set():
                interval_s = _resolve_funnel_keepalive_sec(ctx, env_overrides)
                if interval_s <= 0.0:
                    wait_s = 60.0
                else:
                    wait_s = interval_s
                    host = _extract_active_funnel_host(ctx.runtime.get_public_url())
                    if host and await asyncio.to_thread(
                        _is_local_gateway_listening, ctx.bind_host, ctx.bind_port
                    ):
                        now_m = time.monotonic()
                        if host != cached_host or not cached_ips or now_m >= cache_exp:
                            fresh_ips = await asyncio.to_thread(_resolve_public_funnel_ips, host)
                            if fresh_ips:
                                cached_host = host
                                cached_ips = fresh_ips
                                cache_exp = now_m + FUNNEL_DOH_CACHE_TTL_SEC
                            elif host != cached_host:
                                cached_host = host
                                cached_ips = []
                        if cached_ips:
                            await asyncio.to_thread(
                                _probe_funnel_ingress_ips,
                                host,
                                list(cached_ips),
                                shutdown_event=ctx.shutdown_event,
                            )
                try:
                    await asyncio.wait_for(ctx.shutdown_event.wait(), timeout=wait_s)
                    return
                except asyncio.TimeoutError:
                    continue

        local_prewarm_task = asyncio.create_task(_prewarm_local_runtime())
        funnel_keepalive_task = asyncio.create_task(_funnel_keepalive_loop())
        try:
            yield
        finally:
            ctx.shutdown_event.set()
            for bg_task in (prewarm_task, local_prewarm_task, funnel_keepalive_task):
                if bg_task is not None and not bg_task.done():
                    bg_task.cancel()
                    try:
                        await bg_task
                    except (asyncio.CancelledError, Exception):
                        pass
            ctx.notify_hub.close_all()
            await asyncio.to_thread(ctx.procs.close_all)
            await ctx.mcp_hub.close_all()
            with ctx.jobs_lock:
                running_jobs = list(ctx.running_procs.values())
                ctx.running_procs.clear()
            for p in running_jobs:
                if p.poll() is None:
                    await asyncio.to_thread(exec_policy._kill_proc_tree, p.pid)
            if ctx.memory is not None:
                await asyncio.to_thread(ctx.memory.close)
            if ctx.collab is not None:
                await asyncio.to_thread(ctx.collab.close)
            if ctx.oauth_store is not None and callable(getattr(ctx.oauth_store, "close", None)):
                try:
                    await asyncio.to_thread(ctx.oauth_store.close)
                except Exception:
                    pass
            ctx.flush_and_close_log_handles()

    brand_routes_list = _build_brand_routes()
    routes = [*rest_routes_list, *mcp_oauth_routes, *ui_routes_list, *brand_routes_list]
    starlette_app = Starlette(
        debug=False,
        routes=routes,
        lifespan=_lifespan,
        middleware=[
            Middleware(_SetupGateMiddleware, ctx=ctx),
            Middleware(SafeGZipMiddleware),
        ],
    )
    starlette_app.state.ctx = ctx
    return starlette_app


def _get_default_app() -> Starlette:
    global _DEFAULT_APP, _DEFAULT_CTX, _DEFAULT_HANDLERS
    with _DEFAULT_LOCK:
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
            _DEFAULT_CTX = _DEFAULT_APP.state.ctx
            _DEFAULT_HANDLERS = {
                r.endpoint.__name__: r.endpoint
                for r in _DEFAULT_APP.routes
                if hasattr(r, "endpoint") and getattr(r.endpoint, "__name__", "").startswith("handle_")
            }
        return _DEFAULT_APP


def _get_default_ctx() -> GatewayContext:
    _get_default_app()
    assert _DEFAULT_CTX is not None
    return _DEFAULT_CTX


def get_workspace_root(ctx: GatewayContext | None = None) -> Path:
    return (ctx or _get_default_ctx()).get_workspace_root()


def redact(text: str, ctx: GatewayContext | None = None) -> str:
    if ctx is not None:
        return ctx.redact(text)
    if _DEFAULT_CTX is not None:
        return _DEFAULT_CTX.redact(text)
    return cfg.redact_secrets(text)


def audit_event(
    client_ip: str,
    method: str,
    path: str,
    status: int,
    detail: dict[str, Any] | None = None,
    *,
    ctx: GatewayContext | None = None,
) -> None:
    security.audit_event(ctx or _get_default_ctx(), client_ip, method, path, status, detail)


def resolve_workspace_path_with_root(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    ctx: GatewayContext | None = None,
) -> tuple[Path, str, Path, str]:
    return security.resolve_workspace_path_with_root(
        ctx or _get_default_ctx(),
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )


def resolve_workspace_path(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    ctx: GatewayContext | None = None,
) -> tuple[Path, str]:
    return security.resolve_workspace_path(
        ctx or _get_default_ctx(),
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )


_LAZY_CTX_ATTRS: dict[str, str] = {
    "HOME_DIR": "home_dir",
    "ENV_FILE": "env_file",
    "STATE_DIR": "state_dir",
    "LOG_DIR": "log_dir",
    "BIN_DIR": "bin_dir",
    "JOBS_DB": "jobs_db",
    "OAUTH_DB": "oauth_db",
    "MEMORY_DB": "memory_db",
    "COLLAB_DB": "collab_db",
    "AUDIT_LOG": "audit_log",
    "BIND_PORT": "bind_port",
    "RUNTIME": "runtime",
    "OAUTH_STORE": "oauth_store",
    "NOTIFY_HUB": "notify_hub",
    "CHECKPOINTS": "checkpoints",
    "PROCS": "procs",
    "MCP_HUB": "mcp_hub",
    "MEMORY": "memory",
    "COLLAB": "collab",
    "SHUTDOWN_EVENT": "shutdown_event",
    "MAX_FILE_WRITE_BYTES": "max_file_write_bytes",
    "TRUSTED_PROXY_HOPS": "trusted_proxy_hops",
    "PROTECT_SUBDIR_GOVERNANCE": "protect_subdir_governance",
    "ALLOW_SETUP_UI": "allow_setup_ui",
    "SEARCH_ENGINE_PREF": "search_engine_pref",
    "ENV_PASSTHROUGH_KEYS": "env_passthrough_keys",
    "log": "log",
}


def __getattr__(name: str) -> Any:
    if name == "app":
        return _get_default_app()
    if name in _LAZY_CTX_ATTRS:
        return getattr(_get_default_ctx(), _LAZY_CTX_ATTRS[name])
    if name == "WORKSPACE_ROOT":
        return _get_default_ctx().runtime.get_workspace_root()
    if name == "EXTRA_ROOTS":
        return _get_default_ctx().runtime.get_extra_roots()
    if name == "PUBLIC_URL_CONFIGURED":
        return _get_default_ctx().runtime.get_public_url()
    if name == "READ_ONLY":
        return _get_default_ctx().runtime.is_read_only()
    if name == "ALLOW_SHELL":
        return _get_default_ctx().runtime.is_allow_shell()
    if name == "API_TOKEN":
        return _get_default_ctx().runtime.get_api_token()
    if name.startswith("handle_"):
        _get_default_app()
        if name in _DEFAULT_HANDLERS:
            return _DEFAULT_HANDLERS[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main() -> None:
    import uvicorn

    default_app = _get_default_app()
    ctx: GatewayContext = default_app.state.ctx
    ctx.log.info(
        "Starting Task Gateway on http://%s:%d (workspace=%s, profile=%s, setup_required=%s)",
        ctx.bind_host,
        ctx.bind_port,
        ctx.runtime.get_workspace_root(),
        ctx.runtime.get_security_profile(),
        ctx.runtime.is_setup_required(),
    )
    uvicorn.run(
        default_app,
        host=ctx.bind_host,
        port=ctx.bind_port,
        log_level="warning",
        access_log=False,
        proxy_headers=False,
        limit_concurrency=ctx.limit_concurrency,
        timeout_keep_alive=120,
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
