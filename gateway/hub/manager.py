#!/usr/bin/env python3
"""
MCP Hub Control Plane (`gateway/hub/manager.py`) for GemBridge.

Coordinates server configuration CRUD, multi-client discovery & presets, atomic v0.10.1
SWR cached-tool refresh & background prewarm, direct/catalog tool exposure & search,
read-only / writes-paused capability gating, secret redaction & 48KB/64KB sanitization,
auto-async `hub_*` job promotion, crash circuit-breaking, and idle reaping across
pluggable `BaseTransport` implementations (`StdioTransport`, `HttpTransport`).
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import contextvars
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any, Callable, Iterable, Iterator, Sequence

from .. import config as cfg
from ..mcp_discovery import (
    HUB_CONFIG_FILENAME,
    MAX_BRIDGED_TEXT_CHARS,
    MAX_BRIDGED_TOTAL_TEXT_CHARS,
    MAX_MEDIA_PAYLOAD_BYTES,
    VALID_MODES,
    _atomic_write_json,
    _candidate_discovery_sources,
    _canonical_path_key,
    _config_fingerprint,
    _estimate_base64_decoded_bytes,
    _expand_config_vars,
    _extract_servers_from_doc,
    _infer_server_transport,
    _is_bridged_tool_readonly,
    _is_symlink_or_junction,
    _load_discovery_doc,
    _normalize_cached_tools,
    _normalize_server_entry,
    _strip_jsonc,
    _truncate_bridged_text,
    build_preset_config,
    discover_local_configs,
    list_presets,
    make_exposed_tool_name,
    sanitize_server_name,
    validate_server_name,
)
from .http_transport import HttpTransport
from .jobs import (
    MAX_CONCURRENT_HUB_JOBS,
    _HubJob,
    _extract_mcp_result_text,
    cancel_hub_job_entry,
    list_hub_jobs_summary,
    prune_hub_jobs,
    serialize_hub_job,
    wait_for_hub_job,
)
from .net_guard import (
    redact_url_secrets,
    restore_redacted_url_secrets,
    strip_url_query_fragment,
    url_origin,
)
from .oauth_client import RemoteOAuthStore
from .stdio_transport import StdioTransport, _default_kill_tree, _default_safe_env
from .transport import (
    CRASH_WINDOW_SEC,
    DEFAULT_CALL_TIMEOUT_SEC,
    DEFAULT_GRACE_SHUTDOWN_SEC,
    DEFAULT_HUB_CACHE_TTL_SEC,
    DEFAULT_IDLE_TIMEOUT_SEC,
    DEFAULT_INIT_TIMEOUT_SEC,
    DEFAULT_PROBE_TIMEOUT_SEC,
    DEFAULT_REAP_INTERVAL_SEC,
    DEFAULT_SYNC_GRACE_SEC,
    MAX_HUB_CALL_TIMEOUT_SEC,
    MAX_RESTARTS_PER_WINDOW,
    MAX_TOOLS_LIST_PAGES,
    MIN_SECRET_REDACT_LEN,
    TOOLS_CHANGED_DEBOUNCE_SEC,
    BaseTransport,
    HubAuthRequiredError,
    _LOCAL_SOURCE_SUFFIXES,
    _ServerRuntime,
)

log = logging.getLogger("gembridge.mcp_hub")

DEFAULT_MAX_WARM_STDIO = 2
DEFAULT_BROWSER_IDLE_TIMEOUT_SEC = 180.0
DEFAULT_OPTIMIZE_THRESHOLD = 12
DEFAULT_OPTIMIZE_MAX_DIRECT_TOTAL = 20
DEFAULT_OPTIMIZE_MAX_DIRECT_SCHEMA_CHARS = 8192
AUTO_INLINE_SCHEMA_MAX_MATCHES = 6


def _compact_input_schema(
    schema: dict[str, Any],
    *,
    max_desc_chars: int = 160,
    _depth: int = 0,
) -> dict[str, Any]:
    """Return a compact copy of a tool JSON inputSchema preserving all structural/typing fields."""
    if _depth > 6 or not isinstance(schema, dict):
        return schema if isinstance(schema, dict) else {"type": "object", "properties": {}}
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if k in ("$schema", "examples"):
            continue
        if k == "description" and isinstance(v, str):
            s = v.strip()
            if len(s) > max_desc_chars:
                s = s[: max_desc_chars - 3] + "..."
            if s:
                out[k] = s
        elif k == "properties" and isinstance(v, dict):
            out[k] = {
                str(pk): (
                    _compact_input_schema(pv, max_desc_chars=max_desc_chars, _depth=_depth + 1)
                    if isinstance(pv, dict)
                    else pv
                )
                for pk, pv in v.items()
            }
        elif k == "items" and isinstance(v, dict):
            out[k] = _compact_input_schema(v, max_desc_chars=max_desc_chars, _depth=_depth + 1)
        else:
            out[k] = v
    return out

_FEDERATION_CTX: contextvars.ContextVar[tuple[tuple[str, ...], int]] = contextvars.ContextVar(
    "gembridge_federation_ctx",
    default=((), 0),
)


def _default_redact(text: str) -> str:
    if not text:
        return ""
    if callable(getattr(cfg, "redact_secrets", None)):
        try:
            return cfg.redact_secrets(text)
        except Exception:
            return text
    return text


def _resolve_atomic_write_json() -> Callable[[Path, dict[str, Any]], None]:
    """Resolve `_atomic_write_json` via `gateway.mcp_hub` facade when loaded so monkeypatches stay live."""
    facade = sys.modules.get("gateway.mcp_hub")
    if facade is not None:
        fn = getattr(facade, "_atomic_write_json", None)
        if callable(fn):
            return fn
    return _atomic_write_json


class McpHub:
    """
    Hybrid lazy MCP Hub with owner-only persistence, multi-client discovery,
    pluggable transports (`stdio` and remote Streamable `http`), atomic SWR tool
    caching, secret redaction, and direct/catalog exposure.
    """

    def __init__(
        self,
        home_dir: Path | None = None,
        *,
        workspace_root: Path | Callable[[], Path] | None = None,
        user_home: Path | None = None,
        safe_env_fn: Callable[[], dict[str, str]] | None = None,
        redact_fn: Callable[[str], str] | None = None,
        kill_tree_fn: Callable[[int], None] | None = None,
        on_tools_changed: Callable[[], Any] | None = None,
        call_timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
        sync_grace_sec: float | None = None,
        probe_timeout_sec: float = DEFAULT_PROBE_TIMEOUT_SEC,
        init_timeout_sec: float = DEFAULT_INIT_TIMEOUT_SEC,
        idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
        browser_idle_timeout_sec: float = DEFAULT_BROWSER_IDLE_TIMEOUT_SEC,
        max_warm_stdio: int = DEFAULT_MAX_WARM_STDIO,
        reap_interval_sec: float = DEFAULT_REAP_INTERVAL_SEC,
        grace_shutdown_sec: float = DEFAULT_GRACE_SHUTDOWN_SEC,
        cache_ttl_sec: float | None = None,
        self_bind_port: int | None = None,
        self_public_url: str | Callable[[], str] = "",
        instance_id: str | None = None,
        oauth_callback_base_url: str = "",
    ) -> None:
        if home_dir is None:
            if callable(getattr(cfg, "resolve_home", None)):
                try:
                    home_dir = cfg.resolve_home()
                except Exception:
                    home_dir = (Path.home() / ".local-agent-gateway").resolve()
            else:
                home_dir = (Path.home() / ".local-agent-gateway").resolve()

        self.home_dir = Path(home_dir).expanduser().resolve()
        self.config_path = self.home_dir / HUB_CONFIG_FILENAME
        self._workspace_root_src = workspace_root
        self._user_home = Path(user_home).expanduser().resolve() if user_home is not None else None
        self._safe_env_fn = safe_env_fn or _default_safe_env
        self._redact_fn = redact_fn or _default_redact
        self._kill_tree_fn = kill_tree_fn or _default_kill_tree
        self._on_tools_changed = on_tools_changed

        self.call_timeout_sec = max(1.0, float(call_timeout_sec))
        if sync_grace_sec is None:
            raw_grace = os.environ.get("TASK_GATEWAY_HUB_SYNC_GRACE_SEC", "").strip()
            try:
                eff_grace = float(raw_grace) if raw_grace else DEFAULT_SYNC_GRACE_SEC
            except ValueError:
                eff_grace = DEFAULT_SYNC_GRACE_SEC
        else:
            eff_grace = float(sync_grace_sec)
        self.sync_grace_sec = max(0.05, min(55.0, eff_grace))
        self.probe_timeout_sec = max(1.0, float(probe_timeout_sec))
        self.init_timeout_sec = max(1.0, float(init_timeout_sec))
        self.idle_timeout_sec = max(1.0, float(idle_timeout_sec))
        self.browser_idle_timeout_sec = max(1.0, float(browser_idle_timeout_sec))
        self.max_warm_stdio = max(0, int(max_warm_stdio))
        self.reap_interval_sec = max(0.05, float(reap_interval_sec))
        self.grace_shutdown_sec = max(0.1, float(grace_shutdown_sec))
        if cache_ttl_sec is None:
            raw_ttl = os.environ.get("TASK_GATEWAY_HUB_CACHE_TTL_SEC", "").strip()
            try:
                eff_ttl = float(raw_ttl) if raw_ttl else DEFAULT_HUB_CACHE_TTL_SEC
            except ValueError:
                eff_ttl = DEFAULT_HUB_CACHE_TTL_SEC
        else:
            eff_ttl = float(cache_ttl_sec)
        self.cache_ttl_sec = max(0.0, eff_ttl) if eff_ttl == eff_ttl else DEFAULT_HUB_CACHE_TTL_SEC

        self._config_lock = threading.RLock()
        self._persist_lock = threading.Lock()
        self._persist_seq: int = 0
        self._last_flushed_persist_seq: int = 0
        self._servers: dict[str, dict[str, Any]] = {}
        self._exposed_index: dict[str, tuple[str, str]] = {}
        self._reverse_exposed_index: dict[tuple[str, str], str] = {}
        self._tools_generation: int = 0
        self._prewarm_inflight: bool = False
        self._prewarm_task: asyncio.Task[Any] | None = None
        self._prewarm_attempted_at: dict[str, float] = {}
        self._prewarm_cooldown_sec: float = 300.0
        self._runtimes: dict[str, _ServerRuntime] = {}
        self._warm_stdio_lru: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._hub_jobs: dict[str, _HubJob] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self._closed = False
        self._self_bind_port = self_bind_port
        self._self_public_url_src = self_public_url
        self.instance_id = str(instance_id or f"gb_{secrets.token_hex(8)}").strip()
        self._oauth_callback_base_url = str(oauth_callback_base_url or "").strip()
        self._oauth_store = RemoteOAuthStore(
            self.home_dir,
            self_bind_port=self._self_bind_port,
            self_public_url=self._self_public_url_src,
        )

        self._stdio_transport = StdioTransport(
            home_dir=self.home_dir,
            resolve_workspace_root=self._resolve_workspace_root,
            safe_env_fn=self._safe_env_fn,
            kill_tree_fn=self._kill_tree_fn,
            grace_shutdown_sec=self.grace_shutdown_sec,
            get_server_cfg=self._get_server_cfg_snapshot,
            collect_secret_values=self._collect_secret_values,
            redact_text=self._redact_text,
            record_crash=self._record_crash,
            schedule_tools_refresh=self._schedule_tools_refresh,
            ensure_reaper_running=self._ensure_reaper_running,
        )
        self._http_transport = HttpTransport(
            oauth_store=self._oauth_store,
            init_timeout_sec=self.init_timeout_sec,
            get_server_cfg=self._get_server_cfg_snapshot,
            record_crash=self._record_crash,
            ensure_reaper_running=self._ensure_reaper_running,
            get_federation_headers=self._build_outbound_federation_headers,
            self_bind_port=self._self_bind_port,
            self_public_url=self._self_public_url_src,
        )
        self._transports: dict[str, BaseTransport] = {
            "stdio": self._stdio_transport,
            "http": self._http_transport,
        }

        self._load_config()

    # -----------------------------------------------------------------------
    # Internal Configuration & Callback Utilities
    # -----------------------------------------------------------------------

    def _get_self_public_url(self) -> str:
        src = self._self_public_url_src
        if callable(src):
            try:
                return str(src() or "")
            except Exception:
                return ""
        return str(src or "")

    @contextlib.contextmanager
    def federation_scope(self, via_ids: Sequence[str], hop: int) -> Iterator[None]:
        """Propagate incoming federation hop/via headers into nested outbound Hub HTTP calls."""
        clean_via = tuple(str(v).strip() for v in via_ids if str(v).strip())
        token = _FEDERATION_CTX.set((clean_via, max(0, int(hop))))
        try:
            yield
        finally:
            _FEDERATION_CTX.reset(token)

    def _build_outbound_federation_headers(self) -> dict[str, str]:
        via_ids, hop = _FEDERATION_CTX.get()
        chain = list(via_ids)
        if self.instance_id and self.instance_id not in chain:
            chain.append(self.instance_id)
        return {
            "X-GemBridge-Via": ",".join(chain[-8:]),
            "X-GemBridge-Hop": str(hop + 1),
        }

    def _get_transport(self, kind: str | None) -> BaseTransport:
        key = str(kind or "stdio").strip().lower() or "stdio"
        tr = self._transports.get(key)
        if tr is None:
            raise ValueError(f"Unsupported MCP Hub transport: {key!r}")
        return tr

    def _get_server_cfg_snapshot(self, name: str) -> dict[str, Any] | None:
        with self._config_lock:
            entry = self._servers.get(name)
            if entry is None:
                return None
            out = dict(entry)
            out["args"] = list(entry.get("args", []))
            out["env"] = dict(entry.get("env", {}))
            if "headers" in entry:
                out["headers"] = dict(entry.get("headers", {}))
            out["cached_tools"] = list(entry.get("cached_tools", []))
            return out

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Bind the owning asyncio event loop for safe cross-thread shutdown scheduling."""
        if loop is not None:
            self._loop = loop
            return
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass

    def _capture_loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
            return loop
        except RuntimeError:
            return self._loop

    def _resolve_workspace_root(self) -> Path | None:
        src = self._workspace_root_src
        if src is None:
            return None
        try:
            val = src() if callable(src) else src
            return Path(val).expanduser().resolve()
        except Exception:
            return None

    def get_tools_generation(self) -> int:
        """Return monotonic counter incremented whenever exposed bridged tools or config change."""
        return self._tools_generation

    def _entry_source_mtime(self, entry: dict[str, Any]) -> float | None:
        """Best-effort max mtime of local executable or script files referenced by a server entry."""
        if str(entry.get("transport", "stdio")).strip().lower() != "stdio":
            return None
        base_dir: Path | None = None
        raw_cwd = str(entry.get("cwd") or "").strip()
        if raw_cwd:
            try:
                cand_cwd = Path(raw_cwd).expanduser()
                if cand_cwd.is_dir():
                    base_dir = cand_cwd
            except OSError:
                base_dir = None
        if base_dir is None:
            ws = self._resolve_workspace_root()
            if ws is not None and ws.is_dir():
                base_dir = ws

        candidates: list[str] = []
        cmd = str(entry.get("command") or "").strip()
        if cmd:
            candidates.append(cmd)
        checked_args = 0
        for arg in entry.get("args") or ():
            if not isinstance(arg, str):
                continue
            a = arg.strip()
            if not a or a.startswith("-"):
                continue
            checked_args += 1
            if checked_args > 4:
                break
            if any(sep in a for sep in ("/", "\\")) or a.lower().endswith(_LOCAL_SOURCE_SUFFIXES):
                candidates.append(a)

        mtimes: list[float] = []
        for raw in candidates:
            try:
                p = Path(raw).expanduser()
                if not p.is_absolute():
                    if base_dir is None or (
                        not any(sep in raw for sep in ("/", "\\"))
                        and not raw.lower().endswith(_LOCAL_SOURCE_SUFFIXES)
                    ):
                        continue
                    p = base_dir / p
                if p.is_file():
                    mtimes.append(round(float(os.path.getmtime(p)), 3))
            except OSError:
                continue
        return max(mtimes) if mtimes else None

    def _is_cache_refresh_needed(self, entry: dict[str, Any], wall_now: float) -> bool:
        if not entry.get("cached_tools"):
            return True
        if entry.get("refresh_cached_tools_on_start", False):
            return True
        rec_mtime = entry.get("cached_tools_source_mtime")
        if isinstance(rec_mtime, (int, float)) and not isinstance(rec_mtime, bool):
            cur_mtime = self._entry_source_mtime(entry)
            if cur_mtime is not None and abs(cur_mtime - float(rec_mtime)) > 1e-3:
                return True
        updated_at = entry.get("cached_tools_updated_at")
        if (
            self.cache_ttl_sec > 0.0
            and isinstance(updated_at, (int, float))
            and not isinstance(updated_at, bool)
            and (wall_now - float(updated_at)) >= self.cache_ttl_sec
        ):
            return True
        return False

    def _is_cache_refresh_needed_locked(self, entry: dict[str, Any], wall_now: float) -> bool:
        return self._is_cache_refresh_needed(entry, wall_now)

    def _candidate_prewarm_entries_locked(
        self,
        now: float,
        cooldown_sec: float,
    ) -> list[tuple[str, dict[str, Any]]]:
        out: list[tuple[str, dict[str, Any]]] = []
        for name, entry in self._servers.items():
            if not entry.get("enabled", False):
                continue
            rt = self._runtimes.get(name)
            if rt is not None and rt.auth_required:
                continue
            last_try = self._prewarm_attempted_at.get(name)
            if last_try is not None and (now - last_try) < cooldown_sec:
                continue
            ecopy = dict(entry)
            if isinstance(ecopy.get("args"), list):
                ecopy["args"] = list(ecopy["args"])
            out.append((name, ecopy))
        return out

    def _eligible_prewarm_servers_locked(self, now: float, cooldown_sec: float) -> list[str]:
        wall_now = time.time()
        return [
            name
            for name, entry in self._candidate_prewarm_entries_locked(now, cooldown_sec)
            if self._is_cache_refresh_needed(entry, wall_now)
        ]

    def start_background_prewarm(
        self,
        *,
        timeout_sec: float = 12.0,
        cooldown_sec: float | None = None,
    ) -> asyncio.Task[dict[str, Any]] | None:
        """Start background prewarm for cold servers and stale/opt-in cached-tool refreshes."""
        eff_cd = self._prewarm_cooldown_sec if cooldown_sec is None else max(0.0, float(cooldown_sec))
        now = time.monotonic()
        with self._config_lock:
            if self._closed or self._prewarm_inflight:
                return None
            if self._prewarm_task is not None and not self._prewarm_task.done():
                return self._prewarm_task
            candidates = self._candidate_prewarm_entries_locked(now, eff_cd)
        if not candidates:
            return None
        wall_now = time.time()
        if not any(self._is_cache_refresh_needed(entry, wall_now) for _, entry in candidates):
            return None
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return None
        with self._config_lock:
            if self._closed or self._prewarm_inflight:
                return None
            if self._prewarm_task is not None and not self._prewarm_task.done():
                return self._prewarm_task
            task: asyncio.Task[dict[str, Any]] = loop.create_task(
                self.prewarm_unprobed_servers(timeout_sec=timeout_sec, cooldown_sec=eff_cd),
                name="mcp-hub-prewarm",
            )
            self._prewarm_task = task

        def _cleanup(fut: asyncio.Task[dict[str, Any]]) -> None:
            if self._prewarm_task is fut:
                self._prewarm_task = None
            try:
                if not fut.cancelled():
                    fut.exception()
            except Exception:
                pass

        task.add_done_callback(_cleanup)
        return task

    def set_on_tools_changed(self, callback: Callable[[], Any] | None) -> None:
        """Register or clear the callback fired whenever bridged tool metadata changes."""
        self._on_tools_changed = callback

    def _emit_tools_changed(self) -> None:
        with self._config_lock:
            self._tools_generation += 1
        cb = self._on_tools_changed
        if cb is None:
            return
        try:
            res = cb()
            if inspect.isawaitable(res):
                try:
                    loop = asyncio.get_running_loop()
                    self._loop = loop
                    loop.create_task(res)
                except RuntimeError:
                    loop = self._loop
                    if loop is not None and not loop.is_closed() and loop.is_running():
                        try:
                            loop.call_soon_threadsafe(asyncio.ensure_future, res)
                        except RuntimeError:
                            if inspect.iscoroutine(res):
                                res.close()
                    elif inspect.iscoroutine(res):
                        res.close()
        except Exception as exc:
            log.warning("on_tools_changed callback error: %s", exc)

    def _load_config(self) -> None:
        with self._config_lock:
            self._servers = {}
            if self.config_path.is_file():
                try:
                    raw = json.loads(self.config_path.read_text(encoding="utf-8-sig", errors="replace"))
                    if isinstance(raw, dict) and isinstance(raw.get("servers"), dict):
                        for raw_name, raw_entry in raw["servers"].items():
                            if not isinstance(raw_entry, dict):
                                continue
                            try:
                                name = validate_server_name(str(raw_name))
                                entry = _normalize_server_entry(
                                    raw_entry,
                                    reject_forbidden_env=False,
                                    self_bind_port=self._self_bind_port,
                                    self_public_url=self._get_self_public_url(),
                                )
                                self._servers[name] = entry
                            except ValueError as exc:
                                log.warning("Skipping invalid mcp_hub server %r: %s", raw_name, exc)
                except Exception as exc:
                    log.warning("Failed to load %s: %s", self.config_path, exc)
            self._rebuild_exposed_index_locked()

    def _snapshot_config_for_persist_locked(self) -> tuple[int, dict[str, Any]]:
        """Capture an immutable serializable config snapshot with monotonic seq under `_config_lock`."""
        self._persist_seq += 1
        servers_snap: dict[str, dict[str, Any]] = {}
        for srv_name, entry in self._servers.items():
            ecopy = dict(entry)
            if isinstance(ecopy.get("args"), list):
                ecopy["args"] = list(ecopy["args"])
            if isinstance(ecopy.get("env"), dict):
                ecopy["env"] = dict(ecopy["env"])
            if isinstance(ecopy.get("headers"), dict):
                ecopy["headers"] = dict(ecopy["headers"])
            if isinstance(ecopy.get("cached_tools"), list):
                ecopy["cached_tools"] = list(ecopy["cached_tools"])
            servers_snap[srv_name] = ecopy
        return self._persist_seq, {"servers": servers_snap}

    def _persist_config_snapshot_sync(self, seq: int, payload: dict[str, Any]) -> bool:
        """Persist a snapshotted config payload OUTSIDE `_config_lock`, serialized by `_persist_lock`.

        Skips stale writes when a newer `_persist_seq` has already flushed to disk.
        """
        with self._persist_lock:
            if seq <= self._last_flushed_persist_seq:
                return False
            _resolve_atomic_write_json()(self.config_path, payload)
            self._last_flushed_persist_seq = seq
            return True

    async def _persist_config_snapshot_async(self, seq: int, payload: dict[str, Any]) -> bool:
        """Persist a snapshotted config payload off the event loop and outside `_config_lock`."""
        return await asyncio.to_thread(self._persist_config_snapshot_sync, seq, payload)

    def _save_config_locked(self) -> None:
        """Legacy locked persistence helper; internal callers persist outside `_config_lock`."""
        seq, payload = self._snapshot_config_for_persist_locked()
        self._persist_config_snapshot_sync(seq, payload)
        self._rebuild_exposed_index_locked()

    def _persist_config_metadata_locked(self) -> None:
        """Persist non-schema metadata (e.g. TTL/mtime freshness) without bumping tools_generation."""
        seq, payload = self._snapshot_config_for_persist_locked()
        self._persist_config_snapshot_sync(seq, payload)

    def _rebuild_exposed_index_locked(self) -> None:
        index: dict[str, tuple[str, str]] = {}
        reverse: dict[tuple[str, str], str] = {}
        for name, srv_cfg in self._servers.items():
            if not srv_cfg.get("enabled", False) or srv_cfg.get("mode") != "direct":
                continue
            for tool in srv_cfg.get("cached_tools", []):
                raw_tname = str(tool.get("name") or "").strip()
                if not raw_tname:
                    continue
                exposed = make_exposed_tool_name(name, raw_tname)
                if exposed in index and index[exposed] != (name, raw_tname):
                    h = hashlib.sha256(f"{name}\0{raw_tname}\0dup".encode("utf-8")).hexdigest()[:8]
                    exposed = f"{exposed[: 64 - 1 - len(h)]}_{h}"
                index[exposed] = (name, raw_tname)
                reverse[(name, raw_tname)] = exposed
        self._exposed_index = index
        self._reverse_exposed_index = reverse
        self._tools_generation += 1
        stale_attempted = [n for n in self._prewarm_attempted_at if n not in self._servers]
        for n in stale_attempted:
            self._prewarm_attempted_at.pop(n, None)

    def _get_runtime(self, name: str) -> _ServerRuntime:
        rt = self._runtimes.get(name)
        if rt is None:
            rt = _ServerRuntime(name=name)
            self._runtimes[name] = rt
        return rt

    def _collect_secret_values(self, target_server: str | None = None) -> tuple[str, ...]:
        secrets_set: set[str] = set()
        _secret_key_hints = (
            "SECRET",
            "TOKEN",
            "KEY",
            "PASS",
            "PWD",
            "AUTH",
            "CREDENTIAL",
            "COOKIE",
            "SESSION",
            "PRIVATE",
            "SIGN",
        )
        _benign_keys = {
            "LOCALAPPDATA",
            "APPDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "SYSTEMROOT",
            "WINDIR",
            "JAVA_HOME",
            "PYTHONUTF8",
            "PYTHONPATH",
            "PATH",
            "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS",
            "NODE_ENV",
            "LANG",
            "LC_ALL",
            "TZ",
            "TEMP",
            "TMP",
            "HOME",
            "USERPROFILE",
        }
        with self._config_lock:
            entries = (
                [self._servers[target_server]]
                if (target_server and target_server in self._servers)
                else []
            )
            all_entries = list(self._servers.values())
        for entry in entries + all_entries:
            for k, val in entry.get("env", {}).items():
                if not isinstance(val, str) or len(val) < MIN_SECRET_REDACT_LEN:
                    continue
                ku = str(k).upper()
                is_secret_key = any(h in ku for h in _secret_key_hints)
                if not is_secret_key:
                    if ku in _benign_keys:
                        continue
                    vl = val.strip().lower()
                    if vl.startswith(
                        (
                            "http://127.0.0.1",
                            "https://127.0.0.1",
                            "http://localhost",
                            "https://localhost",
                            "http://[::1]",
                            "https://[::1]",
                        )
                    ):
                        continue
                    if (
                        len(val) >= 3 and val[0].isalpha() and val[1] == ":" and val[2] in ("\\", "/")
                    ) or val.startswith(("/usr/", "/opt/", "/bin/", "/etc/", "/var/")):
                        continue
                secrets_set.add(val)
            for hk, hval in entry.get("headers", {}).items():
                if not isinstance(hval, str) or len(hval) < MIN_SECRET_REDACT_LEN:
                    continue
                if hk.strip().lower() in ("content-type", "accept", "user-agent"):
                    continue
                secrets_set.add(hval)
                for prefix in ("bearer ", "basic ", "token ", "apikey "):
                    if hval.lower().startswith(prefix):
                        bare = hval[len(prefix) :].strip()
                        if len(bare) >= MIN_SECRET_REDACT_LEN:
                            secrets_set.add(bare)
                        break
            if entry.get("transport") == "http" and entry.get("url"):
                _, q_secrets = redact_url_secrets(str(entry["url"]))
                for qs_val in q_secrets:
                    if len(qs_val) >= MIN_SECRET_REDACT_LEN:
                        secrets_set.add(qs_val)
        for sec in self._oauth_store.collect_secrets(target_server):
            if len(sec) >= MIN_SECRET_REDACT_LEN:
                secrets_set.add(sec)
        return tuple(sorted(secrets_set, key=len, reverse=True))

    def _redact_text(self, text: str, extra_secrets: Sequence[str] = ()) -> str:
        if not text:
            return ""
        out = self._redact_fn(text)
        for sec in extra_secrets:
            if sec and len(sec) >= MIN_SECRET_REDACT_LEN and sec in out:
                out = out.replace(sec, "[REDACTED_SECRET]")
        return out

    def _redact_value(self, obj: Any, extra_secrets: Sequence[str] = ()) -> Any:
        if isinstance(obj, str):
            return self._redact_text(obj, extra_secrets)
        if isinstance(obj, list):
            return [self._redact_value(x, extra_secrets) for x in obj]
        if isinstance(obj, tuple):
            return [self._redact_value(x, extra_secrets) for x in obj]
        if isinstance(obj, dict):
            return {str(k): self._redact_value(v, extra_secrets) for k, v in obj.items()}
        return obj

    def _mask_server_entry(self, name: str, entry: dict[str, Any]) -> dict[str, Any]:
        """Return server metadata with masked env keys ONLY (never raw env values)."""
        rt = self._runtimes.get(name)
        now = time.monotonic()
        running = bool(rt and rt.is_running())
        circuit_open = bool(rt and now < rt.circuit_open_until)
        recent_restarts = 0
        if rt:
            recent_restarts = sum(1 for ts in rt.restart_timestamps if (now - ts) <= CRASH_WINDOW_SEC)

        if not entry.get("enabled", False):
            status = "disabled"
        elif running:
            status = "running"
        elif circuit_open:
            status = "circuit_open"
        elif rt and rt.last_error:
            status = "error"
        else:
            status = "stopped"

        cached_tools = entry.get("cached_tools", [])
        is_direct = entry.get("mode") == "direct"
        tools_summary = [
            {
                "name": str(t.get("name", "")),
                "exposed_name": (
                    self._reverse_exposed_index.get((name, str(t.get("name", ""))))
                    or make_exposed_tool_name(name, str(t.get("name", "")))
                )
                if is_direct
                else "",
                "description": str(t.get("description", ""))[:200],
                "read_only": _is_bridged_tool_readonly(entry, t),
            }
            for t in cached_tools
        ]
        cached_updated_at = entry.get("cached_tools_updated_at")
        if not isinstance(cached_updated_at, (int, float)) or isinstance(cached_updated_at, bool):
            cached_updated_at = None
        live_tool_count = rt.last_live_tool_count if rt else None
        is_http = entry.get("transport", "stdio") == "http"
        masked_url, url_q_secrets = redact_url_secrets(entry.get("url", "")) if is_http else ("", [])
        return {
            "name": name,
            "transport": entry.get("transport", "stdio"),
            "url": masked_url,
            "url_has_redacted_query": bool(url_q_secrets),
            "header_keys": sorted(entry.get("headers", {}).keys()),
            "allow_private_http": bool(entry.get("allow_private_http", False)),
            "allow_private_network": bool(entry.get("allow_private_network", False)),
            "oauth_connected": (
                self._oauth_store.has_token(name, expected_url=entry.get("url", ""))
                if is_http
                else False
            ),
            "auth_required": bool(rt and rt.auth_required),
            "command": entry["command"],
            "args": list(entry["args"]),
            "cwd": entry["cwd"],
            "env_keys": sorted(entry.get("env", {}).keys()),
            "enabled": bool(entry["enabled"]),
            "mode": entry["mode"],
            "read_only": bool(entry["read_only"]),
            "keep_alive": bool(entry["keep_alive"]),
            "refresh_cached_tools_on_start": bool(entry.get("refresh_cached_tools_on_start", False)),
            "cached_tool_count": len(cached_tools),
            "live_tool_count": live_tool_count,
            "cached_tools_updated_at": cached_updated_at,
            "cached_tools_stale": (
                live_tool_count is not None and live_tool_count != len(cached_tools)
            ),
            "last_live_tools_at": rt.last_live_tools_at if rt else None,
            "status": status,
            "running": running,
            "pid": rt.pid if (rt and running and rt.transport != "http") else None,
            "tool_count": len(cached_tools),
            "tools": tools_summary,
            "last_error": rt.last_error if rt else "",
            "stderr_tail": rt.get_stderr_tail() if rt else "",
            "last_probe_at": rt.last_probe_at if rt else None,
            "restart_count": recent_restarts,
            "circuit_open": circuit_open,
        }

    # -----------------------------------------------------------------------
    # Public Discovery & Config Management API
    # -----------------------------------------------------------------------

    def list_presets(self) -> list[dict[str, Any]]:
        """Return curated opt-in desktop/browser MCP presets annotated with local availability and already_added status."""
        with self._config_lock:
            existing_names = list(self._servers.keys())
        return list_presets(existing_names, env=self._safe_env_fn())

    def build_preset_config(
        self,
        preset_id: str,
        overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a validated opt-in server config dict for a curated preset ID (never auto-adds)."""
        return build_preset_config(preset_id, overrides=overrides, env=self._safe_env_fn())

    def discover_local_configs(
        self,
        existing_names: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Discover local MCP configs (metadata only, never raw secret values)."""
        if existing_names is None:
            with self._config_lock:
                existing_names = list(self._servers.keys())
        return discover_local_configs(
            existing_names,
            workspace_root=self._resolve_workspace_root(),
            user_home=self._user_home,
            exclude_paths=(self.config_path,),
        )

    def _import_from_source_core(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> tuple[
        dict[str, Any],
        list[str],
        list[str],
        list[str],
        tuple[int, dict[str, Any]] | None,
        dict[str, tuple[dict[str, Any], dict[str, Any] | None]],
    ]:
        raw_mode = str(default_mode or "auto").strip().lower()
        auto_catalog = raw_mode == "auto"
        mode = "direct" if auto_catalog else raw_mode
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid default_mode {default_mode!r}: must be 'auto', 'direct', or 'catalog'")

        raw_path = Path(str(source_path)).expanduser()
        if _is_symlink_or_junction(raw_path) or not raw_path.is_file():
            raise ValueError("source_path does not exist or is not a regular file")

        target_key = _canonical_path_key(raw_path)
        ws_root = self._resolve_workspace_root()
        allowed_sources = _candidate_discovery_sources(
            workspace_root=ws_root,
            user_home=self._user_home,
            exclude_paths=(self.config_path,),
        )
        matched_path: Path | None = None
        matched_label = ""
        for label, cand_path in allowed_sources:
            if _canonical_path_key(cand_path) == target_key:
                matched_path = cand_path
                matched_label = label
                break
        if matched_path is None:
            raise ValueError("source_path is not a validated discovered local MCP config file")

        doc = _load_discovery_doc(matched_path)
        if not doc:
            raise ValueError(f"Failed to parse config file: {matched_path.name}")
        raw_servers = _extract_servers_from_doc(
            doc,
            workspace_root=ws_root,
            source_path=matched_path,
            user_home=self._user_home,
        )
        if not raw_servers:
            return (
                {"ok": True, "source": matched_label, "imported": [], "skipped": []},
                [],
                [],
                [],
                None,
                {},
            )

        requested = list(raw_servers.keys()) if names is None else [str(n).strip() for n in names if str(n).strip()]
        imported_names: list[str] = []
        skipped: list[dict[str, str]] = []
        changed_running: list[str] = []
        clear_oauth_names: list[str] = []
        prev_entries: dict[str, tuple[dict[str, Any], dict[str, Any] | None]] = {}
        persist_item: tuple[int, dict[str, Any]] | None = None

        with self._config_lock:
            for src_name in requested:
                spec = raw_servers.get(src_name)
                if spec is None:
                    skipped.append({"name": src_name, "reason": "not found in source config"})
                    continue
                try:
                    hub_name = validate_server_name(src_name)
                except ValueError:
                    hub_name = sanitize_server_name(src_name)
                try:
                    prev = self._servers.get(hub_name)
                    target_changed = False
                    if prev is not None:
                        if prev.get("transport", "stdio") != spec.get("transport", "stdio"):
                            target_changed = True
                        elif spec.get("transport") == "http":
                            if strip_url_query_fragment(prev.get("url", "")) != strip_url_query_fragment(spec.get("url", "")):
                                target_changed = True
                    entry = _normalize_server_entry(
                        {
                            "transport": spec.get("transport", "stdio"),
                            "url": spec.get("url", ""),
                            "headers": spec.get("headers", {}),
                            "allow_private_http": bool(spec.get("allow_private_http", False)),
                            "allow_private_network": bool(spec.get("allow_private_network", False)),
                            "command": spec.get("command", ""),
                            "args": spec.get("args", []),
                            "env": spec.get("env", {}),
                            "cwd": spec.get("cwd", ""),
                            "enabled": default_enabled,
                            "mode": mode,
                            "read_only": default_read_only,
                            "keep_alive": keep_alive,
                            "refresh_cached_tools_on_start": (
                                prev.get("refresh_cached_tools_on_start", False) if prev else False
                            ),
                            "cached_tools": ([] if target_changed else (prev.get("cached_tools", []) if prev else [])),
                            "cached_tools_updated_at": (
                                None if target_changed else (prev.get("cached_tools_updated_at") if prev else None)
                            ),
                            "cached_tools_source_mtime": (
                                None if target_changed else (prev.get("cached_tools_source_mtime") if prev else None)
                            ),
                        },
                        reject_forbidden_env=False,
                        self_bind_port=self._self_bind_port,
                        self_public_url=self._get_self_public_url(),
                    )
                except ValueError as exc:
                    skipped.append({"name": src_name, "reason": str(exc)})
                    continue
                if prev is not None and _config_fingerprint(prev) != _config_fingerprint(entry):
                    changed_running.append(hub_name)
                if prev is not None and prev.get("transport") == "http":
                    if entry.get("transport") != "http" or url_origin(prev.get("url", "")) != url_origin(entry.get("url", "")):
                        clear_oauth_names.append(hub_name)
                if hub_name not in prev_entries:
                    prev_entries[hub_name] = (entry, prev)
                else:
                    prev_entries[hub_name] = (entry, prev_entries[hub_name][1])
                self._servers[hub_name] = entry
                rt = self._runtimes.get(hub_name)
                if rt is not None:
                    rt.restart_timestamps.clear()
                    rt.circuit_open_until = 0.0
                    rt.last_error = ""
                    rt.auth_required = False
                imported_names.append(hub_name)

            if imported_names:
                self._rebuild_exposed_index_locked()
                persist_item = self._snapshot_config_for_persist_locked()

        res = {
            "ok": True,
            "source": matched_label,
            "auto_catalog": auto_catalog,
            "imported_names": imported_names,
            "imported": [],
            "skipped": skipped,
        }
        return res, imported_names, changed_running, clear_oauth_names, persist_item, prev_entries

    def _rollback_import_locked(
        self,
        prev_entries: dict[str, tuple[dict[str, Any], dict[str, Any] | None]],
    ) -> None:
        restored = False
        for nm, (new_entry, prev_entry) in prev_entries.items():
            if self._servers.get(nm) is new_entry:
                if prev_entry is None:
                    self._servers.pop(nm, None)
                else:
                    self._servers[nm] = prev_entry
                restored = True
        if restored:
            self._rebuild_exposed_index_locked()

    def import_from_source(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> dict[str, Any]:
        """
        Server-side safe importer: validates `source_path` against discovered client configs,
        reads real command/args/env/cwd directly from disk, persists into `mcp_hub.json`,
        and returns masked metadata ONLY (never raw env values).
        """
        res, imported_names, changed_running, clear_oauth_names, persist_item, prev_entries = (
            self._import_from_source_core(
                source_path,
                names,
                default_mode=default_mode,
                default_enabled=default_enabled,
                default_read_only=default_read_only,
                keep_alive=keep_alive,
            )
        )
        if persist_item is not None:
            try:
                self._persist_config_snapshot_sync(*persist_item)
            except Exception:
                with self._config_lock:
                    self._rollback_import_locked(prev_entries)
                raise
        for cn in clear_oauth_names:
            self._oauth_store.clear_server(cn)
        if imported_names:
            with self._config_lock:
                res["imported"] = [
                    self._mask_server_entry(n, self._servers[n])
                    for n in imported_names
                    if n in self._servers
                ]
        for nm in changed_running:
            self._schedule_stop_runtime(nm)
        if imported_names:
            self._emit_tools_changed()
        return res

    async def import_from_source_async(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> dict[str, Any]:
        """Async variant of `import_from_source` awaiting clean shutdown of modified running servers."""
        self._capture_loop()
        res, imported_names, changed_running, clear_oauth_names, persist_item, prev_entries = (
            self._import_from_source_core(
                source_path,
                names,
                default_mode=default_mode,
                default_enabled=default_enabled,
                default_read_only=default_read_only,
                keep_alive=keep_alive,
            )
        )
        if persist_item is not None:
            try:
                await self._persist_config_snapshot_async(*persist_item)
            except Exception:
                with self._config_lock:
                    self._rollback_import_locked(prev_entries)
                raise
        for cn in clear_oauth_names:
            await asyncio.to_thread(self._oauth_store.clear_server, cn)
        if changed_running:
            await asyncio.gather(*(self.stop_server(nm) for nm in changed_running), return_exceptions=True)
        if imported_names:
            with self._config_lock:
                res["imported"] = [
                    self._mask_server_entry(n, self._servers[n])
                    for n in imported_names
                    if n in self._servers
                ]
            self._emit_tools_changed()
        return res

    def _upsert_server_core(
        self,
        name: str,
        *,
        transport: str | None = None,
        url: str = "",
        headers: dict[str, str] | None = None,
        allow_private_http: bool | None = None,
        allow_private_network: bool | None = None,
        command: str = "",
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        refresh_cached_tools_on_start: bool | None = None,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
        preserve_existing_headers: bool = True,
        remove_header_keys: Iterable[str] = (),
    ) -> tuple[str, dict[str, Any], dict[str, Any] | None, bool, bool, tuple[int, dict[str, Any]]]:
        hub_name = validate_server_name(name)
        need_stop = False
        with self._config_lock:
            prev = self._servers.get(hub_name)
            eff_transport = (
                transport
                if transport is not None
                else (
                    "http"
                    if (url and not command)
                    else (
                        prev.get("transport", "stdio")
                        if (prev and not command and not url)
                        else _infer_server_transport({"command": command, "url": url})
                    )
                )
            )
            eff_url = str(url or "")
            if eff_transport == "http" and prev and prev.get("transport") == "http":
                eff_url = restore_redacted_url_secrets(eff_url, str(prev.get("url") or ""))

            if env is None:
                merged_env = dict(prev["env"]) if (prev and preserve_existing_env) else {}
            else:
                if not isinstance(env, dict):
                    raise ValueError("'env' must be a dict of string key/values")
                merged_env = dict(prev["env"]) if (prev and preserve_existing_env) else {}
                for k, v in env.items():
                    merged_env[str(k)] = "" if v is None else str(v)
            for rk in remove_env_keys:
                merged_env.pop(str(rk), None)

            if headers is None:
                merged_headers = dict(prev.get("headers", {})) if (prev and preserve_existing_headers) else {}
            else:
                if not isinstance(headers, dict):
                    raise ValueError("'headers' must be a dict of string key/values")
                merged_headers = dict(prev.get("headers", {})) if (prev and preserve_existing_headers) else {}
                for hk, hv in headers.items():
                    merged_headers[str(hk)] = "" if hv is None else str(hv)
            rm_hdr_lower = {str(rk).strip().lower() for rk in remove_header_keys}
            if rm_hdr_lower:
                merged_headers = {hk: hv for hk, hv in merged_headers.items() if hk.strip().lower() not in rm_hdr_lower}

            eff_allow_priv_http = (
                bool(allow_private_http)
                if allow_private_http is not None
                else (bool(prev.get("allow_private_http", False)) if (prev and eff_transport == "http") else False)
            )
            eff_allow_priv_net = (
                bool(allow_private_network)
                if allow_private_network is not None
                else (bool(prev.get("allow_private_network", False)) if (prev and eff_transport == "http") else False)
            )

            target_changed = False
            if prev is not None:
                if prev.get("transport", "stdio") != eff_transport:
                    target_changed = True
                elif eff_transport == "http" and strip_url_query_fragment(prev.get("url", "")) != strip_url_query_fragment(eff_url):
                    target_changed = True

            entry = _normalize_server_entry(
                {
                    "transport": eff_transport,
                    "url": eff_url,
                    "headers": merged_headers,
                    "allow_private_http": eff_allow_priv_http,
                    "allow_private_network": eff_allow_priv_net,
                    "command": command,
                    "args": list(args),
                    "env": merged_env,
                    "cwd": cwd,
                    "enabled": enabled,
                    "mode": mode,
                    "read_only": read_only,
                    "keep_alive": keep_alive,
                    "refresh_cached_tools_on_start": (
                        bool(refresh_cached_tools_on_start)
                        if refresh_cached_tools_on_start is not None
                        else (bool(prev.get("refresh_cached_tools_on_start", False)) if prev else False)
                    ),
                    "cached_tools": ([] if target_changed else (prev.get("cached_tools", []) if prev else [])),
                    "cached_tools_updated_at": (
                        None if target_changed else (prev.get("cached_tools_updated_at") if prev else None)
                    ),
                    "cached_tools_source_mtime": (
                        None if target_changed else (prev.get("cached_tools_source_mtime") if prev else None)
                    ),
                },
                reject_forbidden_env=True,
                self_bind_port=self._self_bind_port,
                self_public_url=self._get_self_public_url(),
            )
            if prev is not None and (
                _config_fingerprint(prev) != _config_fingerprint(entry) or not entry["enabled"]
            ):
                need_stop = True
            should_clear_oauth = (
                prev is not None
                and prev.get("transport") == "http"
                and (
                    entry.get("transport") != "http"
                    or url_origin(prev.get("url", "")) != url_origin(entry.get("url", ""))
                )
            )
            self._servers[hub_name] = entry
            rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0
                rt.last_error = ""
                rt.auth_required = False
            self._rebuild_exposed_index_locked()
            persist_item = self._snapshot_config_for_persist_locked()
        return hub_name, entry, prev, need_stop, should_clear_oauth, persist_item

    def _rollback_upsert_locked(
        self,
        hub_name: str,
        entry: dict[str, Any],
        prev: dict[str, Any] | None,
    ) -> None:
        if self._servers.get(hub_name) is not entry:
            return
        if prev is None:
            self._servers.pop(hub_name, None)
        else:
            self._servers[hub_name] = prev
        self._rebuild_exposed_index_locked()

    def upsert_server(
        self,
        name: str,
        *,
        transport: str | None = None,
        url: str = "",
        headers: dict[str, str] | None = None,
        allow_private_http: bool | None = None,
        allow_private_network: bool | None = None,
        command: str = "",
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        refresh_cached_tools_on_start: bool | None = None,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
        preserve_existing_headers: bool = True,
        remove_header_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Create or update a configured stdio or Streamable HTTP MCP server atomically. Returns masked server info."""
        hub_name, entry, prev, need_stop, should_clear_oauth, persist_item = self._upsert_server_core(
            name,
            transport=transport,
            url=url,
            headers=headers,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            command=command,
            args=args,
            env=env,
            cwd=cwd,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            refresh_cached_tools_on_start=refresh_cached_tools_on_start,
            preserve_existing_env=preserve_existing_env,
            remove_env_keys=remove_env_keys,
            preserve_existing_headers=preserve_existing_headers,
            remove_header_keys=remove_header_keys,
        )
        try:
            self._persist_config_snapshot_sync(*persist_item)
        except Exception:
            with self._config_lock:
                self._rollback_upsert_locked(hub_name, entry, prev)
            raise
        if should_clear_oauth:
            self._oauth_store.clear_server(hub_name)
        if need_stop:
            self._schedule_stop_runtime(hub_name)
        with self._config_lock:
            cur_entry = self._servers.get(hub_name, entry)
            masked = self._mask_server_entry(hub_name, cur_entry)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def upsert_server_async(
        self,
        name: str,
        *,
        transport: str | None = None,
        url: str = "",
        headers: dict[str, str] | None = None,
        allow_private_http: bool | None = None,
        allow_private_network: bool | None = None,
        command: str = "",
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        refresh_cached_tools_on_start: bool | None = None,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
        preserve_existing_headers: bool = True,
        remove_header_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Async create/update awaiting clean stop when a running server's config or enabled state changes."""
        self._capture_loop()
        hub_name, entry, prev, need_stop, should_clear_oauth, persist_item = self._upsert_server_core(
            name,
            transport=transport,
            url=url,
            headers=headers,
            allow_private_http=allow_private_http,
            allow_private_network=allow_private_network,
            command=command,
            args=args,
            env=env,
            cwd=cwd,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            refresh_cached_tools_on_start=refresh_cached_tools_on_start,
            preserve_existing_env=preserve_existing_env,
            remove_env_keys=remove_env_keys,
            preserve_existing_headers=preserve_existing_headers,
            remove_header_keys=remove_header_keys,
        )
        try:
            await self._persist_config_snapshot_async(*persist_item)
        except Exception:
            with self._config_lock:
                self._rollback_upsert_locked(hub_name, entry, prev)
            raise
        if should_clear_oauth:
            await asyncio.to_thread(self._oauth_store.clear_server, hub_name)
        if need_stop:
            await self.stop_server(hub_name)
        with self._config_lock:
            cur_entry = self._servers.get(hub_name, entry)
            masked = self._mask_server_entry(hub_name, cur_entry)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    def _parse_upsert_json_payload(
        self,
        payload: dict[str, Any] | str,
    ) -> dict[str, Any]:
        if isinstance(payload, str):
            try:
                obj = json.loads(payload)
            except json.JSONDecodeError:
                obj = json.loads(_strip_jsonc(payload))
        else:
            obj = payload
        if not isinstance(obj, dict):
            raise ValueError("JSON payload must be an object")
        return obj

    def _expand_single_server_payload(
        self,
        obj: dict[str, Any],
    ) -> dict[str, Any]:
        ws_root = self._resolve_workspace_root()
        user_home = self._user_home
        raw_name = str(obj.get("name") or "").strip()
        if not raw_name:
            raise ValueError("Server 'name' is required")
        transport = _infer_server_transport(obj)
        raw_url = str(obj.get("url") or obj.get("serverUrl") or obj.get("httpUrl") or "").strip()
        url_val = _expand_config_vars(raw_url, workspace_root=ws_root, user_home=user_home) if raw_url else ""
        raw_hdrs = (
            obj.get("headers")
            if "headers" in obj
            else (
                obj.get("httpHeaders")
                if "httpHeaders" in obj
                else (obj.get("http_headers") if "http_headers" in obj else None)
            )
        )
        if isinstance(raw_hdrs, dict):
            hdrs_val: Any = {
                k: (_expand_config_vars(v, workspace_root=ws_root, user_home=user_home) if isinstance(v, str) else v)
                for k, v in raw_hdrs.items()
            }
        else:
            hdrs_val = raw_hdrs
        cmd_val = _expand_config_vars(
            str(obj.get("command") or ""),
            workspace_root=ws_root,
            user_home=user_home,
        )
        raw_args = obj.get("args", [])
        args_val = (
            [
                _expand_config_vars(a, workspace_root=ws_root, user_home=user_home)
                if isinstance(a, str)
                else a
                for a in raw_args
            ]
            if isinstance(raw_args, list)
            else raw_args
        )
        raw_env = obj.get("env") if "env" in obj else None
        if isinstance(raw_env, dict):
            env_val: Any = {
                k: (
                    _expand_config_vars(v, workspace_root=ws_root, user_home=user_home)
                    if isinstance(v, str)
                    else v
                )
                for k, v in raw_env.items()
            }
        else:
            env_val = raw_env
        cwd_val = _expand_config_vars(
            str(obj.get("cwd") or ""),
            workspace_root=ws_root,
            user_home=user_home,
        )
        return {
            "name": raw_name,
            "transport": transport,
            "url": url_val,
            "headers": hdrs_val,
            "allow_private_http": bool(obj["allow_private_http"]) if "allow_private_http" in obj else None,
            "allow_private_network": bool(obj["allow_private_network"]) if "allow_private_network" in obj else None,
            "command": cmd_val,
            "args": args_val,
            "env": env_val,
            "cwd": cwd_val,
        }

    def upsert_from_json(
        self,
        payload: dict[str, Any] | str,
        *,
        default_mode: str = "direct",
        default_enabled: bool = True,
        default_read_only: bool = False,
    ) -> dict[str, Any]:
        """Upsert one or more stdio/HTTP servers from `mcpServers`/`servers`/`mcp_servers` JSON or a single object."""
        obj = self._parse_upsert_json_payload(payload)
        ws_root = self._resolve_workspace_root()

        if isinstance(obj.get("mcpServers"), dict) or isinstance(obj.get("servers"), dict) or isinstance(obj.get("mcp_servers"), dict):
            extracted = _extract_servers_from_doc(
                obj,
                workspace_root=ws_root,
                user_home=self._user_home,
            )
            if not extracted:
                raise ValueError("No valid stdio or HTTP MCP servers found in JSON")
            saved: list[dict[str, Any]] = []
            for raw_name, spec in extracted.items():
                hub_name = validate_server_name(raw_name)
                res = self.upsert_server(
                    hub_name,
                    transport=spec.get("transport", "stdio"),
                    url=spec.get("url", ""),
                    headers=spec.get("headers", {}),
                    allow_private_http=bool(spec.get("allow_private_http", False)),
                    allow_private_network=bool(spec.get("allow_private_network", False)),
                    command=spec.get("command", ""),
                    args=spec.get("args", []),
                    env=spec.get("env", {}),
                    cwd=spec.get("cwd", ""),
                    enabled=default_enabled,
                    mode=default_mode,
                    read_only=default_read_only,
                    preserve_existing_env=False,
                    preserve_existing_headers=False,
                )
                saved.append(res["server"])
            return {"ok": True, "servers": saved}

        single = self._expand_single_server_payload(obj)
        return self.upsert_server(
            single["name"],
            transport=single["transport"],
            url=single["url"],
            headers=single["headers"],
            allow_private_http=single["allow_private_http"],
            allow_private_network=single["allow_private_network"],
            command=single["command"],
            args=single["args"],
            env=single["env"],
            cwd=single["cwd"],
            enabled=bool(obj.get("enabled", default_enabled)),
            mode=str(obj.get("mode") or default_mode),
            read_only=bool(obj.get("read_only", default_read_only)),
            keep_alive=bool(obj.get("keep_alive", False)),
            refresh_cached_tools_on_start=(
                bool(obj["refresh_cached_tools_on_start"])
                if "refresh_cached_tools_on_start" in obj
                else None
            ),
            preserve_existing_env=bool(obj.get("preserve_existing_env", True)),
            remove_env_keys=obj.get("remove_env_keys", ()),
            preserve_existing_headers=bool(obj.get("preserve_existing_headers", True)),
            remove_header_keys=obj.get("remove_header_keys", ()),
        )

    async def upsert_from_json_async(
        self,
        payload: dict[str, Any] | str,
        *,
        default_mode: str = "direct",
        default_enabled: bool = True,
        default_read_only: bool = False,
    ) -> dict[str, Any]:
        """Async variant of `upsert_from_json` awaiting clean stop of modified running servers."""
        self._capture_loop()
        obj = self._parse_upsert_json_payload(payload)
        ws_root = self._resolve_workspace_root()

        if isinstance(obj.get("mcpServers"), dict) or isinstance(obj.get("servers"), dict) or isinstance(obj.get("mcp_servers"), dict):
            extracted = _extract_servers_from_doc(
                obj,
                workspace_root=ws_root,
                user_home=self._user_home,
            )
            if not extracted:
                raise ValueError("No valid stdio or HTTP MCP servers found in JSON")
            saved: list[dict[str, Any]] = []
            for raw_name, spec in extracted.items():
                hub_name = validate_server_name(raw_name)
                res = await self.upsert_server_async(
                    hub_name,
                    transport=spec.get("transport", "stdio"),
                    url=spec.get("url", ""),
                    headers=spec.get("headers", {}),
                    allow_private_http=bool(spec.get("allow_private_http", False)),
                    allow_private_network=bool(spec.get("allow_private_network", False)),
                    command=spec.get("command", ""),
                    args=spec.get("args", []),
                    env=spec.get("env", {}),
                    cwd=spec.get("cwd", ""),
                    enabled=default_enabled,
                    mode=default_mode,
                    read_only=default_read_only,
                    preserve_existing_env=False,
                    preserve_existing_headers=False,
                )
                saved.append(res["server"])
            return {"ok": True, "servers": saved}

        single = self._expand_single_server_payload(obj)
        return await self.upsert_server_async(
            single["name"],
            transport=single["transport"],
            url=single["url"],
            headers=single["headers"],
            allow_private_http=single["allow_private_http"],
            allow_private_network=single["allow_private_network"],
            command=single["command"],
            args=single["args"],
            env=single["env"],
            cwd=single["cwd"],
            enabled=bool(obj.get("enabled", default_enabled)),
            mode=str(obj.get("mode") or default_mode),
            read_only=bool(obj.get("read_only", default_read_only)),
            keep_alive=bool(obj.get("keep_alive", False)),
            refresh_cached_tools_on_start=(
                bool(obj["refresh_cached_tools_on_start"])
                if "refresh_cached_tools_on_start" in obj
                else None
            ),
            preserve_existing_env=bool(obj.get("preserve_existing_env", True)),
            remove_env_keys=obj.get("remove_env_keys", ()),
            preserve_existing_headers=bool(obj.get("preserve_existing_headers", True)),
            remove_header_keys=obj.get("remove_header_keys", ()),
        )

    def _toggle_server_core(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
        refresh_cached_tools_on_start: bool | None = None,
    ) -> tuple[str, dict[str, Any], dict[str, Any], bool, tuple[int, dict[str, Any]]]:
        hub_name = validate_server_name(name)
        eff_mode: str | None = None
        if mode is not None:
            m = str(mode).strip().lower()
            if m not in VALID_MODES:
                raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")
            eff_mode = m
        need_stop = False
        with self._config_lock:
            entry = self._servers.get(hub_name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            prev_flags = {
                "enabled": entry.get("enabled"),
                "mode": entry.get("mode"),
                "read_only": entry.get("read_only"),
                "keep_alive": entry.get("keep_alive"),
                "refresh_cached_tools_on_start": entry.get("refresh_cached_tools_on_start", False),
            }
            if enabled is not None:
                entry["enabled"] = bool(enabled)
                if not entry["enabled"]:
                    need_stop = True
                else:
                    rt = self._runtimes.get(hub_name)
                    if rt is not None:
                        rt.restart_timestamps.clear()
                        rt.circuit_open_until = 0.0
            if eff_mode is not None:
                entry["mode"] = eff_mode
            if read_only is not None:
                entry["read_only"] = bool(read_only)
            if keep_alive is not None:
                entry["keep_alive"] = bool(keep_alive)
            if refresh_cached_tools_on_start is not None:
                entry["refresh_cached_tools_on_start"] = bool(refresh_cached_tools_on_start)
            self._rebuild_exposed_index_locked()
            persist_item = self._snapshot_config_for_persist_locked()
        return hub_name, entry, prev_flags, need_stop, persist_item

    def _rollback_toggle_locked(
        self,
        hub_name: str,
        entry: dict[str, Any],
        prev_flags: dict[str, Any],
    ) -> None:
        if self._servers.get(hub_name) is not entry:
            return
        entry.update(prev_flags)
        self._rebuild_exposed_index_locked()

    def toggle_server(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
        refresh_cached_tools_on_start: bool | None = None,
    ) -> dict[str, Any]:
        """Toggle server flags without touching env."""
        hub_name, entry, prev_flags, need_stop, persist_item = self._toggle_server_core(
            name,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            refresh_cached_tools_on_start=refresh_cached_tools_on_start,
        )
        try:
            self._persist_config_snapshot_sync(*persist_item)
        except Exception:
            with self._config_lock:
                self._rollback_toggle_locked(hub_name, entry, prev_flags)
            raise
        if need_stop:
            self._schedule_stop_runtime(hub_name)
        with self._config_lock:
            cur_entry = self._servers.get(hub_name, entry)
            masked = self._mask_server_entry(hub_name, cur_entry)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def toggle_server_async(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
        refresh_cached_tools_on_start: bool | None = None,
    ) -> dict[str, Any]:
        """Async toggle awaiting clean stop when a running server is disabled."""
        self._capture_loop()
        hub_name, entry, prev_flags, need_stop, persist_item = self._toggle_server_core(
            name,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            refresh_cached_tools_on_start=refresh_cached_tools_on_start,
        )
        try:
            await self._persist_config_snapshot_async(*persist_item)
        except Exception:
            with self._config_lock:
                self._rollback_toggle_locked(hub_name, entry, prev_flags)
            raise
        if need_stop:
            await self.stop_server(hub_name)
        with self._config_lock:
            cur_entry = self._servers.get(hub_name, entry)
            masked = self._mask_server_entry(hub_name, cur_entry)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def delete_server(self, name: str) -> dict[str, Any]:
        """Stop any running child process/HTTP session, delete server from `mcp_hub.json`, and notify listeners."""
        self._capture_loop()
        hub_name = validate_server_name(name)
        with self._config_lock:
            if hub_name not in self._servers:
                raise KeyError(f"Unknown MCP server: {hub_name}")
        await self.stop_server(hub_name)
        await asyncio.to_thread(self._oauth_store.clear_server, hub_name)
        with self._config_lock:
            if hub_name not in self._servers:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            prev_entry = self._servers.pop(hub_name)
            prev_rt = self._runtimes.pop(hub_name, None)
            self._warm_stdio_lru.pop(hub_name, None)
            self._rebuild_exposed_index_locked()
            seq, payload = self._snapshot_config_for_persist_locked()
        try:
            await self._persist_config_snapshot_async(seq, payload)
        except Exception:
            with self._config_lock:
                if hub_name not in self._servers:
                    self._servers[hub_name] = prev_entry
                    if prev_rt is not None and hub_name not in self._runtimes:
                        self._runtimes[hub_name] = prev_rt
                    self._rebuild_exposed_index_locked()
            raise
        self._emit_tools_changed()
        return {"ok": True, "deleted": hub_name}

    async def start_http_oauth(
        self,
        name: str,
        *,
        callback_base_url: str | None = None,
    ) -> dict[str, Any]:
        """Start browser OAuth 2.1 PKCE authorization for a configured remote HTTP MCP server."""
        loop = self._capture_loop()
        hub_name = validate_server_name(name)
        with self._config_lock:
            entry = self._servers.get(hub_name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            if entry.get("transport") != "http":
                raise ValueError(f"MCP server '{hub_name}' uses stdio transport and does not support OAuth")
            url = str(entry.get("url") or "").strip()
            allow_priv_http = bool(entry.get("allow_private_http", False))
            allow_priv_net = bool(entry.get("allow_private_network", False))
        if not url:
            raise ValueError(f"MCP server '{hub_name}' has no URL configured")

        def _on_complete() -> None:
            rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.last_error = ""
                rt.auth_required = False
                rt.http_session_id = ""
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0
                rt.initialized = False
            self._emit_tools_changed()
            if loop is not None and not loop.is_closed() and loop.is_running():
                try:
                    loop.call_soon_threadsafe(asyncio.ensure_future, self.probe_server(hub_name))
                except RuntimeError:
                    pass

        def _on_error(msg: str) -> None:
            rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.last_error = self._redact_text(msg, self._collect_secret_values(hub_name))
                rt.auth_required = True

        eff_cb_base = self._oauth_callback_base_url if callback_base_url is None else str(callback_base_url or "")
        return await asyncio.to_thread(
            self._oauth_store.start_pkce_flow,
            hub_name,
            url,
            callback_base_url=eff_cb_base,
            allow_private_http=allow_priv_http,
            allow_private_network=allow_priv_net,
            on_complete=_on_complete,
            on_error=_on_error,
        )

    async def complete_http_oauth_callback(
        self,
        state: str,
        *,
        code: str = "",
        error: str = "",
        error_description: str = "",
        iss: str = "",
    ) -> tuple[int, str]:
        """Handle `/_local/oauth/callback` for a pending remote HTTP MCP OAuth 2.1 PKCE flow."""
        self._capture_loop()
        return await asyncio.to_thread(
            self._oauth_store.complete_pkce_callback,
            state,
            code=code,
            error=error,
            error_description=error_description,
            iss=iss,
        )

    async def clear_http_oauth(self, name: str) -> dict[str, Any]:
        """Revoke stored local OAuth tokens for a remote HTTP MCP server and close active HTTP session."""
        self._capture_loop()
        hub_name = validate_server_name(name)
        with self._config_lock:
            entry = self._servers.get(hub_name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            if entry.get("transport") != "http":
                raise ValueError(f"MCP server '{hub_name}' uses stdio transport and does not support OAuth")
        await self.stop_server(hub_name)
        cleared = await asyncio.to_thread(self._oauth_store.clear_server, hub_name)
        with self._config_lock:
            entry = self._servers.get(hub_name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.last_error = ""
            masked = self._mask_server_entry(hub_name, entry)
        self._emit_tools_changed()
        return {"ok": True, "cleared": cleared, "server": masked}

    @staticmethod
    def _estimate_tools_schema_chars(server_name: str, tools: Sequence[dict[str, Any]]) -> int:
        items: list[dict[str, Any]] = []
        for tdef in tools:
            if not isinstance(tdef, dict):
                continue
            raw_tname = str(tdef.get("name") or "").strip()
            if not raw_tname:
                continue
            desc = str(tdef.get("description") or "").strip()
            tagged_desc = f"[{server_name}] {desc}" if desc else f"[{server_name}] {raw_tname}"
            schema = tdef.get("inputSchema")
            if not isinstance(schema, dict):
                schema = {"type": "object", "properties": {}}
            item: dict[str, Any] = {
                "name": make_exposed_tool_name(server_name, raw_tname),
                "description": tagged_desc,
                "inputSchema": schema,
            }
            ann = tdef.get("annotations")
            if isinstance(ann, dict) and ann:
                item["annotations"] = ann
            items.append(item)
        if not items:
            return 0
        return len(json.dumps(items, ensure_ascii=False, separators=(",", ":")))

    def _optimize_modes_core(
        self,
        *,
        strategy: str = "smart",
        threshold: int = DEFAULT_OPTIMIZE_THRESHOLD,
        max_direct_total: int = DEFAULT_OPTIMIZE_MAX_DIRECT_TOTAL,
        max_direct_schema_chars: int = DEFAULT_OPTIMIZE_MAX_DIRECT_SCHEMA_CHARS,
    ) -> tuple[
        str,
        int,
        int,
        int,
        list[dict[str, Any]],
        list[tuple[str, dict[str, Any], str]],
        tuple[int, dict[str, Any]] | None,
    ]:
        strat = str(strategy or "smart").strip().lower()
        if strat not in ("smart", "all_catalog", "all_direct"):
            raise ValueError(f"Invalid optimize strategy {strategy!r}")
        lim = max(1, min(100, int(threshold)))
        budget = max(lim, min(100, int(max_direct_total)))
        max_schema = max(512, int(max_direct_schema_chars))
        changed: list[dict[str, Any]] = []
        prev_modes: list[tuple[str, dict[str, Any], str]] = []
        persist_item: tuple[int, dict[str, Any]] | None = None
        with self._config_lock:
            enabled_items = [
                (name, entry, len(entry.get("cached_tools", [])))
                for name, entry in self._servers.items()
                if entry.get("enabled", False)
            ]
            direct_used = 0
            order = sorted(enabled_items, key=lambda x: (x[2] == 0, x[2], x[0])) if strat == "smart" else enabled_items
            for name, entry, t_cnt in order:
                cur_mode = entry.get("mode", "direct")
                if strat == "all_catalog":
                    nxt = "catalog"
                elif strat == "all_direct":
                    nxt = "direct"
                else:
                    schema_chars = (
                        self._estimate_tools_schema_chars(name, entry.get("cached_tools", []))
                        if t_cnt > 0
                        else 0
                    )
                    if (
                        t_cnt > lim
                        or (t_cnt > 0 and schema_chars > max_schema)
                        or (t_cnt > 0 and direct_used + t_cnt > budget)
                    ):
                        nxt = "catalog"
                    else:
                        nxt = "direct"
                        direct_used += t_cnt
                if nxt != cur_mode:
                    prev_modes.append((name, entry, cur_mode))
                    entry["mode"] = nxt
                    changed.append({"name": name, "from": cur_mode, "to": nxt, "tool_count": t_cnt})
            if changed:
                self._rebuild_exposed_index_locked()
                persist_item = self._snapshot_config_for_persist_locked()
        return strat, lim, budget, max_schema, changed, prev_modes, persist_item

    def _rollback_optimize_modes_locked(
        self,
        prev_modes: list[tuple[str, dict[str, Any], str]],
    ) -> None:
        restored = False
        for name, entry, old_mode in prev_modes:
            if self._servers.get(name) is entry:
                entry["mode"] = old_mode
                restored = True
        if restored:
            self._rebuild_exposed_index_locked()

    def optimize_modes(
        self,
        *,
        strategy: str = "smart",
        threshold: int = DEFAULT_OPTIMIZE_THRESHOLD,
        max_direct_total: int = DEFAULT_OPTIMIZE_MAX_DIRECT_TOTAL,
        max_direct_schema_chars: int = DEFAULT_OPTIMIZE_MAX_DIRECT_SCHEMA_CHARS,
    ) -> dict[str, Any]:
        """Batch-optimize server modes (`smart`, `all_catalog`, or `all_direct`) to prevent cloud tool bloat."""
        strat, lim, budget, max_schema, changed, prev_modes, persist_item = self._optimize_modes_core(
            strategy=strategy,
            threshold=threshold,
            max_direct_total=max_direct_total,
            max_direct_schema_chars=max_direct_schema_chars,
        )
        if persist_item is not None:
            try:
                self._persist_config_snapshot_sync(*persist_item)
            except Exception:
                with self._config_lock:
                    self._rollback_optimize_modes_locked(prev_modes)
                raise
        if changed:
            self._emit_tools_changed()
        return {
            "ok": True,
            "strategy": strat,
            "threshold": lim,
            "max_direct_total": budget,
            "max_direct_schema_chars": max_schema,
            "changed_count": len(changed),
            "changed": changed,
            "summary": self.get_ui_summary(),
        }

    async def optimize_modes_async(
        self,
        *,
        strategy: str = "smart",
        threshold: int = DEFAULT_OPTIMIZE_THRESHOLD,
        max_direct_total: int = DEFAULT_OPTIMIZE_MAX_DIRECT_TOTAL,
        max_direct_schema_chars: int = DEFAULT_OPTIMIZE_MAX_DIRECT_SCHEMA_CHARS,
    ) -> dict[str, Any]:
        """Async variant of `optimize_modes` persisting config off the event loop."""
        self._capture_loop()
        strat, lim, budget, max_schema, changed, prev_modes, persist_item = self._optimize_modes_core(
            strategy=strategy,
            threshold=threshold,
            max_direct_total=max_direct_total,
            max_direct_schema_chars=max_direct_schema_chars,
        )
        if persist_item is not None:
            try:
                await self._persist_config_snapshot_async(*persist_item)
            except Exception:
                with self._config_lock:
                    self._rollback_optimize_modes_locked(prev_modes)
                raise
        if changed:
            self._emit_tools_changed()
        return {
            "ok": True,
            "strategy": strat,
            "threshold": lim,
            "max_direct_total": budget,
            "max_direct_schema_chars": max_schema,
            "changed_count": len(changed),
            "changed": changed,
            "summary": self.get_ui_summary(),
        }

    def get_init_summary(self) -> dict[str, Any]:
        """Lightweight handshake/spec summary acquiring ONLY `_config_lock` (skips masking & OAuth)."""
        with self._config_lock:
            servers: list[dict[str, Any]] = []
            enabled_count = 0
            for name, entry in self._servers.items():
                is_enabled = bool(entry.get("enabled", False))
                if is_enabled:
                    enabled_count += 1
                rt = self._runtimes.get(name)
                running = bool(rt and rt.is_running())
                t_cnt = len(entry.get("cached_tools") or ())
                servers.append(
                    {
                        "name": name,
                        "mode": entry.get("mode", "direct"),
                        "enabled": is_enabled,
                        "tools_count": t_cnt,
                        "tool_count": t_cnt,
                        "running": running,
                        "read_only": bool(entry.get("read_only", False)),
                        "transport": entry.get("transport", "stdio"),
                    }
                )
        return {
            "enabled": enabled_count > 0,
            "count": len(servers),
            "enabled_count": enabled_count,
            "servers": servers,
        }

    def get_ui_summary(self) -> dict[str, Any]:
        """Return UI-safe summary (`servers` with masked keys only, plus exposed vs total tool counts)."""
        with self._config_lock:
            servers = [self._mask_server_entry(name, entry) for name, entry in self._servers.items()]
            total_bridged = sum(
                len(entry.get("cached_tools", []))
                for entry in self._servers.values()
                if entry.get("enabled", False)
            )
            direct_tools = sum(
                len(entry.get("cached_tools", []))
                for entry in self._servers.values()
                if entry.get("enabled", False) and entry.get("mode") == "direct"
            )
            enabled_count = sum(1 for entry in self._servers.values() if entry.get("enabled", False))
            catalog_count = sum(
                1
                for entry in self._servers.values()
                if entry.get("enabled", False) and entry.get("mode") == "catalog"
            )
            exposed_hub = direct_tools + (3 if catalog_count > 0 else 0)
        return {
            "servers": servers,
            "total_bridged_tools": total_bridged,
            "direct_tools": direct_tools,
            "exposed_hub_tools": exposed_hub,
            "enabled_servers": enabled_count,
            "catalog_servers": catalog_count,
        }

    _EXT_MEMORY_SERVER_RE = re.compile(
        r"(?:^|[-_])(memory|mem0|openmemory|magpie|zep|supermemory|graphiti|basic-memory)(?:$|[-_])",
        re.IGNORECASE,
    )
    _EXT_MEMORY_TOOL_NAMES = frozenset(
        {
            "memory_search",
            "memory_save",
            "memory_forget",
            "memory_context",
            "add_memory",
            "search_memory",
            "search_memories",
            "save_memory",
            "store_memory",
            "recall_memory",
            "create_entities",
            "read_graph",
            "search_nodes",
        }
    )

    def detect_external_memory_servers(self) -> list[str]:
        """Return sorted names of enabled external Hub MCP servers that provide persistent memory."""
        found: list[str] = []
        with self._config_lock:
            items = [(name, dict(entry)) for name, entry in self._servers.items()]
        for name, entry in items:
            if not entry.get("enabled", False):
                continue
            if self._EXT_MEMORY_SERVER_RE.search(name):
                found.append(name)
                continue
            tools = entry.get("cached_tools") or []
            if any(
                isinstance(t, dict) and str(t.get("name") or "").strip().lower() in self._EXT_MEMORY_TOOL_NAMES
                for t in tools
            ):
                found.append(name)
        return sorted(set(found))

    # -----------------------------------------------------------------------
    # Tool Namespacing & Exposure (`direct` vs `catalog`)
    # -----------------------------------------------------------------------

    def _has_enabled_catalog_server(self) -> bool:
        with self._config_lock:
            return any(
                entry.get("enabled", False) and entry.get("mode") == "catalog"
                for entry in self._servers.values()
            )

    def list_exposed_tools(self, *, read_only: bool = False) -> list[dict[str, Any]]:
        """
        Build MCP `tools/list` entries for enabled bridged servers:
        - `direct` mode: `<server>__<tool>` (<=64 chars, skips mutating tools when `read_only=True`,
          preserving collision naming identical to `_exposed_index`).
        - `catalog` mode: if >=1 enabled server uses `catalog`, appends 3 compact meta-tools
          (`mcp_hub_search`, `mcp_hub_call_ro`, `mcp_hub_call`); when 0 servers use `catalog`, injects 0 meta-tools.
        """
        tools: list[dict[str, Any]] = []
        used_names: set[str] = set()
        has_catalog = False

        with self._config_lock:
            snapshot = [(n, dict(c)) for n, c in self._servers.items()]
            rev_index = dict(self._reverse_exposed_index)

        for server_name, srv_cfg in snapshot:
            if not srv_cfg.get("enabled", False):
                continue
            if srv_cfg.get("mode") == "catalog":
                has_catalog = True
                continue
            if srv_cfg.get("mode") != "direct":
                continue

            for tdef in srv_cfg.get("cached_tools", []):
                raw_tname = str(tdef.get("name") or "").strip()
                if not raw_tname:
                    continue
                exposed = rev_index.get((server_name, raw_tname))
                if not exposed:
                    exposed = make_exposed_tool_name(server_name, raw_tname)
                    if exposed in used_names:
                        h = hashlib.sha256(f"{server_name}\0{raw_tname}\0dup".encode("utf-8")).hexdigest()[:8]
                        exposed = f"{exposed[: 64 - 1 - len(h)]}_{h}"
                used_names.add(exposed)

                is_ro = _is_bridged_tool_readonly(srv_cfg, tdef)
                if read_only and not is_ro:
                    continue

                desc = str(tdef.get("description") or "").strip()
                tagged_desc = f"[{server_name}] {desc}" if desc else f"[{server_name}] {raw_tname}"
                schema = tdef.get("inputSchema")
                if not isinstance(schema, dict):
                    schema = {"type": "object", "properties": {}}

                ann = dict(tdef.get("annotations")) if isinstance(tdef.get("annotations"), dict) else {}
                if srv_cfg.get("read_only", False):
                    ann["readOnlyHint"] = True
                    ann["destructiveHint"] = False
                elif ann.get("readOnlyHint") is True:
                    ann["destructiveHint"] = False

                item: dict[str, Any] = {
                    "name": exposed,
                    "description": tagged_desc,
                    "inputSchema": schema,
                }
                if ann:
                    item["annotations"] = ann
                tools.append(item)

        if has_catalog:
            tools.append(
                {
                    "name": "mcp_hub_search",
                    "description": "Search catalog MCP tools by keyword/server (auto-inlines schema when <=6).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": {"type": "string", "default": ""},
                            "server": {"type": "string", "default": ""},
                            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                            "include_schema": {
                                "type": "boolean",
                                "description": "Omit=auto (<=6).",
                            },
                        },
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                }
            )
            tools.append(
                {
                    "name": "mcp_hub_call_ro",
                    "description": "Call 1 or sequential calls[] ({server?,tool,arguments?}) on read-only catalog MCP.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "server": {"type": "string"},
                            "tool": {"type": "string"},
                            "arguments": {"type": "object", "default": {}},
                            "calls": {"type": "array", "minItems": 1, "maxItems": 8, "items": {"type": "object"}},
                            "stop_on_error": {"type": "boolean", "default": True},
                            "wait_sec": {"type": "number", "minimum": 0, "maximum": 45},
                        },
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "openWorldHint": True,
                    },
                }
            )
            tools.append(
                {
                    "name": "mcp_hub_call",
                    "description": "Call 1 or sequential calls[] ({server?,tool,arguments?}) on catalog MCP (wait_sec=0 async).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "server": {"type": "string"},
                            "tool": {"type": "string"},
                            "arguments": {"type": "object", "default": {}},
                            "calls": {"type": "array", "minItems": 1, "maxItems": 8, "items": {"type": "object"}},
                            "stop_on_error": {"type": "boolean", "default": True},
                            "wait_sec": {"type": "number", "minimum": 0, "maximum": 45},
                        },
                        "additionalProperties": False,
                    },
                    "annotations": (
                        {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "openWorldHint": True,
                        }
                        if read_only
                        else {
                            "readOnlyHint": False,
                            "destructiveHint": True,
                            "openWorldHint": True,
                        }
                    ),
                }
            )

        return tools

    def estimate_all_direct_schema_chars(self, *, read_only: bool = False) -> int:
        """Estimate compact JSON schema size if all enabled Hub servers were exposed in direct mode."""
        direct_items: list[dict[str, Any]] = []
        with self._config_lock:
            for server_name in sorted(self._servers.keys()):
                srv_cfg = self._servers[server_name]
                if not srv_cfg.get("enabled", False):
                    continue
                for tdef in srv_cfg.get("cached_tools", []):
                    if not isinstance(tdef, dict):
                        continue
                    raw_tname = str(tdef.get("name") or "").strip()
                    if not raw_tname:
                        continue
                    if read_only and not _is_bridged_tool_readonly(srv_cfg, tdef):
                        continue
                    desc = str(tdef.get("description") or "").strip()
                    tagged_desc = f"[{server_name}] {desc}" if desc else f"[{server_name}] {raw_tname}"
                    schema = tdef.get("inputSchema")
                    if not isinstance(schema, dict):
                        schema = {"type": "object", "properties": {}}
                    item: dict[str, Any] = {
                        "name": make_exposed_tool_name(server_name, raw_tname),
                        "description": tagged_desc,
                        "inputSchema": schema,
                    }
                    ann = tdef.get("annotations")
                    if isinstance(ann, dict) and ann:
                        item["annotations"] = ann
                    direct_items.append(item)
        if not direct_items:
            return 0
        return len(json.dumps(direct_items, ensure_ascii=False, separators=(",", ":")))

    def search_tools(
        self,
        query: str = "",
        server: str = "",
        limit: int = 25,
        *,
        read_only: bool = False,
        include_schema: bool | str | None = None,
    ) -> dict[str, Any]:
        """Search enabled bridged tools across catalog and direct servers."""
        q_norm = str(query or "").strip().lower()
        terms = [t for t in q_norm.split() if t]
        server_filter = str(server or "").strip()
        try:
            lim = max(1, min(100, int(limit)))
        except (TypeError, ValueError):
            lim = 25
        auto_mode = include_schema is None or (
            isinstance(include_schema, str) and include_schema.strip().lower() == "auto"
        )
        explicit_inc = False if auto_mode else bool(include_schema)

        with self._config_lock:
            ordered = sorted(
                self._servers.items(),
                key=lambda kv: (0 if kv[1].get("mode") == "catalog" else 1, kv[0]),
            )
            snapshot = [(n, dict(c)) for n, c in ordered]
            rev_index = dict(self._reverse_exposed_index)

        raw_matches: list[tuple[str, dict[str, Any], str, bool, str, dict[str, Any]]] = []
        for srv_name, srv_cfg in snapshot:
            if not srv_cfg.get("enabled", False):
                continue
            if server_filter and srv_name != server_filter:
                continue
            for tdef in srv_cfg.get("cached_tools", []):
                raw_tname = str(tdef.get("name") or "").strip()
                if not raw_tname:
                    continue
                is_ro = _is_bridged_tool_readonly(srv_cfg, tdef)
                if read_only and not is_ro:
                    continue
                desc = str(tdef.get("description") or "")
                haystack = f"{srv_name} {raw_tname} {desc}".lower()
                if terms and not all(term in haystack for term in terms):
                    continue
                schema = tdef.get("inputSchema")
                if not isinstance(schema, dict):
                    schema = {"type": "object", "properties": {}}
                raw_matches.append((srv_name, srv_cfg, raw_tname, is_ro, desc, schema))

        exact_lookup = bool(server_filter and q_norm) and any(
            m[2].lower() == q_norm for m in raw_matches
        )
        if auto_mode:
            auto_inline_all = 0 < len(raw_matches) <= AUTO_INLINE_SCHEMA_MAX_MATCHES
            if exact_lookup and not auto_inline_all:
                raw_matches.sort(key=lambda m: (0 if m[2].lower() == q_norm else 1))
            inc_schema = auto_inline_all or exact_lookup
        else:
            auto_inline_all = False
            inc_schema = explicit_inc

        returned: list[dict[str, Any]] = []
        for srv_name, srv_cfg, raw_tname, is_ro, desc, schema in raw_matches[:lim]:
            raw_req = schema.get("required")
            required_args = (
                [str(r) for r in raw_req if isinstance(r, str)]
                if isinstance(raw_req, list)
                else []
            )
            if explicit_inc:
                disp_desc = desc
                item_schema: dict[str, Any] | None = schema
            elif auto_mode:
                disp_desc = (desc[:197] + "...") if len(desc) > 200 else desc
                inline_this = auto_inline_all or (exact_lookup and raw_tname.lower() == q_norm)
                item_schema = _compact_input_schema(schema) if inline_this else None
            else:
                disp_desc = (desc[:197] + "...") if len(desc) > 200 else desc
                item_schema = None

            entry: dict[str, Any] = {
                "name": raw_tname,
                "tool": raw_tname,
                "server": srv_name,
                "mode": srv_cfg.get("mode", "direct"),
                "read_only": is_ro,
                "description": disp_desc,
                "required_args": required_args,
            }
            if srv_cfg.get("mode") == "direct":
                entry["exposed_name"] = rev_index.get((srv_name, raw_tname)) or make_exposed_tool_name(
                    srv_name, raw_tname
                )
            if item_schema is not None:
                entry["inputSchema"] = item_schema
            returned.append(entry)

        return {
            "ok": True,
            "total_matches": len(raw_matches),
            "returned": len(returned),
            "include_schema": inc_schema,
            "tools": returned,
        }

    def _search_catalog_tools(
        self,
        arguments: dict[str, Any],
        *,
        read_only: bool,
        include_structured_content: bool = True,
    ) -> dict[str, Any]:
        query = str(arguments.get("query") or "")
        server_filter = str(arguments.get("server") or "")
        try:
            limit = max(1, min(100, int(arguments.get("limit", 25))))
        except (TypeError, ValueError):
            limit = 25
        raw_inc = arguments.get("include_schema", None)
        if raw_inc is None or (isinstance(raw_inc, str) and raw_inc.strip().lower() == "auto"):
            include_schema: bool | None = None
        else:
            include_schema = bool(raw_inc)
        data = self.search_tools(
            query,
            server=server_filter,
            limit=limit,
            read_only=read_only,
            include_schema=include_schema,
        )
        out: dict[str, Any] = {
            "content": [{"type": "text", "text": json.dumps(data, separators=(",", ":"), ensure_ascii=False)}],
            "isError": False,
        }
        if include_structured_content:
            out["structuredContent"] = data
        return out

    def is_bridged_tool_readonly(self, name: str, arguments: dict[str, Any] | None = None) -> bool:
        """
        Fail-closed read-only check for dynamically exposed Hub tools and Hub meta-tools.

        Returns True ONLY when the resolved enabled server + cached tool definition is explicitly
        confirmed read-only by `_is_bridged_tool_readonly(cfg, tool_def)` (or `mcp_hub_search` /
        `mcp_hub_call_ro` when at least one catalog server is enabled, since `mcp_hub_call_ro`
        unconditionally enforces fail-closed read-only execution). Unknown, disabled, uncached, or
        mutating tools strictly return False.
        """
        tname = str(name or "").strip()
        if not tname:
            return False

        if tname in ("mcp_hub_search", "mcp_hub_call_ro"):
            return self._has_enabled_catalog_server()

        with self._config_lock:
            if tname == "mcp_hub_call":
                has_cat = any(
                    bool(entry.get("enabled", False)) and entry.get("mode") == "catalog"
                    for entry in self._servers.values()
                )
                if not has_cat or not isinstance(arguments, dict):
                    return False
                if "calls" in arguments and arguments.get("calls") is not None:
                    if str(arguments.get("tool") or "").strip():
                        return False
                    raw_calls = arguments.get("calls")
                    if not isinstance(raw_calls, list) or not (1 <= len(raw_calls) <= 8):
                        return False
                    default_srv = str(arguments.get("server") or "").strip()
                    for step in raw_calls:
                        if not isinstance(step, dict):
                            return False
                        step_srv = str(step.get("server") or default_srv).strip()
                        step_tool = str(step.get("tool") or "").strip()
                        if not step_srv or not step_tool:
                            return False
                        step_cfg = self._servers.get(step_srv)
                        if not isinstance(step_cfg, dict) or not step_cfg.get("enabled", False):
                            return False
                        step_tdef = next(
                            (
                                t
                                for t in step_cfg.get("cached_tools", [])
                                if isinstance(t, dict) and str(t.get("name")) == step_tool
                            ),
                            None,
                        )
                        if step_tdef is None or not _is_bridged_tool_readonly(step_cfg, step_tdef):
                            return False
                    return True
                srv_name = str(arguments.get("server") or "").strip()
                raw_tool = str(arguments.get("tool") or "").strip()
                if not srv_name or not raw_tool:
                    return False
            else:
                target = self._exposed_index.get(tname)
                if target is None:
                    return False
                srv_name, raw_tool = target

            srv_cfg = self._servers.get(srv_name)
            if not isinstance(srv_cfg, dict) or not srv_cfg.get("enabled", False):
                return False
            tool_def = next(
                (t for t in srv_cfg.get("cached_tools", []) if isinstance(t, dict) and str(t.get("name")) == raw_tool),
                None,
            )
            if tool_def is None:
                return False
            return bool(_is_bridged_tool_readonly(srv_cfg, tool_def))

    async def handle_meta_or_bridged_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_only: bool = False,
        writes_paused: bool = False,
        include_structured_content: bool = True,
    ) -> tuple[bool, dict[str, Any] | None]:
        """Dispatch `mcp_hub_search`, `mcp_hub_call_ro`, `mcp_hub_call`, or a `direct`-mode `<server>__<tool>`."""
        self._capture_loop()
        args = arguments if isinstance(arguments, dict) else {}

        if name == "mcp_hub_search":
            if not self._has_enabled_catalog_server():
                return False, None
            return True, self._search_catalog_tools(
                args,
                read_only=read_only,
                include_structured_content=include_structured_content,
            )

        if name in ("mcp_hub_call", "mcp_hub_call_ro"):
            if not self._has_enabled_catalog_server():
                return False, None
            wait_opt: float | None = None
            if "wait_sec" in args and args["wait_sec"] is not None:
                try:
                    w_val = float(args["wait_sec"])
                    if isinstance(args["wait_sec"], bool) or w_val != w_val or w_val < 0.0:
                        raise ValueError()
                    wait_opt = min(45.0, w_val)
                except (TypeError, ValueError):
                    return True, self._make_error_result(400, "'wait_sec' must be a number in 0..45")
            is_ro_meta = name == "mcp_hub_call_ro"
            if "calls" in args and args.get("calls") is not None:
                if str(args.get("tool") or "").strip():
                    return True, self._make_error_result(
                        400, f"{name}: pass either 'tool' (single call) or 'calls' (sequential batch), not both"
                    )
                raw_calls = args.get("calls")
                if not isinstance(raw_calls, list) or not (1 <= len(raw_calls) <= 8):
                    return True, self._make_error_result(
                        400, f"{name} 'calls' must be a non-empty list of 1..8 sequential call objects"
                    )
                if len(raw_calls) > 1 and wait_opt == 0.0:
                    return True, self._make_error_result(
                        400, f"{name} 'wait_sec=0' async fire-and-forget is not supported with multi-step 'calls'"
                    )
                raw_stop = args.get("stop_on_error", True)
                if not isinstance(raw_stop, bool):
                    return True, self._make_error_result(400, "'stop_on_error' must be a boolean")
                stop_on_error = raw_stop
                default_srv = str(args.get("server") or "").strip()
                eff_ro_batch = True if is_ro_meta else read_only

                plan: list[tuple[str, str, dict[str, Any]]] = []
                with self._config_lock:
                    for idx, step in enumerate(raw_calls):
                        if not isinstance(step, dict):
                            return True, self._make_error_result(400, f"{name} calls[{idx}] must be an object")
                        step_srv = str(step.get("server") or default_srv).strip()
                        step_tool = str(step.get("tool") or "").strip()
                        step_args = step.get("arguments")
                        if step_args is None:
                            step_args = {}
                        if not step_srv or not step_tool or not isinstance(step_args, dict):
                            return True, self._make_error_result(
                                400,
                                f"{name} calls[{idx}] requires non-empty 'server' (or top-level default 'server'), 'tool', and object 'arguments'",
                            )
                        srv_cfg = self._servers.get(step_srv)
                        if srv_cfg is None:
                            return True, self._make_error_result(
                                404, f"Unknown MCP server: {step_srv}", server=step_srv, tool=step_tool
                            )
                        if not srv_cfg.get("enabled", False):
                            return True, self._make_error_result(
                                403, f"MCP server '{step_srv}' is disabled", server=step_srv, tool=step_tool
                            )
                        if eff_ro_batch or writes_paused:
                            tool_def = next(
                                (
                                    t
                                    for t in srv_cfg.get("cached_tools", [])
                                    if isinstance(t, dict) and str(t.get("name")) == step_tool
                                ),
                                None,
                            )
                            if not _is_bridged_tool_readonly(srv_cfg, tool_def):
                                if is_ro_meta and not read_only:
                                    return True, self._make_error_result(
                                        403,
                                        f"mcp_hub_call_ro only permits confirmed read-only tools; '{step_srv}/{step_tool}' at calls[{idx}] is blocked (use mcp_hub_call for mutating tools)",
                                        server=step_srv,
                                        tool=step_tool,
                                    )
                                if eff_ro_batch:
                                    return True, self._make_error_result(
                                        403,
                                        f"Gateway is in read-only mode; bridged tool '{step_srv}/{step_tool}' at calls[{idx}] is blocked",
                                        server=step_srv,
                                        tool=step_tool,
                                    )
                                return True, self._make_error_result(
                                    423,
                                    f"Writes are currently paused from the local console; bridged tool '{step_srv}/{step_tool}' at calls[{idx}] is blocked",
                                    server=step_srv,
                                    tool=step_tool,
                                )
                        plan.append((step_srv, step_tool, step_args))

                max_batch_budget = 45.0
                if wait_opt is not None:
                    total_budget = max(0.0, min(max_batch_budget, wait_opt))
                else:
                    total_budget = max(0.05, min(max_batch_budget, self.sync_grace_sec * len(plan)))
                batch_deadline = time.monotonic() + total_budget

                step_results: list[dict[str, Any]] = []
                media_blocks: list[dict[str, Any]] = []
                succeeded_cnt = 0
                failed_cnt = 0
                stopped_early = False
                failed_index: int | None = None
                promoted_job_id: str | None = None
                promoted_index: int | None = None
                promoted_hint: str = ""

                for idx, (step_srv, step_tool, step_args) in enumerate(plan):
                    rem = max(0.0, batch_deadline - time.monotonic())
                    step_wait = rem if wait_opt is not None else min(self.sync_grace_sec, rem)
                    sres = await self.call_tool(
                        step_tool,
                        step_args,
                        read_only=eff_ro_batch,
                        writes_paused=writes_paused,
                        server_name=step_srv,
                        wait_sec=step_wait,
                        _ro_meta_call=(is_ro_meta and not read_only),
                    )
                    step_sc = sres.get("structuredContent")
                    is_promoted = isinstance(step_sc, dict) and bool(step_sc.get("promoted_to_async"))
                    step_err = bool(sres.get("isError", False))
                    if step_err:
                        failed_cnt += 1
                        if failed_index is None:
                            failed_index = idx
                    elif not is_promoted:
                        succeeded_cnt += 1

                    texts: list[str] = []
                    for blk in sres.get("content") or []:
                        if not isinstance(blk, dict):
                            continue
                        if blk.get("type") == "text" and isinstance(blk.get("text"), str):
                            texts.append(blk["text"])
                        elif blk.get("type") != "text":
                            media_blocks.append(blk)
                    joined_txt = "\n".join(texts)
                    parsed_val: Any = joined_txt
                    if len(texts) == 1:
                        try:
                            parsed_val = json.loads(texts[0])
                        except Exception:
                            parsed_val = texts[0]

                    entry_out: dict[str, Any] = {
                        "index": idx,
                        "server": step_srv,
                        "tool": step_tool,
                        "ok": not step_err,
                        "output": parsed_val,
                    }
                    if is_promoted and isinstance(step_sc, dict):
                        entry_out["promoted_to_async"] = True
                        if step_sc.get("job_id"):
                            entry_out["job_id"] = str(step_sc["job_id"])
                    if "structuredContent" in sres:
                        entry_out["structuredContent"] = sres["structuredContent"]
                    step_results.append(entry_out)

                    if is_promoted and isinstance(step_sc, dict):
                        promoted_job_id = str(step_sc.get("job_id") or "")
                        promoted_index = idx
                        promoted_hint = str(step_sc.get("hint") or "")
                        stopped_early = idx < (len(plan) - 1)
                        break

                    if step_err and stop_on_error:
                        stopped_early = idx < (len(plan) - 1)
                        break

                batch_summary: dict[str, Any] = {
                    "ok": failed_cnt == 0,
                    "count": len(plan),
                    "executed": len(step_results),
                    "succeeded": succeeded_cnt,
                    "stopped_early": stopped_early,
                    "results": step_results,
                }
                if promoted_job_id is not None:
                    batch_summary["promoted_to_async"] = True
                    batch_summary["promoted_index"] = promoted_index
                    batch_summary["job_id"] = promoted_job_id
                    if promoted_hint:
                        batch_summary["hint"] = promoted_hint
                if failed_index is not None:
                    batch_summary["failed_index"] = failed_index
                out_batch: dict[str, Any] = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(batch_summary, ensure_ascii=False, separators=(",", ":")),
                        },
                        *media_blocks,
                    ],
                    "isError": failed_cnt > 0,
                }
                if include_structured_content:
                    out_batch["structuredContent"] = batch_summary
                return True, out_batch

            srv = str(args.get("server") or "").strip()
            tool = str(args.get("tool") or "").strip()
            targs = args.get("arguments")
            if targs is None:
                targs = {}
            if not srv or not tool or not isinstance(targs, dict):
                return True, self._make_error_result(
                    400,
                    f"{name} requires non-empty string 'server', 'tool', and object 'arguments' (or sequential 'calls')",
                )
            res = await self.call_tool(
                tool,
                targs,
                read_only=True if is_ro_meta else read_only,
                writes_paused=writes_paused,
                server_name=srv,
                wait_sec=wait_opt,
                _ro_meta_call=(is_ro_meta and not read_only),
            )
            return True, res

        with self._config_lock:
            target = self._exposed_index.get(name)
        if target is None:
            return False, None

        srv_name, raw_tool = target
        res = await self.call_tool(
            raw_tool,
            args,
            read_only=read_only,
            writes_paused=writes_paused,
            server_name=srv_name,
        )
        return True, res

    # -----------------------------------------------------------------------
    # Backward-Compatible Stdio Helper Delegates & Lifecycle Control
    # -----------------------------------------------------------------------

    def _build_child_env(self, server_cfg: dict[str, Any]) -> dict[str, str]:
        return self._stdio_transport.build_child_env(server_cfg)

    def _resolve_child_cwd(self, server_cfg: dict[str, Any]) -> str:
        return self._stdio_transport.resolve_child_cwd(server_cfg)

    def _build_roots_list(self, server_name: str) -> list[dict[str, str]]:
        return self._stdio_transport.build_roots_list(server_name)

    def _effective_idle_timeout_sec(self, name: str, srv_cfg: dict[str, Any] | None) -> float:
        base = self.idle_timeout_sec
        if not isinstance(srv_cfg, dict) or srv_cfg.get("transport", "stdio") != "stdio":
            return base
        low_name = name.strip().lower()
        if low_name in ("chrome-devtools", "playwright") or "chrome-devtools" in low_name or "playwright" in low_name:
            return min(base, self.browser_idle_timeout_sec)
        cmd_args = " ".join(
            [str(srv_cfg.get("command") or ""), *(str(a) for a in (srv_cfg.get("args") or ()))]
        ).lower()
        if "chrome-devtools-mcp" in cmd_args or "@playwright/mcp" in cmd_args or "playwright-mcp" in cmd_args:
            return min(base, self.browser_idle_timeout_sec)
        return base

    def _touch_warm_stdio_lru(self, name: str) -> None:
        with self._config_lock:
            entry = self._servers.get(name)
            if (
                entry is not None
                and entry.get("transport", "stdio") == "stdio"
                and not entry.get("keep_alive", False)
            ):
                self._warm_stdio_lru[name] = time.monotonic()
                self._warm_stdio_lru.move_to_end(name)
            else:
                self._warm_stdio_lru.pop(name, None)

    def _discard_warm_stdio_lru(self, name: str) -> None:
        with self._config_lock:
            self._warm_stdio_lru.pop(name, None)

    async def _stop_if_evictable_warm(self, name: str) -> bool:
        """Stop an idle non-keep_alive warm stdio runtime under `lifecycle_lock` without interrupting RPCs."""
        rt = self._runtimes.get(name)
        if rt is None:
            self._discard_warm_stdio_lru(name)
            return False
        async with rt.lifecycle_lock:
            if rt.transport != "stdio" or not rt.is_running():
                self._discard_warm_stdio_lru(name)
                return False
            with self._config_lock:
                srv_cfg = self._servers.get(name)
                keep_alive = bool(srv_cfg.get("keep_alive", False)) if srv_cfg else False
            if keep_alive:
                self._discard_warm_stdio_lru(name)
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            await self._terminate_process(rt)
            return True

    async def _evict_warm_stdio_excess(self, *, exclude: str | None = None) -> list[str]:
        """Evict oldest idle non-keep_alive warm stdio servers whenever running warm count exceeds `max_warm_stdio`."""
        with self._config_lock:
            for nm in list(self._warm_stdio_lru.keys()):
                rt_i = self._runtimes.get(nm)
                cfg_i = self._servers.get(nm)
                if (
                    rt_i is None
                    or rt_i.transport != "stdio"
                    or not rt_i.is_running()
                    or (cfg_i is not None and cfg_i.get("keep_alive", False))
                ):
                    self._warm_stdio_lru.pop(nm, None)
            lru_order = list(self._warm_stdio_lru.keys())

        excess = len(lru_order) - self.max_warm_stdio
        if excess <= 0:
            return []
        evicted: list[str] = []
        for nm in lru_order:
            if self.max_warm_stdio > 0 and exclude and nm == exclude:
                continue
            try:
                stopped = await self._stop_if_evictable_warm(nm)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.debug("Warm-pool LRU eviction failed for %s: %s", nm, exc)
                stopped = False
            if stopped:
                evicted.append(nm)
                excess -= 1
                if excess <= 0:
                    break
        return evicted

    async def invalidate_workspace_runtimes(self, *, force_all_stdio: bool = False) -> list[str]:
        """Stop idle stdio runtimes whose workspace/env `launch_fp` drifted or that sit in the warm-pool."""
        self._capture_loop()
        stopped: list[str] = []
        for name, rt in list(self._runtimes.items()):
            if rt.transport != "stdio" or not rt.is_running():
                continue
            srv_cfg = self._get_server_cfg_snapshot(name)
            cur_fp = self._stdio_transport.compute_launch_fingerprint(srv_cfg) if srv_cfg is not None else ""
            keep_alive = bool(srv_cfg.get("keep_alive", False)) if srv_cfg is not None else False
            drifted = srv_cfg is None or rt.launch_fp != cur_fp
            if not (force_all_stdio or drifted or not keep_alive):
                continue
            async with rt.lifecycle_lock:
                if rt.transport != "stdio" or not rt.is_running():
                    continue
                if rt.pending or rt.active_calls > 0:
                    # Preserve active RPC; stale rt.launch_fp forces clean restart on next call
                    continue
                await self._terminate_process(rt)
                stopped.append(name)
        return stopped

    def schedule_invalidate_workspace_runtimes(self) -> bool:
        """Thread-safe trigger for `ui_bridge.py` when `workspace_root` or `security_profile` changes."""
        if self._closed:
            return False
        has_running_stdio = any(
            rt.transport == "stdio" and rt.is_running()
            for rt in list(self._runtimes.values())
        )
        if not has_running_stdio:
            return False

        cur_loop: asyncio.AbstractEventLoop | None = None
        try:
            cur_loop = asyncio.get_running_loop()
            if self._loop is None or self._loop.is_closed():
                self._loop = cur_loop
        except RuntimeError:
            cur_loop = None

        target_loop = self._loop if (self._loop is not None and not self._loop.is_closed()) else None
        if cur_loop is not None and (target_loop is None or target_loop is cur_loop):
            cur_loop.create_task(
                self.invalidate_workspace_runtimes(),
                name="mcp-hub-invalidate-workspace",
            )
            return True

        if target_loop is not None and target_loop.is_running():
            coro = self.invalidate_workspace_runtimes()
            try:
                target_loop.call_soon_threadsafe(asyncio.ensure_future, coro)
                return True
            except RuntimeError:
                coro.close()
        return False

    def _ensure_reaper_running(self) -> None:
        if self._closed:
            return
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return
        self._reaper_task = loop.create_task(self._idle_reaper_loop(), name="mcp-hub-idle-reaper")

    async def _idle_reaper_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(self.reap_interval_sec)
                now = time.monotonic()
                to_reap: list[str] = []
                with self._config_lock:
                    cfg_snapshot = {k: dict(v) for k, v in self._servers.items()}
                for name, rt in list(self._runtimes.items()):
                    if not rt.is_running():
                        continue
                    srv_cfg = cfg_snapshot.get(name)
                    if srv_cfg and srv_cfg.get("keep_alive", False):
                        continue
                    if rt.pending or rt.active_calls > 0:
                        continue
                    eff_idle = self._effective_idle_timeout_sec(name, srv_cfg)
                    if rt.last_used > 0 and (now - rt.last_used) >= eff_idle:
                        to_reap.append(name)
                for name in to_reap:
                    try:
                        await asyncio.shield(self._stop_if_idle(name))
                    except asyncio.CancelledError:
                        return
                    except Exception as exc:
                        log.debug("Idle reap failed for %s: %s", name, exc)
                try:
                    await asyncio.shield(self._evict_warm_stdio_excess())
                except asyncio.CancelledError:
                    return
                except Exception as exc:
                    log.debug("Warm-pool LRU reap failed: %s", exc)
        except asyncio.CancelledError:
            return

    def _record_crash(self, rt: _ServerRuntime, gen: int, reason: str) -> None:
        if rt.stopping or rt.crash_recorded_gen >= gen:
            return
        rt.crash_recorded_gen = gen
        now = time.monotonic()
        extra_secrets = self._collect_secret_values(rt.name)
        redacted_reason = self._redact_text(reason, extra_secrets)
        rt.last_error = redacted_reason
        rt.restart_timestamps.append(now)
        while rt.restart_timestamps and (now - rt.restart_timestamps[0]) > CRASH_WINDOW_SEC:
            rt.restart_timestamps.popleft()
        if len(rt.restart_timestamps) >= MAX_RESTARTS_PER_WINDOW:
            rt.circuit_open_until = now + CRASH_WINDOW_SEC
            rt.last_error = (
                f"Circuit breaker open after {len(rt.restart_timestamps)} crashes in 5m: {redacted_reason}"
            )

    async def _stop_runtime_async(self, name: str) -> bool:
        """Internal async stop target used by cross-thread scheduling."""
        return await self.stop_server(name)

    def _schedule_stop_runtime(self, name: str) -> None:
        rt = self._runtimes.get(name)
        if rt is None or not (rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None):
            return

        cur_loop: asyncio.AbstractEventLoop | None = None
        try:
            cur_loop = asyncio.get_running_loop()
            if self._loop is None or self._loop.is_closed():
                self._loop = cur_loop
        except RuntimeError:
            cur_loop = None

        target_loop = rt.loop if (rt.loop is not None and not rt.loop.is_closed()) else self._loop
        if cur_loop is not None and (target_loop is None or target_loop is cur_loop):
            cur_loop.create_task(self._stop_runtime_async(name), name=f"mcp-hub-stop-{name}")
            return

        if target_loop is not None and not target_loop.is_closed() and target_loop.is_running():
            coro = self._stop_runtime_async(name)
            try:
                target_loop.call_soon_threadsafe(asyncio.ensure_future, coro)
                return
            except RuntimeError:
                coro.close()

        pid = rt.pid
        if pid:
            try:
                self._kill_tree_fn(pid)
            except Exception:
                pass

    async def _terminate_process(self, rt: _ServerRuntime) -> None:
        """Delegate teardown to the active runtime's transport."""
        self._discard_warm_stdio_lru(rt.name)
        rt.launch_fp = ""
        transport = self._transports.get(rt.transport) or self._stdio_transport
        await transport.stop(rt)

    async def stop_server(self, name: str) -> bool:
        """Gracefully stop a running bridged MCP server."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            was_running = (
                rt.is_running()
                or rt.stdout_task is not None
                or rt.stderr_task is not None
                or rt.tools_refresh_task is not None
            )
            await self._terminate_process(rt)
            return was_running

    async def _stop_if_idle(self, name: str) -> bool:
        """Stop server ONLY if still idle with no pending/active RPCs, verified inside `lifecycle_lock`."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            if not rt.is_running():
                return False
            with self._config_lock:
                srv_cfg = self._servers.get(name)
                srv_cfg_copy = dict(srv_cfg) if isinstance(srv_cfg, dict) else None
                keep_alive = bool(srv_cfg_copy.get("keep_alive", False)) if srv_cfg_copy else False
            if keep_alive:
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            now = time.monotonic()
            eff_idle = self._effective_idle_timeout_sec(name, srv_cfg_copy)
            if rt.last_used <= 0 or (now - rt.last_used) < eff_idle:
                return False
            await self._terminate_process(rt)
            return True

    async def _stop_if_unused(self, name: str, *, expected_gen: int | None = None) -> bool:
        """Stop temporary probe server ONLY if no active/pending RPCs are in-flight, inside `lifecycle_lock`."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            if expected_gen is not None and rt.generation != expected_gen:
                return False
            if not (rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None):
                return False
            with self._config_lock:
                srv_cfg = self._servers.get(name)
                keep_alive = bool(srv_cfg.get("keep_alive", False)) if srv_cfg else False
            if keep_alive:
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            await self._terminate_process(rt)
            return True

    async def close_all(self) -> None:
        """Shut down idle reaper, prewarm task, background jobs, and all transports cleanly."""
        self._capture_loop()
        self._closed = True
        prewarm = self._prewarm_task
        self._prewarm_task = None
        if prewarm is not None and not prewarm.done():
            prewarm.cancel()
            await asyncio.gather(prewarm, return_exceptions=True)
        reaper = self._reaper_task
        self._reaper_task = None
        if reaper is not None and not reaper.done():
            reaper.cancel()
            await asyncio.gather(reaper, return_exceptions=True)

        running_tasks: list[asyncio.Task[Any]] = []
        for job in list(self._hub_jobs.values()):
            if job.task is not None and not job.task.done():
                job.status = "cancelled"
                job.finished_at = time.time()
                job.error = "Gateway shutting down"
                job.done_event.set()
                job.task.cancel()
                running_tasks.append(job.task)
        if running_tasks:
            await asyncio.gather(*running_tasks, return_exceptions=True)

        names = list(self._runtimes.keys())
        if names:
            await asyncio.gather(*(self.stop_server(n) for n in names), return_exceptions=True)

        for transport in self._transports.values():
            try:
                await transport.close_all()
            except Exception:
                pass
        await asyncio.to_thread(self._oauth_store.close_all)

    async def _fetch_tools_list(
        self,
        rt: _ServerRuntime,
        *,
        timeout_sec: float,
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_TOOLS_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            resp = await self._send_rpc(rt, "tools/list", params, timeout_sec=timeout_sec)
            if "error" in resp:
                err_obj = resp["error"]
                err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
                raise RuntimeError(f"tools/list error: {err_msg}")
            res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
            batch = res.get("tools")
            if isinstance(batch, list):
                collected.extend(t for t in batch if isinstance(t, dict))
            next_cursor = res.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor.strip():
                cursor = next_cursor.strip()
            else:
                break
        extra_secrets = self._collect_secret_values(rt.name)
        redacted_tools = self._redact_value(collected, extra_secrets)
        return _normalize_cached_tools(redacted_tools)

    def _prepare_replace_cached_tools_locked(
        self,
        name: str,
        normalized: list[dict[str, Any]],
        *,
        probed_at: float,
        current_mtime: float | None,
        auto_switch_catalog: bool = False,
    ) -> tuple[bool, tuple[int, dict[str, Any]] | None, dict[str, Any] | None]:
        """Atomically stage one server's cached tools/mode update in memory under `_config_lock`.

        Zero disk or stat I/O occurs while holding `_config_lock`. Caller must persist the
        returned `persist_item` outside `_config_lock` and call `_rollback_cached_tools_locked`
        if persistence fails. Identical lists produce zero tools-changed churn (and zero disk
        writes unless TTL/mtime freshness needs advancing or `auto_switch_catalog` changed mode).
        """
        entry = self._servers.get(name)
        if entry is None:
            raise KeyError(f"Unknown MCP server: {name}")
        previous_mode = entry.get("mode")
        previous_tools = entry.get("cached_tools", [])
        previous_updated_at = entry.get("cached_tools_updated_at")
        previous_mtime = entry.get("cached_tools_source_mtime")

        if auto_switch_catalog:
            cache_changed = previous_tools != normalized
            entry["mode"] = "catalog"
            if cache_changed:
                entry["cached_tools"] = normalized
                entry["cached_tools_updated_at"] = probed_at
                if current_mtime is not None:
                    entry["cached_tools_source_mtime"] = current_mtime
            self._rebuild_exposed_index_locked()
            persist_item = self._snapshot_config_for_persist_locked()
            rollback_info = {
                "entry": entry,
                "mode": previous_mode,
                "tools": previous_tools,
                "updated_at": previous_updated_at,
                "mtime": previous_mtime,
                "rebuilt_index": True,
            }
            return cache_changed, persist_item, rollback_info

        if previous_tools == normalized:
            mtime_drifted = (
                current_mtime is not None
                and isinstance(previous_mtime, (int, float))
                and not isinstance(previous_mtime, bool)
                and abs(current_mtime - float(previous_mtime)) > 1e-3
            )
            ttl_expired = (
                self.cache_ttl_sec > 0.0
                and isinstance(previous_updated_at, (int, float))
                and not isinstance(previous_updated_at, bool)
                and (probed_at - float(previous_updated_at)) >= self.cache_ttl_sec
            )
            if mtime_drifted or ttl_expired:
                entry["cached_tools_updated_at"] = probed_at
                if current_mtime is not None:
                    entry["cached_tools_source_mtime"] = current_mtime
                persist_item = self._snapshot_config_for_persist_locked()
                rollback_info = {
                    "entry": entry,
                    "mode": previous_mode,
                    "tools": previous_tools,
                    "updated_at": previous_updated_at,
                    "mtime": previous_mtime,
                    "rebuilt_index": False,
                }
                return False, persist_item, rollback_info
            return False, None, None

        entry["cached_tools"] = normalized
        entry["cached_tools_updated_at"] = probed_at
        if current_mtime is not None:
            entry["cached_tools_source_mtime"] = current_mtime
        self._rebuild_exposed_index_locked()
        persist_item = self._snapshot_config_for_persist_locked()
        rollback_info = {
            "entry": entry,
            "mode": previous_mode,
            "tools": previous_tools,
            "updated_at": previous_updated_at,
            "mtime": previous_mtime,
            "rebuilt_index": True,
        }
        return True, persist_item, rollback_info

    def _rollback_cached_tools_locked(
        self,
        name: str,
        rollback_info: dict[str, Any] | None,
    ) -> None:
        if rollback_info is None:
            return
        entry = self._servers.get(name)
        if entry is not rollback_info["entry"]:
            return
        entry["mode"] = rollback_info["mode"]
        entry["cached_tools"] = rollback_info["tools"]
        entry["cached_tools_updated_at"] = rollback_info["updated_at"]
        entry["cached_tools_source_mtime"] = rollback_info["mtime"]
        if rollback_info.get("rebuilt_index"):
            self._rebuild_exposed_index_locked()

    def _schedule_tools_refresh(self, rt: _ServerRuntime, gen: int) -> None:
        if self._closed or rt.stopping or rt.generation != gen:
            return
        rt.tools_refresh_pending = True
        if rt.tools_refresh_task is not None and not rt.tools_refresh_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return
        rt.tools_refresh_task = loop.create_task(
            self._debounced_refresh_tools(rt, gen),
            name=f"mcp-hub-refresh-{rt.name}",
        )

    async def _debounced_refresh_tools(self, rt: _ServerRuntime, gen: int) -> None:
        try:
            while rt.tools_refresh_pending and not self._closed and not rt.stopping and rt.generation == gen:
                rt.tools_refresh_pending = False
                await asyncio.sleep(TOOLS_CHANGED_DEBOUNCE_SEC)
                if (
                    self._closed
                    or rt.stopping
                    or rt.generation != gen
                    or not rt.is_running()
                    or not rt.initialized
                ):
                    return
                normalized = await self._fetch_tools_list(rt, timeout_sec=self.probe_timeout_sec)
                if self._closed or rt.stopping or rt.generation != gen:
                    return
                probed_at = time.time()
                rt.last_live_tool_count = len(normalized)
                rt.last_live_tools_at = probed_at
                srv_cfg_snap = self._get_server_cfg_snapshot(rt.name)
                if srv_cfg_snap is None:
                    return
                current_mtime = await asyncio.to_thread(self._entry_source_mtime, srv_cfg_snap)
                if self._closed or rt.stopping or rt.generation != gen:
                    return
                updated = False
                persist_item: tuple[int, dict[str, Any]] | None = None
                rollback_info: dict[str, Any] | None = None
                with self._config_lock:
                    if rt.name in self._servers:
                        updated, persist_item, rollback_info = self._prepare_replace_cached_tools_locked(
                            rt.name,
                            normalized,
                            probed_at=probed_at,
                            current_mtime=current_mtime,
                        )
                if persist_item is not None:
                    try:
                        await self._persist_config_snapshot_async(*persist_item)
                    except Exception:
                        with self._config_lock:
                            self._rollback_cached_tools_locked(rt.name, rollback_info)
                        raise
                rt.last_probe_at = probed_at
                if updated:
                    self._emit_tools_changed()
        except asyncio.CancelledError:
            return
        except Exception as exc:
            log.debug("Debounced tools/list refresh failed for %s: %s", rt.name, exc)
        finally:
            if rt.tools_refresh_task is asyncio.current_task():
                rt.tools_refresh_task = None

    async def _send_rpc(
        self,
        rt: _ServerRuntime,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_sec: float,
    ) -> dict[str, Any]:
        srv_cfg = self._get_server_cfg_snapshot(rt.name)
        if srv_cfg is None:
            raise KeyError(f"Unknown MCP server: {rt.name}")
        transport = self._get_transport(rt.transport)
        return await transport.send_rpc(rt, srv_cfg, method, params, timeout_sec=timeout_sec)

    async def _send_notification(
        self,
        rt: _ServerRuntime,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        srv_cfg = self._get_server_cfg_snapshot(rt.name)
        if srv_cfg is None:
            return
        transport = self._get_transport(rt.transport)
        await transport.send_notification(rt, srv_cfg, method, params)

    async def _ensure_started(
        self,
        name: str,
        *,
        allow_disabled: bool = False,
        reset_circuit: bool = False,
        init_timeout: float | None = None,
        acquire_call: bool = False,
    ) -> tuple[_ServerRuntime, dict[str, Any], bool]:
        """
        Ensure server is running & initialized.
        Returns `(runtime, server_cfg_snapshot, spawned_now)`.
        When `acquire_call=True`, increments `rt.active_calls` while holding `rt.lifecycle_lock`
        so concurrent idle reaping or probe teardown cannot stop the runtime before `_send_rpc`.
        """
        loop = asyncio.get_running_loop()
        self._loop = loop
        with self._config_lock:
            entry = self._servers.get(name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {name}")
            if not allow_disabled and not entry.get("enabled", False):
                raise PermissionError(f"MCP server '{name}' is disabled")
            srv_cfg = dict(entry)
            srv_cfg["args"] = list(entry.get("args", []))
            srv_cfg["env"] = dict(entry.get("env", {}))
            if "headers" in entry:
                srv_cfg["headers"] = dict(entry.get("headers", {}))
            srv_cfg["cached_tools"] = list(entry.get("cached_tools", []))
            fp = _config_fingerprint(srv_cfg)

        transport_kind = str(srv_cfg.get("transport", "stdio") or "stdio").strip().lower()
        transport = self._get_transport(transport_kind)
        launch_fp = (
            self._stdio_transport.compute_launch_fingerprint(srv_cfg)
            if transport_kind == "stdio"
            else ""
        )
        rt = self._get_runtime(name)
        async with rt.lifecycle_lock:
            if reset_circuit:
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0

            if (
                rt.transport == transport_kind
                and transport.is_running(rt)
                and rt.initialized
                and rt.config_fp == fp
                and (transport_kind != "stdio" or rt.launch_fp == launch_fp)
            ):
                rt.last_used = time.monotonic()
                rt.loop = loop
                if acquire_call:
                    rt.active_calls += 1
                return rt, srv_cfg, False

            if rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None:
                await self._terminate_process(rt)

            now = time.monotonic()
            while rt.restart_timestamps and (now - rt.restart_timestamps[0]) > CRASH_WINDOW_SEC:
                rt.restart_timestamps.popleft()
            if now < rt.circuit_open_until or len(rt.restart_timestamps) >= MAX_RESTARTS_PER_WINDOW:
                if rt.circuit_open_until <= now:
                    rt.circuit_open_until = now + CRASH_WINDOW_SEC
                raise RuntimeError(
                    f"MCP server '{name}' circuit breaker is open after {MAX_RESTARTS_PER_WINDOW} crashes in 5 minutes; "
                    "refresh or update the server configuration to reset."
                )

            rt.generation += 1
            gen = rt.generation
            rt.transport = transport_kind
            rt.stopping = False
            rt.initialized = False
            rt.auth_required = False
            rt.config_fp = fp
            rt.launch_fp = launch_fp
            rt.last_error = ""

            try:
                await transport.start_and_handshake(
                    rt,
                    srv_cfg,
                    gen=gen,
                    timeout_sec=init_timeout or self.init_timeout_sec,
                )
            except HubAuthRequiredError as exc:
                extra_secrets = self._collect_secret_values(name)
                rt.auth_required = True
                rt.last_error = self._redact_text(str(exc), extra_secrets)
                rt.initialized = False
                rt.http_session_id = ""
                raise

            if acquire_call:
                rt.active_calls += 1
                if rt.last_live_tools_at is None and srv_cfg.get("cached_tools"):
                    # Zero-config SWR: opportunistically reconcile cached tools once the
                    # server is live for a real tool call (zero cold-start penalty).
                    self._schedule_tools_refresh(rt, gen)
            return rt, srv_cfg, True

    async def probe_server(
        self,
        name: str,
        *,
        timeout_sec: float | None = None,
        auto_catalog: bool = False,
        auto_catalog_threshold: int = DEFAULT_OPTIMIZE_THRESHOLD,
        auto_catalog_max_schema_chars: int = DEFAULT_OPTIMIZE_MAX_DIRECT_SCHEMA_CHARS,
    ) -> dict[str, Any]:
        """
        Probe a configured MCP server: start temporarily (or reuse running), send
        `initialize` + `notifications/initialized` + `tools/list`, cache tools/annotations
        in `mcp_hub.json`, and return redacted status metadata.
        """
        self._capture_loop()
        hub_name = validate_server_name(name)
        timeout = float(timeout_sec) if timeout_sec is not None else self.probe_timeout_sec
        spawned_now = False
        should_stop = False
        rt: _ServerRuntime | None = None
        gen: int | None = None
        auto_switched = False

        try:
            rt, srv_cfg, spawned_now = await self._ensure_started(
                hub_name,
                allow_disabled=True,
                reset_circuit=True,
                init_timeout=timeout,
            )
            gen = rt.generation
            transport = self._get_transport(srv_cfg.get("transport", "stdio"))
            should_stop = transport.should_stop_after_probe(srv_cfg)

            normalized = await self._fetch_tools_list(rt, timeout_sec=timeout)
            extra_secrets = self._collect_secret_values(hub_name)
            probed_at = time.time()
            rt.last_live_tool_count = len(normalized)
            rt.last_live_tools_at = probed_at

            srv_cfg_snap = self._get_server_cfg_snapshot(hub_name)
            if srv_cfg_snap is None:
                raise KeyError(f"Server '{hub_name}' was deleted during probe")
            current_mtime = await asyncio.to_thread(self._entry_source_mtime, srv_cfg_snap)

            schema_chars = (
                self._estimate_tools_schema_chars(hub_name, normalized)
                if auto_catalog and normalized
                else 0
            )
            persist_item: tuple[int, dict[str, Any]] | None = None
            rollback_info: dict[str, Any] | None = None
            with self._config_lock:
                if hub_name not in self._servers:
                    raise KeyError(f"Server '{hub_name}' was deleted during probe")
                entry = self._servers[hub_name]
                previous_mode = entry.get("mode")
                if auto_catalog and (
                    len(normalized) > max(1, int(auto_catalog_threshold))
                    or (len(normalized) > 0 and schema_chars > max(512, int(auto_catalog_max_schema_chars)))
                ):
                    if previous_mode != "catalog":
                        auto_switched = True
                cache_changed, persist_item, rollback_info = self._prepare_replace_cached_tools_locked(
                    hub_name,
                    normalized,
                    probed_at=probed_at,
                    current_mtime=current_mtime,
                    auto_switch_catalog=auto_switched,
                )

            if persist_item is not None:
                try:
                    await self._persist_config_snapshot_async(*persist_item)
                except Exception:
                    with self._config_lock:
                        self._rollback_cached_tools_locked(hub_name, rollback_info)
                    raise

            rt.last_probe_at = probed_at
            rt.last_error = ""
            with self._config_lock:
                if hub_name not in self._servers:
                    raise KeyError(f"Server '{hub_name}' was deleted during probe")
                masked = self._mask_server_entry(hub_name, self._servers[hub_name])

            if spawned_now and should_stop:
                await self._stop_if_unused(hub_name, expected_gen=gen)
                with self._config_lock:
                    if hub_name in self._servers:
                        masked = self._mask_server_entry(hub_name, self._servers[hub_name])

            if cache_changed or auto_switched:
                self._emit_tools_changed()
            return {
                "ok": True,
                "name": hub_name,
                "tool_count": len(normalized),
                "cached_tool_count": masked["cached_tool_count"],
                "live_tool_count": len(normalized),
                "cache_changed": cache_changed,
                "cached_tools_updated_at": masked.get("cached_tools_updated_at"),
                "auto_switched_catalog": auto_switched,
                "server_info": self._redact_value(rt.server_info, extra_secrets),
                "server": masked,
            }
        except Exception as exc:
            extra_secrets = self._collect_secret_values(hub_name)
            err_text = self._redact_text(str(exc), extra_secrets)
            if rt is None:
                rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.last_error = err_text
            if spawned_now and should_stop:
                try:
                    await self._stop_if_unused(hub_name, expected_gen=gen)
                except Exception:
                    pass
            return {
                "ok": False,
                "name": hub_name,
                "error": err_text,
                "stderr_tail": rt.get_stderr_tail() if rt else "",
            }

    async def prewarm_unprobed_servers(
        self,
        *,
        timeout_sec: float = 12.0,
        cooldown_sec: float | None = None,
    ) -> dict[str, Any]:
        """Pre-discover cold servers and refresh stale/opt-in non-empty caches in background."""
        self._capture_loop()
        eff_cd = self._prewarm_cooldown_sec if cooldown_sec is None else max(0.0, float(cooldown_sec))
        now = time.monotonic()
        with self._config_lock:
            if self._closed or self._prewarm_inflight:
                return {"ok": True, "prewarmed": 0, "inflight": self._prewarm_inflight}
            candidates = self._candidate_prewarm_entries_locked(now, eff_cd)
        if not candidates:
            return {"ok": True, "prewarmed": 0, "skipped_cached": True}

        wall_now = time.time()
        needs_stat = any(
            bool(e.get("cached_tools"))
            and not e.get("refresh_cached_tools_on_start", False)
            and isinstance(e.get("cached_tools_source_mtime"), (int, float))
            and not isinstance(e.get("cached_tools_source_mtime"), bool)
            for _, e in candidates
        )
        if needs_stat:
            eligible_names = await asyncio.to_thread(
                lambda: [n for n, e in candidates if self._is_cache_refresh_needed(e, wall_now)]
            )
        else:
            eligible_names = [n for n, e in candidates if self._is_cache_refresh_needed(e, wall_now)]

        with self._config_lock:
            if self._closed or self._prewarm_inflight:
                return {"ok": True, "prewarmed": 0, "inflight": self._prewarm_inflight}
            now2 = time.monotonic()
            cold_names = [
                srv_name
                for srv_name in eligible_names
                if srv_name in self._servers
                and self._servers[srv_name].get("enabled", False)
                and (
                    self._prewarm_attempted_at.get(srv_name) is None
                    or (now2 - self._prewarm_attempted_at[srv_name]) >= eff_cd
                )
            ]
            if not cold_names:
                return {"ok": True, "prewarmed": 0, "skipped_cached": True}
            for srv_name in cold_names:
                self._prewarm_attempted_at[srv_name] = now2
            self._prewarm_inflight = True
        try:
            return await self.probe_servers(cold_names, concurrency=2, timeout_sec=timeout_sec)
        finally:
            with self._config_lock:
                self._prewarm_inflight = False

    async def probe_servers(
        self,
        names: Sequence[str] | None = None,
        *,
        concurrency: int = 4,
        auto_catalog: bool = False,
        auto_catalog_threshold: int = DEFAULT_OPTIMIZE_THRESHOLD,
        auto_catalog_max_schema_chars: int = DEFAULT_OPTIMIZE_MAX_DIRECT_SCHEMA_CHARS,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Probe multiple configured MCP servers concurrently with bounded parallelism."""
        self._capture_loop()
        with self._config_lock:
            if names is None:
                target_names = [n for n, srv_cfg in self._servers.items() if srv_cfg.get("enabled", False)]
            else:
                target_names = [str(n) for n in names if str(n) in self._servers]
        sem = asyncio.Semaphore(max(1, min(8, int(concurrency))))

        async def _one(srv_name: str) -> dict[str, Any]:
            async with sem:
                return await self.probe_server(
                    srv_name,
                    timeout_sec=timeout_sec,
                    auto_catalog=auto_catalog,
                    auto_catalog_threshold=auto_catalog_threshold,
                    auto_catalog_max_schema_chars=auto_catalog_max_schema_chars,
                )

        results = await asyncio.gather(*(_one(n) for n in target_names), return_exceptions=False) if target_names else []
        ok_cnt = sum(1 for r in results if r.get("ok"))
        return {
            "ok": True,
            "total": len(target_names),
            "succeeded": ok_cnt,
            "failed": len(target_names) - ok_cnt,
            "results": results,
            "summary": self.get_ui_summary(),
        }

    def _make_error_result(
        self,
        status: int,
        message: str,
        *,
        server: str = "",
        tool: str = "",
        code: int | None = None,
    ) -> dict[str, Any]:
        extra_secrets = self._collect_secret_values(server or None)
        payload: dict[str, Any] = {
            "ok": False,
            "status": status,
            "error": self._redact_text(message, extra_secrets),
        }
        if server:
            payload["server"] = server
        if tool:
            payload["tool"] = tool
        if code is not None:
            payload["code"] = code
        return {
            "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"), ensure_ascii=False)}],
            "isError": True,
        }

    def _sanitize_tool_result(
        self,
        raw_result: Any,
        *,
        extra_secrets: Sequence[str],
    ) -> dict[str, Any]:
        total_text_used = 0

        def _cap_text(raw_text: str) -> str:
            nonlocal total_text_used
            remaining = MAX_BRIDGED_TOTAL_TEXT_CHARS - total_text_used
            budget = min(MAX_BRIDGED_TEXT_CHARS, max(0, remaining))
            capped = _truncate_bridged_text(raw_text, budget)
            total_text_used += len(capped)
            return capped

        if not isinstance(raw_result, dict):
            redacted = self._redact_value(raw_result, extra_secrets)
            text = (
                redacted
                if isinstance(redacted, str)
                else json.dumps(redacted, separators=(",", ":"), ensure_ascii=False)
            )
            return {"content": [{"type": "text", "text": _cap_text(text)}], "isError": False}

        is_err = bool(raw_result.get("isError", False))
        raw_content = raw_result.get("content")
        sanitized_content: list[dict[str, Any]] = []

        if isinstance(raw_content, list):
            for item in raw_content:
                if not isinstance(item, dict):
                    sanitized_content.append(
                        {"type": "text", "text": _cap_text(self._redact_text(str(item), extra_secrets))}
                    )
                    continue
                ctype = str(item.get("type") or "").strip().lower()
                if ctype in ("image", "audio"):
                    data_str = item.get("data")
                    if isinstance(data_str, str):
                        dec_bytes = _estimate_base64_decoded_bytes(data_str)
                        if dec_bytes > MAX_MEDIA_PAYLOAD_BYTES:
                            sanitized_content.append(
                                {
                                    "type": "text",
                                    "text": (
                                        f"[OMITTED {ctype} payload: {dec_bytes} bytes "
                                        f"exceeds 4 MiB hub media limit]"
                                    ),
                                }
                            )
                            continue
                    clean_media: dict[str, Any] = {}
                    for k, v in item.items():
                        if k == "data" and isinstance(v, str):
                            clean_media[k] = v
                        else:
                            clean_media[k] = self._redact_value(v, extra_secrets)
                    sanitized_content.append(clean_media)
                elif ctype == "resource" and isinstance(item.get("resource"), dict):
                    res_obj = dict(item["resource"])
                    blob_str = res_obj.get("blob")
                    if isinstance(blob_str, str):
                        dec_bytes = _estimate_base64_decoded_bytes(blob_str)
                        if dec_bytes > MAX_MEDIA_PAYLOAD_BYTES:
                            sanitized_content.append(
                                {
                                    "type": "text",
                                    "text": (
                                        f"[OMITTED resource blob payload: {dec_bytes} bytes "
                                        f"exceeds 4 MiB hub media limit]"
                                    ),
                                }
                            )
                            continue
                    clean_res: dict[str, Any] = {}
                    for rk, rv in res_obj.items():
                        clean_res[rk] = rv if (rk == "blob" and isinstance(rv, str)) else self._redact_value(rv, extra_secrets)
                    if isinstance(clean_res.get("text"), str):
                        clean_res["text"] = _cap_text(clean_res["text"])
                    clean_item = {
                        k: (clean_res if k == "resource" else self._redact_value(v, extra_secrets))
                        for k, v in item.items()
                    }
                    sanitized_content.append(clean_item)
                else:
                    clean_item = self._redact_value(item, extra_secrets)
                    if isinstance(clean_item, dict) and isinstance(clean_item.get("text"), str):
                        clean_item["text"] = _cap_text(clean_item["text"])
                    sanitized_content.append(clean_item)
        elif raw_content is not None:
            sanitized_content.append(
                {
                    "type": "text",
                    "text": _cap_text(
                        self._redact_text(
                            json.dumps(raw_content, separators=(",", ":"), ensure_ascii=False),
                            extra_secrets,
                        )
                    ),
                }
            )

        media_items = [
            b
            for b in sanitized_content
            if isinstance(b, dict) and str(b.get("type") or "").strip().lower() in ("image", "audio")
        ]
        has_text_block = any(
            isinstance(b, dict) and str(b.get("type") or "").strip().lower() == "text"
            for b in sanitized_content
        )
        if media_items and not has_text_block:
            media_parts: list[str] = []
            for m in media_items[:6]:
                mtype = str(m.get("type") or "media").strip().lower()
                mmime = str(m.get("mimeType") or m.get("mime_type") or "").strip()
                mdata = m.get("data")
                mbytes = _estimate_base64_decoded_bytes(mdata) if isinstance(mdata, str) else 0
                desc = mtype
                if mmime:
                    desc += f" ({mmime}"
                    if mbytes > 0:
                        desc += f", ~{mbytes} bytes"
                    desc += ")"
                elif mbytes > 0:
                    desc += f" (~{mbytes} bytes)"
                media_parts.append(desc)
            extra_cnt = len(media_items) - len(media_parts)
            summary = ", ".join(media_parts) + (f", +{extra_cnt} more" if extra_cnt > 0 else "")
            sanitized_content.insert(
                0,
                {
                    "type": "text",
                    "text": (
                        f"[GemBridge Hub] Returned {len(media_items)} non-text media block(s): {summary}. "
                        "If your MCP client strips image/audio blocks (e.g. Gemini Web), do not guess the content - "
                        "ask the user to paste it in chat or route through a vision-bridge MCP."
                    ),
                },
            )

        out: dict[str, Any] = {
            "content": sanitized_content,
            "isError": is_err,
        }
        if "structuredContent" in raw_result and raw_result["structuredContent"] is not None:
            redacted_sc = self._redact_value(raw_result["structuredContent"], extra_secrets)
            try:
                sc_len = len(json.dumps(redacted_sc, separators=(",", ":"), ensure_ascii=False))
            except Exception:
                sc_len = 0
            if sc_len > MAX_BRIDGED_TOTAL_TEXT_CHARS:
                out["structuredContent"] = {
                    "_truncated": True,
                    "notice": f"[truncated {sc_len - MAX_BRIDGED_TOTAL_TEXT_CHARS} chars by GemBridge Hub]",
                }
            else:
                out["structuredContent"] = redacted_sc
        return out

    @staticmethod
    def _is_stale_child_error(exc: BaseException) -> bool:
        return StdioTransport.is_stale_child_error(exc)

    def _prune_hub_jobs(self) -> None:
        prune_hub_jobs(self._hub_jobs)

    def _serialize_hub_job(self, job: _HubJob) -> dict[str, Any]:
        return serialize_hub_job(job)

    def list_hub_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        return list_hub_jobs_summary(self._hub_jobs, limit)

    async def get_hub_job(
        self,
        job_id: str,
        *,
        wait_sec: float = 0.0,
        disconnect_check: Callable[[], Any] | None = None,
    ) -> dict[str, Any] | None:
        return await wait_for_hub_job(
            self._hub_jobs,
            job_id,
            wait_sec=wait_sec,
            disconnect_check=disconnect_check,
        )

    async def cancel_hub_job(self, job_id: str) -> dict[str, Any] | None:
        return await cancel_hub_job_entry(self._hub_jobs, job_id)

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_only: bool = False,
        writes_paused: bool = False,
        server_name: str | None = None,
        timeout_sec: float | None = None,
        wait_sec: float | None = None,
        _ro_meta_call: bool = False,
    ) -> dict[str, Any]:
        """
        Invoke a bridged MCP tool with lazy startup, write/read-only gating, redaction,
        48KB/64KB text budget, media size cap, 1-shot stale-session retry, crash circuit-breaking,
        and transparent auto-async promotion when a slow tool exceeds `sync_grace_sec`.
        """
        self._capture_loop()
        args = arguments if isinstance(arguments, dict) else {}
        resolved_server = (server_name or "").strip()
        raw_tool = (tool_name or "").strip()

        with self._config_lock:
            if not resolved_server:
                mapped = self._exposed_index.get(raw_tool)
                if mapped is None:
                    return self._make_error_result(404, f"Unknown bridged tool: {raw_tool}", tool=raw_tool)
                resolved_server, raw_tool = mapped

            srv_cfg = self._servers.get(resolved_server)
            if srv_cfg is None:
                return self._make_error_result(
                    404, f"Unknown MCP server: {resolved_server}", server=resolved_server, tool=raw_tool
                )
            if not srv_cfg.get("enabled", False):
                return self._make_error_result(
                    403, f"MCP server '{resolved_server}' is disabled", server=resolved_server, tool=raw_tool
                )

            cfg_copy = dict(srv_cfg)
            tool_def = next(
                (t for t in srv_cfg.get("cached_tools", []) if str(t.get("name")) == raw_tool),
                None,
            )

        # Gate mutating calls BEFORE starting a cold server
        if read_only or writes_paused:
            if not _is_bridged_tool_readonly(cfg_copy, tool_def):
                if _ro_meta_call:
                    return self._make_error_result(
                        403,
                        f"mcp_hub_call_ro only permits confirmed read-only tools; '{resolved_server}/{raw_tool}' is blocked (use mcp_hub_call for mutating tools)",
                        server=resolved_server,
                        tool=raw_tool,
                    )
                if read_only:
                    return self._make_error_result(
                        403,
                        f"Gateway is in read-only mode; bridged tool '{resolved_server}/{raw_tool}' is blocked",
                        server=resolved_server,
                        tool=raw_tool,
                    )
                return self._make_error_result(
                    423,
                    f"Writes are currently paused from the local console; bridged tool '{resolved_server}/{raw_tool}' is blocked",
                    server=resolved_server,
                    tool=raw_tool,
                )

        timeout = float(timeout_sec) if timeout_sec is not None else self.call_timeout_sec
        if timeout_sec is None and "timeout_sec" in args:
            try:
                arg_t = float(args["timeout_sec"])
                if arg_t == arg_t and 1.0 <= arg_t <= MAX_HUB_CALL_TIMEOUT_SEC:
                    timeout = max(timeout, min(MAX_HUB_CALL_TIMEOUT_SEC, arg_t + 30.0))
            except (TypeError, ValueError):
                pass
        transport = self._get_transport(cfg_copy.get("transport", "stdio"))

        async def _execute_call() -> dict[str, Any]:
            resp: dict[str, Any] = {}
            for attempt in range(2):
                rt: _ServerRuntime | None = None
                spawned_now = False
                try:
                    rt, _, spawned_now = await self._ensure_started(resolved_server, acquire_call=True)
                    if cfg_copy.get("transport", "stdio") == "stdio":
                        self._touch_warm_stdio_lru(resolved_server)
                    resp = await self._send_rpc(
                        rt,
                        "tools/call",
                        {"name": raw_tool, "arguments": args},
                        timeout_sec=timeout,
                    )
                    break
                except asyncio.CancelledError:
                    raise
                except TimeoutError as exc:
                    return self._make_error_result(504, str(exc), server=resolved_server, tool=raw_tool)
                except HubAuthRequiredError as exc:
                    return self._make_error_result(401, str(exc), server=resolved_server, tool=raw_tool)
                except PermissionError as exc:
                    return self._make_error_result(403, str(exc), server=resolved_server, tool=raw_tool)
                except KeyError as exc:
                    return self._make_error_result(404, str(exc), server=resolved_server, tool=raw_tool)
                except Exception as exc:
                    can_retry = (
                        attempt == 0
                        and not spawned_now
                        and transport.can_retry_stale_error(exc, cfg_copy, tool_def)
                    )
                    if not can_retry:
                        return self._make_error_result(502, str(exc), server=resolved_server, tool=raw_tool)
                    log.info(
                        "Bridged MCP server '%s' stale idle runtime failed before response (%s); retrying once",
                        resolved_server,
                        exc,
                    )
                    if rt is not None:
                        rt.active_calls = max(0, rt.active_calls - 1)
                        rt = None
                    try:
                        await self.stop_server(resolved_server)
                    except Exception:
                        pass
                    continue
                finally:
                    if rt is not None:
                        rt.active_calls = max(0, rt.active_calls - 1)

            if cfg_copy.get("transport", "stdio") == "stdio" and not self._closed:
                self._touch_warm_stdio_lru(resolved_server)
                await self._evict_warm_stdio_excess(exclude=resolved_server)

            if "error" in resp:
                err_obj = resp["error"]
                if isinstance(err_obj, dict):
                    err_msg = str(err_obj.get("message") or err_obj)
                    err_code = err_obj.get("code") if isinstance(err_obj.get("code"), int) else None
                    if "data" in err_obj and err_obj["data"] is not None:
                        err_msg = f"{err_msg} ({err_obj['data']})"
                else:
                    err_msg = str(err_obj)
                    err_code = None
                return self._make_error_result(
                    502,
                    err_msg,
                    server=resolved_server,
                    tool=raw_tool,
                    code=err_code,
                )

            latest_secrets = self._collect_secret_values(resolved_server)
            return self._sanitize_tool_result(resp.get("result"), extra_secrets=latest_secrets)

        use_async_promotion = False
        eff_grace = self.sync_grace_sec
        if wait_sec is not None:
            use_async_promotion = True
            eff_grace = max(0.0, min(45.0, float(wait_sec)))
        elif self.sync_grace_sec < timeout:
            use_async_promotion = True
            eff_grace = self.sync_grace_sec

        if not use_async_promotion:
            return await _execute_call()

        self._prune_hub_jobs()
        running_cnt = sum(1 for j in self._hub_jobs.values() if j.status == "running")
        if running_cnt >= MAX_CONCURRENT_HUB_JOBS:
            return self._make_error_result(
                429,
                f"Too many concurrent background MCP Hub jobs ({MAX_CONCURRENT_HUB_JOBS}); poll or cancel an active hub_* job first",
                server=resolved_server,
                tool=raw_tool,
            )

        started_at = time.time()
        call_task: asyncio.Task[dict[str, Any]] = asyncio.create_task(
            _execute_call(),
            name=f"hub-call-{resolved_server}-{raw_tool}",
        )

        if eff_grace > 0.0:
            done, _ = await asyncio.wait({call_task}, timeout=eff_grace)
            if call_task in done:
                return call_task.result()

        job_id = f"hub_{secrets.token_hex(6)}"
        job = _HubJob(
            job_id=job_id,
            server=resolved_server,
            tool=raw_tool,
            status="running",
            created_at=started_at,
            started_at=started_at,
            task=call_task,
        )
        self._hub_jobs[job_id] = job

        def _on_job_done(fut: asyncio.Task[dict[str, Any]]) -> None:
            if job.status == "cancelled":
                job.done_event.set()
                return
            job.finished_at = time.time()
            try:
                res = fut.result()
                job.result = res
                if isinstance(res, dict) and res.get("isError"):
                    job.status = "failed"
                    txt = _extract_mcp_result_text(res)
                    job.error = txt[:240] if txt else "Bridged tool returned error"
                else:
                    job.status = "succeeded"
            except asyncio.CancelledError:
                job.status = "cancelled"
                job.error = job.error or "Cancelled"
            except Exception as exc:
                job.status = "failed"
                latest_sec = self._collect_secret_values(resolved_server)
                job.error = self._redact_text(str(exc), latest_sec)[:240]
            finally:
                job.done_event.set()

        call_task.add_done_callback(_on_job_done)
        if call_task.done():
            return call_task.result()

        elapsed_now = round(time.time() - started_at, 2)
        promoted_payload: dict[str, Any] = {
            "ok": True,
            "status": "running",
            "promoted_to_async": True,
            "job_id": job_id,
            "server": resolved_server,
            "tool": raw_tool,
            "elapsed_sec": elapsed_now,
            "max_timeout_sec": round(timeout, 1),
            "hint": (
                f"Bridged MCP tool '{resolved_server}/{raw_tool}' is still running in background "
                f"(underlying call NOT cancelled). Poll job_status(job_id='{job_id}', wait_sec=25) "
                f"to retrieve the completed answer, or job_cancel(job_id='{job_id}') to stop it."
            ),
        }
        return {
            "content": [{"type": "text", "text": json.dumps(promoted_payload, separators=(",", ":"), ensure_ascii=False)}],
            "structuredContent": promoted_payload,
            "isError": False,
        }
