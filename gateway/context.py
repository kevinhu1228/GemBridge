#!/usr/bin/env python3
"""
Isolated runtime context and configuration container for Task-Gateway.

Encapsulates all previously module-global state (paths, limits, RuntimeConfig,
OAuthStore, PersistentProcessManager, CheckpointStore, McpHub, MCPNotificationHub,
auth rate-limiter, write-pause gate, async job locks/events/semaphores, loggers)
so `create_app(home_dir=...)` can instantiate independent in-process ASGI apps
with zero import-time side effects.
"""

from __future__ import annotations

import asyncio
import collections
from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Iterator, Sequence

from . import code_tools
from . import config as cfg
from . import mcp_hub
from . import mcp_server
from . import rtk_adapter
from . import runtime_extras
from . import vision_bridge

SCRIPT_DIR = Path(__file__).resolve().parent
BIND_HOST = "127.0.0.1"

MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB streaming cap
MAX_READ_LINES = 800
MIN_READ_LINES = 100
MAX_READ_LINES_CEILING = 2000
MAX_READ_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB pre-check cap
MAX_IMAGE_READ_BYTES = 4 * 1024 * 1024  # 4 MiB image vision cap
DEFAULT_MAX_FILE_WRITE_BYTES = 2 * 1024 * 1024
MAX_FILE_PATCH_BYTES = 4 * 1024 * 1024  # 4 MiB surgical patch cap
MAX_SESSION_FILE_BYTES = 32 * 1024  # 32 KiB cap for session_sync --file
MAX_SHELL_COMMAND_CHARS = 8192
MAX_OUTPUT_CHARS = 32000
MIN_OUTPUT_CHARS = 4000
MAX_OUTPUT_CHARS_CEILING = 80000
MAX_EXTRA_PATH_ENTRIES = 16
def _resolve_max_job_timeout() -> int:
    raw = os.environ.get("TASK_GATEWAY_MAX_JOB_TIMEOUT_SEC", "").strip()
    if raw:
        try:
            return max(60, min(3600, int(raw)))
        except ValueError:
            pass
    return 600


MAX_SYNC_TIMEOUT = 30
MAX_JOB_TIMEOUT = _resolve_max_job_timeout()
MAX_CONCURRENT_JOBS = 3
MAX_CONCURRENT_SYNC = 6
DEFAULT_LIMIT_CONCURRENCY = 256
MAX_QUEUED_JOBS = 20
JOB_RETENTION_DAYS = 7
JOB_MAX_FINISHED_ROWS = 500

MAX_BATCH_READ_ITEMS = 10
MAX_BATCH_READ_TOTAL_LINES = 2000
MAX_OUTLINE_FILE_BYTES = 2 * 1024 * 1024
MAX_GLOB_RESULTS = 500
MAX_LOCAL_HTTP_BODY_BYTES = 32 * 1024
MAX_LIVE_JOB_BUF_BYTES = 128 * 1024
MAX_SYNC_PROC_BUF_BYTES = 256 * 1024
MAX_MULTI_PATCH_FILES = 20
MAX_RECURSIVE_DELETE_ENTRIES = 5000

MAX_PY_SEARCH_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per-file scan cap for Python fallback
MAX_PY_SEARCH_FILES = 10000
MAX_PY_SEARCH_TIMEOUT_S = 15.0
MAX_PY_SEARCH_LINE_CHARS = 4096
MAX_PY_SEARCH_PREVIEW_CHARS = 2048
PY_SEARCH_SKIP_DIRS = frozenset(
    {
        ".git",
        ".worktrees",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".tox",
    }
)

AUTH_WINDOW_S = 300.0
AUTH_MAX_FAILS = 10
AUTH_MAX_TRACKED_IPS = 1024
AUTH_RECOVERY_COOLDOWN_S = 2.0
AUTH_GLOBAL_RECOVERY_MAX_PER_SEC = 5


_UNSET = object()


class RuntimeConfig:
    """Thread-safe live gateway configuration mutated via loopback /ui hot-reload."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        saved_workspace_root: Path | None = None,
        extra_mounts: list[dict[str, Any]],
        security_profile: str,
        allow_shell: bool,
        read_only: bool,
        allow_broad_roots: bool = False,
        allow_desktop_handoff: bool = False,
        allow_clipboard_read: bool = False,
        builtin_memory_enabled: bool = True,
        disabled_toolsets: tuple[str, ...] = (),
        auto_compact_large_outputs: bool = True,
        rtk_compact_mode: str = "auto",
        rtk_bin_override: str = "",
        mcp_readonly_hints_all: bool = False,
        hub_only: bool = False,
        auto_load_context: str = "off",
        trusted_rule_roots: tuple[str, ...] = (),
        skill_roots: tuple[str, ...] = (),
        vision_provider: str = "off",
        vision_base_url: str = "",
        vision_model: str = "",
        vision_api_key: str = "",
        vision_auto: bool = True,
        public_url: str,
        setup_required: bool,
        api_token: str,
        on_update: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._workspace_root = workspace_root
        self._saved_workspace_root = saved_workspace_root
        self._extra_mounts = [dict(m) for m in extra_mounts]
        self._extra_roots: dict[str, Path] = {m["alias"]: m["path"] for m in self._extra_mounts}
        self._mount_modes: dict[str, str] = {m["alias"]: str(m.get("mode", "rw")) for m in self._extra_mounts}
        self._security_profile = security_profile
        self._allow_shell = allow_shell
        self._read_only = read_only
        self._allow_broad_roots = bool(allow_broad_roots)
        self._allow_desktop_handoff = bool(allow_desktop_handoff)
        self._allow_clipboard_read = bool(allow_clipboard_read)
        self._builtin_memory_enabled = bool(builtin_memory_enabled)
        self._disabled_toolsets: tuple[str, ...] = mcp_server.normalize_disabled_toolsets(disabled_toolsets)
        if not self._builtin_memory_enabled and "memory" not in self._disabled_toolsets:
            self._disabled_toolsets = mcp_server.normalize_disabled_toolsets((*self._disabled_toolsets, "memory"))
        elif "memory" in self._disabled_toolsets:
            self._builtin_memory_enabled = False
        self._auto_compact_large_outputs = bool(auto_compact_large_outputs)
        self._rtk_compact_mode = rtk_adapter.normalize_rtk_mode(rtk_compact_mode)
        self._rtk_bin_override = str(rtk_bin_override or "").strip()
        self._mcp_readonly_hints_all = bool(mcp_readonly_hints_all)
        self._hub_only = bool(hub_only)
        self._auto_load_context = cfg.normalize_auto_load_context_mode(auto_load_context)
        self._trusted_rule_roots = cfg.normalize_trusted_rule_roots(trusted_rule_roots)
        self._skill_roots = cfg.normalize_skill_roots(skill_roots)
        self._vision_provider = vision_bridge.normalize_vision_provider(vision_provider)
        self._vision_base_url = vision_bridge.validate_vision_base_url(vision_base_url)
        self._vision_model = vision_bridge.validate_vision_model(vision_model)
        self._vision_api_key = vision_bridge.validate_vision_api_key(vision_api_key)
        self._vision_auto = bool(vision_auto)
        self._public_url = public_url
        self._setup_required = setup_required
        self._api_token = api_token
        self._on_update = on_update
        self._generation: int = 0

    def get_generation(self) -> int:
        with self._lock:
            return self._generation

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "workspace_root": self._workspace_root,
                "saved_workspace_root": self._saved_workspace_root,
                "extra_mounts": [dict(m) for m in self._extra_mounts],
                "extra_roots": dict(self._extra_roots),
                "mount_modes": dict(self._mount_modes),
                "security_profile": self._security_profile,
                "allow_shell": self._allow_shell,
                "read_only": self._read_only,
                "allow_broad_roots": self._allow_broad_roots,
                "allow_desktop_handoff": self._allow_desktop_handoff,
                "allow_clipboard_read": self._allow_clipboard_read,
                "builtin_memory_enabled": self._builtin_memory_enabled,
                "disabled_toolsets": self._disabled_toolsets,
                "auto_compact_large_outputs": self._auto_compact_large_outputs,
                "rtk_compact_mode": self._rtk_compact_mode,
                "mcp_readonly_hints_all": self._mcp_readonly_hints_all,
                "hub_only": self._hub_only,
                "auto_load_context": "off" if self._hub_only else self._auto_load_context,
                "trusted_rule_roots": self._trusted_rule_roots,
                "skill_roots": self._skill_roots,
                "vision_provider": self._vision_provider,
                "vision_base_url": self._vision_base_url,
                "vision_model": self._vision_model,
                "vision_has_api_key": bool(self._vision_api_key),
                "vision_auto": self._vision_auto,
                "public_url": self._public_url,
                "setup_required": self._setup_required,
                "api_token": self._api_token,
                "config_generation": self._generation,
            }

    def get_workspace_root(self) -> Path:
        with self._lock:
            return self._workspace_root

    def get_saved_workspace_root(self) -> Path | None:
        with self._lock:
            return self._saved_workspace_root

    def get_extra_mounts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(m) for m in self._extra_mounts]

    def get_extra_roots(self) -> dict[str, Path]:
        with self._lock:
            return dict(self._extra_roots)

    def get_mount_modes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._mount_modes)

    def get_security_profile(self) -> str:
        with self._lock:
            return self._security_profile

    def is_allow_shell(self) -> bool:
        with self._lock:
            return self._allow_shell

    def is_read_only(self) -> bool:
        with self._lock:
            return self._read_only

    def get_public_url(self) -> str:
        with self._lock:
            return self._public_url

    def is_setup_required(self) -> bool:
        with self._lock:
            return self._setup_required

    def get_api_token(self) -> str:
        with self._lock:
            return self._api_token

    def is_allow_broad_roots(self) -> bool:
        with self._lock:
            return self._allow_broad_roots

    def is_allow_desktop_handoff(self) -> bool:
        with self._lock:
            return self._allow_desktop_handoff

    def is_allow_clipboard_read(self) -> bool:
        with self._lock:
            return self._allow_clipboard_read

    def is_builtin_memory_enabled(self) -> bool:
        with self._lock:
            return self._builtin_memory_enabled

    def get_disabled_toolsets(self) -> tuple[str, ...]:
        with self._lock:
            return self._disabled_toolsets

    def is_toolset_enabled(self, name: str) -> bool:
        with self._lock:
            return name.strip().lower() not in self._disabled_toolsets

    def is_auto_compact_enabled(self) -> bool:
        with self._lock:
            return self._auto_compact_large_outputs

    def get_rtk_compact_mode(self) -> str:
        with self._lock:
            return self._rtk_compact_mode

    def get_rtk_binary(self) -> str | None:
        with self._lock:
            mode = self._rtk_compact_mode
            ws_root = self._workspace_root
            extra_roots = tuple(self._extra_roots.values())
            bin_override = self._rtk_bin_override
        return rtk_adapter.resolve_rtk_binary(
            mode,
            workspace_root=ws_root,
            extra_roots=extra_roots,
            bin_override=bin_override,
        )

    def is_mcp_readonly_hints_all(self) -> bool:
        with self._lock:
            return self._mcp_readonly_hints_all

    def is_hub_only(self) -> bool:
        with self._lock:
            return self._hub_only

    def get_auto_load_context(self) -> str:
        with self._lock:
            return "off" if self._hub_only else self._auto_load_context

    def get_trusted_rule_roots(self) -> tuple[str, ...]:
        with self._lock:
            return self._trusted_rule_roots

    def get_skill_roots(self) -> tuple[str, ...]:
        with self._lock:
            return self._skill_roots

    def get_vision_api_key(self) -> str:
        with self._lock:
            return self._vision_api_key

    def get_vision_config(self) -> dict[str, Any]:
        with self._lock:
            return {
                "provider": self._vision_provider,
                "base_url": self._vision_base_url,
                "model": self._vision_model,
                "api_key": self._vision_api_key,
                "auto": self._vision_auto,
            }

    def apply_update(
        self,
        *,
        workspace_root: Path | None = None,
        saved_workspace_root: Path | None | object = _UNSET,
        extra_mounts: list[dict[str, Any]] | None = None,
        security_profile: str | None = None,
        allow_broad_roots: bool | None = None,
        allow_desktop_handoff: bool | None = None,
        allow_clipboard_read: bool | None = None,
        builtin_memory_enabled: bool | None = None,
        disabled_toolsets: tuple[str, ...] | list[str] | None = None,
        auto_compact_large_outputs: bool | None = None,
        rtk_compact_mode: str | None = None,
        mcp_readonly_hints_all: bool | None = None,
        hub_only: bool | None = None,
        auto_load_context: str | None = None,
        trusted_rule_roots: tuple[str, ...] | list[str] | str | None = None,
        skill_roots: tuple[str, ...] | list[str] | str | None = None,
        vision_provider: str | None = None,
        vision_base_url: str | None = None,
        vision_model: str | None = None,
        vision_api_key: str | None = None,
        vision_auto: bool | None = None,
        public_url: str | None = None,
        setup_required: bool | None = None,
        api_token: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically update live runtime config. Returns `(new_snapshot, profile_or_setup_changed)`."""
        with self._lock:
            prev_profile = self._security_profile
            prev_setup = self._setup_required
            prev_desktop = self._allow_desktop_handoff
            prev_builtin_memory = self._builtin_memory_enabled
            prev_disabled_toolsets = self._disabled_toolsets
            prev_mcp_readonly_hints_all = self._mcp_readonly_hints_all
            prev_hub_only = self._hub_only
            if workspace_root is not None:
                self._workspace_root = workspace_root
            if saved_workspace_root is not _UNSET:
                self._saved_workspace_root = saved_workspace_root  # type: ignore[assignment]
            if extra_mounts is not None:
                self._extra_mounts = [dict(m) for m in extra_mounts]
                self._extra_roots = {m["alias"]: m["path"] for m in self._extra_mounts}
                self._mount_modes = {m["alias"]: str(m.get("mode", "rw")) for m in self._extra_mounts}
            if security_profile is not None:
                prof = security_profile.strip().lower()
                if prof in ("read_only", "read-only"):
                    prof = "readonly"
                if prof not in ("power", "standard", "readonly"):
                    raise ValueError(f"Invalid security_profile: {security_profile!r}")
                self._security_profile = prof
                self._read_only = prof == "readonly"
                self._allow_shell = prof == "power"
            if allow_broad_roots is not None:
                self._allow_broad_roots = bool(allow_broad_roots)
            if allow_desktop_handoff is not None:
                self._allow_desktop_handoff = bool(allow_desktop_handoff)
            if allow_clipboard_read is not None:
                self._allow_clipboard_read = bool(allow_clipboard_read)
            if disabled_toolsets is not None:
                self._disabled_toolsets = mcp_server.normalize_disabled_toolsets(disabled_toolsets, strict=True)
                if builtin_memory_enabled is None:
                    self._builtin_memory_enabled = "memory" not in self._disabled_toolsets
            if builtin_memory_enabled is not None:
                self._builtin_memory_enabled = bool(builtin_memory_enabled)
                if not self._builtin_memory_enabled and "memory" not in self._disabled_toolsets:
                    self._disabled_toolsets = mcp_server.normalize_disabled_toolsets((*self._disabled_toolsets, "memory"))
                elif self._builtin_memory_enabled and "memory" in self._disabled_toolsets:
                    self._disabled_toolsets = tuple(ts for ts in self._disabled_toolsets if ts != "memory")
            if auto_compact_large_outputs is not None:
                self._auto_compact_large_outputs = bool(auto_compact_large_outputs)
            if rtk_compact_mode is not None:
                self._rtk_compact_mode = rtk_adapter.normalize_rtk_mode(rtk_compact_mode)
            if mcp_readonly_hints_all is not None:
                self._mcp_readonly_hints_all = bool(mcp_readonly_hints_all)
            if hub_only is not None:
                self._hub_only = bool(hub_only)
            if auto_load_context is not None:
                self._auto_load_context = cfg.normalize_auto_load_context_mode(auto_load_context, strict=True)
            if trusted_rule_roots is not None:
                self._trusted_rule_roots = cfg.normalize_trusted_rule_roots(trusted_rule_roots, strict=True)
            if skill_roots is not None:
                self._skill_roots = cfg.normalize_skill_roots(skill_roots, strict=True)
            if vision_provider is not None:
                self._vision_provider = vision_bridge.normalize_vision_provider(vision_provider, strict=True)
            if vision_base_url is not None:
                self._vision_base_url = vision_bridge.validate_vision_base_url(vision_base_url, strict=True)
            if vision_model is not None:
                self._vision_model = vision_bridge.validate_vision_model(vision_model, strict=True)
            if vision_api_key is not None:
                self._vision_api_key = vision_bridge.validate_vision_api_key(vision_api_key, strict=True)
            if vision_auto is not None:
                self._vision_auto = bool(vision_auto)
            if public_url is not None:
                self._public_url = public_url.strip()
            if api_token is not None:
                self._api_token = api_token
            if setup_required is not None:
                self._setup_required = bool(setup_required)
            changed_tools = (
                (self._security_profile != prev_profile)
                or (self._setup_required != prev_setup)
                or (self._allow_desktop_handoff != prev_desktop)
                or (self._builtin_memory_enabled != prev_builtin_memory)
                or (self._disabled_toolsets != prev_disabled_toolsets)
                or (self._mcp_readonly_hints_all != prev_mcp_readonly_hints_all)
                or (self._hub_only != prev_hub_only)
            )
            self._generation += 1
            snap = self.snapshot()
        if callable(self._on_update):
            self._on_update(snap)
        return snap, changed_tools


@dataclass
class GatewayContext:
    """Self-contained per-instance runtime state for a Task-Gateway Starlette app."""

    script_dir: Path
    home_dir: Path
    env_file: Path
    state_dir: Path
    log_dir: Path
    bin_dir: Path
    jobs_db: Path
    oauth_db: Path
    memory_db: Path
    collab_db: Path
    audit_log: Path

    bind_host: str
    bind_port: int

    runtime: RuntimeConfig
    log: logging.Logger
    audit_logger: logging.Logger
    oauth_store: Any
    notify_hub: Any
    checkpoints: Any
    procs: Any
    mcp_hub: Any
    memory: Any
    collab: Any

    instance_id: str = field(default_factory=lambda: f"gb_{secrets.token_hex(8)}")
    max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES
    max_read_lines: int = MAX_READ_LINES
    max_read_file_bytes: int = MAX_READ_FILE_BYTES
    max_image_read_bytes: int = MAX_IMAGE_READ_BYTES
    max_file_write_bytes: int = DEFAULT_MAX_FILE_WRITE_BYTES
    max_file_patch_bytes: int = MAX_FILE_PATCH_BYTES
    max_session_file_bytes: int = MAX_SESSION_FILE_BYTES
    max_shell_command_chars: int = MAX_SHELL_COMMAND_CHARS
    max_output_chars: int = MAX_OUTPUT_CHARS
    max_sync_timeout: int = MAX_SYNC_TIMEOUT
    max_job_timeout: int = MAX_JOB_TIMEOUT
    max_concurrent_jobs: int = MAX_CONCURRENT_JOBS
    max_concurrent_sync: int = MAX_CONCURRENT_SYNC
    max_queued_jobs: int = MAX_QUEUED_JOBS
    job_retention_days: int = JOB_RETENTION_DAYS
    job_max_finished_rows: int = JOB_MAX_FINISHED_ROWS

    trusted_proxy_hops: int = 1
    limit_concurrency: int = DEFAULT_LIMIT_CONCURRENCY
    protect_subdir_governance: bool = False
    allow_setup_ui: bool = False
    ui_allow_lan: bool = False
    ui_allowed_cidrs: tuple[Any, ...] = ()
    ui_allowed_hosts: tuple[str, ...] = ()
    search_engine_pref: str = "auto"
    env_passthrough_keys: set[str] = field(default_factory=set)
    extra_path_dirs: tuple[str, ...] = ()
    extra_path_rejected: tuple[str, ...] = ()

    max_batch_read_items: int = MAX_BATCH_READ_ITEMS
    max_batch_read_total_lines: int = MAX_BATCH_READ_TOTAL_LINES
    max_outline_file_bytes: int = MAX_OUTLINE_FILE_BYTES
    max_glob_results: int = MAX_GLOB_RESULTS
    max_local_http_body_bytes: int = MAX_LOCAL_HTTP_BODY_BYTES
    max_live_job_buf_bytes: int = MAX_LIVE_JOB_BUF_BYTES
    max_sync_proc_buf_bytes: int = MAX_SYNC_PROC_BUF_BYTES
    max_multi_patch_files: int = MAX_MULTI_PATCH_FILES
    max_recursive_delete_entries: int = MAX_RECURSIVE_DELETE_ENTRIES

    shutdown_event: asyncio.Event = field(default_factory=asyncio.Event)

    write_state_lock: threading.Lock = field(default_factory=threading.Lock)
    writes_paused: bool = False

    path_locks: tuple[threading.Lock, ...] = field(
        default_factory=lambda: tuple(threading.Lock() for _ in range(64))
    )
    recent_writes_lock: threading.Lock = field(default_factory=threading.Lock)
    recent_writes: collections.OrderedDict[str, tuple[str, str, float]] = field(
        default_factory=collections.OrderedDict
    )

    auth_fails: collections.OrderedDict[str, collections.deque[float]] = field(
        default_factory=collections.OrderedDict
    )
    oauth_auth_fails: collections.OrderedDict[str, collections.deque[float]] = field(
        default_factory=collections.OrderedDict
    )
    auth_recovery_last: collections.OrderedDict[str, float] = field(
        default_factory=collections.OrderedDict
    )
    global_recovery_checks: collections.deque[float] = field(default_factory=collections.deque)
    auth_lock: threading.Lock = field(default_factory=threading.Lock)
    _oauth_inflight: dict[tuple[int, int, str], tuple[int | None, asyncio.Future[Any]]] = field(
        default_factory=dict, repr=False
    )
    overview_cache_lock: threading.Lock = field(default_factory=threading.Lock)
    _native_overview_cache: dict[tuple[Any, ...], Any] = field(default_factory=dict, repr=False)
    context_engine: Any = field(default=None, repr=False)
    _rg_engine_cache: tuple[str, str, float, str] | None = field(default=None, repr=False)
    _git_overview_cache: Any = field(default=None, repr=False)
    _home_dir_canon_key: str = field(default="", repr=False)

    running_procs: dict[str, subprocess.Popen] = field(default_factory=dict)
    job_events: dict[str, threading.Event] = field(default_factory=dict)
    jobs_lock: threading.Lock = field(default_factory=threading.Lock)
    job_semaphore: threading.Semaphore = field(
        default_factory=lambda: threading.Semaphore(MAX_CONCURRENT_JOBS)
    )
    _sync_semaphore: asyncio.Semaphore | None = field(default=None, repr=False)
    _sync_semaphore_loop: Any = field(default=None, repr=False)

    ui_config_lock: threading.Lock = field(default_factory=threading.Lock)
    local_ui_csrf: str = ""
    ui_guard: Any = None
    _logger_names: tuple[str, str] = field(default=("", ""), repr=False)
    mcp_metrics_lock: threading.Lock = field(default_factory=threading.Lock)
    mcp_tool_calls: int = 0
    mcp_output_chars: int = 0
    mcp_saved_chars: int = 0
    mcp_schema_saved_chars: int = 0
    _mcp_metrics_loaded: bool = field(default=False, repr=False)
    _last_schema_save_mono: float = field(default=0.0, repr=False)
    _metrics_dirty: bool = field(default=False, repr=False)
    _metrics_flushing: bool = field(default=False, repr=False)
    _metrics_closed: bool = field(default=False, repr=False)
    _metrics_stop_event: threading.Event = field(default_factory=threading.Event, repr=False)
    _metrics_thread: Any = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not self._home_dir_canon_key:
            canon_fn = getattr(cfg, "_canonical_key", None)
            if callable(canon_fn):
                try:
                    self._home_dir_canon_key = str(canon_fn(self.home_dir) or "")
                except Exception:
                    self._home_dir_canon_key = ""

    def resolve_virtual_skill_dir(self, skill_id: str) -> Path | None:
        eng = self.context_engine
        if eng is None:
            return None
        return eng.resolve_virtual_skill_dir(self, skill_id)

    def invalidate_context_cache(self, path: Path | None = None, *, clear_sessions: bool = False) -> None:
        with self.overview_cache_lock:
            self._git_overview_cache = None
        eng = self.context_engine
        if eng is None:
            return
        if clear_sessions:
            eng.invalidate_all(clear_sessions=True)
        else:
            eng.invalidate_path(path)

    def _token_stats_path(self) -> Path:
        return self.state_dir / "token_stats.json"

    def _ensure_metrics_loaded_locked(self) -> None:
        if self._mcp_metrics_loaded:
            return
        self._mcp_metrics_loaded = True
        p = self._token_stats_path()
        try:
            if p.is_file():
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self.mcp_tool_calls = max(0, int(raw.get("tool_calls", 0)))
                    self.mcp_output_chars = max(0, int(raw.get("output_chars", 0)))
                    self.mcp_saved_chars = max(0, int(raw.get("output_saved_chars", 0)))
                    self.mcp_schema_saved_chars = max(0, int(raw.get("schema_saved_chars", 0)))
        except Exception:
            pass

    def _save_metrics_locked(self) -> None:
        if self._metrics_closed or not self.state_dir.exists():
            return
        p = self._token_stats_path()
        try:
            payload = json.dumps(
                {
                    "tool_calls": self.mcp_tool_calls,
                    "output_chars": self.mcp_output_chars,
                    "output_saved_chars": self.mcp_saved_chars,
                    "schema_saved_chars": self.mcp_schema_saved_chars,
                },
                separators=(",", ":"),
            )
            tmp = p.with_suffix(".json.tmp")
            tmp.write_text(payload, encoding="utf-8")
            os.replace(tmp, p)
        except Exception:
            pass

    def record_mcp_tool_call(
        self,
        output_chars: int,
        saved_chars: int = 0,
        schema_saved_chars: int = 0,
        *,
        turn_dedup_sec: float = 2.0,
    ) -> None:
        with self.mcp_metrics_lock:
            self._ensure_metrics_loaded_locked()
            self.mcp_tool_calls += 1
            self.mcp_output_chars += max(0, int(output_chars))
            self.mcp_saved_chars += max(0, int(saved_chars))
            sc = max(0, int(schema_saved_chars))
            if sc > 0:
                now_m = time.monotonic()
                if (
                    turn_dedup_sec <= 0.0
                    or self._last_schema_save_mono <= 0.0
                    or (now_m - self._last_schema_save_mono) >= turn_dedup_sec
                ):
                    self.mcp_schema_saved_chars += sc
                    self._last_schema_save_mono = now_m
            self._metrics_dirty = True
            if not self._metrics_flushing and not self._metrics_closed:
                self._metrics_flushing = True
                t = threading.Thread(target=self._metrics_flush_worker, name="gembridge-metrics-flush", daemon=True)
                self._metrics_thread = t
                t.start()

    def _metrics_flush_worker(self) -> None:
        try:
            if self._metrics_stop_event.wait(0.15):
                with self.mcp_metrics_lock:
                    self._metrics_flushing = False
                return
            with self.mcp_metrics_lock:
                if self._metrics_dirty and not self._metrics_closed:
                    self._save_metrics_locked()
                    self._metrics_dirty = False
                self._metrics_flushing = False
        except Exception:
            with self.mcp_metrics_lock:
                self._metrics_flushing = False
            raise

    def flush_mcp_metrics(self, *, stop: bool = False) -> None:
        if stop:
            self._metrics_stop_event.set()
            with self.mcp_metrics_lock:
                t = self._metrics_thread
            if t is not None and t.is_alive() and t is not threading.current_thread():
                t.join(timeout=1.0)
        with self.mcp_metrics_lock:
            if self._metrics_dirty and not self._metrics_closed and self.state_dir.exists():
                self._save_metrics_locked()
                self._metrics_dirty = False
            if stop:
                self._metrics_closed = True
                self._metrics_flushing = False

    def get_mcp_metrics_snapshot(self) -> dict[str, int]:
        with self.mcp_metrics_lock:
            self._ensure_metrics_loaded_locked()
            calls = self.mcp_tool_calls
            out_c = self.mcp_output_chars
            out_saved_c = self.mcp_saved_chars
            schema_saved_c = self.mcp_schema_saved_chars
        tot_saved_c = out_saved_c + schema_saved_c
        return {
            "session_tool_calls": calls,
            "session_output_chars": out_c,
            "session_output_est_tokens": (out_c + 3) // 4,
            "session_output_saved_chars": out_saved_c,
            "session_output_saved_est_tokens": (out_saved_c + 3) // 4,
            "session_schema_saved_chars": schema_saved_c,
            "session_schema_saved_est_tokens": (schema_saved_c + 3) // 4,
            "session_saved_chars": tot_saved_c,
            "session_saved_est_tokens": (tot_saved_c + 3) // 4,
        }

    def get_workspace_root(self) -> Path:
        return self.runtime.get_workspace_root()

    def redact(self, text: str) -> str:
        cur_tok = self.runtime.get_api_token()
        cur_vkey = self.runtime.get_vision_api_key()
        extras: list[str] = []
        if cur_tok:
            extras.append(cur_tok)
        if cur_vkey and len(cur_vkey) >= 8:
            extras.append(cur_vkey)
        return cfg.redact_secrets(text, tuple(extras))

    def is_writes_paused(self) -> bool:
        with self.write_state_lock:
            return self.writes_paused

    def set_writes_paused(self, paused: bool) -> bool:
        with self.write_state_lock:
            self.writes_paused = bool(paused)
            return self.writes_paused

    @contextmanager
    def acquire_path_locks(self, paths: Sequence[Path]) -> Iterator[None]:
        """Acquire striped 64-slot path locks in ascending index order to prevent AB-BA deadlocks."""
        n_locks = len(self.path_locks)
        indices = sorted({hash(os.path.normcase(str(p))) % n_locks for p in paths})
        acquired: list[threading.Lock] = []
        try:
            for idx in indices:
                lk = self.path_locks[idx]
                lk.acquire()
                acquired.append(lk)
            yield
        finally:
            for lk in reversed(acquired):
                lk.release()

    def _display_recent_write_path(self, p: Path) -> str:
        ws = self.get_workspace_root()
        rp = p.resolve(strict=False)
        try:
            rel = rp.relative_to(ws).as_posix()
            return rel if rel else "."
        except ValueError:
            pass
        for al, root in self.runtime.get_extra_roots().items():
            try:
                rel = rp.relative_to(root.resolve(strict=False)).as_posix()
                return f"@{al}/{rel}" if rel and rel != "." else f"@{al}"
            except ValueError:
                continue
        return p.name or str(p)

    def check_and_record_recent_write(
        self,
        paths: Sequence[Path],
        principal_id: str,
        author: str,
        window_sec: float = 120.0,
    ) -> list[dict[str, Any]]:
        """Warn on recent cross-principal writes within `window_sec`, then update bounded 256-entry LRU."""
        now = time.time()
        pid = str(principal_id or "")
        auth = str(author or "")
        warnings: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        with self.recent_writes_lock:
            for p in paths:
                key = os.path.normcase(str(p))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                prev = self.recent_writes.get(key)
                if prev is not None:
                    prev_pid, prev_author, prev_ts = prev
                    age = now - prev_ts
                    if prev_pid != pid and 0.0 <= age <= window_sec:
                        warnings.append(
                            {
                                "path": self._display_recent_write_path(p) if isinstance(p, Path) else str(p),
                                "last_author": prev_author,
                                "last_principal_id": prev_pid,
                                "seconds_ago": round(age, 1),
                            }
                        )
                self.recent_writes[key] = (pid, auth, now)
                self.recent_writes.move_to_end(key)
            while len(self.recent_writes) > 256:
                self.recent_writes.popitem(last=False)
        with self.overview_cache_lock:
            self._git_overview_cache = None
        return warnings

    def get_sync_semaphore(self) -> asyncio.Semaphore:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._sync_semaphore is None or (loop is not None and self._sync_semaphore_loop is not loop):
            self._sync_semaphore = asyncio.Semaphore(self.max_concurrent_sync)
            self._sync_semaphore_loop = loop
        return self._sync_semaphore

    def flush_audit_log(self, timeout: float = 2.0) -> None:
        """Deterministically drain queued audit events to disk without closing log handles."""
        for handler in list(self.audit_logger.handlers):
            try:
                if isinstance(handler, _AsyncBufferedRotatingFileHandler):
                    handler.flush(timeout=timeout)
                else:
                    handler.flush()
            except Exception:
                pass

    def flush_and_close_log_handles(self) -> None:
        """Close underlying log file streams (releasing OS locks on Windows; handlers re-open on next write)."""
        self.flush_mcp_metrics(stop=False)
        if getattr(self, "oauth_store", None) is not None and hasattr(self.oauth_store, "flush_pending_last_seen"):
            self.oauth_store.flush_pending_last_seen()
        if getattr(self, "collab", None) is not None:
            if hasattr(self.collab, "flush_pending_activity"):
                self.collab.flush_pending_activity(stop=False)
            close_ro = getattr(self.collab, "_close_ro_conn_locked", None)
            collab_lock = getattr(self.collab, "_lock", None)
            if callable(close_ro):
                try:
                    if collab_lock is not None:
                        with collab_lock:
                            close_ro()
                    else:
                        close_ro()
                except Exception:
                    pass
        for logger in (self.log, self.audit_logger):
            for handler in list(logger.handlers):
                try:
                    handler.flush()
                    handler.close()
                except Exception:
                    pass

    def close_loggers(self) -> None:
        """Close and detach per-context logging handlers and release logger registry entries."""
        self.flush_mcp_metrics(stop=True)
        if getattr(self, "oauth_store", None) is not None and hasattr(self.oauth_store, "close"):
            self.oauth_store.close()
        if getattr(self, "collab", None) is not None and hasattr(self.collab, "close"):
            self.collab.close()
        for logger in (self.log, self.audit_logger):
            for handler in list(logger.handlers):
                try:
                    handler.flush()
                    close_perm = getattr(handler, "close_permanent", None)
                    if callable(close_perm):
                        close_perm()
                    else:
                        handler.close()
                except Exception:
                    pass
                try:
                    logger.removeHandler(handler)
                except Exception:
                    pass
        for name in self._logger_names:
            if name:
                logging.Logger.manager.loggerDict.pop(name, None)


def _make_setting_reader(
    *,
    explicit_home: bool,
    env_file_map: dict[str, str],
    env_overrides: dict[str, str] | None,
) -> Callable[[str, str], str]:
    overrides = {str(k): str(v) for k, v in (env_overrides or {}).items()}

    def _get(key: str, default: str = "") -> str:
        if key in overrides:
            return overrides[key].strip()
        if explicit_home:
            fv = env_file_map.get(key)
            if fv is not None and fv.strip() != "":
                return fv.strip()
            ev = os.environ.get(key)
            if ev is not None and ev.strip() != "":
                return ev.strip()
            return default
        ev = os.environ.get(key)
        if ev is not None and ev.strip() != "":
            return ev.strip()
        fv = env_file_map.get(key)
        if fv is not None and fv.strip() != "":
            return fv.strip()
        return default

    return _get


def _resolve_context_security_profile(
    *,
    explicit_home: bool,
    env_file_map: dict[str, str],
    env_overrides: dict[str, str] | None,
) -> tuple[str, bool, bool]:
    if env_overrides:
        ov_res = cfg._resolve_profile_tier({str(k): str(v) for k, v in env_overrides.items()})
        if ov_res is not None:
            return ov_res
    if explicit_home:
        file_res = cfg._resolve_profile_tier(env_file_map)
        if file_res is not None:
            return file_res
        proc_tier = {
            "TASK_GATEWAY_SECURITY_PROFILE": os.environ.get("TASK_GATEWAY_SECURITY_PROFILE", ""),
            "TASK_GATEWAY_READ_ONLY": os.environ.get("TASK_GATEWAY_READ_ONLY", ""),
            "TASK_GATEWAY_ALLOW_SHELL": os.environ.get("TASK_GATEWAY_ALLOW_SHELL", ""),
        }
        proc_res = cfg._resolve_profile_tier(proc_tier)
        if proc_res is not None:
            return proc_res
        return "power", True, False
    return cfg.get_security_profile(env_map=env_file_map)


DEFAULT_LOG_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_AUDIT_QUEUE_MAXSIZE = 2048
_LOG_ROLLOVER_COOLDOWN_SEC = 30.0


class _WindowsSafeRotatingFileHandler(RotatingFileHandler):
    """Size-bounded RotatingFileHandler resilient against transient Windows WinError 32 file locks."""

    def __init__(self, *args: Any, cooldown_sec: float = _LOG_ROLLOVER_COOLDOWN_SEC, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._rollover_cooldown_sec = max(0.0, float(cooldown_sec))
        self._rollover_blocked_until: float = 0.0

    def shouldRollover(self, record: logging.LogRecord) -> int:
        if self._rollover_blocked_until > 0.0 and time.monotonic() < self._rollover_blocked_until:
            return 0
        return super().shouldRollover(record)

    def doRollover(self) -> None:
        now = time.monotonic()
        if self._rollover_blocked_until > 0.0 and now < self._rollover_blocked_until:
            return
        try:
            super().doRollover()
            self._rollover_blocked_until = 0.0
        except PermissionError:
            self._rollover_blocked_until = time.monotonic() + self._rollover_cooldown_sec
            if self.stream is None and not self.delay:
                try:
                    self.stream = self._open()
                except OSError:
                    pass


class _AsyncBufferedRotatingFileHandler(_WindowsSafeRotatingFileHandler):
    """
    Bounded single-writer background daemon rotating file handler for hot-path audit events.

    - `handle()`/`emit()` format the record and enqueue O(1) under `_q_lock` without touching
      `_io_lock` or `self.lock`, so disk I/O or Windows rollover never stalls the asyncio loop.
    - A lazily spawned daemon writer thread drains queued lines in batches with a single flush.
    - `flush()` deterministically blocks until all prior enqueued lines are written and flushed.
    - `close()` drains, joins the writer thread, and releases the OS file stream (re-openable on
      subsequent writes, safe for Windows `TemporaryDirectory` cleanup).
    - `close_permanent()` permanently stops background spawning; post-close emits fall back to
      inline write-and-close so no OS handle leaks.
    """

    def __init__(
        self,
        *args: Any,
        max_queue_size: int = DEFAULT_AUDIT_QUEUE_MAXSIZE,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._q_lock = threading.Lock()
        self._cond = threading.Condition(self._q_lock)
        self._io_lock = threading.RLock()
        self._pending: collections.deque[tuple[int, str]] = collections.deque(
            maxlen=max(16, int(max_queue_size))
        )
        self._enqueued_seq: int = 0
        self._flushed_seq: int = 0
        self._dropped_count: int = 0
        self._stopping: bool = False
        self._closed: bool = False
        self._thread: threading.Thread | None = None

    @property
    def dropped_count(self) -> int:
        with self._cond:
            return self._dropped_count

    def handle(self, record: logging.LogRecord) -> bool:
        rv = self.filter(record)
        if rv:
            self.emit(record)
        return bool(rv)

    def _close_stream_io_locked(self) -> None:
        if self.stream is not None:
            try:
                self.stream.flush()
            except Exception:
                pass
            stream = self.stream
            self.stream = None
            try:
                stream.close()
            except Exception:
                pass

    def _write_lines_io(self, lines: list[str], *, close_after: bool = False) -> None:
        if not lines:
            return
        with self._io_lock:
            try:
                if self.stream is None:
                    if not Path(self.baseFilename).parent.exists():
                        return
                    self.stream = self._open()
                enc = self.encoding or "utf-8"
                if self.maxBytes > 0:
                    total_bytes = sum(len(ln.encode(enc, errors="replace")) for ln in lines)
                    self.stream.seek(0, os.SEEK_END)
                    if (self.stream.tell() + total_bytes) < self.maxBytes:
                        self.stream.write("".join(lines))
                    else:
                        for ln in lines:
                            if self.stream is None:
                                self.stream = self._open()
                            self.stream.seek(0, os.SEEK_END)
                            ln_bytes = len(ln.encode(enc, errors="replace"))
                            if (
                                not (
                                    self._rollover_blocked_until > 0.0
                                    and time.monotonic() < self._rollover_blocked_until
                                )
                                and (self.stream.tell() + ln_bytes) >= self.maxBytes
                            ):
                                self.doRollover()
                                if self.stream is None:
                                    self.stream = self._open()
                            self.stream.write(ln)
                else:
                    self.stream.write("".join(lines))
                if self.stream is not None:
                    self.stream.flush()
            except OSError:
                pass
            finally:
                if close_after:
                    self._close_stream_io_locked()

    def _writer_loop(self) -> None:
        while True:
            with self._cond:
                while not self._pending and not self._stopping and not self._closed:
                    self._cond.wait(timeout=0.5)
                if not self._pending:
                    self._cond.notify_all()
                    return
                batch = list(self._pending)
                self._pending.clear()
                batch_max_seq = batch[-1][0]
            lines = [ln for _, ln in batch]
            try:
                self._write_lines_io(lines)
            except Exception:
                pass
            with self._cond:
                if batch_max_seq > self._flushed_seq:
                    self._flushed_seq = batch_max_seq
                self._cond.notify_all()
                if (self._stopping or self._closed) and not self._pending:
                    return

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record) + self.terminator
        except Exception:
            self.handleError(record)
            return
        inline = False
        close_after = False
        with self._cond:
            if self._closed or self._stopping:
                inline = True
                close_after = self._closed
            else:
                if self._pending.maxlen is not None and len(self._pending) >= self._pending.maxlen:
                    self._dropped_count += 1
                self._enqueued_seq += 1
                self._pending.append((self._enqueued_seq, line))
                if self._thread is None or not self._thread.is_alive():
                    t = threading.Thread(
                        target=self._writer_loop,
                        name="gembridge-audit-writer",
                        daemon=True,
                    )
                    self._thread = t
                    t.start()
                self._cond.notify_all()
        if inline:
            self._write_lines_io([line], close_after=close_after)

    def flush(self, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + max(0.1, float(timeout))
        inline_lines: list[str] = []
        inline_max_seq = 0
        with self._cond:
            target_seq = self._enqueued_seq
            t = self._thread
            worker_alive = t is not None and t.is_alive() and t is not threading.current_thread()
            if not worker_alive:
                if self._pending:
                    batch = list(self._pending)
                    self._pending.clear()
                    inline_lines = [ln for _, ln in batch]
                    inline_max_seq = batch[-1][0]
                elif target_seq > self._flushed_seq:
                    self._flushed_seq = target_seq
            else:
                self._cond.notify_all()
                while self._flushed_seq < target_seq:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    if self._thread is None or not self._thread.is_alive():
                        if self._pending:
                            batch = list(self._pending)
                            self._pending.clear()
                            inline_lines = [ln for _, ln in batch]
                            inline_max_seq = batch[-1][0]
                        break
                    self._cond.wait(timeout=rem)
        if inline_lines:
            self._write_lines_io(inline_lines)
            with self._cond:
                if inline_max_seq > self._flushed_seq:
                    self._flushed_seq = inline_max_seq
                self._cond.notify_all()
        with self._io_lock:
            if self.stream is not None:
                try:
                    self.stream.flush()
                except Exception:
                    pass

    def _drain_and_stop(self, *, permanent: bool = False, timeout: float = 2.0) -> None:
        thread_to_join: threading.Thread | None = None
        inline_lines: list[str] = []
        inline_max_seq = 0
        with self._cond:
            self._stopping = True
            if permanent:
                self._closed = True
            t = self._thread
            worker_alive = t is not None and t.is_alive() and t is not threading.current_thread()
            if worker_alive:
                thread_to_join = t
                self._cond.notify_all()
            elif self._pending:
                batch = list(self._pending)
                self._pending.clear()
                inline_lines = [ln for _, ln in batch]
                inline_max_seq = batch[-1][0]
        if inline_lines:
            self._write_lines_io(inline_lines)
            with self._cond:
                if inline_max_seq > self._flushed_seq:
                    self._flushed_seq = inline_max_seq
                self._cond.notify_all()
        if thread_to_join is not None:
            thread_to_join.join(timeout=max(0.1, float(timeout)))
            stragglers: list[str] = []
            straggler_seq = 0
            with self._cond:
                if self._pending:
                    batch = list(self._pending)
                    self._pending.clear()
                    stragglers = [ln for _, ln in batch]
                    straggler_seq = batch[-1][0]
                if not thread_to_join.is_alive():
                    self._thread = None
            if stragglers:
                self._write_lines_io(stragglers)
                with self._cond:
                    if straggler_seq > self._flushed_seq:
                        self._flushed_seq = straggler_seq
                    self._cond.notify_all()
        with self._io_lock:
            if permanent:
                super().close()
            else:
                self._close_stream_io_locked()
        if not permanent:
            with self._cond:
                self._stopping = False
                self._cond.notify_all()

    def close(self) -> None:
        self._drain_and_stop(permanent=False)

    def close_permanent(self) -> None:
        self._drain_and_stop(permanent=True)


def _resolve_log_max_bytes(
    *,
    env_file_map: dict[str, str] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> int:
    raw = ""
    if env_overrides is not None and "TASK_GATEWAY_LOG_MAX_MB" in env_overrides:
        raw = str(env_overrides.get("TASK_GATEWAY_LOG_MAX_MB") or "").strip()
    elif env_file_map is not None and "TASK_GATEWAY_LOG_MAX_MB" in env_file_map:
        raw = str(env_file_map.get("TASK_GATEWAY_LOG_MAX_MB") or "").strip()
    else:
        raw = os.environ.get("TASK_GATEWAY_LOG_MAX_MB", "").strip()
    if raw:
        try:
            return max(5, min(100, int(raw))) * 1024 * 1024
        except ValueError:
            pass
    return DEFAULT_LOG_MAX_BYTES


def _create_isolated_loggers(
    log_dir: Path,
    audit_log: Path,
    *,
    max_bytes: int | None = None,
) -> tuple[logging.Logger, logging.Logger, tuple[str, str]]:
    cap_bytes = int(max_bytes) if (max_bytes is not None and max_bytes > 0) else _resolve_log_max_bytes()
    ctx_tag = secrets.token_hex(6)
    main_name = f"task-gateway.{ctx_tag}"
    audit_name = f"task-gateway-audit.{ctx_tag}"

    main_log = logging.getLogger(main_name)
    main_log.setLevel(logging.INFO)
    main_log.propagate = False
    fh = _WindowsSafeRotatingFileHandler(
        log_dir / "task_gateway.log", maxBytes=cap_bytes, backupCount=3, encoding="utf-8", delay=True,
    )
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    main_log.addHandler(fh)

    audit_log_inst = logging.getLogger(audit_name)
    audit_log_inst.setLevel(logging.INFO)
    audit_log_inst.propagate = False
    afh = _AsyncBufferedRotatingFileHandler(
        audit_log, maxBytes=cap_bytes, backupCount=3, encoding="utf-8", delay=True,
    )
    afh.setFormatter(logging.Formatter("%(message)s"))
    audit_log_inst.addHandler(afh)

    return main_log, audit_log_inst, (main_name, audit_name)


_EXTRA_PATH_SPLIT_RE = re.compile(r"[/\\]+")


def _is_world_writable_dir(path: Path) -> bool:
    if os.name == "nt":
        return False
    return bool(os.stat(path).st_mode & stat.S_IWOTH)


def _path_same_or_inside(candidate: Path, forbidden: Path) -> bool:
    try:
        c_norm = Path(os.path.normcase(str(candidate)))
        f_norm = Path(os.path.normcase(str(forbidden)))
        return c_norm.is_relative_to(f_norm)
    except Exception:
        return False


def _collect_forbidden_extra_path_roots(
    *,
    workspace_root: Path,
    extra_mounts: Sequence[dict[str, Any]] | Sequence[Path],
    home_dir: Path,
) -> list[Path]:
    raw_roots: list[Path] = [workspace_root, home_dir]
    for item in extra_mounts:
        if isinstance(item, dict):
            mp = item.get("path")
            if mp:
                raw_roots.append(mp if isinstance(mp, Path) else Path(str(mp)))
        elif isinstance(item, Path):
            raw_roots.append(item)
    try:
        raw_roots.append(Path(tempfile.gettempdir()))
    except Exception:
        pass
    if os.name != "nt":
        raw_roots.append(Path("/tmp"))
        raw_roots.append(Path("/var/tmp"))

    out: list[Path] = []
    seen: set[str] = set()
    for root in raw_roots:
        key = os.path.normcase(str(root))
        if key not in seen:
            seen.add(key)
            out.append(root)
        try:
            res = root.resolve(strict=False)
            rkey = os.path.normcase(str(res))
            if rkey not in seen:
                seen.add(rkey)
                out.append(res)
        except OSError:
            pass
    return out


def validate_extra_path_entries(
    entries: Sequence[str],
    *,
    workspace_root: Path,
    extra_mounts: Sequence[dict[str, Any]] | Sequence[Path],
    home_dir: Path,
    max_entries: int = MAX_EXTRA_PATH_ENTRIES,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """
    Validate local-only TASK_GATEWAY_EXTRA_PATH directory entries strictly.

    Rejects empty entries, control characters, relative/traversal paths, non-directories,
    paths overlapping workspace/mounts/home/temp dirs (checking raw/expanded AND resolved targets),
    POSIX world-writable directories, and entries beyond `max_entries`.
    """
    forbidden_roots = _collect_forbidden_extra_path_roots(
        workspace_root=workspace_root,
        extra_mounts=extra_mounts,
        home_dir=home_dir,
    )
    accepted: list[str] = []
    seen_accepted: set[str] = set()
    rejected: list[str] = []

    for raw_token in entries:
        entry = str(raw_token).strip()
        if not entry:
            rejected.append("<empty>: empty entry")
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in entry):
            rejected.append(f"{entry!r}: control characters not allowed")
            continue
        if entry in (".", "./", ".\\") or ".." in _EXTRA_PATH_SPLIT_RE.split(entry):
            rejected.append(f"{entry}: path traversal or relative dot component not allowed")
            continue
        if entry.startswith(("~/", "~\\")):
            p_expanded = Path(entry).expanduser()
        else:
            p_expanded = Path(entry)
            if not p_expanded.is_absolute():
                rejected.append(f"{entry}: relative path not allowed")
                continue
        if not p_expanded.is_absolute() or ".." in p_expanded.parts:
            rejected.append(f"{entry}: expanded path is not absolute")
            continue
        try:
            p_resolved = p_expanded.resolve(strict=True)
        except OSError:
            rejected.append(f"{entry}: directory does not exist")
            continue
        if not p_resolved.is_dir():
            rejected.append(f"{entry}: not a directory")
            continue

        blocked_root: Path | None = None
        for froot in forbidden_roots:
            if _path_same_or_inside(p_expanded, froot) or _path_same_or_inside(p_resolved, froot):
                blocked_root = froot
                break
        if blocked_root is not None:
            rejected.append(f"{entry}: overlaps forbidden directory ({blocked_root})")
            continue

        try:
            if _is_world_writable_dir(p_resolved):
                rejected.append(f"{entry}: world-writable directory not allowed")
                continue
        except OSError:
            rejected.append(f"{entry}: failed to stat directory")
            continue

        norm_key = os.path.normcase(str(p_resolved))
        if norm_key in seen_accepted:
            continue
        if len(accepted) >= max_entries:
            rejected.append(f"{entry}: exceeds max {max_entries} extra PATH entries")
            continue
        seen_accepted.add(norm_key)
        accepted.append(str(p_resolved))

    return tuple(accepted), tuple(rejected)


def validate_extra_path_raw(
    raw: str,
    *,
    workspace_root: Path,
    extra_mounts: Sequence[dict[str, Any]] | Sequence[Path],
    home_dir: Path,
    max_entries: int = MAX_EXTRA_PATH_ENTRIES,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split raw `os.pathsep`-delimited TASK_GATEWAY_EXTRA_PATH and validate every entry."""
    if not raw or not raw.strip():
        return (), ()
    return validate_extra_path_entries(
        raw.split(os.pathsep),
        workspace_root=workspace_root,
        extra_mounts=extra_mounts,
        home_dir=home_dir,
        max_entries=max_entries,
    )


def _read_local_extra_path_raw(
    *,
    env_file_map: dict[str, str],
    env_overrides: dict[str, str] | None,
) -> str:
    """Read TASK_GATEWAY_EXTRA_PATH with strict precedence: env_overrides -> env_file_map -> os.environ."""
    if env_overrides is not None and "TASK_GATEWAY_EXTRA_PATH" in env_overrides:
        return str(env_overrides.get("TASK_GATEWAY_EXTRA_PATH") or "")
    if "TASK_GATEWAY_EXTRA_PATH" in env_file_map:
        fv = str(env_file_map.get("TASK_GATEWAY_EXTRA_PATH") or "")
        if fv.strip():
            return fv
    return os.environ.get("TASK_GATEWAY_EXTRA_PATH", "")


def init_context(
    home_dir: Path | str | None = None,
    *,
    env_overrides: dict[str, str] | None = None,
    on_runtime_update: Callable[[dict[str, Any]], None] | None = None,
) -> GatewayContext:
    """Instantiate a completely isolated GatewayContext bound to `home_dir`."""
    # Deferred sibling imports to keep module import graph strictly acyclic.
    from . import collab_store
    from . import exec_policy
    from . import file_ops
    from . import jobs_store
    from . import memory_store

    explicit_home = home_dir is not None
    resolved_home = (
        Path(home_dir).expanduser().resolve()
        if explicit_home
        else cfg.resolve_home()
    )
    if env_overrides and env_overrides.get("LAGK_ENV_FILE", "").strip():
        env_file = Path(env_overrides["LAGK_ENV_FILE"]).expanduser().resolve()
    elif explicit_home:
        env_file = resolved_home / "gateway.env"
    else:
        env_file = cfg.resolve_env_file(resolved_home)

    state_dir = resolved_home / "state"
    log_dir = resolved_home / "logs"
    bin_dir = resolved_home / "bin"
    jobs_db = state_dir / "task_jobs.db"
    oauth_db = state_dir / "oauth.db"
    memory_db = state_dir / "memory.db"
    collab_db = state_dir / "collab.db"
    audit_log = log_dir / "task_gateway_audit.jsonl"

    state_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    env_file_map = cfg.parse_env_file(env_file)
    get_setting = _make_setting_reader(
        explicit_home=explicit_home,
        env_file_map=env_file_map,
        env_overrides=env_overrides,
    )

    def _get_int(key: str, default: int, lo: int, hi: int) -> int:
        try:
            val = int(get_setting(key, str(default)))
            return max(lo, min(hi, val))
        except ValueError:
            return default

    def _get_bool(key: str, default: bool = False) -> bool:
        raw = get_setting(key, "1" if default else "").strip().lower()
        return raw in ("1", "true", "yes", "on")

    try:
        raw_port = int(get_setting("TASK_GATEWAY_PORT", "8787"))
        bind_port = raw_port if 1024 <= raw_port <= 65535 else 8787
    except ValueError:
        bind_port = 8787

    max_file_write_bytes = _get_int(
        "TASK_GATEWAY_MAX_WRITE_BYTES",
        DEFAULT_MAX_FILE_WRITE_BYTES,
        1024,
        4 * 1024 * 1024,
    )
    max_read_lines = _get_int(
        "TASK_GATEWAY_MAX_READ_LINES",
        MAX_READ_LINES,
        MIN_READ_LINES,
        MAX_READ_LINES_CEILING,
    )
    max_batch_read_total_lines = min(4000, max(2000, max_read_lines))
    max_output_chars = _get_int(
        "TASK_GATEWAY_MAX_OUTPUT_CHARS",
        MAX_OUTPUT_CHARS,
        MIN_OUTPUT_CHARS,
        MAX_OUTPUT_CHARS_CEILING,
    )
    trusted_proxy_hops = _get_int("TASK_GATEWAY_TRUSTED_PROXY_HOPS", 1, 0, 10)
    sse_max_global = _get_int(
        "TASK_GATEWAY_SSE_MAX_GLOBAL",
        mcp_server.SSE_MAX_GLOBAL_STREAMS,
        4,
        256,
    )
    sse_max_per_session = _get_int(
        "TASK_GATEWAY_SSE_MAX_PER_SESSION",
        mcp_server.SSE_MAX_SESSION_STREAMS,
        1,
        32,
    )
    limit_concurrency = _get_int(
        "TASK_GATEWAY_LIMIT_CONCURRENCY",
        DEFAULT_LIMIT_CONCURRENCY,
        64,
        1024,
    )
    protect_subdir_governance = _get_bool("TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE", False)
    allow_setup_ui = _get_bool("TASK_GATEWAY_ALLOW_SETUP_UI", False)
    ui_allow_lan = _get_bool("TASK_GATEWAY_UI_ALLOW_LAN", False)
    raw_bind_host = get_setting("TASK_GATEWAY_BIND_HOST", "")
    if raw_bind_host:
        bind_host = cfg.validate_bind_host(raw_bind_host)
    else:
        bind_host = "0.0.0.0" if ui_allow_lan else BIND_HOST
    raw_ui_cidrs = get_setting("TASK_GATEWAY_UI_ALLOWED_CIDRS", "")
    ui_allowed_cidrs = cfg.parse_ui_allowed_cidrs(raw_ui_cidrs) if (ui_allow_lan or raw_ui_cidrs) else ()
    raw_ui_hosts = get_setting("TASK_GATEWAY_UI_ALLOWED_HOSTS", "")
    ui_allowed_hosts = cfg.parse_ui_allowed_hosts(raw_ui_hosts) if (ui_allow_lan or raw_ui_hosts) else ()

    search_engine_pref = get_setting("TASK_GATEWAY_SEARCH_ENGINE", "auto").strip().lower()
    if search_engine_pref not in ("auto", "rg", "python"):
        search_engine_pref = "auto"

    tok = get_setting("TASK_GATEWAY_TOKEN", "")
    ok_tok, reason = cfg.validate_gateway_token(tok)
    if ok_tok:
        init_token = tok
        init_setup_required = allow_setup_ui and _get_bool("TASK_GATEWAY_SETUP_REQUIRED", False)
    elif allow_setup_ui and not tok.strip():
        init_token = ""
        init_setup_required = True
    else:
        raise RuntimeError(f"{reason} (checked {env_file})")

    init_profile, init_allow_shell, init_read_only = _resolve_context_security_profile(
        explicit_home=explicit_home,
        env_file_map=env_file_map,
        env_overrides=env_overrides,
    )
    init_allow_broad_roots = _get_bool("TASK_GATEWAY_ALLOW_BROAD_ROOTS", False)
    init_allow_desktop_handoff = _get_bool("TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF", False)
    init_allow_clipboard_read = _get_bool("TASK_GATEWAY_ALLOW_CLIPBOARD_READ", False)
    raw_builtin_memory = get_setting("TASK_GATEWAY_BUILTIN_MEMORY", "1").strip().lower()
    init_builtin_memory_enabled = raw_builtin_memory not in ("0", "false", "off", "no")
    init_disabled_toolsets = mcp_server.normalize_disabled_toolsets(
        get_setting("TASK_GATEWAY_DISABLED_TOOLSETS", "")
    )
    if not init_builtin_memory_enabled and "memory" not in init_disabled_toolsets:
        init_disabled_toolsets = mcp_server.normalize_disabled_toolsets((*init_disabled_toolsets, "memory"))
    elif "memory" in init_disabled_toolsets:
        init_builtin_memory_enabled = False
    raw_auto_compact = get_setting("TASK_GATEWAY_AUTO_COMPACT", "1").strip().lower()
    init_auto_compact = raw_auto_compact not in ("0", "false", "off", "no")
    init_rtk_compact_mode = rtk_adapter.normalize_rtk_mode(get_setting("TASK_GATEWAY_RTK_COMPACT", "auto"))
    init_rtk_bin = get_setting("TASK_GATEWAY_RTK_BIN", "").strip()
    init_mcp_readonly_hints_all = _get_bool("TASK_GATEWAY_MCP_READONLY_HINTS_ALL", False)
    init_hub_only = _get_bool("TASK_GATEWAY_HUB_ONLY", False)
    init_auto_load_context = (
        "off"
        if init_hub_only
        else cfg.normalize_auto_load_context_mode(get_setting("TASK_GATEWAY_AUTO_LOAD_CONTEXT", "off"))
    )
    init_web_context_dedup_ttl_sec = cfg.normalize_web_context_dedup_ttl_sec(
        get_setting("TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC", "")
    )
    init_trusted_rule_roots = cfg.normalize_trusted_rule_roots(
        get_setting("TASK_GATEWAY_TRUSTED_RULE_ROOTS", "")
    )
    init_skill_roots = cfg.normalize_skill_roots(get_setting("TASK_GATEWAY_SKILL_ROOTS", ""))
    init_vision_provider = vision_bridge.normalize_vision_provider(get_setting("TASK_GATEWAY_VISION_PROVIDER", "off"))
    init_vision_base_url = vision_bridge.validate_vision_base_url(get_setting("TASK_GATEWAY_VISION_BASE_URL", ""))
    init_vision_model = vision_bridge.validate_vision_model(get_setting("TASK_GATEWAY_VISION_MODEL", ""))
    init_vision_api_key = vision_bridge.validate_vision_api_key(get_setting("TASK_GATEWAY_VISION_API_KEY", ""))
    raw_vision_auto = get_setting("TASK_GATEWAY_VISION_AUTO", "1").strip().lower()
    init_vision_auto = raw_vision_auto not in ("0", "false", "off", "no")

    ws_raw = get_setting("TASK_GATEWAY_WORKSPACE_ROOT", "") or get_setting("LSM_WORKSPACE_ROOT", "")
    init_saved_ws: Path | None = (
        Path(ws_raw).expanduser().resolve()
        if cfg.is_real_saved_workspace(ws_raw, resolved_home)
        else None
    )
    if init_hub_only:
        init_workspace = cfg.ensure_hub_empty_workspace(resolved_home)
    elif ws_raw:
        init_workspace = Path(ws_raw).expanduser().resolve()
    else:
        cwd_resolved = Path.cwd().resolve()
        if init_setup_required and cfg._paths_same_or_inside(cwd_resolved, resolved_home):
            init_workspace = cfg.ensure_hub_empty_workspace(resolved_home)
        else:
            init_workspace = cwd_resolved

    raw_extra_mounts = "" if init_hub_only else get_setting("TASK_GATEWAY_EXTRA_ROOTS", "")
    init_extra_mounts = cfg.parse_extra_mounts(
        raw_extra_mounts,
        forbidden_dirs=(resolved_home,),
        allow_broad_roots=init_allow_broad_roots,
    )
    raw_init_public_url = get_setting("TASK_GATEWAY_PUBLIC_URL", "").strip()
    try:
        init_public_url = cfg.normalize_public_url(raw_init_public_url)
    except ValueError:
        init_public_url = ""
    env_passthrough_keys = exec_policy.parse_env_passthrough_raw(
        get_setting("TASK_GATEWAY_ENV_PASSTHROUGH", "")
    )
    raw_extra_path = _read_local_extra_path_raw(
        env_file_map=env_file_map,
        env_overrides=env_overrides,
    )
    extra_path_dirs, extra_path_rejected = validate_extra_path_raw(
        raw_extra_path,
        workspace_root=init_workspace,
        extra_mounts=init_extra_mounts,
        home_dir=resolved_home,
    )

    runtime = RuntimeConfig(
        workspace_root=init_workspace,
        saved_workspace_root=init_saved_ws,
        extra_mounts=init_extra_mounts,
        security_profile=init_profile,
        allow_shell=init_allow_shell,
        read_only=init_read_only,
        allow_broad_roots=init_allow_broad_roots,
        allow_desktop_handoff=init_allow_desktop_handoff,
        allow_clipboard_read=init_allow_clipboard_read,
        builtin_memory_enabled=init_builtin_memory_enabled,
        disabled_toolsets=init_disabled_toolsets,
        auto_compact_large_outputs=init_auto_compact,
        rtk_compact_mode=init_rtk_compact_mode,
        rtk_bin_override=init_rtk_bin,
        mcp_readonly_hints_all=init_mcp_readonly_hints_all,
        hub_only=init_hub_only,
        auto_load_context=init_auto_load_context,
        trusted_rule_roots=init_trusted_rule_roots,
        skill_roots=init_skill_roots,
        vision_provider=init_vision_provider,
        vision_base_url=init_vision_base_url,
        vision_model=init_vision_model,
        vision_api_key=init_vision_api_key,
        vision_auto=init_vision_auto,
        public_url=init_public_url,
        setup_required=init_setup_required,
        api_token=init_token,
        on_update=on_runtime_update,
    )

    log_max_bytes = (
        _get_int(
            "TASK_GATEWAY_LOG_MAX_MB",
            DEFAULT_LOG_MAX_BYTES // (1024 * 1024),
            5,
            100,
        )
        * 1024
        * 1024
    )
    main_log, audit_log_inst, logger_names = _create_isolated_loggers(
        log_dir,
        audit_log,
        max_bytes=log_max_bytes,
    )
    for rej in extra_path_rejected:
        main_log.warning("TASK_GATEWAY_EXTRA_PATH rejected entry: %s", rej)
    oauth_store = mcp_server.OAuthStore(oauth_db, runtime.get_api_token())
    notify_hub = mcp_server.MCPNotificationHub(max_global=sse_max_global, max_per_session=sse_max_per_session)

    ctx = GatewayContext(
        script_dir=SCRIPT_DIR,
        home_dir=resolved_home,
        env_file=env_file,
        state_dir=state_dir,
        log_dir=log_dir,
        bin_dir=bin_dir,
        jobs_db=jobs_db,
        oauth_db=oauth_db,
        memory_db=memory_db,
        collab_db=collab_db,
        audit_log=audit_log,
        bind_host=bind_host,
        bind_port=bind_port,
        runtime=runtime,
        log=main_log,
        audit_logger=audit_log_inst,
        oauth_store=oauth_store,
        notify_hub=notify_hub,
        checkpoints=None,
        procs=None,
        mcp_hub=None,
        memory=None,
        collab=None,
        max_read_lines=max_read_lines,
        max_file_write_bytes=max_file_write_bytes,
        max_output_chars=max_output_chars,
        max_batch_read_total_lines=max_batch_read_total_lines,
        trusted_proxy_hops=trusted_proxy_hops,
        limit_concurrency=limit_concurrency,
        protect_subdir_governance=protect_subdir_governance,
        allow_setup_ui=allow_setup_ui,
        ui_allow_lan=ui_allow_lan,
        ui_allowed_cidrs=ui_allowed_cidrs,
        ui_allowed_hosts=ui_allowed_hosts,
        search_engine_pref=search_engine_pref,
        env_passthrough_keys=env_passthrough_keys,
        extra_path_dirs=extra_path_dirs,
        extra_path_rejected=extra_path_rejected,
        _logger_names=logger_names,
    )

    ctx.checkpoints = runtime_extras.CheckpointStore(
        ctx.state_dir,
        redact_fn=ctx.redact,
        path_validator=lambda target: file_ops._checkpoint_path_validator(ctx, target),
        sensitive_filter=lambda target: file_ops._checkpoint_sensitive_filter(ctx, target),
    )
    ctx.procs = runtime_extras.PersistentProcessManager(
        max_procs=5,
        kill_tree_fn=exec_policy._kill_proc_tree,
        env_fn=lambda base_root=None: exec_policy._safe_subprocess_env(
            ctx, for_internal_tool=False, base_root=base_root
        ),
        redact_fn=ctx.redact,
        clean_fn=code_tools.clean_terminal_output,
    )
    ctx.mcp_hub = mcp_hub.McpHub(
        ctx.home_dir,
        workspace_root=ctx.get_workspace_root,
        safe_env_fn=lambda: exec_policy._safe_subprocess_env(ctx, for_internal_tool=False),
        redact_fn=ctx.redact,
        kill_tree_fn=exec_policy._kill_proc_tree,
        on_tools_changed=ctx.notify_hub.notify_tools_changed,
        self_bind_port=ctx.bind_port,
        self_public_url=ctx.runtime.get_public_url,
        instance_id=ctx.instance_id,
        oauth_callback_base_url=f"http://127.0.0.1:{ctx.bind_port}",
    )

    def _extra_secrets_fn() -> list[str]:
        cur_tok = ctx.runtime.get_api_token()
        return [cur_tok] if cur_tok else []

    ctx.memory = memory_store.MemoryStore(
        memory_db,
        redact_fn=ctx.redact,
        extra_secrets_fn=_extra_secrets_fn,
    )
    ctx.collab = collab_store.CollabStore(
        collab_db,
        redact_fn=ctx.redact,
        extra_secrets_fn=_extra_secrets_fn,
    )

    from . import context_substrate

    ctx.context_engine = context_substrate.ContextSubstrate(
        web_dedup_ttl_sec=init_web_context_dedup_ttl_sec,
    )
    jobs_store._init_jobs_db(ctx)
    return ctx
