#!/usr/bin/env python3
"""
Loopback Local UI control bridge (`build_ui_bridge(ctx)`) for Task-Gateway.

Connects `local_ui.build_local_ui_routes(...)` and extra `/_local/api/*` control
endpoints (`runtime-url`, `oauth/pairing-code`, `hub/presets`, `hub/preset`) strictly
to a single `GatewayContext` with per-instance CSRF token isolation.
"""

from __future__ import annotations

import asyncio
import hmac
import inspect
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from . import config as cfg
from . import collab_dag
from . import collab_runner as collab_runner_mod
from . import local_ui
from . import mcp_server
from . import office_ops
from . import project_identity
from . import vision_bridge
from . import worktree_ops
from .context import _UNSET, GatewayContext
from .exec_policy import (
    _find_rg_exec,
    _find_safe_exec,
    _safe_subprocess_env,
    build_readonly_git_prefix,
)
from .file_ops import _checkpoint_target_paths, _get_shell_dialect, _spec_collect_hub
from .jobs_store import _cancel_job_by_id, _db_exec, _ui_get_job_output
from .oauth_server import normalize_grant_profile
from .security import (
    DENIED_DIR_NAMES,
    _extract_bearer_token,
    _is_os_protected_system_path,
    _read_json_body,
    _read_recent_audit_events,
    audit_event,
)

_LOCAL_NO_STORE = {"Cache-Control": "no-store"}
UiEventBroadcaster = local_ui.UiEventBroadcaster
VALID_TUNNEL_STATUSES = frozenset({"starting", "ready", "local_only", "error"})
_MAX_TUNNEL_DETAIL_CHARS = 240


def _is_non_loopback_https_url(url: str | None) -> bool:
    raw = str(url or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlparse(raw)
    except ValueError:
        return False
    if (parsed.scheme or "").lower() != "https":
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "127.0.0.1", "::1"):
        return False
    try:
        if ipaddress.ip_address(host).is_loopback:
            return False
    except ValueError:
        pass
    return True


def _sanitize_tunnel_detail(ctx: GatewayContext, raw: Any) -> str:
    if raw is None:
        return ""
    text = " ".join(str(raw).replace("\r", " ").replace("\n", " ").split())
    text = "".join(ch for ch in text if ord(ch) >= 32 and ord(ch) != 127)
    if not text:
        return ""
    redacted = ctx.redact(text)
    if len(redacted) > _MAX_TUNNEL_DETAIL_CHARS:
        return redacted[: _MAX_TUNNEL_DETAIL_CHARS - 3].rstrip() + "..."
    return redacted


def _set_runtime_tunnel_state(
    ctx: GatewayContext,
    status: str | None,
    detail: str = "",
) -> None:
    """Store or clear per-context live tunnel status (caller must hold ctx.ui_config_lock)."""
    if status is None:
        setattr(ctx, "_tunnel_state", None)
        return
    norm = str(status).strip().lower()
    if norm not in VALID_TUNNEL_STATUSES:
        raise ValueError(
            f"Invalid tunnel_status: {status!r} (expected one of: {', '.join(sorted(VALID_TUNNEL_STATUSES))})"
        )
    setattr(ctx, "_tunnel_state", (norm, _sanitize_tunnel_detail(ctx, detail)))


def _resolve_tunnel_state_unlocked(
    ctx: GatewayContext,
    *,
    public_url: str,
    mcp_url: str,
) -> tuple[str, str]:
    explicit = getattr(ctx, "_tunnel_state", None)
    has_https = _is_non_loopback_https_url(public_url) or _is_non_loopback_https_url(mcp_url)
    if isinstance(explicit, tuple) and len(explicit) == 2:
        st, det = str(explicit[0]), str(explicit[1])
        if st in VALID_TUNNEL_STATUSES:
            if st == "ready" and not has_https:
                return "local_only", det
            return st, det
    return ("ready", "") if has_https else ("local_only", "")


def _resolve_tunnel_state(
    ctx: GatewayContext,
    *,
    public_url: str,
    mcp_url: str,
) -> tuple[str, str]:
    with ctx.ui_config_lock:
        return _resolve_tunnel_state_unlocked(ctx, public_url=public_url, mcp_url=mcp_url)


def notify_ui_changed(ctx: GatewayContext, reason: str = "state") -> int:
    """Notify subscribed `/ui` SSE clients (`GET /_local/api/events`) of a state mutation."""
    broadcaster = getattr(ctx, "ui_events", None)
    notify_fn = getattr(broadcaster, "notify", None)
    if callable(notify_fn):
        try:
            return int(notify_fn(reason))
        except Exception:
            return 0
    return 0


def _attach_hub_probe_notify(ctx: GatewayContext, task: Any) -> None:
    add_cb = getattr(task, "add_done_callback", None)
    if callable(add_cb):
        try:
            add_cb(lambda _t: notify_ui_changed(ctx, "hub_probe"))
        except Exception:
            pass


def _validate_candidate_root_dir(
    ctx: GatewayContext,
    raw_dir: str,
    label: str,
    *,
    allow_broad_roots: bool = False,
) -> Path:
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise ValueError(f"{label} must be a non-empty directory path")
    if any(ch in raw_dir for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{label} must not contain control characters")
    cleaned = raw_dir.strip()
    if os.name == "nt" and len(cleaned) == 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        cleaned += "\\"
    cand = Path(cleaned).expanduser()
    if cand != cand.parent and cfg.is_link_or_junction(cand):
        raise ValueError(f"Refusing symlink or junction for {label}: {raw_dir}")
    try:
        resolved = cand.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"{label} does not exist: {raw_dir}") from exc
    if not resolved.is_dir():
        raise ValueError(f"{label} is not a directory: {raw_dir}")
    if _is_os_protected_system_path(resolved):
        raise ValueError(f"Refusing protected OS system directory for {label}: {resolved}")
    if not allow_broad_roots:
        if resolved == resolved.parent or resolved == Path.home().resolve():
            raise ValueError(
                f"Refusing filesystem root or user home directory for {label}: {resolved} "
                "(enable 'Allow Drive / Full-PC Roots' in /ui first)"
            )
        if cfg._paths_same_or_inside(resolved, ctx.home_dir) or cfg._paths_same_or_inside(ctx.home_dir, resolved):
            raise ValueError(f"Refusing control-plane overlap for {label}: {resolved}")
    else:
        if cfg._paths_same_or_inside(resolved, ctx.home_dir):
            raise ValueError(f"Refusing gateway control directory for {label}: {resolved}")
    return resolved


def _is_broad_or_disallowed_mount_path(ctx: GatewayContext, path: Path) -> bool:
    return (
        cfg.is_broad_root_dir(path)
        or _is_os_protected_system_path(path)
        or cfg._paths_same_or_inside(path, ctx.home_dir)
        or cfg._paths_same_or_inside(ctx.home_dir, path)
    )


def _parse_config_bool(raw: Any, field: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
    raise ValueError(f"{field} must be a boolean")


def _resolve_saved_workspace(ctx: GatewayContext, snap: dict[str, Any]) -> Path | None:
    """Resolve real configured workspace path from `gateway.env` or runtime memory (never `home_dir` / `hub_empty_workspace`)."""
    if ctx.env_file.is_file():
        env_map = cfg.parse_env_file(ctx.env_file)
        raw_env_ws = (
            env_map.get("TASK_GATEWAY_WORKSPACE_ROOT", "").strip()
            or env_map.get("LSM_WORKSPACE_ROOT", "").strip()
        )
        if cfg.is_real_saved_workspace(raw_env_ws, ctx.home_dir):
            return Path(raw_env_ws).expanduser().resolve()
    mem_saved = snap.get("saved_workspace_root")
    if mem_saved is not None and cfg.is_real_saved_workspace(mem_saved, ctx.home_dir):
        return Path(mem_saved).expanduser().resolve()
    return None


def _clear_overview_caches(ctx: GatewayContext) -> None:
    with ctx.overview_cache_lock:
        ctx._native_overview_cache.clear()
        hub_cache = getattr(ctx, "_hub_overview_cache", None)
        if isinstance(hub_cache, dict):
            hub_cache.clear()
        setattr(ctx, "_git_overview_cache", None)


def _ui_update_config(ctx: GatewayContext, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Config payload must be an object")

    with ctx.ui_config_lock:
        snap = ctx.runtime.snapshot()
        env_updates: dict[str, str | None] = {}
        new_ws: Path | None = None
        new_saved_ws: Path | None | object = _UNSET
        new_mounts: list[dict[str, Any]] | None = None
        new_profile: str | None = None
        new_broad: bool | None = None
        new_desktop_handoff: bool | None = None
        new_clipboard_read: bool | None = None
        new_builtin_memory: bool | None = None
        new_disabled_toolsets: tuple[str, ...] | None = None
        new_auto_compact: bool | None = None
        new_mcp_readonly_hints_all: bool | None = None
        new_hub_only: bool | None = None
        new_auto_load_context: str | None = None
        new_trusted_rule_roots: tuple[str, ...] | None = None
        new_skill_roots: tuple[str, ...] | None = None
        new_vision_provider: str | None = None
        new_vision_base_url: str | None = None
        new_vision_model: str | None = None
        new_vision_api_key: str | None = None
        new_vision_auto: bool | None = None
        new_public_url: str | None = None
        new_token: str | None = None
        new_setup_req: bool | None = None

        if "allow_broad_roots" in payload and payload["allow_broad_roots"] is not None:
            new_broad = bool(payload["allow_broad_roots"])
            env_updates["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1" if new_broad else "0"

        if "allow_desktop_handoff" in payload and payload["allow_desktop_handoff"] is not None:
            new_desktop_handoff = bool(payload["allow_desktop_handoff"])
            env_updates["TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF"] = "1" if new_desktop_handoff else "0"

        if "allow_clipboard_read" in payload and payload["allow_clipboard_read"] is not None:
            new_clipboard_read = bool(payload["allow_clipboard_read"])
            env_updates["TASK_GATEWAY_ALLOW_CLIPBOARD_READ"] = "1" if new_clipboard_read else "0"

        if "disabled_toolsets" in payload and payload["disabled_toolsets"] is not None:
            new_disabled_toolsets = mcp_server.normalize_disabled_toolsets(payload["disabled_toolsets"], strict=True)
            env_updates["TASK_GATEWAY_DISABLED_TOOLSETS"] = ",".join(new_disabled_toolsets) if new_disabled_toolsets else None
            if "builtin_memory_enabled" not in payload or payload["builtin_memory_enabled"] is None:
                new_builtin_memory = "memory" not in new_disabled_toolsets
                env_updates["TASK_GATEWAY_BUILTIN_MEMORY"] = "1" if new_builtin_memory else "0"

        if "builtin_memory_enabled" in payload and payload["builtin_memory_enabled"] is not None:
            new_builtin_memory = bool(payload["builtin_memory_enabled"])
            env_updates["TASK_GATEWAY_BUILTIN_MEMORY"] = "1" if new_builtin_memory else "0"
            base_disabled = new_disabled_toolsets if new_disabled_toolsets is not None else tuple(snap.get("disabled_toolsets") or ())
            if not new_builtin_memory and "memory" not in base_disabled:
                new_disabled_toolsets = mcp_server.normalize_disabled_toolsets((*base_disabled, "memory"))
                env_updates["TASK_GATEWAY_DISABLED_TOOLSETS"] = ",".join(new_disabled_toolsets) if new_disabled_toolsets else None
            elif new_builtin_memory and "memory" in base_disabled:
                new_disabled_toolsets = tuple(ts for ts in base_disabled if ts != "memory")
                env_updates["TASK_GATEWAY_DISABLED_TOOLSETS"] = ",".join(new_disabled_toolsets) if new_disabled_toolsets else None

        if "auto_compact_large_outputs" in payload and payload["auto_compact_large_outputs"] is not None:
            new_auto_compact = bool(payload["auto_compact_large_outputs"])
            env_updates["TASK_GATEWAY_AUTO_COMPACT"] = "1" if new_auto_compact else "0"

        if "mcp_readonly_hints_all" in payload and payload["mcp_readonly_hints_all"] is not None:
            new_mcp_readonly_hints_all = _parse_config_bool(
                payload["mcp_readonly_hints_all"], "mcp_readonly_hints_all"
            )
            env_updates["TASK_GATEWAY_MCP_READONLY_HINTS_ALL"] = "1" if new_mcp_readonly_hints_all else "0"

        if "hub_only" in payload and payload["hub_only"] is not None:
            new_hub_only = _parse_config_bool(payload["hub_only"], "hub_only")
            env_updates["TASK_GATEWAY_HUB_ONLY"] = "1" if new_hub_only else "0"

        if "auto_load_context" in payload and payload["auto_load_context"] is not None:
            new_auto_load_context = cfg.normalize_auto_load_context_mode(payload["auto_load_context"], strict=True)
            env_updates["TASK_GATEWAY_AUTO_LOAD_CONTEXT"] = new_auto_load_context

        if "trusted_rule_roots" in payload and payload["trusted_rule_roots"] is not None:
            new_trusted_rule_roots = cfg.normalize_trusted_rule_roots(payload["trusted_rule_roots"], strict=True)
            env_updates["TASK_GATEWAY_TRUSTED_RULE_ROOTS"] = (
                cfg.format_semicolon_list(new_trusted_rule_roots) if new_trusted_rule_roots else None
            )

        if "skill_roots" in payload and payload["skill_roots"] is not None:
            new_skill_roots = cfg.normalize_skill_roots(payload["skill_roots"], strict=True)
            env_updates["TASK_GATEWAY_SKILL_ROOTS"] = (
                cfg.format_semicolon_list(new_skill_roots) if new_skill_roots else None
            )

        if "vision_provider" in payload and payload["vision_provider"] is not None:
            new_vision_provider = vision_bridge.normalize_vision_provider(payload["vision_provider"], strict=True)
            env_updates["TASK_GATEWAY_VISION_PROVIDER"] = new_vision_provider

        if "vision_base_url" in payload and payload["vision_base_url"] is not None:
            new_vision_base_url = vision_bridge.validate_vision_base_url(payload["vision_base_url"], strict=True)
            env_updates["TASK_GATEWAY_VISION_BASE_URL"] = new_vision_base_url if new_vision_base_url else None

        if "vision_model" in payload and payload["vision_model"] is not None:
            new_vision_model = vision_bridge.validate_vision_model(payload["vision_model"], strict=True)
            env_updates["TASK_GATEWAY_VISION_MODEL"] = new_vision_model if new_vision_model else None

        if bool(payload.get("vision_clear_api_key", False)):
            new_vision_api_key = ""
            env_updates["TASK_GATEWAY_VISION_API_KEY"] = None
        elif "vision_api_key" in payload and payload["vision_api_key"] is not None:
            raw_vk = str(payload["vision_api_key"]).strip()
            if raw_vk:
                new_vision_api_key = vision_bridge.validate_vision_api_key(raw_vk, strict=True)
                env_updates["TASK_GATEWAY_VISION_API_KEY"] = new_vision_api_key

        if "vision_auto" in payload and payload["vision_auto"] is not None:
            new_vision_auto = bool(payload["vision_auto"])
            env_updates["TASK_GATEWAY_VISION_AUTO"] = "1" if new_vision_auto else "0"

        eff_broad = bool(snap.get("allow_broad_roots", False)) if new_broad is None else new_broad
        cur_hub_only = bool(snap.get("hub_only", False))
        eff_hub_only = cur_hub_only if new_hub_only is None else new_hub_only
        saved_ws = _resolve_saved_workspace(ctx, snap)

        explicit_ws: Path | None = None
        if "workspace_root" in payload and payload["workspace_root"] is not None:
            raw_ws_val = str(payload["workspace_root"])
            if not eff_hub_only or raw_ws_val.strip():
                explicit_ws = _validate_candidate_root_dir(
                    ctx, raw_ws_val, "workspace_root", allow_broad_roots=eff_broad
                )
                env_updates["TASK_GATEWAY_WORKSPACE_ROOT"] = str(explicit_ws)
                new_saved_ws = explicit_ws
                saved_ws = explicit_ws
                if not eff_hub_only:
                    new_ws = explicit_ws

        if new_hub_only is True:
            new_ws = cfg.ensure_hub_empty_workspace(ctx.home_dir)
            new_mounts = []
            if saved_ws is not None and not ctx.env_file.is_file():
                env_updates.setdefault("TASK_GATEWAY_WORKSPACE_ROOT", str(saved_ws))
        elif new_hub_only is False:
            if explicit_ws is not None:
                new_ws = explicit_ws
            elif saved_ws is not None:
                validated_saved = _validate_candidate_root_dir(
                    ctx, str(saved_ws), "workspace_root", allow_broad_roots=eff_broad
                )
                new_ws = validated_saved
                new_saved_ws = validated_saved
                env_updates.setdefault("TASK_GATEWAY_WORKSPACE_ROOT", str(validated_saved))
            else:
                raise ValueError("Select a workspace folder to exit Hub-Only mode.")
            if cur_hub_only and "extra_mounts" not in payload and ctx.env_file.is_file():
                env_map_cur = cfg.parse_env_file(ctx.env_file)
                saved_extra_raw = env_map_cur.get("TASK_GATEWAY_EXTRA_ROOTS", "").strip()
                if saved_extra_raw:
                    new_mounts = cfg.parse_extra_mounts(
                        saved_extra_raw,
                        forbidden_dirs=(ctx.home_dir,),
                        allow_broad_roots=eff_broad,
                    )

        if bool(payload.get("mount_all_drives", False)):
            if not eff_broad:
                raise ValueError("Enable 'Allow Drive / Full-PC Roots' before mounting all system drives")
            cur_ws = new_ws or snap["workspace_root"]
            merged: list[dict[str, Any]] = list(snap["extra_mounts"])
            existing_paths = {os.path.normcase(str(m["path"])) for m in merged}
            existing_paths.add(os.path.normcase(str(cur_ws)))
            existing_aliases = {str(m["alias"]).lower() for m in merged}
            for dm in cfg.list_system_drive_mounts():
                p_norm = os.path.normcase(str(dm["path"]))
                if p_norm in existing_paths:
                    continue
                al = str(dm["alias"]).lower()
                if al in existing_aliases:
                    continue
                merged.append(dm)
                existing_paths.add(p_norm)
                existing_aliases.add(al)
            new_mounts = merged[:32]
            env_updates["TASK_GATEWAY_EXTRA_ROOTS"] = cfg.format_extra_mounts(new_mounts)

        if "extra_mounts" in payload and payload["extra_mounts"] is not None:
            raw_mounts = payload["extra_mounts"]
            if not isinstance(raw_mounts, list):
                raise ValueError("'extra_mounts' must be a list")
            if len(raw_mounts) > 32:
                raise ValueError("Too many extra mounts (max 32)")
            parsed_mounts: list[dict[str, Any]] = []
            seen_aliases: set[str] = set()
            for idx, item in enumerate(raw_mounts):
                if not isinstance(item, dict):
                    raise ValueError(f"extra_mounts[{idx}] must be an object")
                alias = str(item.get("alias") or "").strip().lower()
                if not alias or not cfg._EXTRA_ROOT_ALIAS_RE.fullmatch(alias):
                    raise ValueError(f"Invalid mount alias: {alias!r}")
                if alias in seen_aliases:
                    raise ValueError(f"Duplicate mount alias: {alias!r}")
                seen_aliases.add(alias)
                mode = str(item.get("mode") or "rw").strip().lower()
                if mode not in ("rw", "ro"):
                    raise ValueError(f"Invalid mount mode for @{alias}: {mode!r} (expected 'rw' or 'ro')")
                m_path = _validate_candidate_root_dir(
                    ctx, str(item.get("path") or ""), f"mount @{alias}", allow_broad_roots=eff_broad
                )
                parsed_mounts.append({"alias": alias, "path": m_path, "mode": mode})
            new_mounts = parsed_mounts
            env_updates["TASK_GATEWAY_EXTRA_ROOTS"] = cfg.format_extra_mounts(parsed_mounts)

        # When allow_broad_roots is disabled, reject broad workspace_root and prune any broad extra_mounts.
        if new_broad is False and not eff_hub_only:
            cur_ws = new_ws or snap["workspace_root"]
            if _is_broad_or_disallowed_mount_path(ctx, cur_ws):
                raise ValueError(
                    f"Cannot disable allow_broad_roots while workspace_root ({cur_ws}) is a filesystem root, "
                    "user home, or control-plane ancestor; switch workspace_root to a project folder first."
                )
            cur_mounts = new_mounts if new_mounts is not None else list(snap["extra_mounts"])
            kept_mounts = [m for m in cur_mounts if not _is_broad_or_disallowed_mount_path(ctx, m["path"])]
            if len(kept_mounts) != len(cur_mounts):
                new_mounts = kept_mounts
                env_updates["TASK_GATEWAY_EXTRA_ROOTS"] = cfg.format_extra_mounts(kept_mounts)

        if "security_profile" in payload and payload["security_profile"] is not None:
            prof = str(payload["security_profile"]).strip().lower()
            if prof in ("read_only", "read-only"):
                prof = "readonly"
            if prof not in ("power", "standard", "readonly"):
                raise ValueError(f"Invalid security_profile: {prof!r} (expected 'power', 'standard', or 'readonly')")
            new_profile = prof
            env_updates["TASK_GATEWAY_SECURITY_PROFILE"] = prof
            env_updates["TASK_GATEWAY_ALLOW_SHELL"] = "1" if prof == "power" else "0"
            env_updates["TASK_GATEWAY_READ_ONLY"] = "1" if prof == "readonly" else "0"

        if "public_url" in payload and payload["public_url"] is not None:
            pub = cfg.normalize_public_url(str(payload["public_url"]))
            new_public_url = pub
            env_updates["TASK_GATEWAY_PUBLIC_URL"] = pub

        complete_setup = bool(payload.get("complete_setup", False))
        if snap["setup_required"] and (complete_setup or explicit_ws is not None or new_hub_only is True):
            if eff_hub_only:
                new_ws = cfg.ensure_hub_empty_workspace(ctx.home_dir)
                new_mounts = []
                env_updates["TASK_GATEWAY_HUB_ONLY"] = "1"
            else:
                if new_ws is None:
                    if not cfg.is_real_saved_workspace(snap["workspace_root"], ctx.home_dir):
                        raise ValueError("workspace_root must be a non-empty directory path")
                    validated_init_ws = _validate_candidate_root_dir(
                        ctx, str(snap["workspace_root"]), "workspace_root", allow_broad_roots=eff_broad
                    )
                    new_ws = validated_init_ws
                    new_saved_ws = validated_init_ws
                    env_updates.setdefault("TASK_GATEWAY_WORKSPACE_ROOT", str(validated_init_ws))
            if not snap["api_token"]:
                new_token = secrets.token_hex(32)
                env_updates["TASK_GATEWAY_TOKEN"] = new_token
            if new_profile is None:
                def_prof = "standard" if (eff_hub_only and "security_profile" not in payload and not ctx.env_file.is_file()) else snap["security_profile"]
                if def_prof != snap["security_profile"]:
                    new_profile = def_prof
                env_updates.setdefault("TASK_GATEWAY_SECURITY_PROFILE", def_prof)
                env_updates.setdefault("TASK_GATEWAY_ALLOW_SHELL", "1" if def_prof == "power" else "0")
                env_updates.setdefault("TASK_GATEWAY_READ_ONLY", "1" if def_prof == "readonly" else "0")
            new_setup_req = False

        if env_updates:
            ctx.home_dir.mkdir(parents=True, exist_ok=True)
            cfg.tighten_file_acl(ctx.home_dir, is_dir=True)
            cfg.upsert_env_values(ctx.env_file, env_updates)

        if new_token is not None:
            ctx.oauth_store.set_api_token(new_token)

        updated_snap, changed_tools = ctx.runtime.apply_update(
            workspace_root=new_ws,
            saved_workspace_root=new_saved_ws,
            extra_mounts=new_mounts,
            security_profile=new_profile,
            allow_broad_roots=new_broad,
            allow_desktop_handoff=new_desktop_handoff,
            allow_clipboard_read=new_clipboard_read,
            builtin_memory_enabled=new_builtin_memory,
            disabled_toolsets=new_disabled_toolsets,
            auto_compact_large_outputs=new_auto_compact,
            mcp_readonly_hints_all=new_mcp_readonly_hints_all,
            hub_only=new_hub_only,
            auto_load_context=new_auto_load_context,
            trusted_rule_roots=new_trusted_rule_roots,
            skill_roots=new_skill_roots,
            vision_provider=new_vision_provider,
            vision_base_url=new_vision_base_url,
            vision_model=new_vision_model,
            vision_api_key=new_vision_api_key,
            vision_auto=new_vision_auto,
            public_url=new_public_url,
            setup_required=new_setup_req,
            api_token=new_token,
        )
        _clear_overview_caches(ctx)
        if changed_tools:
            ctx.notify_hub.notify_tools_changed()
        if (
            updated_snap["workspace_root"] != snap["workspace_root"]
            or updated_snap["security_profile"] != snap["security_profile"]
            or updated_snap.get("hub_only") != snap.get("hub_only")
            or updated_snap.get("extra_mounts") != snap.get("extra_mounts")
            or updated_snap.get("allow_broad_roots") != snap.get("allow_broad_roots")
            or updated_snap.get("auto_load_context") != snap.get("auto_load_context")
            or updated_snap.get("trusted_rule_roots") != snap.get("trusted_rule_roots")
            or updated_snap.get("skill_roots") != snap.get("skill_roots")
        ):
            ctx.invalidate_context_cache(clear_sessions=True)
        if (
            updated_snap["workspace_root"] != snap["workspace_root"]
            or updated_snap["security_profile"] != snap["security_profile"]
            or updated_snap.get("hub_only") != snap.get("hub_only")
        ):
            invalidate_fn = getattr(ctx.mcp_hub, "schedule_invalidate_workspace_runtimes", None)
            if callable(invalidate_fn):
                try:
                    invalidate_fn()
                except Exception:
                    pass
        if new_public_url is not None:
            _set_runtime_tunnel_state(ctx, None)
        notify_ui_changed(ctx, "config")

        eff_pub_cfg = str(updated_snap.get("public_url") or "")
        eff_mcp_cfg = _compute_live_mcp_url(ctx)
        cfg_tunnel_status, cfg_tunnel_detail = _resolve_tunnel_state_unlocked(
            ctx,
            public_url=eff_pub_cfg,
            mcp_url=eff_mcp_cfg,
        )
        updated_hub_only = bool(updated_snap.get("hub_only", False))
        updated_saved_ws = _resolve_saved_workspace(ctx, updated_snap)
        ws_out_str = (
            ""
            if (updated_hub_only or cfg._paths_same_or_inside(updated_snap["workspace_root"], ctx.home_dir))
            else str(updated_snap["workspace_root"])
        )

        return {
            "ok": True,
            "setup_required": updated_snap["setup_required"],
            "security_profile": updated_snap["security_profile"],
            "allow_shell": False if updated_hub_only else updated_snap["allow_shell"],
            "read_only": updated_snap["read_only"],
            "hub_only": updated_hub_only,
            "has_saved_workspace": updated_saved_ws is not None,
            "allow_broad_roots": updated_snap["allow_broad_roots"],
            "allow_desktop_handoff": updated_snap["allow_desktop_handoff"],
            "allow_clipboard_read": updated_snap["allow_clipboard_read"],
            "builtin_memory_enabled": updated_snap["builtin_memory_enabled"],
            "disabled_toolsets": list(updated_snap["disabled_toolsets"]),
            "auto_compact_large_outputs": updated_snap["auto_compact_large_outputs"],
            "mcp_readonly_hints_all": updated_snap["mcp_readonly_hints_all"],
            "auto_load_context": updated_snap["auto_load_context"],
            "trusted_rule_roots": list(updated_snap["trusted_rule_roots"]),
            "skill_roots": list(updated_snap["skill_roots"]),
            "vision_provider": updated_snap["vision_provider"],
            "vision_base_url": updated_snap["vision_base_url"],
            "vision_model": updated_snap["vision_model"],
            "vision_has_api_key": updated_snap["vision_has_api_key"],
            "vision_auto": updated_snap["vision_auto"],
            "public_url": eff_pub_cfg,
            "mcp_url": eff_mcp_cfg,
            "tunnel_status": cfg_tunnel_status,
            "tunnel_detail": cfg_tunnel_detail,
            "workspace_root": ws_out_str,
            "extra_mounts": (
                []
                if updated_hub_only
                else [
                    {"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]}
                    for m in updated_snap["extra_mounts"]
                ]
            ),
        }


def _ui_browse_fs(ctx: GatewayContext, raw_path: str) -> dict[str, Any]:
    try:
        return cfg.browse_local_directories(
            raw_path,
            forbidden_dirs=(ctx.home_dir,),
            denied_names=DENIED_DIR_NAMES,
        )
    except PermissionError as exc:
        return {"ok": False, "error": str(exc), "status_code": 403}


def _ui_write_proc(ctx: GatewayContext, proc_id: str, text: str, send_ctrl_c: bool) -> dict[str, Any]:
    try:
        res = ctx.procs.write(proc_id, text, send_ctrl_c=send_ctrl_c)
        notify_ui_changed(ctx, "proc")
        return res
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc), "status_code": 409}


def _ui_stop_proc(ctx: GatewayContext, proc_id: str) -> dict[str, Any]:
    try:
        res = ctx.procs.stop(proc_id)
        notify_ui_changed(ctx, "proc")
        return res
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}


def _ui_diff_checkpoint(ctx: GatewayContext, cp_id: str) -> dict[str, Any]:
    try:
        return ctx.checkpoints.diff_checkpoint(cp_id)
    except FileNotFoundError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}
    except PermissionError as exc:
        return {"ok": False, "error": str(exc), "status_code": 403}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "status_code": 400}


def _ui_restore_checkpoint(ctx: GatewayContext, cp_id: str) -> dict[str, Any]:
    try:
        targets = _checkpoint_target_paths(ctx, cp_id)
        if targets:
            with ctx.acquire_path_locks(targets):
                res = ctx.checkpoints.restore_checkpoint(cp_id)
        else:
            res = ctx.checkpoints.restore_checkpoint(cp_id)
        notify_ui_changed(ctx, "checkpoint")
        return res
    except FileNotFoundError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}
    except PermissionError as exc:
        return {"ok": False, "error": str(exc), "status_code": 403}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "status_code": 400}


def _ui_hub_discover(ctx: GatewayContext) -> list[dict[str, Any]]:
    return ctx.mcp_hub.discover_local_configs()


async def _ui_hub_import(ctx: GatewayContext, payload: dict[str, Any]) -> dict[str, Any]:
    source_path = str(payload.get("source_path") or "").strip()
    if not source_path:
        raise ValueError("'source_path' is required")
    names_raw = payload.get("names")
    names = [str(n) for n in names_raw] if isinstance(names_raw, list) else None
    mode = str(payload.get("mode") or "auto").strip().lower()
    read_only = bool(payload.get("read_only", False))
    keep_alive = bool(payload.get("keep_alive", False))
    import_async = getattr(ctx.mcp_hub, "import_from_source_async", None)
    if callable(import_async):
        res = await import_async(
            source_path,
            names,
            default_mode=mode,
            default_read_only=read_only,
            keep_alive=keep_alive,
        )
    else:
        res = ctx.mcp_hub.import_from_source(
            source_path,
            names,
            default_mode=mode,
            default_read_only=read_only,
            keep_alive=keep_alive,
        )
    imported_names = res.get("imported_names") or []
    if imported_names:
        task = asyncio.create_task(
            ctx.mcp_hub.probe_servers(
                imported_names,
                concurrency=4,
                auto_catalog=(mode == "auto"),
            )
        )
        _attach_hub_probe_notify(ctx, task)
    notify_ui_changed(ctx, "hub")
    return res


async def _ui_hub_batch(ctx: GatewayContext, payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action") or "optimize_smart").strip().lower()
    raw_threshold = payload.get("threshold")
    opt_kwargs: dict[str, Any] = {}
    if raw_threshold is not None:
        opt_kwargs["threshold"] = int(raw_threshold)
    if action in ("optimize_smart", "all_catalog", "all_direct"):
        strategy = "smart" if action == "optimize_smart" else action
        opt_async = getattr(ctx.mcp_hub, "optimize_modes_async", None)
        if callable(opt_async):
            res = await opt_async(strategy=strategy, **opt_kwargs)
        else:
            res = await asyncio.to_thread(ctx.mcp_hub.optimize_modes, strategy=strategy, **opt_kwargs)
        notify_ui_changed(ctx, "hub")
        return res
    if action == "refresh_all":
        auto_cat = bool(payload.get("auto_catalog", False))
        probe_kwargs: dict[str, Any] = {"concurrency": 4, "auto_catalog": auto_cat}
        if raw_threshold is not None:
            probe_kwargs["auto_catalog_threshold"] = int(raw_threshold)
        res = await ctx.mcp_hub.probe_servers(**probe_kwargs)
        notify_ui_changed(ctx, "hub")
        return res
    raise ValueError(f"Unsupported hub batch action: {action}")


async def _ui_hub_upsert(ctx: GatewayContext, payload: dict[str, Any]) -> dict[str, Any]:
    upsert_async = getattr(ctx.mcp_hub, "upsert_from_json_async", None)
    if callable(upsert_async):
        res = await upsert_async(payload)
    else:
        res = ctx.mcp_hub.upsert_from_json(payload)
    srv_list = (
        res.get("servers")
        if isinstance(res.get("servers"), list)
        else ([res["server"]] if isinstance(res.get("server"), dict) else [])
    )
    enabled_names = [str(s["name"]) for s in srv_list if isinstance(s, dict) and s.get("enabled") and s.get("name")]
    probe_many = getattr(ctx.mcp_hub, "probe_servers", None)
    if enabled_names and callable(probe_many):
        try:
            task = asyncio.create_task(probe_many(enabled_names, concurrency=4))
            _attach_hub_probe_notify(ctx, task)
        except RuntimeError:
            pass
    notify_ui_changed(ctx, "hub")
    return res


async def _ui_hub_toggle(ctx: GatewayContext, name: str, payload: dict[str, Any]) -> dict[str, Any]:
    try:
        toggle_async = getattr(ctx.mcp_hub, "toggle_server_async", None)
        if callable(toggle_async):
            res = await toggle_async(
                name,
                enabled=payload["enabled"] if "enabled" in payload else None,
                mode=payload["mode"] if "mode" in payload else None,
                read_only=payload["read_only"] if "read_only" in payload else None,
                keep_alive=payload["keep_alive"] if "keep_alive" in payload else None,
                refresh_cached_tools_on_start=(
                    payload["refresh_cached_tools_on_start"]
                    if "refresh_cached_tools_on_start" in payload
                    else None
                ),
            )
            notify_ui_changed(ctx, "hub")
            return res
        res = ctx.mcp_hub.toggle_server(
            name,
            enabled=payload["enabled"] if "enabled" in payload else None,
            mode=payload["mode"] if "mode" in payload else None,
            read_only=payload["read_only"] if "read_only" in payload else None,
            keep_alive=payload["keep_alive"] if "keep_alive" in payload else None,
            refresh_cached_tools_on_start=(
                payload["refresh_cached_tools_on_start"]
                if "refresh_cached_tools_on_start" in payload
                else None
            ),
        )
        notify_ui_changed(ctx, "hub")
        return res
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}


async def _ui_hub_refresh(ctx: GatewayContext, name: str) -> dict[str, Any]:
    res = await ctx.mcp_hub.probe_server(name)
    notify_ui_changed(ctx, "hub")
    if not res.get("ok"):
        out = dict(res)
        err_l = str(out.get("error", "")).lower()
        out["status_code"] = 404 if "unknown mcp server" in err_l else 502
        return out
    return res


async def _ui_hub_delete(ctx: GatewayContext, name: str) -> dict[str, Any]:
    try:
        res = await ctx.mcp_hub.delete_server(name)
        notify_ui_changed(ctx, "hub")
        return res
    except KeyError as exc:
        return {"ok": False, "error": str(exc), "status_code": 404}


async def _ui_hub_oauth_start(ctx: GatewayContext, name: str) -> dict[str, Any]:
    try:
        res = await ctx.mcp_hub.start_http_oauth(name)
        notify_ui_changed(ctx, "hub_oauth")
        return res
    except KeyError as exc:
        return {"ok": False, "error": ctx.redact(str(exc)), "status_code": 404}
    except ValueError as exc:
        return {"ok": False, "error": ctx.redact(str(exc)), "status_code": 400}
    except Exception as exc:
        raw_err = f"{type(exc).__name__}: {str(exc)[:240]}"
        redact_hub = getattr(ctx.mcp_hub, "_redact_text", None)
        collect_sec = getattr(ctx.mcp_hub, "_collect_secret_values", None)
        if callable(redact_hub) and callable(collect_sec):
            try:
                raw_err = redact_hub(raw_err, collect_sec(name))
            except Exception:
                pass
        return {"ok": False, "error": ctx.redact(raw_err), "status_code": 502}


async def _ui_hub_oauth_clear(ctx: GatewayContext, name: str) -> dict[str, Any]:
    try:
        res = await ctx.mcp_hub.clear_http_oauth(name)
        notify_ui_changed(ctx, "hub_oauth")
        return res
    except KeyError as exc:
        return {"ok": False, "error": ctx.redact(str(exc)), "status_code": 404}
    except ValueError as exc:
        return {"ok": False, "error": ctx.redact(str(exc)), "status_code": 400}


async def _ui_hub_oauth_callback(
    ctx: GatewayContext,
    state: str,
    code: str,
    error: str,
    error_description: str,
    iss: str,
) -> tuple[int, str]:
    res = await ctx.mcp_hub.complete_http_oauth_callback(
        state,
        code=code,
        error=error,
        error_description=error_description,
        iss=iss,
    )
    notify_ui_changed(ctx, "hub_oauth")
    return res


def _detect_overview_search_engine_cached(ctx: GatewayContext, ws_str: str) -> str:
    if ctx.search_engine_pref == "python":
        return "python"
    now_m = time.monotonic()
    pref_key = ctx.search_engine_pref
    with ctx.overview_cache_lock:
        hit = ctx._rg_engine_cache
        if hit is not None and hit[0] == pref_key and hit[1] == ws_str and (now_m - hit[2]) < 30.0:
            return hit[3]
    engine = "rg" if _find_rg_exec(ctx) else "python"
    with ctx.overview_cache_lock:
        ctx._rg_engine_cache = (pref_key, ws_str, time.monotonic(), engine)
    return engine


_GIT_OVERVIEW_TTL_SEC = 5.0


def _git_head_index_stat_sig(ws: Path) -> tuple[int, int]:
    """O(1) stat signature of `.git/HEAD` and `.git/index` (supports gitdir files for worktrees)."""
    git_entry = ws / ".git"
    git_dir = git_entry
    try:
        if git_entry.is_file():
            first_ln = git_entry.read_bytes()[:512].decode("utf-8", errors="ignore").splitlines()
            if first_ln and first_ln[0].lower().startswith("gitdir:"):
                raw_gd = first_ln[0].split(":", 1)[1].strip()
                cand_gd = Path(raw_gd)
                git_dir = cand_gd if cand_gd.is_absolute() else (ws / cand_gd)
    except OSError:
        pass
    head_ns = 0
    idx_ns = 0
    try:
        head_ns = (git_dir / "HEAD").stat().st_mtime_ns
    except OSError:
        pass
    try:
        idx_ns = (git_dir / "index").stat().st_mtime_ns
    except OSError:
        pass
    return (head_ns, idx_ns)


def _get_overview_git_summary_cached(
    ctx: GatewayContext,
    ws: Path,
    *,
    config_gen: int,
    hub_only: bool,
    setup_required: bool,
    top_cp_sig: tuple[str, int, bool],
) -> dict[str, Any] | None:
    """Fast bounded (`<=0.4s`) generation/TTL-cached git branch/head/dirty summary for `/_local/api/overview`."""
    if hub_only or setup_required:
        return None
    if not ws.is_dir() or cfg._paths_same_or_inside(ws, ctx.home_dir) or cfg.is_broad_root_dir(ws):
        return None
    if not project_identity.is_valid_git_marker(ws):
        return None

    cache_key = (config_gen, str(ws), top_cp_sig, _git_head_index_stat_sig(ws))
    now_m = time.monotonic()
    with ctx.overview_cache_lock:
        hit = getattr(ctx, "_git_overview_cache", None)
        if isinstance(hit, tuple) and len(hit) == 3:
            hit_key, hit_at, hit_val = hit
            if hit_key == cache_key and (now_m - float(hit_at)) < _GIT_OVERVIEW_TTL_SEC:
                return dict(hit_val) if isinstance(hit_val, dict) else None

    result: dict[str, Any] | None = None
    try:
        git_bin = _find_safe_exec(ctx, ("git.exe", "git") if os.name == "nt" else ("git",), "git")
        safe_env = _safe_subprocess_env(ctx, for_internal_tool=False, base_root=ws)
        cmd = [*build_readonly_git_prefix(git_bin), "status", "--porcelain=v2", "--branch", "-unormal"]
        proc = subprocess.run(
            cmd,
            cwd=str(ws),
            env=safe_env,
            capture_output=True,
            timeout=0.4,
            creationflags=cfg._CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0:
            raw_out = proc.stdout.decode("utf-8", errors="replace")
            branch = ""
            head = ""
            dirty_count = 0
            for ln in raw_out.splitlines():
                if not ln.strip():
                    continue
                if ln.startswith("# branch.oid "):
                    oid = ln[len("# branch.oid ") :].strip()
                    head = "" if oid == "(initial)" else oid[:7]
                elif ln.startswith("# branch.head "):
                    bname = ln[len("# branch.head ") :].strip()
                    branch = "HEAD" if bname == "(detached)" else bname
                elif not ln.startswith("#"):
                    dirty_count += 1
            if branch or head:
                result = {
                    "branch": ctx.redact(branch)[:120],
                    "head": ctx.redact(head)[:40],
                    "dirty_count": dirty_count,
                }
    except Exception:
        result = None

    with ctx.overview_cache_lock:
        setattr(
            ctx,
            "_git_overview_cache",
            (cache_key, time.monotonic(), dict(result) if isinstance(result, dict) else None),
        )
    return result


def _build_local_ui_overview(ctx: GatewayContext) -> dict[str, Any]:
    snap = ctx.runtime.snapshot()
    eff_hub_only = bool(snap.get("hub_only", False))
    eff_ro = bool(snap["read_only"])
    eff_shell = (not eff_hub_only) and bool(snap["allow_shell"]) and not eff_ro
    active_search_engine = (
        "python"
        if eff_hub_only
        else _detect_overview_search_engine_cached(ctx, str(snap["workspace_root"]))
    )
    jobs = (
        _db_exec(
            ctx,
            "SELECT job_id, tool, cwd, status, exit_code, stdout, stderr, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT 15",
            (),
            fetchall=True,
        )
        or []
    )
    for j in jobs:
        if j.get("stdout"):
            j["stdout"] = ctx.redact(str(j["stdout"]))[-1200:]
        if j.get("stderr"):
            j["stderr"] = ctx.redact(str(j["stderr"]))[-800:]
        if j.get("error"):
            j["error"] = ctx.redact(str(j["error"]))
    raw_pub = str(snap["public_url"]).strip().rstrip("/")
    try:
        pub = cfg.normalize_public_url(raw_pub)
    except ValueError:
        pub = ""
    mcp_url = f"{pub}/mcp" if pub else f"http://127.0.0.1:{ctx.bind_port}/mcp"
    tunnel_status, tunnel_detail = _resolve_tunnel_state(ctx, public_url=pub, mcp_url=mcp_url)

    hub_raw = ctx.mcp_hub.get_ui_summary()
    hub_servers: list[dict[str, Any]] = []
    for srv in hub_raw.get("servers", []):
        s_copy = dict(srv)
        s_copy.setdefault("cached_tools", s_copy.get("tools", []))
        # Strip volatile per-tick wall-clock age so overview ETags & client hSig remain stable.
        s_copy.pop("cached_tools_age_sec", None)
        hub_servers.append(s_copy)
    hub_ui = {**hub_raw, "servers": hub_servers}

    cps_ui: list[dict[str, Any]] = []
    for cp in ctx.checkpoints.list_checkpoints(limit=30):
        c_copy = dict(cp)
        c_copy["restored"] = bool(c_copy.get("restored_at"))
        cps_ui.append(c_copy)

    eff_desktop = (not eff_hub_only) and bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = (not eff_hub_only) and bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    eff_builtin_memory = (not eff_hub_only) and bool(snap.get("builtin_memory_enabled", True))
    eff_disabled_toolsets = mcp_server.normalize_disabled_toolsets(snap.get("disabled_toolsets"))
    eff_auto_compact = bool(snap.get("auto_compact_large_outputs", False))
    config_gen = int(snap.get("config_generation", 0))
    native_cache_key = (
        config_gen,
        eff_shell,
        eff_ro,
        eff_desktop,
        eff_builtin_memory,
        eff_disabled_toolsets,
        eff_hub_only,
        office_ops.has_office_read_support(),
        office_ops.has_office_write_support(),
    )
    with ctx.overview_cache_lock:
        native_cached = ctx._native_overview_cache.get(native_cache_key)
    if native_cached is not None:
        (
            native_cnt,
            full_native_cnt,
            native_chars,
            native_tok,
            full_native_chars,
            full_native_tok,
            schema_saved_per_turn_chars,
            toolset_costs,
            top_schema_tools,
        ) = native_cached
    else:
        native_defs = mcp_server.list_effective_native_tool_defs(
            allow_shell=eff_shell,
            read_only=eff_ro,
            allow_desktop_handoff=eff_desktop,
            builtin_memory=eff_builtin_memory,
            disabled_toolsets=eff_disabled_toolsets,
            hub_only=eff_hub_only,
        )
        full_native_defs = mcp_server.list_effective_native_tool_defs(
            allow_shell=eff_shell,
            read_only=eff_ro,
            allow_desktop_handoff=eff_desktop,
            builtin_memory=True,
            disabled_toolsets=(),
        )
        native_cnt = len(native_defs)
        full_native_cnt = len(full_native_defs)
        native_chars, native_tok = mcp_server.estimate_schema_tokens(native_defs)
        full_native_chars, full_native_tok = mcp_server.estimate_schema_tokens(full_native_defs)
        schema_saved_per_turn_chars = mcp_server.compute_schema_saved_chars(
            full_native_count=full_native_cnt,
            full_native_chars=full_native_chars,
            active_native_chars=native_chars,
        )
        toolset_costs = mcp_server.get_optional_toolset_schema_costs()
        top_schema_tools = mcp_server.get_tool_schema_costs(native_defs)
        with ctx.overview_cache_lock:
            if len(ctx._native_overview_cache) >= 16:
                ctx._native_overview_cache.clear()
            ctx._native_overview_cache[native_cache_key] = (
                native_cnt,
                full_native_cnt,
                native_chars,
                native_tok,
                full_native_chars,
                full_native_tok,
                schema_saved_per_turn_chars,
                toolset_costs,
                top_schema_tools,
            )
    get_hub_gen = getattr(ctx.mcp_hub, "get_tools_generation", None)
    if callable(get_hub_gen):
        hub_gen: Any = (id(ctx.mcp_hub), int(get_hub_gen()))
    else:
        hub_gen = (
            id(ctx.mcp_hub),
            len(hub_servers),
            int(hub_raw.get("total_bridged_tools", 0)),
            int(hub_raw.get("exposed_hub_tools", 0)),
        )
    hub_cache_key = (hub_gen, eff_ro, eff_hub_only)
    with ctx.overview_cache_lock:
        hub_cache = getattr(ctx, "_hub_overview_cache", None)
        if not isinstance(hub_cache, dict):
            hub_cache = {}
            setattr(ctx, "_hub_overview_cache", hub_cache)
        hub_cached = hub_cache.get(hub_cache_key)
    if hub_cached is not None:
        bridged_cnt, hub_chars, hub_tok, hub_all_direct_chars = hub_cached
    else:
        bridged_tools = [
            t
            for t in ctx.mcp_hub.list_exposed_tools(read_only=eff_ro)
            if not (eff_hub_only and eff_ro and t.get("name") == "mcp_hub_call")
        ]
        bridged_cnt = len(bridged_tools)
        hub_chars, hub_tok = mcp_server.estimate_schema_tokens(bridged_tools) if bridged_tools else (0, 0)
        hub_all_direct_chars = ctx.mcp_hub.estimate_all_direct_schema_chars(read_only=eff_ro)
        with ctx.overview_cache_lock:
            hub_cache = getattr(ctx, "_hub_overview_cache", None)
            if not isinstance(hub_cache, dict):
                hub_cache = {}
                setattr(ctx, "_hub_overview_cache", hub_cache)
            if len(hub_cache) >= 16:
                hub_cache.clear()
            hub_cache[hub_cache_key] = (bridged_cnt, hub_chars, hub_tok, hub_all_direct_chars)
    hub_catalog_folded_chars = max(0, hub_all_direct_chars - hub_chars)
    hub_catalog_folded_tools = sum(
        int(s.get("tool_count") or len(s.get("cached_tools") or ()))
        for s in hub_servers
        if s.get("enabled") is not False and s.get("mode") == "catalog"
    )
    total_schema_chars = native_chars + hub_chars
    total_schema_tok = (total_schema_chars + 3) // 4
    session_metrics = ctx.get_mcp_metrics_snapshot()
    token_budget = {
        "schema_tools_count": native_cnt + bridged_cnt,
        "schema_chars": total_schema_chars,
        "schema_est_tokens": total_schema_tok,
        "schema_saved_per_turn_tokens": (schema_saved_per_turn_chars + 3) // 4,
        "hub_catalog_folded_tools": hub_catalog_folded_tools,
        "hub_catalog_folded_est_tokens": (hub_catalog_folded_chars + 3) // 4,
        "native_tools_count": native_cnt,
        "native_chars": native_chars,
        "native_est_tokens": native_tok,
        "full_native_tools_count": full_native_cnt,
        "full_native_est_tokens": full_native_tok,
        "hub_tools_count": bridged_cnt,
        "hub_chars": hub_chars,
        "hub_est_tokens": hub_tok,
        "toolset_costs": toolset_costs,
        "top_schema_tools": top_schema_tools,
        "lite_disabled_toolsets": list(mcp_server.LITE_DISABLED_TOOLSETS),
        **session_metrics,
    }
    mem_st = ctx.memory.stats() if ctx.memory is not None else {}
    col_st = ctx.collab.stats() if ctx.collab is not None else {}
    ext_mem_servers = _detect_external_memory_servers(ctx)
    memory_summary = {
        "enabled": eff_builtin_memory,
        "total": int(mem_st.get("active_count", 0)),
        "pinned_count": int(mem_st.get("pinned_count", 0)),
        "board_max_seq": int(col_st.get("max_seq", 0)),
        "active_leases": int(col_st.get("active_leases", 0)),
        "threads_count": int(col_st.get("threads_count", 0)),
        "external_memory_servers": ext_mem_servers,
    }
    collab_dag_summary = {
        "batches": int(col_st.get("dag_batches", 0)),
        "total_tasks": int(col_st.get("dag_total_tasks", 0)),
        "actionable": int(col_st.get("dag_actionable", 0)),
        "active_tasks": int(col_st.get("dag_active_tasks", 0)),
    }
    oauth_summary = ctx.oauth_store.list_clients_summary()
    if isinstance(oauth_summary, dict) and isinstance(oauth_summary.get("grants"), list):
        oauth_grants = oauth_summary["grants"]
    else:
        oauth_grants = ctx.oauth_store.list_grants() if hasattr(ctx.oauth_store, "list_grants") else []

    saved_ws = _resolve_saved_workspace(ctx, snap)
    is_setup_req = bool(snap["setup_required"])
    ws_is_internal = eff_hub_only or cfg._paths_same_or_inside(snap["workspace_root"], ctx.home_dir)
    ws_display = "" if ws_is_internal else str(snap["workspace_root"])
    extra_mounts_out = (
        []
        if eff_hub_only
        else [{"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]} for m in snap["extra_mounts"]]
    )
    extra_roots_out = {} if eff_hub_only else {m["alias"]: str(m["path"]) for m in snap["extra_mounts"]}
    top_cp_sig = (
        str(cps_ui[0].get("id") or cps_ui[0].get("cp_id") or "") if cps_ui else "",
        len(cps_ui),
        bool(cps_ui[0].get("restored")) if cps_ui else False,
    )
    git_summary = _get_overview_git_summary_cached(
        ctx,
        snap["workspace_root"],
        config_gen=config_gen,
        hub_only=eff_hub_only,
        setup_required=is_setup_req,
        top_cp_sig=top_cp_sig,
    )

    return {
        "ok": True,
        "version": mcp_server.MCP_SERVER_VERSION,
        "port": ctx.bind_port,
        "ui_allow_lan": bool(ctx.ui_allow_lan),
        "public_url": pub,
        "mcp_url": mcp_url,
        "tunnel_status": tunnel_status,
        "tunnel_detail": tunnel_detail,
        "setup_required": is_setup_req,
        "security_profile": snap["security_profile"],
        "hub_only": eff_hub_only,
        "has_saved_workspace": saved_ws is not None,
        "git_summary": git_summary,
        "workspace_root": ws_display,
        "extra_roots": extra_roots_out,
        "extra_mounts": extra_mounts_out,
        "search_engine": active_search_engine,
        "read_only": eff_ro,
        "writes_paused": ctx.is_writes_paused(),
        "allow_shell": eff_shell,
        "allow_broad_roots": bool(snap.get("allow_broad_roots", False)),
        "allow_desktop_handoff": bool(snap.get("allow_desktop_handoff", False)),
        "allow_clipboard_read": bool(snap.get("allow_clipboard_read", False)),
        "desktop_handoff_enabled": eff_desktop,
        "clipboard_read_enabled": eff_clip_read,
        "builtin_memory_enabled": bool(snap.get("builtin_memory_enabled", True)),
        "disabled_toolsets": list(eff_disabled_toolsets),
        "auto_compact_large_outputs": eff_auto_compact,
        "mcp_readonly_hints_all": bool(snap.get("mcp_readonly_hints_all", False)),
        "auto_load_context": str(snap.get("auto_load_context") or "off"),
        "trusted_rule_roots": list(snap.get("trusted_rule_roots") or ()),
        "workspace_context_trusted": bool(
            (not ws_is_internal)
            and ctx.context_engine.is_project_trusted(ctx, None, snap["workspace_root"])
            if ctx.context_engine is not None
            else False
        ),
        "workspace_is_broad": False if ws_is_internal else cfg.is_broad_root_dir(snap["workspace_root"]),
        "skill_roots": list(snap.get("skill_roots") or ()),
        "workstation_skill_presets": cfg.detect_workstation_skill_presets(),
        "token_budget": token_budget,
        "vision_provider": str(snap.get("vision_provider") or "off"),
        "vision_base_url": str(snap.get("vision_base_url") or ""),
        "vision_model": str(snap.get("vision_model") or ""),
        "vision_has_api_key": bool(snap.get("vision_has_api_key", False)),
        "vision_auto": bool(snap.get("vision_auto", True)),
        "office_support": office_ops.get_office_capabilities(),
        "memory_summary": memory_summary,
        "collab_dag_summary": collab_dag_summary,
        "mcp_tools_count": native_cnt + bridged_cnt,
        "mcp_hub": hub_ui,
        "procs": ctx.procs.list_procs(),
        "checkpoints": cps_ui,
        "oauth": oauth_summary,
        "oauth_grants": oauth_grants,
        "jobs": jobs,
        "audit": _read_recent_audit_events(ctx, 40),
    }


_DESKTOP_CLIS_TTL_SEC = 600.0
_DESKTOP_CLIS_CACHE_MAX = 16
_DESKTOP_CLIS_LOCK = threading.Lock()
_DESKTOP_CLIS_CACHE: dict[str, tuple[float, list[str]]] = {}


class _DesktopCliFlight:
    __slots__ = ("event", "value", "has_value", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.value: list[str] = []
        self.has_value: bool = False
        self.error: BaseException | None = None


_DESKTOP_CLIS_INFLIGHT: dict[str, _DesktopCliFlight] = {}

_BROAD_WORKSPACE_CACHE_LOCK = threading.Lock()
_BROAD_WORKSPACE_CACHE: dict[str, bool] = {}
_BROAD_WORKSPACE_CACHE_MAX = 32


def _is_broad_workspace_cached(ws: Path) -> bool:
    ws_str = str(ws)
    with _BROAD_WORKSPACE_CACHE_LOCK:
        hit = _BROAD_WORKSPACE_CACHE.get(ws_str)
        if hit is not None:
            return hit
    val = bool(cfg.is_broad_root_dir(ws))
    with _BROAD_WORKSPACE_CACHE_LOCK:
        if len(_BROAD_WORKSPACE_CACHE) >= _BROAD_WORKSPACE_CACHE_MAX and ws_str not in _BROAD_WORKSPACE_CACHE:
            _BROAD_WORKSPACE_CACHE.clear()
        _BROAD_WORKSPACE_CACHE[ws_str] = val
    return val


def _probe_desktop_clis() -> list[str]:
    return [cli for cli in ("agent-desktop",) if shutil.which(cli)]


def _detect_desktop_clis_cached() -> list[str]:
    path_env = os.environ.get("PATH", "")
    now = time.monotonic()
    leader_flight: _DesktopCliFlight | None = None
    wait_flight: _DesktopCliFlight | None = None
    with _DESKTOP_CLIS_LOCK:
        hit = _DESKTOP_CLIS_CACHE.get(path_env)
        if hit is not None and (now - hit[0]) < _DESKTOP_CLIS_TTL_SEC:
            return list(hit[1])
        existing = _DESKTOP_CLIS_INFLIGHT.get(path_env)
        if existing is not None:
            if hit is not None:
                return list(hit[1])
            wait_flight = existing
        else:
            leader_flight = _DesktopCliFlight()
            _DESKTOP_CLIS_INFLIGHT[path_env] = leader_flight

    if wait_flight is not None:
        wait_flight.event.wait()
        if wait_flight.has_value:
            return list(wait_flight.value)
        if wait_flight.error is not None:
            raise wait_flight.error
        return _probe_desktop_clis()

    assert leader_flight is not None
    try:
        found = _probe_desktop_clis()
    except BaseException as exc:
        with _DESKTOP_CLIS_LOCK:
            leader_flight.error = exc
            if _DESKTOP_CLIS_INFLIGHT.get(path_env) is leader_flight:
                _DESKTOP_CLIS_INFLIGHT.pop(path_env, None)
        leader_flight.event.set()
        raise

    with _DESKTOP_CLIS_LOCK:
        if len(_DESKTOP_CLIS_CACHE) >= _DESKTOP_CLIS_CACHE_MAX and path_env not in _DESKTOP_CLIS_CACHE:
            oldest_key = min(_DESKTOP_CLIS_CACHE.items(), key=lambda item: item[1][0])[0]
            _DESKTOP_CLIS_CACHE.pop(oldest_key, None)
        _DESKTOP_CLIS_CACHE[path_env] = (time.monotonic(), list(found))
        leader_flight.value = list(found)
        leader_flight.has_value = True
        if _DESKTOP_CLIS_INFLIGHT.get(path_env) is leader_flight:
            _DESKTOP_CLIS_INFLIGHT.pop(path_env, None)
    leader_flight.event.set()
    return found


def _detect_external_memory_servers(ctx: GatewayContext) -> list[str]:
    fn = getattr(ctx.mcp_hub, "detect_external_memory_servers", None)
    if callable(fn):
        try:
            res = fn()
            if isinstance(res, list):
                return [str(x).strip() for x in res if str(x).strip()]
        except Exception:
            pass
    return []


def _get_mcp_capability_state(ctx: GatewayContext) -> dict[str, Any]:
    """Lightweight O(1) runtime capability snapshot (no collab.db/subprocess I/O) for hot MCP paths."""
    snap = ctx.runtime.snapshot()
    eff_hub_only = bool(snap.get("hub_only", False))
    eff_ro = bool(snap["read_only"])
    eff_shell = (not eff_hub_only) and bool(snap["allow_shell"]) and not eff_ro
    eff_desktop = (not eff_hub_only) and bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = (not eff_hub_only) and bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    allowed = (
        []
        if eff_hub_only
        else (
            ["git", "rg", "session_sync", "wt"]
            if eff_ro
            else [
                "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
                "go_test", "cargo_check", "session_sync", "wt",
            ] + (["shell"] if eff_shell else [])
        )
    )
    return {
        "workspace_root": snap["workspace_root"],
        "public_url": snap["public_url"],
        "allow_shell": eff_shell,
        "read_only": eff_ro,
        "writes_paused": ctx.is_writes_paused(),
        "allow_desktop_handoff": eff_desktop,
        "allow_clipboard_read": eff_clip_read,
        "builtin_memory_enabled": (not eff_hub_only) and bool(snap.get("builtin_memory_enabled", True)),
        "disabled_toolsets": tuple(snap.get("disabled_toolsets") or ()),
        "mcp_readonly_hints_all": bool(snap.get("mcp_readonly_hints_all", False)),
        "hub_only": eff_hub_only,
        "allowed_tools": allowed,
        "setup_required": bool(snap["setup_required"]),
        "max_read_lines": ctx.max_read_lines,
        "max_batch_read_total_lines": ctx.max_batch_read_total_lines,
        "max_output_chars": ctx.max_output_chars,
    }


def _get_mcp_runtime_state(ctx: GatewayContext) -> dict[str, Any]:
    snap = ctx.runtime.snapshot()
    eff_hub_only = bool(snap.get("hub_only", False))
    eff_ro = bool(snap["read_only"])
    eff_shell = (not eff_hub_only) and bool(snap["allow_shell"]) and not eff_ro
    eff_desktop = (not eff_hub_only) and bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = (not eff_hub_only) and bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    allowed = (
        []
        if eff_hub_only
        else (
            ["git", "rg", "session_sync", "wt"]
            if eff_ro
            else [
                "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
                "go_test", "cargo_check", "session_sync", "wt",
            ] + (["shell"] if eff_shell else [])
        )
    )
    mount_aliases = [] if eff_hub_only else [{"alias": m["alias"], "mode": m["mode"]} for m in snap["extra_mounts"]]
    init_hub_fn = getattr(ctx.mcp_hub, "get_init_summary", None)
    hub_summary = init_hub_fn() if callable(init_hub_fn) else _spec_collect_hub(ctx)
    desktop_clis = [] if eff_hub_only else (_detect_desktop_clis_cached() if eff_shell else [])
    return {
        "workspace_root": snap["workspace_root"],
        "public_url": snap["public_url"],
        "allow_shell": eff_shell,
        "read_only": eff_ro,
        "writes_paused": ctx.is_writes_paused(),
        "allow_desktop_handoff": eff_desktop,
        "allow_clipboard_read": eff_clip_read,
        "builtin_memory_enabled": (not eff_hub_only) and bool(snap.get("builtin_memory_enabled", True)),
        "disabled_toolsets": tuple(snap.get("disabled_toolsets") or ()),
        "mcp_readonly_hints_all": bool(snap.get("mcp_readonly_hints_all", False)),
        "hub_only": eff_hub_only,
        "external_memory_servers": [] if eff_hub_only else _detect_external_memory_servers(ctx),
        "desktop_clis": desktop_clis,
        "is_broad_workspace": False if eff_hub_only else _is_broad_workspace_cached(snap["workspace_root"]),
        "mount_aliases": mount_aliases,
        "hub_summary": hub_summary,
        "handoff_beacon": None if eff_hub_only else ctx.collab.get_hot_handoff_beacon(max_age_hours=24.0),
        "shell_dialect": "" if eff_hub_only else _get_shell_dialect(ctx),
        "os": sys.platform,
        "allowed_tools": allowed,
        "setup_required": bool(snap["setup_required"]),
        "max_read_lines": ctx.max_read_lines,
        "max_batch_read_total_lines": ctx.max_batch_read_total_lines,
        "max_output_chars": ctx.max_output_chars,
    }


def _compute_live_mcp_url(ctx: GatewayContext) -> str:
    pub = str(ctx.runtime.get_public_url() or "").strip().rstrip("/")
    if pub.startswith(("https://", "http://")) and "YOUR-HOST" not in pub:
        return f"{pub}/mcp"
    return f"http://127.0.0.1:{ctx.bind_port}/mcp"


def _guard_local_control_with_peer(
    ctx: GatewayContext,
    request: Request,
    *,
    require_csrf: bool = True,
    allow_bearer: bool = True,
    allow_csrf: bool = True,
) -> tuple[Response | None, str]:
    guard = getattr(ctx, "ui_guard", None)
    if guard is not None:
        blocked, peer_str, _mode = guard.guard(
            request,
            require_csrf=require_csrf,
            allow_loopback_bearer=allow_bearer,
            allow_csrf=allow_csrf,
        )
        return blocked, (peer_str or "127.0.0.1")
    # Fallback when _guard_local_control is invoked directly without build_ui_bridge
    if not local_ui.is_strict_local_request(request, ctx.bind_port):
        return Response(status_code=404), ""
    peer_addr = local_ui._parse_peer_ip(request.client.host if request.client else "")
    peer_str = str(peer_addr) if peer_addr is not None else "127.0.0.1"
    if not require_csrf:
        return None, peer_str
    if allow_bearer:
        tok = _extract_bearer_token(request.headers.get("authorization", ""))
        cur_tok = ctx.runtime.get_api_token()
        if tok and cur_tok and hmac.compare_digest(tok, cur_tok):
            return None, peer_str
    if allow_csrf and ctx.local_ui_csrf:
        if local_ui._is_valid_local_origin(request, ctx.bind_port):
            got = (
                request.headers.get("x-gembridge-ui-csrf")
                or request.headers.get("x-gembridge-csrf")
                or ""
            ).strip()
            if got and hmac.compare_digest(got, ctx.local_ui_csrf):
                return None, peer_str
    return (
        JSONResponse(
            {"ok": False, "error": "Unauthorized local control request (requires valid UI CSRF or Bearer token)"},
            status_code=403,
            headers=_LOCAL_NO_STORE,
        ),
        peer_str,
    )


def _guard_local_control(
    ctx: GatewayContext,
    request: Request,
    *,
    allow_bearer: bool = True,
    allow_csrf: bool = True,
) -> Response | None:
    blocked, _peer = _guard_local_control_with_peer(
        ctx,
        request,
        require_csrf=True,
        allow_bearer=allow_bearer,
        allow_csrf=allow_csrf,
    )
    return blocked


def _extract_local_ui_csrf(ui_routes: list[Route]) -> str:
    """Extract the per-instance UI CSRF token from `ui_routes` closures first for multi-app isolation."""
    for r in ui_routes:
        ep = getattr(r, "endpoint", None)
        if ep is None:
            continue
        try:
            cv = inspect.getclosurevars(ep).nonlocals
            if isinstance(cv.get("ui_csrf"), str) and cv["ui_csrf"]:
                return cv["ui_csrf"]
            guard = cv.get("_guard_local")
            if callable(guard):
                gcv = inspect.getclosurevars(guard).nonlocals
                if isinstance(gcv.get("ui_csrf"), str) and gcv["ui_csrf"]:
                    return gcv["ui_csrf"]
        except Exception:
            continue
    getter = getattr(local_ui, "get_active_ui_csrf", None) or getattr(local_ui, "get_last_ui_csrf", None)
    if callable(getter):
        tok = str(getter() or "").strip()
        if tok:
            return tok
    return ""


def build_ui_bridge(ctx: GatewayContext) -> list[Route]:
    """Build `/ui` and `/_local/api/*` Starlette routes bound to `ctx`."""

    ui_events = local_ui.UiEventBroadcaster()
    setattr(ctx, "ui_events", ui_events)
    setattr(ctx, "notify_ui_changed", lambda reason="state": ui_events.notify(reason))
    collab_runner = collab_runner_mod.get_or_create_collab_runner(ctx)
    collab_runner._redact_fn = ctx.redact
    collab_runner._notify_fn = lambda reason="collab": notify_ui_changed(ctx, reason)

    def _set_writes_paused_and_notify(paused: bool) -> bool:
        cur = ctx.set_writes_paused(paused)
        notify_ui_changed(ctx, "pause")
        return cur

    async def _cancel_job_and_notify(jid: str, peer_ip: str = "127.0.0.1") -> dict[str, Any]:
        res = await _cancel_job_by_id(ctx, jid, peer_ip)
        notify_ui_changed(ctx, "job")
        return res

    def _revoke_all_oauth_and_notify() -> int:
        revoked = ctx.oauth_store.revoke_all_tokens()
        notify_ui_changed(ctx, "oauth")
        return revoked

    guard_box: list[local_ui.UiAccessGuard] = []
    local_ui_routes = local_ui.build_local_ui_routes(
        bind_port=ctx.bind_port,
        api_token=ctx.runtime.get_api_token,
        get_overview=lambda: _build_local_ui_overview(ctx),
        set_writes_paused=_set_writes_paused_and_notify,
        cancel_job=_cancel_job_and_notify,
        get_job_output=lambda jid: _ui_get_job_output(ctx, jid),
        revoke_all_oauth=_revoke_all_oauth_and_notify,
        audit_event=lambda ip, method, path, status, detail=None: audit_event(ctx, ip, method, path, status, detail),
        update_config=lambda payload: _ui_update_config(ctx, payload),
        browse_fs=lambda raw_path: _ui_browse_fs(ctx, raw_path),
        write_proc=lambda pid, text, ctrl_c: _ui_write_proc(ctx, pid, text, ctrl_c),
        stop_proc=lambda pid: _ui_stop_proc(ctx, pid),
        diff_checkpoint=lambda cp_id: _ui_diff_checkpoint(ctx, cp_id),
        restore_checkpoint=lambda cp_id: _ui_restore_checkpoint(ctx, cp_id),
        hub_discover=lambda: _ui_hub_discover(ctx),
        hub_upsert=lambda payload: _ui_hub_upsert(ctx, payload),
        hub_import=lambda payload: _ui_hub_import(ctx, payload),
        hub_toggle=lambda name, payload: _ui_hub_toggle(ctx, name, payload),
        hub_refresh=lambda name: _ui_hub_refresh(ctx, name),
        hub_delete=lambda name: _ui_hub_delete(ctx, name),
        hub_batch=lambda payload: _ui_hub_batch(ctx, payload),
        hub_oauth_start=lambda name: _ui_hub_oauth_start(ctx, name),
        hub_oauth_clear=lambda name: _ui_hub_oauth_clear(ctx, name),
        hub_oauth_callback=lambda state, code, error, error_desc, iss: _ui_hub_oauth_callback(
            ctx, state, code, error, error_desc, iss
        ),
        ui_allow_lan=ctx.ui_allow_lan,
        ui_allowed_cidrs=ctx.ui_allowed_cidrs,
        ui_allowed_hosts=ctx.ui_allowed_hosts,
        guard_out=guard_box,
        ui_events=ui_events,
        shutdown_event=ctx.shutdown_event,
    )
    if guard_box:
        ctx.ui_guard = guard_box[0]
    ctx.local_ui_csrf = _extract_local_ui_csrf(local_ui_routes)

    async def handle_local_runtime_url(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        try:
            body = await _read_json_body(request, max_bytes=16 * 1024)
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
        has_pub_field = "public_url" in body and body["public_url"] is not None
        has_status_field = "tunnel_status" in body and body["tunnel_status"] is not None
        if not has_pub_field and not has_status_field:
            return JSONResponse({"ok": False, "error": "'public_url' or 'tunnel_status' is required"}, status_code=400, headers=_LOCAL_NO_STORE)
        pub: str | None = None
        if has_pub_field:
            try:
                pub = cfg.normalize_public_url(str(body.get("public_url", "")))
            except ValueError as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers=_LOCAL_NO_STORE)
        req_tunnel_status: str | None = None
        if has_status_field:
            raw_st = str(body.get("tunnel_status", "")).strip().lower()
            if raw_st not in VALID_TUNNEL_STATUSES:
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"Invalid tunnel_status (expected one of: {', '.join(sorted(VALID_TUNNEL_STATUSES))})",
                    },
                    status_code=400,
                    headers=_LOCAL_NO_STORE,
                )
            req_tunnel_status = raw_st
        req_tunnel_detail = str(body.get("tunnel_detail") or "") if "tunnel_detail" in body else ""
        persist = bool(body.get("persist", False)) if has_pub_field else False

        def _apply() -> None:
            with ctx.ui_config_lock:
                if has_pub_field and pub is not None:
                    if persist:
                        ctx.home_dir.mkdir(parents=True, exist_ok=True)
                        cfg.tighten_file_acl(ctx.home_dir, is_dir=True)
                        cfg.upsert_env_values(ctx.env_file, {"TASK_GATEWAY_PUBLIC_URL": pub})
                    ctx.runtime.apply_update(public_url=pub)
                if req_tunnel_status is not None:
                    _set_runtime_tunnel_state(ctx, req_tunnel_status, req_tunnel_detail)
                elif has_pub_field:
                    _set_runtime_tunnel_state(ctx, None)

        try:
            await asyncio.to_thread(_apply)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

        eff_pub = str(ctx.runtime.get_public_url() or "").strip().rstrip("/")
        mcp_url = _compute_live_mcp_url(ctx)
        tunnel_status, tunnel_detail = _resolve_tunnel_state(ctx, public_url=eff_pub, mcp_url=mcp_url)
        audit_event(
            ctx,
            peer_str,
            "POST",
            "/_local/api/runtime-url",
            200,
            {"persist": persist, "has_url": bool(eff_pub), "tunnel_status": tunnel_status},
        )
        notify_ui_changed(ctx, "config")
        return JSONResponse(
            {
                "ok": True,
                "public_url": eff_pub,
                "mcp_url": mcp_url,
                "persisted": persist,
                "tunnel_status": tunnel_status,
                "tunnel_detail": tunnel_detail,
            },
            status_code=200,
            headers=_LOCAL_NO_STORE,
        )

    async def handle_local_pairing_code(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        ttl_sec = 120
        alias = ""
        max_profile = "inherit"
        raw_body = await request.body()
        if raw_body and raw_body.strip():
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except Exception:
                return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
            if not isinstance(body, dict):
                return JSONResponse({"ok": False, "error": "JSON body must be an object"}, status_code=400, headers=_LOCAL_NO_STORE)
            if "ttl_sec" in body and body["ttl_sec"] is not None:
                try:
                    ttl_sec = max(30, min(300, int(body["ttl_sec"])))
                except Exception:
                    return JSONResponse({"ok": False, "error": "Invalid ttl_sec"}, status_code=400, headers=_LOCAL_NO_STORE)
            if "alias" in body and body["alias"] is not None:
                alias = str(body["alias"]).strip()
            if "max_profile" in body and body["max_profile"] is not None:
                try:
                    max_profile = normalize_grant_profile(body["max_profile"], default="inherit", strict=True)
                except ValueError as exc:
                    return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        try:
            res = await asyncio.to_thread(
                ctx.oauth_store.create_pairing_code,
                ttl_sec=ttl_sec,
                alias=alias,
                max_profile=max_profile,
            )
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)
        eff_profile = res.get("max_profile", max_profile)
        mcp_url = _compute_live_mcp_url(ctx)
        audit_event(
            ctx,
            peer_str,
            "POST",
            "/_local/api/oauth/pairing-code",
            200,
            {"ttl_sec": int(res.get("ttl_sec", ttl_sec)), "alias": res.get("alias", ""), "max_profile": eff_profile},
        )
        notify_ui_changed(ctx, "oauth")
        return JSONResponse(
            {
                "ok": True,
                "code": res["code"],
                "expires_at": res["expires_at"],
                "ttl_sec": res["ttl_sec"],
                "alias": res.get("alias", ""),
                "max_profile": eff_profile,
                "mcp_url": mcp_url,
            },
            status_code=200,
            headers=_LOCAL_NO_STORE,
        )

    async def handle_local_hub_presets(request: Request) -> Response:
        blocked, _peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=False, allow_bearer=False, allow_csrf=False)
        if blocked is not None:
            return blocked
        try:
            presets = await asyncio.to_thread(ctx.mcp_hub.list_presets)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)
        return JSONResponse({"ok": True, "presets": presets}, status_code=200, headers=_LOCAL_NO_STORE)

    async def handle_local_hub_preset(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        try:
            body = await _read_json_body(request, max_bytes=64 * 1024)
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
        preset_id = str(body.get("preset_id") or body.get("id") or "").strip()
        if not preset_id:
            return JSONResponse({"ok": False, "error": "'preset_id' is required"}, status_code=400, headers=_LOCAL_NO_STORE)
        overrides = body.get("overrides")
        if overrides is not None and not isinstance(overrides, dict):
            return JSONResponse({"ok": False, "error": "'overrides' must be an object"}, status_code=400, headers=_LOCAL_NO_STORE)
        try:
            cfg_obj = await asyncio.to_thread(ctx.mcp_hub.build_preset_config, preset_id, overrides=overrides)
            res = await _ui_hub_upsert(ctx, cfg_obj)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)
        if bool(body.get("probe", False)):
            srv_name = str((res.get("server") or {}).get("name") or cfg_obj.get("name") or "").strip()
            if srv_name:
                task = asyncio.create_task(ctx.mcp_hub.probe_server(srv_name))
                _attach_hub_probe_notify(ctx, task)
        audit_event(ctx, peer_str, "POST", "/_local/api/hub/preset", 200, {"preset_id": preset_id[:64]})
        notify_ui_changed(ctx, "hub")
        return JSONResponse({"ok": True, "preset_id": preset_id, **res}, status_code=200, headers=_LOCAL_NO_STORE)

    def _parse_local_bool(raw: Any, default: bool = False) -> bool:
        if raw is None:
            return default
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    async def _read_optional_local_json(request: Request, *, max_bytes: int = 256 * 1024) -> tuple[dict[str, Any] | None, Response | None]:
        raw = await request.body()
        if len(raw) > max_bytes:
            return None, JSONResponse({"ok": False, "error": f"Request body exceeds {max_bytes} bytes"}, status_code=413, headers=_LOCAL_NO_STORE)
        if not raw or not raw.strip():
            return {}, None
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400, headers=_LOCAL_NO_STORE)
        if not isinstance(obj, dict):
            return None, JSONResponse({"ok": False, "error": "JSON body must be an object"}, status_code=400, headers=_LOCAL_NO_STORE)
        return obj, None

    async def handle_local_memory_list(request: Request) -> Response:
        blocked, _peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=False, allow_bearer=False, allow_csrf=False)
        if blocked is not None:
            return blocked
        qp = request.query_params
        try:
            q = (qp.get("q") or "").strip()
            scope = (qp.get("scope") or "").strip()
            kind = (qp.get("kind") or "").strip()
            status = (qp.get("status") or "active").strip() or "active"
            pinned_only = _parse_local_bool(qp.get("pinned"), False)
            since_seq = int(qp.get("since_seq") or 0)
            limit = max(1, min(200, int(qp.get("limit") or 50)))

            def _fetch_mem() -> dict[str, Any]:
                res = ctx.memory.search_memories(
                    query=q,
                    scope=scope,
                    kind=kind,
                    pinned_only=pinned_only,
                    since_seq=since_seq,
                    status=status,
                    limit=limit,
                    include_content=True,
                )
                st = ctx.memory.stats()
                scopes_list = sorted((st.get("scopes") or {}).keys())
                return {
                    "ok": True,
                    "items": res["items"],
                    "count": res["count"],
                    "max_seq": res["max_seq"],
                    "next_since_seq": res["next_since_seq"],
                    "has_more": res["has_more"],
                    "scopes": scopes_list,
                    "stats": st,
                }

            data = await asyncio.to_thread(_fetch_mem)
            return JSONResponse(data, status_code=200, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)

    async def handle_local_memory_save(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        body, err_resp = await _read_optional_local_json(request, max_bytes=256 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        try:
            title = body.get("title")
            content = body.get("content")
            if not isinstance(title, str) or not isinstance(content, str):
                return JSONResponse({"ok": False, "error": "'title' and 'content' must be strings"}, status_code=400, headers=_LOCAL_NO_STORE)
            summary = body.get("summary")
            if summary is not None and not isinstance(summary, str):
                return JSONResponse({"ok": False, "error": "'summary' must be a string"}, status_code=400, headers=_LOCAL_NO_STORE)
            scope = str(body.get("scope") or "global")
            kind = str(body.get("kind") or "fact")
            tags = body.get("tags")
            mem_id_raw = body.get("id") if body.get("id") is not None else body.get("mem_id")
            mem_id = str(mem_id_raw).strip() if isinstance(mem_id_raw, str) and mem_id_raw.strip() else None
            pinned_arg = bool(body["pinned"]) if "pinned" in body and body["pinned"] is not None else None
            res = await asyncio.to_thread(
                ctx.memory.save_memory,
                title=title,
                content=content,
                summary=summary,
                scope=scope,
                kind=kind,
                tags=tags,
                author="human",
                principal_id="local:human",
                trust_tier="human",
                pinned=pinned_arg,
                mem_id=mem_id,
            )
            audit_event(ctx, peer_str, "POST", "/_local/api/memory", 200, {"action": res.get("action"), "id": res.get("id"), "scope": scope})
            notify_ui_changed(ctx, "memory")
            return JSONResponse({"ok": True, **res}, status_code=200, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_memory_pin(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        mem_id = (request.path_params.get("mem_id") or "").strip()
        if not mem_id:
            return JSONResponse({"ok": False, "error": "Missing mem_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        body, err_resp = await _read_optional_local_json(request, max_bytes=16 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        if "pinned" not in body:
            return JSONResponse({"ok": False, "error": "'pinned' boolean is required"}, status_code=400, headers=_LOCAL_NO_STORE)
        pinned = bool(body["pinned"])
        try:
            res = await asyncio.to_thread(ctx.memory.set_pinned, mem_id, pinned, trust_tier="human")
            audit_event(ctx, peer_str, "POST", f"/_local/api/memory/{mem_id}/pin", 200, {"id": mem_id, "pinned": pinned})
            notify_ui_changed(ctx, "memory")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_memory_promote(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        mem_id = (request.path_params.get("mem_id") or "").strip()
        if not mem_id:
            return JSONResponse({"ok": False, "error": "Missing mem_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        body, err_resp = await _read_optional_local_json(request, max_bytes=16 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        pinned = bool(body.get("pinned", True))
        try:
            res = await asyncio.to_thread(ctx.memory.promote_to_human, mem_id, pinned=pinned)
            audit_event(ctx, peer_str, "POST", f"/_local/api/memory/{mem_id}/promote", 200, {"id": mem_id, "pinned": pinned})
            notify_ui_changed(ctx, "memory")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_memory_delete(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        mem_id = (request.path_params.get("mem_id") or "").strip()
        if not mem_id:
            return JSONResponse({"ok": False, "error": "Missing mem_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        hard = _parse_local_bool(request.query_params.get("hard"), False)
        try:
            res = await asyncio.to_thread(ctx.memory.delete_memory, mem_id, hard=hard, trust_tier="human")
            if not res.get("ok") and res.get("reason") == "not_found":
                return JSONResponse(
                    {"ok": False, "deleted": False, "id": mem_id, "reason": "not_found", "error": f"Memory not found: {mem_id}"},
                    status_code=404,
                    headers=_LOCAL_NO_STORE,
                )
            audit_event(ctx, peer_str, "DELETE", f"/_local/api/memory/{mem_id}", 200, {"id": mem_id, "hard": hard})
            notify_ui_changed(ctx, "memory")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_memory_export(request: Request) -> Response:
        blocked, _peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=False, allow_bearer=False, allow_csrf=False)
        if blocked is not None:
            return blocked
        qp = request.query_params
        try:
            scope = (qp.get("scope") or "").strip()
            include_archived = _parse_local_bool(qp.get("include_archived"), False)
            md = await asyncio.to_thread(ctx.memory.export_markdown, scope=scope, include_archived=include_archived)
            return JSONResponse({"ok": True, "scope": scope, "markdown": md}, status_code=200, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_list(request: Request) -> Response:
        blocked, _peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=False, allow_bearer=False, allow_csrf=False)
        if blocked is not None:
            return blocked
        qp = request.query_params
        try:
            scope = (qp.get("scope") or "").strip()
            thread_id = (qp.get("thread_id") or "").strip()
            kind = (qp.get("kind") or "").strip()
            since_seq = int(qp.get("since_seq") or 0)
            limit = max(1, min(200, int(qp.get("limit") or 50)))

            def _fetch_collab() -> dict[str, Any]:
                posts_res = ctx.collab.read_posts(
                    scope=scope,
                    thread_id=thread_id,
                    kind=kind,
                    since_seq=since_seq,
                    limit=limit,
                )
                threads_res = ctx.collab.list_threads(scope=scope, limit=30)
                leases_res = ctx.collab.list_leases(include_expired=False)
                recent_act = ctx.collab.get_recent_activity(scope=scope, limit=10)
                return {
                    "ok": True,
                    "posts": posts_res["items"],
                    "count": posts_res["count"],
                    "max_seq": posts_res["max_seq"],
                    "next_since_seq": posts_res["next_since_seq"],
                    "has_more": posts_res["has_more"],
                    "threads": threads_res["threads"],
                    "leases": leases_res["items"],
                    "recent_activity": recent_act,
                }

            data = await asyncio.to_thread(_fetch_collab)
            return JSONResponse(data, status_code=200, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_post(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        body, err_resp = await _read_optional_local_json(request, max_bytes=128 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        try:
            post_body = body.get("body")
            if not isinstance(post_body, str) or not post_body.strip():
                return JSONResponse({"ok": False, "error": "'body' must be a non-empty string"}, status_code=400, headers=_LOCAL_NO_STORE)
            scope = str(body.get("scope") or "global")
            thread_id = str(body.get("thread_id") or "default")
            kind = str(body.get("kind") or "directive")
            to_author = str(body.get("to_author") or "")
            res = await asyncio.to_thread(
                ctx.collab.post_message,
                body=post_body,
                scope=scope,
                thread_id=thread_id,
                kind=kind,
                author="human",
                principal_id="local:human",
                trust_tier="human",
                to_author=to_author,
            )
            audit_event(ctx, peer_str, "POST", "/_local/api/collab/post", 200, {"seq": res.get("seq"), "kind": kind, "thread_id": thread_id})
            notify_ui_changed(ctx, "collab")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_promote(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        body, err_resp = await _read_optional_local_json(request, max_bytes=256 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        try:
            content_raw = body.get("body") if body.get("body") is not None else body.get("content")
            title_raw = body.get("title")
            if not isinstance(title_raw, str) or not title_raw.strip():
                return JSONResponse({"ok": False, "error": "'title' must be a non-empty string"}, status_code=400, headers=_LOCAL_NO_STORE)
            if not isinstance(content_raw, str) or not content_raw.strip():
                return JSONResponse({"ok": False, "error": "'body' must be a non-empty string"}, status_code=400, headers=_LOCAL_NO_STORE)
            scope = str(body.get("scope") or "global")
            kind = str(body.get("kind") or "decision")
            tags = body.get("tags")
            summary = body.get("summary")
            pinned_arg = bool(body["pinned"]) if "pinned" in body and body["pinned"] is not None else True
            res = await asyncio.to_thread(
                ctx.memory.save_memory,
                title=title_raw,
                content=content_raw,
                summary=summary if isinstance(summary, str) else None,
                scope=scope,
                kind=kind,
                tags=tags,
                author="human",
                principal_id="local:human",
                trust_tier="human",
                pinned=pinned_arg,
            )
            audit_event(
                ctx,
                peer_str,
                "POST",
                "/_local/api/collab/promote",
                200,
                {"seq": body.get("seq"), "id": res.get("id"), "scope": scope},
            )
            notify_ui_changed(ctx, "memory")
            return JSONResponse({"ok": True, **res}, status_code=200, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_lease_release(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        lease_id = (request.path_params.get("lease_id") or "").strip()
        if not lease_id:
            return JSONResponse({"ok": False, "error": "Missing lease_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        try:
            res = await asyncio.to_thread(
                ctx.collab.release_lease,
                owner_principal="local:human",
                lease_id=lease_id,
                force_human=True,
            )
            audit_event(
                ctx,
                peer_str,
                "POST",
                f"/_local/api/collab/leases/{lease_id}/release",
                200,
                {"lease_id": lease_id, "released_count": res.get("released_count", 0)},
            )
            notify_ui_changed(ctx, "collab")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    def _resolve_active_repo_dirty(prefs: dict[str, Any], repos: list[dict[str, Any]]) -> dict[str, Any]:
        def_repo_pref = str(prefs.get("default_repo") or "").strip()
        active_repo_root = ""
        if def_repo_pref and def_repo_pref != "_demo":
            for rp_item in repos:
                r_root_s = str(rp_item.get("repo_root") or "")
                r_path_s = str(rp_item.get("repo_path") or "")
                if r_root_s.lower() == def_repo_pref.lower() or r_path_s.lower() == def_repo_pref.lower():
                    active_repo_root = r_root_s
                    break
        if not active_repo_root and def_repo_pref != "_demo" and repos:
            active_repo_root = str(repos[0].get("repo_root") or "")
        if active_repo_root:
            d_st = worktree_ops.inspect_repo_dirty_state(Path(active_repo_root))
            return {
                "repo_root": active_repo_root,
                "is_dirty": bool(d_st["is_dirty"]),
                "dirty_count": int(d_st["dirty_count"]),
                "dirty_files": list(d_st["dirty_files"][:20]),
            }
        return {"repo_root": "", "is_dirty": False, "dirty_count": 0, "dirty_files": []}

    async def handle_local_collab_dag_list(request: Request) -> Response:
        blocked, _peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=False, allow_bearer=False, allow_csrf=False)
        if blocked is not None:
            return blocked
        qp = request.query_params
        batch_id = (qp.get("batch_id") or "").strip()
        scope = (qp.get("scope") or "").strip()
        try:
            def _fetch_dag() -> dict[str, Any]:
                snap = ctx.runtime.snapshot()
                eff_hub = bool(snap.get("hub_only", False))
                ws_internal = eff_hub or cfg._paths_same_or_inside(snap["workspace_root"], ctx.home_dir)
                ws_for_repos = None if ws_internal else snap["workspace_root"]
                mounts_for_repos = [] if eff_hub else snap["extra_mounts"]
                dag_res = ctx.collab.dag.list_batches_and_active(batch_id=batch_id, scope=scope)
                prefs = dag_res.get("prefs") or {}
                active_runs = collab_runner.list_active_map()
                for tk in dag_res.get("tasks") or []:
                    tk["runner"] = active_runs.get(tk["task_id"])
                for tk_u in dag_res.get("all_tasks") or []:
                    tk_u["runner"] = active_runs.get(tk_u["task_id"])
                repos = worktree_ops.list_workspace_git_repos(
                    ws_for_repos,
                    extra_mounts=mounts_for_repos,
                    home_dir=ctx.home_dir,
                    recent_repos=prefs.get("recent_repos"),
                )
                active_repo_dirty = _resolve_active_repo_dirty(prefs, repos)
                agents = worktree_ops.detect_local_coding_agents(bind_port=ctx.bind_port)
                runners = collab_runner_mod.discover_headless_runners(ctx.home_dir)
                cur_disabled = tuple(snap.get("disabled_toolsets") or ())
                return {
                    **dag_res,
                    "repos": repos,
                    "active_repo_dirty": active_repo_dirty,
                    "agents": agents,
                    "runners": runners,
                    "judging_tasks": collab_runner.list_judging_ids(),
                    "judging_map": collab_runner.list_judging_map(),
                    "collab_toolset_enabled": "collab" not in cur_disabled,
                }

            data = await asyncio.to_thread(_fetch_dag)
            return JSONResponse(data, status_code=200, headers=_LOCAL_NO_STORE)
        except (ValueError, KeyError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=500, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_dag_task_detail(request: Request) -> Response:
        blocked, _peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=False, allow_bearer=False, allow_csrf=False)
        if blocked is not None:
            return blocked
        task_id = (request.path_params.get("task_id") or "").strip()
        refresh_ev = (request.query_params.get("refresh") or "").strip() in ("1", "true", "yes")
        try:
            res = await asyncio.to_thread(
                ctx.collab.dag.get_task_detail,
                task_id,
                home_dir=ctx.home_dir,
                refresh_evidence=refresh_ev,
            )
            if isinstance(res.get("task"), dict):
                res["task"]["runner"] = collab_runner.get_run_snapshot(task_id, include_output=True)
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_dag_batch_create(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        body, err_resp = await _read_optional_local_json(request, max_bytes=256 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        try:
            mode = str(body.get("mode") or "").strip().lower()
            if mode == "clear_merged":
                res = await asyncio.to_thread(ctx.collab.dag.clear_merged_tasks, home_dir=ctx.home_dir)
                audit_event(ctx, peer_str, "POST", "/_local/api/collab/dag/batch", 200, {"mode": "clear_merged"})
                notify_ui_changed(ctx, "collab")
                return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
            if mode == "seed_demo":
                lang = str(body.get("lang") or "zh").strip()
                res = await asyncio.to_thread(ctx.collab.dag.seed_showcase_demo_batch, home_dir=ctx.home_dir, lang=lang)
                audit_event(ctx, peer_str, "POST", "/_local/api/collab/dag/batch", 200, {"mode": "seed_demo"})
                notify_ui_changed(ctx, "collab")
                return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)

            snap = ctx.runtime.snapshot()
            if mode == "save_prefs":
                eff_hub = bool(snap.get("hub_only", False))
                ws_internal = eff_hub or cfg._paths_same_or_inside(snap["workspace_root"], ctx.home_dir)
                ws_for_repos = None if ws_internal else snap["workspace_root"]
                mounts_for_repos = [] if eff_hub else snap["extra_mounts"]
                prefs = await asyncio.to_thread(
                    ctx.collab.dag.update_cockpit_prefs,
                    home_dir=ctx.home_dir,
                    workspace_root=ws_for_repos,
                    extra_mounts=mounts_for_repos,
                    default_repo=body["default_repo"] if "default_repo" in body else None,
                    default_engine=body["default_engine"] if "default_engine" in body else None,
                    default_reviewer=body["default_reviewer"] if "default_reviewer" in body else None,
                    auto_execute_chat=body["auto_execute_chat"] if "auto_execute_chat" in body else None,
                    auto_ai_review=body["auto_ai_review"] if "auto_ai_review" in body else None,
                )
                cur_disabled = tuple(snap.get("disabled_toolsets") or ())
                collab_toolset_enabled = "collab" not in cur_disabled
                if body.get("auto_execute_chat") is True and not collab_toolset_enabled:
                    next_disabled = [ts for ts in cur_disabled if ts != "collab"]
                    await asyncio.to_thread(_ui_update_config, ctx, {"disabled_toolsets": next_disabled})
                    collab_toolset_enabled = True
                    notify_ui_changed(ctx, "config")
                repos = await asyncio.to_thread(
                    worktree_ops.list_workspace_git_repos,
                    ws_for_repos,
                    mounts_for_repos,
                    home_dir=ctx.home_dir,
                    recent_repos=prefs.get("recent_repos"),
                )
                active_repo_dirty = await asyncio.to_thread(_resolve_active_repo_dirty, prefs, repos)
                audit_event(ctx, peer_str, "POST", "/_local/api/collab/dag/batch", 200, {"mode": "save_prefs"})
                notify_ui_changed(ctx, "collab")
                return JSONResponse(
                    {
                        "ok": True,
                        "prefs": prefs,
                        "repos": repos,
                        "active_repo_dirty": active_repo_dirty,
                        "collab_toolset_enabled": collab_toolset_enabled,
                    },
                    status_code=200,
                    headers=_LOCAL_NO_STORE,
                )

            if mode == "quick_dispatch":
                prompt_raw = str(body.get("prompt") or "").strip()
                if not prompt_raw:
                    return JSONResponse({"ok": False, "error": "Enter a task instruction"}, status_code=400, headers=_LOCAL_NO_STORE)
                first_line = prompt_raw.splitlines()[0].strip()
                short_title = (first_line[:74] + "...") if len(first_line) > 76 else first_line
                prefs_cur = await asyncio.to_thread(ctx.collab.dag.get_cockpit_prefs)
                repo_hint_q = str(body.get("repo_hint") or prefs_cur.get("default_repo") or ".").strip()
                eng_q = str(body.get("engine") or prefs_cur.get("default_engine") or "codex").strip()
                v_cmd_q = str(body.get("verify_cmd") or "").strip()
                want_auto = bool(body.get("auto_run", True)) and eng_q not in ("chat-direct", "")
                body = {
                    "title": short_title,
                    "scope": str(body.get("scope") or "global"),
                    "repo_hint": repo_hint_q,
                    "auto_run": want_auto,
                    "tasks": [
                        {
                            "id": "t1",
                            "title": short_title,
                            "goal": prompt_raw,
                            "assigned_agent": eng_q or "any",
                            "verify_cmd": v_cmd_q,
                        }
                    ],
                }

            title = str(body.get("title") or "").strip()
            scope = str(body.get("scope") or "global").strip()
            repo_hint = str(body.get("repo_hint") or ".").strip()
            tasks = body.get("tasks")
            if not isinstance(tasks, list) or not tasks:
                return JSONResponse({"ok": False, "error": "Provide at least one task node"}, status_code=400, headers=_LOCAL_NO_STORE)
            res = await asyncio.to_thread(
                ctx.collab.dag.create_batch_with_tasks,
                home_dir=ctx.home_dir,
                workspace_root=snap["workspace_root"],
                extra_mounts=snap["extra_mounts"],
                title=title,
                scope=scope,
                repo_hint=repo_hint,
                tasks=tasks,
                author="Chief",
                trust_tier="human",
            )
            auto_start = bool(body.get("auto_run", False))
            started_ids: list[str] = []
            if auto_start:
                for tk in (res.get("tasks") or [])[:4]:
                    if tk.get("status") == "queued":
                        try:
                            await asyncio.to_thread(
                                collab_runner.start_task_run,
                                dag_mgr=ctx.collab.dag,
                                home_dir=ctx.home_dir,
                                task_id=str(tk["task_id"]),
                            )
                            started_ids.append(str(tk["task_id"]))
                        except Exception:
                            break
                if started_ids:
                    res = await asyncio.to_thread(
                        ctx.collab.dag.list_batches_and_active,
                        batch_id=str((res.get("active_batch") or {}).get("batch_id") or ""),
                    )
                    active_runs = collab_runner.list_active_map()
                    for tk in res.get("tasks") or []:
                        tk["runner"] = active_runs.get(tk["task_id"])
            res["auto_started"] = started_ids
            audit_event(ctx, peer_str, "POST", "/_local/api/collab/dag/batch", 200, {"title": title[:40], "tasks": len(tasks), "auto_started": len(started_ids)})
            notify_ui_changed(ctx, "collab")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_dag_batch_delete(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        batch_id = (request.path_params.get("batch_id") or "").strip()
        if not batch_id:
            return JSONResponse({"ok": False, "error": "Missing batch_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        try:
            res = await asyncio.to_thread(ctx.collab.dag.delete_batch, home_dir=ctx.home_dir, batch_id=batch_id)
            audit_event(ctx, peer_str, "POST", f"/_local/api/collab/dag/batches/{batch_id}/delete", 200, {"batch_id": batch_id})
            notify_ui_changed(ctx, "collab")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_dag_task_add(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        body, err_resp = await _read_optional_local_json(request, max_bytes=128 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        try:
            res = await asyncio.to_thread(
                ctx.collab.dag.add_task_to_batch,
                batch_id=str(body.get("batch_id") or ""),
                title=str(body.get("title") or ""),
                goal=str(body.get("goal") or ""),
                criteria=body.get("criteria"),
                depends_on=body.get("depends_on") if isinstance(body.get("depends_on"), list) else [],
                assigned_agent=str(body.get("assigned_agent") or "claude-code"),
                verify_cmd=str(body.get("verify_cmd") or ""),
                author="Chief",
                trust_tier="human",
            )
            audit_event(ctx, peer_str, "POST", "/_local/api/collab/dag/tasks", 200, {"batch_id": str(body.get("batch_id") or "")})
            notify_ui_changed(ctx, "collab")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_collab_dag_task_action(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        task_id = (request.path_params.get("task_id") or "").strip()
        body, err_resp = await _read_optional_local_json(request, max_bytes=128 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        op = str(body.get("op") or "").strip().lower()
        try:
            if op == "approve":
                res = await asyncio.to_thread(ctx.collab.dag.approve_dispatch, task_id=task_id)
            elif op == "approve_batch":
                res = await asyncio.to_thread(ctx.collab.dag.approve_dispatch, batch_id=str(body.get("batch_id") or ""))
            elif op == "start_worktree":
                agent = str(body.get("agent") or "local-worker").strip()
                res = await asyncio.to_thread(
                    ctx.collab.dag.claim_task,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                    worker_agent=agent,
                )
            elif op == "capture_evidence":
                res = await asyncio.to_thread(
                    ctx.collab.dag.submit_for_review,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                    summary=str(body.get("summary") or ""),
                    actor="Chief",
                )
            elif op == "verify":
                res = await asyncio.to_thread(
                    ctx.collab.dag.run_task_verification,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                    verify_cmd=str(body.get("verify_cmd") or ""),
                )
            elif op == "answer":
                res = await asyncio.to_thread(
                    ctx.collab.dag.answer_question,
                    task_id=task_id,
                    answer=str(body.get("answer") or ""),
                )
            elif op == "rework":
                res = await asyncio.to_thread(
                    ctx.collab.dag.request_rework,
                    task_id=task_id,
                    review_note=str(body.get("review_note") or ""),
                    assigned_agent=str(body.get("assigned_agent") or ""),
                    force_reset_rounds=bool(body.get("reset_rounds", False)),
                )
            elif op == "ai_review":
                res = await asyncio.to_thread(
                    collab_runner.run_ai_review,
                    dag_mgr=ctx.collab.dag,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                    preferred_reviewer=str(body.get("reviewer") or ""),
                    lang=str(body.get("lang") or "zh"),
                )
            elif op == "steer":
                steer_note = str(body.get("review_note") or body.get("prompt") or "").strip()
                if not steer_note:
                    return JSONResponse({"ok": False, "error": "Enter a steering instruction"}, status_code=400, headers=_LOCAL_NO_STORE)
                pref_eng = str(body.get("engine") or body.get("assigned_agent") or "").strip()
                await asyncio.to_thread(collab_runner.stop_task, task_id)
                await asyncio.to_thread(
                    ctx.collab.dag.request_rework,
                    task_id=task_id,
                    review_note=steer_note,
                    assigned_agent=pref_eng,
                    human_steer=True,
                )
                res = await asyncio.to_thread(
                    collab_runner.start_task_run,
                    dag_mgr=ctx.collab.dag,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                    preferred_engine=pref_eng,
                )
            elif op == "discard":
                await asyncio.to_thread(collab_runner.stop_task, task_id)
                res = await asyncio.to_thread(
                    ctx.collab.dag.discard_task,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                )
            elif op == "accept":
                res = await asyncio.to_thread(
                    ctx.collab.dag.accept_and_merge,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                )
                prefs_acc = res.get("prefs") or {}
                if bool(body.get("auto_next", True)) and bool(prefs_acc.get("auto_execute_chat", False)):
                    launched_next: list[str] = []
                    def_eng_acc = str(prefs_acc.get("default_engine") or "").strip()
                    for tk_n in (res.get("tasks") or [])[:4]:
                        if tk_n.get("status") == "queued":
                            r_snap = collab_runner.get_run_snapshot(str(tk_n["task_id"]), include_output=False)
                            if r_snap and r_snap.get("status") in ("starting", "running"):
                                continue
                            try:
                                await asyncio.to_thread(
                                    collab_runner.start_task_run,
                                    dag_mgr=ctx.collab.dag,
                                    home_dir=ctx.home_dir,
                                    task_id=str(tk_n["task_id"]),
                                    preferred_engine=str(tk_n.get("assigned_agent") or def_eng_acc),
                                )
                                launched_next.append(str(tk_n["task_id"]))
                            except Exception:
                                break
                    if launched_next:
                        active_bid_acc = str((res.get("active_batch") or {}).get("batch_id") or "")
                        res = await asyncio.to_thread(ctx.collab.dag.list_batches_and_active, batch_id=active_bid_acc)
                        res["auto_started"] = launched_next
            elif op == "auto_run":
                pref_eng = str(body.get("engine") or "").strip()
                res = await asyncio.to_thread(
                    collab_runner.start_task_run,
                    dag_mgr=ctx.collab.dag,
                    home_dir=ctx.home_dir,
                    task_id=task_id,
                    preferred_engine=pref_eng,
                )
            elif op == "auto_run_ready":
                bid = str(body.get("batch_id") or "").strip()
                await asyncio.to_thread(ctx.collab.dag.approve_dispatch, batch_id=bid)
                cur_state = await asyncio.to_thread(ctx.collab.dag.list_batches_and_active, batch_id=bid)
                launched: list[str] = []
                for tk in cur_state.get("tasks") or []:
                    if len(launched) >= 4:
                        break
                    if tk.get("status") == "queued":
                        r_snap = collab_runner.get_run_snapshot(str(tk["task_id"]), include_output=False)
                        if r_snap and r_snap.get("status") in ("starting", "running"):
                            continue
                        try:
                            await asyncio.to_thread(
                                collab_runner.start_task_run,
                                dag_mgr=ctx.collab.dag,
                                home_dir=ctx.home_dir,
                                task_id=str(tk["task_id"]),
                            )
                            launched.append(str(tk["task_id"]))
                        except ValueError:
                            break
                res = await asyncio.to_thread(ctx.collab.dag.list_batches_and_active, batch_id=bid)
                res["launched"] = launched
            elif op == "stop_runner":
                res = await asyncio.to_thread(collab_runner.stop_task, task_id)
            elif op == "open_folder":
                kind = str(body.get("folder") or "handoff").strip().lower()
                detail = await asyncio.to_thread(ctx.collab.dag.get_task_detail, task_id, home_dir=ctx.home_dir)
                task_obj = detail["task"]
                c_root = worktree_ops.managed_collab_root(ctx.home_dir)
                if kind == "worktree" and task_obj.get("worktree_path"):
                    target_dir = worktree_ops._ensure_inside(Path(str(task_obj["worktree_path"])), c_root / "wt")
                else:
                    target_dir = worktree_ops.ensure_task_handoff_dir(ctx.home_dir, task_id)
                if not target_dir.is_dir():
                    return JSONResponse({"ok": False, "error": "Folder does not exist on disk"}, status_code=404, headers=_LOCAL_NO_STORE)
                if not peer_str.startswith(("127.0.0.1", "::1")):
                    return JSONResponse({"ok": False, "error": "Explorer open is restricted to local desktop loopback"}, status_code=403, headers=_LOCAL_NO_STORE)
                if sys.platform == "win32":
                    os.startfile(str(target_dir))  # type: ignore[attr-defined]
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", str(target_dir)])
                else:
                    subprocess.Popen(["xdg-open", str(target_dir)])
                res = {"ok": True, "opened": str(target_dir)}
            else:
                return JSONResponse({"ok": False, "error": f"Unknown DAG task op: {op!r}"}, status_code=400, headers=_LOCAL_NO_STORE)

            audit_event(ctx, peer_str, "POST", f"/_local/api/collab/dag/tasks/{task_id}/action", 200, {"op": op, "task_id": task_id})
            notify_ui_changed(ctx, "collab")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except PermissionError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=403, headers=_LOCAL_NO_STORE)
        except collab_dag.CollabMergeConflictError as exc:
            notify_ui_changed(ctx, "collab")
            return JSONResponse(
                {
                    "ok": False,
                    "error_code": "merge_conflict",
                    "conflict_files": exc.conflict_files,
                    "error": ctx.redact(str(exc)),
                },
                status_code=409,
                headers=_LOCAL_NO_STORE,
            )
        except (ValueError, RuntimeError) as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_oauth_grant_alias(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        family_id = (request.path_params.get("family_id") or "").strip()
        if not family_id:
            return JSONResponse({"ok": False, "error": "Missing family_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        body, err_resp = await _read_optional_local_json(request, max_bytes=16 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        alias = str(body.get("alias") or "").strip()
        try:
            grant = await asyncio.to_thread(ctx.oauth_store.set_grant_alias, family_id, alias)
            audit_event(
                ctx,
                peer_str,
                "POST",
                f"/_local/api/oauth/grants/{family_id}/alias",
                200,
                {"family_id": family_id, "alias": grant.get("alias", "")},
            )
            notify_ui_changed(ctx, "oauth")
            return JSONResponse({"ok": True, "grant": grant}, status_code=200, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_oauth_grant_profile(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        family_id = (request.path_params.get("family_id") or "").strip()
        if not family_id:
            return JSONResponse({"ok": False, "error": "Missing family_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        body, err_resp = await _read_optional_local_json(request, max_bytes=16 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        raw_profile = body.get("max_profile")
        try:
            max_profile = normalize_grant_profile(raw_profile, default="", strict=True)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        if not max_profile:
            return JSONResponse(
                {"ok": False, "error": "Missing max_profile. Expected one of: inherit, power, standard, readonly."},
                status_code=400,
                headers=_LOCAL_NO_STORE,
            )
        try:
            updated = await asyncio.to_thread(ctx.oauth_store.set_grant_max_profile, family_id, max_profile)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        if not updated:
            return JSONResponse(
                {"ok": False, "error": f"Unknown OAuth grant: {family_id}"},
                status_code=404,
                headers=_LOCAL_NO_STORE,
            )
        notify_fn = getattr(ctx.notify_hub, "notify_family_tools_changed", None)
        notified = int(notify_fn(family_id)) if callable(notify_fn) else 0
        close_fn = getattr(ctx.notify_hub, "close_family", None)
        closed = int(close_fn(family_id)) if (callable(close_fn) and max_profile == "readonly") else 0
        oauth_grants = await asyncio.to_thread(ctx.oauth_store.list_grants) if hasattr(ctx.oauth_store, "list_grants") else []
        audit_event(
            ctx,
            peer_str,
            "POST",
            f"/_local/api/oauth/grants/{family_id}/profile",
            200,
            {
                "family_id": family_id,
                "max_profile": max_profile,
                "notified_sessions": notified,
                "closed_sessions": closed,
            },
        )
        notify_ui_changed(ctx, "oauth")
        return JSONResponse(
            {
                "ok": True,
                "family_id": family_id,
                "max_profile": max_profile,
                "notified_sessions": notified,
                "closed_sessions": closed,
                "oauth_grants": oauth_grants,
            },
            status_code=200,
            headers=_LOCAL_NO_STORE,
        )

    async def handle_local_oauth_grant_revoke(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True)
        if blocked is not None:
            return blocked
        family_id = (request.path_params.get("family_id") or "").strip()
        if not family_id:
            return JSONResponse({"ok": False, "error": "Missing family_id"}, status_code=400, headers=_LOCAL_NO_STORE)
        try:
            revoked = await asyncio.to_thread(ctx.oauth_store.revoke_grant, family_id)
            audit_event(
                ctx,
                peer_str,
                "POST",
                f"/_local/api/oauth/grants/{family_id}/revoke",
                200,
                {"family_id": family_id, "revoked": revoked},
            )
            notify_ui_changed(ctx, "oauth")
            return JSONResponse({"ok": True, "revoked": revoked, "family_id": family_id}, status_code=200, headers=_LOCAL_NO_STORE)
        except KeyError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=404, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)

    async def handle_local_onboarding(request: Request) -> Response:
        blocked, peer_str = _guard_local_control_with_peer(
            ctx, request, require_csrf=True, allow_bearer=True, allow_csrf=True
        )
        if blocked is not None:
            return blocked
        body, err_resp = await _read_optional_local_json(request, max_bytes=64 * 1024)
        if err_resp is not None:
            return err_resp
        assert body is not None
        try:
            want_hub_only = (
                _parse_config_bool(body["hub_only"], "hub_only")
                if ("hub_only" in body and body["hub_only"] is not None)
                else False
            )
            ob_payload: dict[str, Any] = {
                **body,
                "hub_only": want_hub_only,
                "complete_setup": True,
            }
            if want_hub_only and ("security_profile" not in ob_payload or ob_payload["security_profile"] is None):
                ob_payload["security_profile"] = "standard"
            res = await asyncio.to_thread(_ui_update_config, ctx, ob_payload)
            audit_meta: dict[str, Any] = {
                "hub_only": bool(res.get("hub_only", False)),
                "security_profile": str(res.get("security_profile", "")),
            }
            audit_event(ctx, peer_str, "POST", "/_local/api/onboarding", 200, audit_meta)
            notify_ui_changed(ctx, "config")
            return JSONResponse(res, status_code=200, headers=_LOCAL_NO_STORE)
        except ValueError as exc:
            audit_event(
                ctx,
                peer_str,
                "POST",
                "/_local/api/onboarding",
                400,
                {"keys": sorted(body.keys()), "error": str(exc)},
            )
            return JSONResponse({"ok": False, "error": ctx.redact(str(exc))}, status_code=400, headers=_LOCAL_NO_STORE)
        except OSError as exc:
            audit_event(
                ctx,
                peer_str,
                "POST",
                "/_local/api/onboarding",
                500,
                {"keys": sorted(body.keys()), "error": str(exc)},
            )
            return JSONResponse(
                {"ok": False, "error": ctx.redact(f"Filesystem error while saving config: {exc}")},
                status_code=500,
                headers=_LOCAL_NO_STORE,
            )

    extra_local_routes = [
        Route("/_local/api/onboarding", handle_local_onboarding, methods=["POST"]),
        Route("/_local/api/runtime-url", handle_local_runtime_url, methods=["POST"]),
        Route("/_local/api/oauth/pairing-code", handle_local_pairing_code, methods=["POST"]),
        Route("/_local/api/oauth/grants/{family_id}/alias", handle_local_oauth_grant_alias, methods=["POST"]),
        Route("/_local/api/oauth/grants/{family_id}/profile", handle_local_oauth_grant_profile, methods=["POST"]),
        Route("/_local/api/oauth/grants/{family_id}/revoke", handle_local_oauth_grant_revoke, methods=["POST"]),
        Route("/_local/api/hub/presets", handle_local_hub_presets, methods=["GET"]),
        Route("/_local/api/hub/preset", handle_local_hub_preset, methods=["POST"]),
        Route("/_local/api/memory/export", handle_local_memory_export, methods=["GET"]),
        Route("/_local/api/memory", handle_local_memory_list, methods=["GET"]),
        Route("/_local/api/memory", handle_local_memory_save, methods=["POST"]),
        Route("/_local/api/memory/{mem_id}/pin", handle_local_memory_pin, methods=["POST"]),
        Route("/_local/api/memory/{mem_id}/promote", handle_local_memory_promote, methods=["POST"]),
        Route("/_local/api/memory/{mem_id}", handle_local_memory_delete, methods=["DELETE"]),
        Route("/_local/api/collab", handle_local_collab_list, methods=["GET"]),
        Route("/_local/api/collab/post", handle_local_collab_post, methods=["POST"]),
        Route("/_local/api/collab/promote", handle_local_collab_promote, methods=["POST"]),
        Route("/_local/api/collab/leases/{lease_id}/release", handle_local_collab_lease_release, methods=["POST"]),
        Route("/_local/api/collab/dag", handle_local_collab_dag_list, methods=["GET"]),
        Route("/_local/api/collab/dag/tasks/{task_id}", handle_local_collab_dag_task_detail, methods=["GET"]),
        Route("/_local/api/collab/dag/batch", handle_local_collab_dag_batch_create, methods=["POST"]),
        Route("/_local/api/collab/dag/batches/{batch_id}/delete", handle_local_collab_dag_batch_delete, methods=["POST"]),
        Route("/_local/api/collab/dag/tasks", handle_local_collab_dag_task_add, methods=["POST"]),
        Route("/_local/api/collab/dag/tasks/{task_id}/action", handle_local_collab_dag_task_action, methods=["POST"]),
    ]

    return [*extra_local_routes, *local_ui_routes]
