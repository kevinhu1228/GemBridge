#!/usr/bin/env python3
"""Health, spec, memory, and collaboration board REST handlers."""

from __future__ import annotations

import asyncio
import math
from pathlib import Path
import sys
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import config as cfg
from .. import mcp_server
from .. import memory_store
from .. import office_ops
from ..collab_store import MAX_RESUME_STALE_AFTER_SEC
from ..context import GatewayContext
from ..context_substrate import attach_workspace_context
from ..exec_policy import (
    NPM_BUN_ALLOWED_SCRIPTS,
    _active_git_allowed_subcommands,
)
from ..file_ops import (
    _get_shell_dialect,
    _spec_collect_git,
    _spec_collect_hub,
    _spec_collect_ports,
    _spec_collect_runtime,
    _spec_collect_tree,
    collect_entry_docs_excerpt,
)
from ..project_identity import (
    collect_entry_docs_metadata,
    derive_project_scope_for_paths,
    is_multi_repo_parent_dir,
    resolve_project_root_and_scope,
)
from ..security import (
    BodyTooLargeError,
    _check_auth_async,
    _client_ip,
    _error_json,
    _read_json_body,
    audit_event,
    get_caller_identity,
    resolve_effective_profile,
    resolve_workspace_path_with_root,
)
from ._common import (
    _call_find_rg_exec,
    _call_list_extra_allowed_tools,
    _parse_bool_flag,
    require_write_access,
)


def _parse_stale_after_sec_param(qp: Any) -> float | None:
    """Strictly parse optional `?stale_after_sec=` query parameter for `/v1/collab/resume`."""
    if "stale_after_sec" not in qp:
        return None
    raw_vals = qp.getlist("stale_after_sec") if hasattr(qp, "getlist") else [qp.get("stale_after_sec")]
    if len(raw_vals) > 1:
        raise ValueError("stale_after_sec must be specified at most once")
    raw = raw_vals[0]
    max_sec = int(MAX_RESUME_STALE_AFTER_SEC)
    if not isinstance(raw, str):
        raise ValueError(f"stale_after_sec must be a finite number between 0 and {max_sec}")
    s = raw.strip()
    if not s or "_" in s or s.startswith("-"):
        raise ValueError(f"stale_after_sec must be a finite number between 0 and {max_sec}")
    try:
        val = float(s)
    except ValueError:
        raise ValueError(f"stale_after_sec must be a finite number between 0 and {max_sec}") from None
    if not math.isfinite(val) or val < 0.0 or val > MAX_RESUME_STALE_AFTER_SEC:
        raise ValueError(f"stale_after_sec must be between 0 and {max_sec}")
    return 0.0 if val == 0.0 else val


def _check_builtin_memory_enabled(ctx: GatewayContext) -> JSONResponse | None:
    if not ctx.runtime.is_builtin_memory_enabled():
        return _error_json(
            ctx,
            403,
            "Built-in memory is disabled (TASK_GATEWAY_BUILTIN_MEMORY=0)",
            hint="Enable Built-in Memory in /ui -> Memory & Board or set TASK_GATEWAY_BUILTIN_MEMORY=1 in gateway.env.",
        )
    return None


async def handle_health(ctx: GatewayContext, request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "").strip()
    setup_req = ctx.runtime.is_setup_required()
    if not auth:
        payload: dict[str, Any] = {"ok": True, "service": "task-gateway", "authenticated": False}
        if setup_req:
            payload["setup_required"] = True
        return JSONResponse(payload)
    if setup_req:
        return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": False, "setup_required": True})
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": True})


async def handle_spec(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    snap = ctx.runtime.snapshot()
    eff_profile = resolve_effective_profile(ctx, request)
    eff_hub_only = bool(snap.get("hub_only", False))
    eff_ro = eff_profile == "readonly"
    eff_shell = (not eff_hub_only) and (eff_profile == "power") and bool(snap["allow_shell"])
    eff_desktop = (not eff_hub_only) and bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = (not eff_hub_only) and bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    eff_builtin_memory = (not eff_hub_only) and bool(snap.get("builtin_memory_enabled", True))
    eff_disabled_toolsets = tuple(snap.get("disabled_toolsets") or ())
    if eff_hub_only:
        hub_endpoints: dict[str, str] = {
            "GET /health": "Minimal liveness check (unauthenticated when Authorization header is omitted; audited & throttled when present)",
            "GET /v1/spec": "Authenticated API specification & limits (optional ?include=hub)",
            "GET /jobs": "List recent async hub_* jobs (?limit=20)",
            "GET /jobs/{job_id}": "Poll live async hub_* job status & output (?wait_sec=0..25)",
        }
        if not eff_ro:
            hub_endpoints["POST /jobs/{job_id}/cancel"] = "Cancel a running async hub_* job"
        hub_mcp_names = mcp_server.list_effective_tool_names(
            allow_shell=False,
            read_only=eff_ro,
            allow_desktop_handoff=False,
            builtin_memory=False,
            hub_only=True,
        )
        bridged_names = [
            t["name"]
            for t in ctx.mcp_hub.list_exposed_tools(read_only=eff_ro)
            if not (eff_ro and t.get("name") == "mcp_hub_call")
        ]
        caller_mode = (request.query_params.get("caller") or "").strip().lower()
        hub_spec: dict[str, Any] = {
            "ok": True,
            "version": mcp_server.MCP_SERVER_VERSION,
            "os": sys.platform,
            "security_profile": eff_profile,
            "hub_only": True,
            "workspace_root": "",
            "extra_roots": {},
            "extra_mounts": [],
            "read_only": eff_ro,
            "writes_paused": ctx.is_writes_paused(),
            "allow_shell": False,
            "allow_desktop_handoff": False,
            "desktop_handoff_enabled": False,
            "allow_clipboard_read": False,
            "builtin_memory_enabled": False,
            "mcp_endpoint": "/mcp",
            "mcp_ro_endpoint": "/mcp/ro",
            "mcp_endpoints": ["/mcp", "/mcp/ro"],
            "oauth_metadata": "/.well-known/oauth-protected-resource",
            "oauth_ro_metadata": "/.well-known/oauth-protected-resource/mcp/ro",
            "mcp_tools": hub_mcp_names + bridged_names,
            "allowed_tools": [],
        }
        if caller_mode != "mcp":
            hub_spec["endpoints"] = hub_endpoints
        include_raw = (request.query_params.get("include") or "").strip()
        if "hub" in {s.strip().lower() for s in include_raw.split(",") if s.strip()}:
            try:
                hub_spec["hub"] = await asyncio.wait_for(asyncio.to_thread(_spec_collect_hub, ctx), timeout=2.5)
            except Exception as exc:
                hub_spec["hub"] = {"ok": False, "error": ctx.redact(str(exc))}
        return JSONResponse(hub_spec)
    has_rg = False if ctx.search_engine_pref == "python" else bool(await asyncio.to_thread(_call_find_rg_exec, ctx))
    active_search_engine = "rg" if has_rg else "python"
    endpoints: dict[str, str] = {
        "GET /health": "Minimal liveness check (unauthenticated when Authorization header is omitted; audited & throttled when present)",
        "GET /v1/spec": "Authenticated API specification & limits (optional ?include=tree,git,runtime,ports,hub,memory,docs&path=...&project=...)",
        "GET /v1/files/list": "Query params: path (default '.' or '@mount/...'), depth (1..4)",
        "POST /v1/files/glob": "JSON: {pattern, path='.', max_results=200} -> fast recursive filename/path glob",
        "POST /v1/files/search": "JSON: {pattern, path='.', glob='', max_results=50, output_mode='content', context_lines=0, case_sensitive=true}",
        "POST /v1/files/search_batch": "JSON: {queries:[{type:'search'|'glob'|'outline'|'list'|'read'|'git', ...}], max_total_chars=60000} -> 1..8 concurrent read-only queries in 1 roundtrip",
        "POST /v1/files/outline": "JSON: {path, max_symbols=200} -> zero-dep AST/regex code symbol & heading outline",
        "POST /v1/files/read": f"JSON: {{path, start_line=1, end_line=350, line_numbers=false}} -> returns has_more & next_start_line (up to {ctx.max_read_lines} lines)",
        "POST /v1/files/read_batch": f"JSON: {{items:[{{path, start_line=1, end_line=200, line_numbers?}}], line_numbers=false}} -> read up to 10 slices / {ctx.max_batch_read_total_lines} total lines",
        "POST /v1/files/read_image": "JSON: {path} -> read PNG/JPEG/WebP/GIF inside workspace (<=4 MiB, magic-byte verified)",
        "POST /v1/net/local_http": "JSON: {port, path='/', method='GET', headers={}, body=null, timeout_sec=5} -> loopback-only local dev server probe (SSRF-proof)",
        "POST /v1/exec": "Sync allowlisted tool (<=30s): {tool, args:[], cwd='.', timeout_sec=20}",
        "GET /jobs": "List recent jobs (?limit=20)",
        "GET /jobs/{job_id}": "Poll live streaming async job status & redacted output (?wait_sec=0..25&stdout_offset=N&stderr_offset=N&tail_chars=N)",
        "GET /v1/checkpoints": "List recent pre-mutation rollback snapshots (?limit=30)",
        "GET /v1/checkpoints/{cp_id}/diff": "Unified redacted diff for a snapshot vs current disk state",
        "GET /v1/collab/posts": "Read multi-agent collab board posts, threads, or blocker inbox (?scope=&thread_id=&kind=&since_seq=&limit=&threads_only=&blockers_only=&include_resolved=) -> returns next_since_seq & has_more",
        "GET /v1/collab/resume": "Resume bundle: latest handoff, directives, recent posts, active leases, checkpoints & pinned rules, with freshness fields (?scope=&path=&thread_id=&stale_after_sec=)",
        "GET /v1/collab/leases": "List active advisory file leases",
    }
    if eff_builtin_memory:
        endpoints.update(
            {
                "GET /v1/memory": "Search persistent memories or fetch stats (?q=&scope=&kind=&tag=&author=&pinned=&since_seq=&status=&limit=&include_content=&stats=) -> incremental since_seq (no q) returns next_since_seq & has_more",
                "POST /v1/memory/get": "Fetch full content for specific memory IDs: {ids:[...], max_total_chars=16000}",
                "GET /v1/memory/export": "Export memories as Markdown (?scope=&include_archived=)",
            }
        )
    if not eff_ro:
        endpoints.update(
            {
                "POST /v1/files/patch": "JSON: {path, edits:[...]} or {files:[{path, edits:[...]}]} (up to 4 MiB; preserves CRLF/BOM/encoding; auto-checkpoint)",
                "POST /v1/files/patch_multi": "JSON: {files:[{path, edits:[...]}]} -> atomic multi-file patch with rollback (validates all before writing any; auto-checkpoint)",
                "POST /v1/files/write": "JSON: {path, content, overwrite=false} (up to 2 MiB default; auto-checkpoint)",
                "POST /v1/files/move": "JSON: {src, dst, overwrite=false} -> rename/move inside workspace (auto-checkpoint)",
                "POST /v1/files/delete": "JSON: {path, allow_empty_dir=false, recursive=false} -> delete file, empty dir, or safe subtree (auto-checkpoint)",
                "POST /v1/checkpoints/{cp_id}/restore": "Atomically roll back files captured in a checkpoint",
                "POST /jobs": "Async allowlisted job (<=600s, wait_sec 0..25 event-driven): {tool, args:[], cwd='.', timeout_sec=300, wait_sec=0}",
                "POST /jobs/{job_id}/cancel": "Terminate running async job",
                "POST /v1/collab/posts": "Post a handoff/finding/question/claim/done/blocked update to the collab board (optional structured gate for blocked/done: {structured:{...}, require_structured=false})",
                "POST /v1/collab/leases": "Claim advisory file leases: {paths:[...], ttl_sec=600, thread_id='', worktree_path='', note='', takeover=false}",
                "POST /v1/collab/leases/release": "Release your advisory file leases: {lease_id?, paths?, all_mine?}",
            }
        )
        if eff_builtin_memory:
            endpoints["POST /v1/memory"] = "Save or update a persistent memory entry (secrets blocked; server-stamped author & trust_tier='agent')"
            endpoints["DELETE /v1/memory/{mem_id}"] = "Archive or hard-delete an agent memory (?hard=0|1; human/pinned entries protected)"
    allowed_tools = (
        ["git", "rg", "session_sync", "wt"]
        if eff_ro
        else [
            "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
            "go_test", "cargo_check", "session_sync", "wt",
        ]
    )
    for extra_t in _call_list_extra_allowed_tools(ctx, eff_ro, eff_shell):
        if extra_t not in allowed_tools:
            allowed_tools.append(extra_t)
    try:
        mcp_tool_names = mcp_server.list_effective_tool_names(
            allow_shell=eff_shell,
            read_only=eff_ro,
            allow_desktop_handoff=eff_desktop,
            builtin_memory=eff_builtin_memory,
            disabled_toolsets=eff_disabled_toolsets,
        )
    except TypeError:
        mcp_tool_names = mcp_server.list_effective_tool_names(allow_shell=eff_shell, read_only=eff_ro)
    bridged_names = [t["name"] for t in ctx.mcp_hub.list_exposed_tools(read_only=eff_ro)]
    if eff_shell:
        endpoints["POST /v1/shell"] = "Sync workspace-jailed shell command (<=30s; pure sleep rejected): {command, cwd='.', timeout_sec=20, compact=false, max_compact_chars=4000}"
        endpoints["POST /v1/procs/start"] = "Start persistent dev server / interactive process: {command, cwd='.', label='', ready_pattern='', wait_port=0, wait_timeout_sec=0}"
        endpoints["POST /v1/procs/read"] = "Read incremental output by monotonic cursor: {proc_id, cursor=0, max_chars=16000, wait_sec=0..25, wait_pattern=''}"
        endpoints["POST /v1/procs/write"] = "Write stdin or send Ctrl+C to a persistent process: {proc_id, input='', send_ctrl_c=false, wait_sec=0..15, wait_pattern=''}"
        endpoints["GET /v1/procs/list"] = "List running and recent persistent processes"
        endpoints["POST /v1/procs/stop"] = "Stop a persistent process tree: {proc_id}"
        allowed_tools.append("shell")
    if eff_desktop:
        endpoints["POST /v1/desktop/handoff"] = "Opt-in local desktop handoff: {action:'open_url'|'open_file'|'notify'|'clipboard_write'|'clipboard_read', ...}"
    if office_ops.has_office_read_support():
        endpoints["POST /v1/office/read"] = f"Read Office/PDF document (.xlsx, .docx, .pdf; <=20 MiB, redacted): {{path, sheet?, cell_range?, start_page?, end_page?, max_chars={ctx.max_output_chars}}}"
    if not eff_ro and office_ops.has_office_write_support():
        endpoints["POST /v1/office/write"] = "Create or edit Office document (.xlsx, .docx; <=10 MiB, atomic + binary checkpoint): {path, create_if_missing=false, ...}"

    caller_mode = (request.query_params.get("caller") or "").strip().lower()
    shell_dialect = await asyncio.to_thread(_get_shell_dialect, ctx)
    spec_payload: dict[str, Any] = {
        "ok": True,
        "version": mcp_server.MCP_SERVER_VERSION,
        "os": sys.platform,
        "shell_dialect": shell_dialect,
        "security_profile": eff_profile,
        "workspace_root": str(snap["workspace_root"]),
        "extra_roots": {m["alias"]: str(m["path"]) for m in snap["extra_mounts"]},
        "extra_mounts": [{"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]} for m in snap["extra_mounts"]],
        "search_engine": active_search_engine,
        "read_only": eff_ro,
        "writes_paused": ctx.is_writes_paused(),
        "allow_shell": eff_shell,
        "allow_desktop_handoff": eff_desktop,
        "desktop_handoff_enabled": eff_desktop,
        "allow_clipboard_read": eff_clip_read,
        "builtin_memory_enabled": eff_builtin_memory,
        "mcp_endpoint": "/mcp",
        "mcp_ro_endpoint": "/mcp/ro",
        "mcp_endpoints": ["/mcp", "/mcp/ro"],
        "oauth_metadata": "/.well-known/oauth-protected-resource",
        "oauth_ro_metadata": "/.well-known/oauth-protected-resource/mcp/ro",
        "mcp_tools": mcp_tool_names + bridged_names,
        "allowed_tools": allowed_tools,
        "git_allowed_subcommands": sorted(_active_git_allowed_subcommands(ctx, effective_profile=eff_profile)),
        "npm_bun_allowed_scripts": sorted(NPM_BUN_ALLOWED_SCRIPTS),
        "limits": {
            "max_request_body_bytes": ctx.max_request_body_bytes,
            "max_read_lines": ctx.max_read_lines,
            "max_batch_read_items": ctx.max_batch_read_items,
            "max_batch_read_total_lines": ctx.max_batch_read_total_lines,
            "max_read_file_bytes": ctx.max_read_file_bytes,
            "max_image_read_bytes": ctx.max_image_read_bytes,
            "max_file_write_bytes": ctx.max_file_write_bytes,
            "max_file_patch_bytes": ctx.max_file_patch_bytes,
            "max_multi_patch_files": ctx.max_multi_patch_files,
            "max_output_chars": ctx.max_output_chars,
            "max_sync_timeout": ctx.max_sync_timeout,
            "max_job_timeout": ctx.max_job_timeout,
            "max_wait_sec": 25,
            "max_concurrent_sync": ctx.max_concurrent_sync,
            "max_concurrent_jobs": ctx.max_concurrent_jobs,
            "max_queued_jobs": ctx.max_queued_jobs,
        },
    }
    if caller_mode != "mcp":
        spec_payload["endpoints"] = endpoints

    ws = snap["workspace_root"]
    path_raw = (request.query_params.get("path") or "").strip()
    if path_raw:
        def _resolve_spec_path() -> tuple[Any, str, Any, str, bool]:
            t_dir, t_rel, t_base, t_pref = resolve_workspace_path_with_root(
                ctx, path_raw, must_exist=True, reject_links=True
            )
            return t_dir, t_rel, t_base, t_pref, t_dir.is_dir()

        try:
            target_dir, target_rel, target_base_root, target_root_prefix, is_dir_ok = await asyncio.to_thread(
                _resolve_spec_path
            )
        except PermissionError as e:
            return _error_json(
                ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT.")
            )
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))
        if not is_dir_ok:
            return _error_json(ctx, 400, "Target path is not a directory")
        spec_payload["scoped_path"] = target_rel
    else:
        target_dir = ws
        target_rel = "."
        target_base_root = ws
        target_root_prefix = ""

    def _resolve_spec_project_and_docs() -> tuple[Any, list[dict[str, Any]]]:
        p_res = resolve_project_root_and_scope(ctx, [target_rel] if path_raw else None)
        if p_res.project_root is not None:
            scan_dir: Any = p_res.project_root
            doc_base = p_res.base_root
            doc_prefix = p_res.root_prefix
        elif not cfg.is_broad_root_dir(target_dir):
            scan_dir = target_dir
            doc_base = target_base_root
            doc_prefix = target_root_prefix
        else:
            scan_dir = None
            doc_base = target_base_root
            doc_prefix = target_root_prefix
        docs = collect_entry_docs_metadata(ctx, scan_dir, doc_base, doc_prefix)
        return p_res, docs

    proj_res, entry_docs = await asyncio.to_thread(_resolve_spec_project_and_docs)
    spec_payload["project_scope"] = proj_res.scope
    if proj_res.project_root is not None:
        spec_payload["project_root"] = proj_res.project_rel
    if entry_docs or proj_res.project_root is not None:
        spec_payload["entry_docs"] = entry_docs

    project_raw = (request.query_params.get("project") or "").strip()
    eff_project = project_raw if project_raw else (proj_res.scope if proj_res.scope != "global" else "")

    include_raw = (request.query_params.get("include") or "").strip()
    if include_raw:
        requested = [s.strip().lower() for s in include_raw.split(",") if s.strip()]
        valid_sections = ("tree", "git", "runtime", "ports", "hub", "memory", "docs", "skills")
        wanted = [s for s in dict.fromkeys(requested) if s in valid_sections]
        try:
            tree_max = max(10, min(120, int(request.query_params.get("tree_max_entries", "60"))))
        except ValueError:
            tree_max = 60

        async def _run_section(sec_name: str) -> tuple[str, dict[str, Any]]:
            try:
                if sec_name == "tree":
                    data = await asyncio.wait_for(
                        asyncio.to_thread(
                            _spec_collect_tree,
                            ctx,
                            target_dir,
                            tree_max,
                            1.5,
                            base_root=target_base_root,
                            root_prefix=target_root_prefix,
                        ),
                        timeout=2.5,
                    )
                elif sec_name == "git":
                    data = await asyncio.wait_for(
                        asyncio.to_thread(_spec_collect_git, ctx, target_dir, 1.5, base_root=target_base_root),
                        timeout=2.5,
                    )
                elif sec_name == "runtime":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_runtime, ctx, eff_shell), timeout=2.5)
                elif sec_name == "ports":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_ports, ctx, eff_shell), timeout=2.5)
                elif sec_name == "hub":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_hub, ctx), timeout=2.5)
                elif sec_name == "memory":
                    def _collect_memory_sec() -> dict[str, Any]:
                        collab_sum = ctx.collab.get_spec_summary(project=eff_project, max_tokens=150)
                        if ctx.runtime.is_builtin_memory_enabled():
                            digest = ctx.memory.get_spec_digest(project=eff_project, max_tokens=400)
                            return {**digest, "collab": collab_sum}
                        return {"ok": True, "enabled": False, "collab": collab_sum}

                    data = await asyncio.wait_for(asyncio.to_thread(_collect_memory_sec), timeout=2.5)
                elif sec_name == "docs":
                    def _collect_docs_sec() -> dict[str, Any]:
                        res = collect_entry_docs_excerpt(ctx, entry_docs, 2500)
                        if ctx.context_engine is not None:
                            ctx.context_engine.record_docs_handoff(
                                ctx, request, res, resolve_workspace_path_with_root
                            )
                        return res

                    data = await asyncio.wait_for(asyncio.to_thread(_collect_docs_sec), timeout=2.5)
                elif sec_name == "skills":
                    if ctx.context_engine is not None:
                        data = await asyncio.wait_for(
                            asyncio.to_thread(
                                ctx.context_engine.collect_skills_section,
                                ctx,
                                request,
                                project_res=proj_res,
                            ),
                            timeout=2.5,
                        )
                    else:
                        data = {"ok": True, "scope": proj_res.scope, "total": 0, "truncated": False, "items": []}
                else:
                    return sec_name, {"ok": False, "error": f"Unknown section: {sec_name}"}
                return sec_name, data
            except asyncio.TimeoutError:
                return sec_name, {"ok": False, "timed_out": True, "error": f"Section '{sec_name}' timed out (>2.5s)"}
            except Exception as exc:
                return sec_name, {"ok": False, "error": ctx.redact(str(exc))}

        if wanted:
            task_map = {s: asyncio.create_task(_run_section(s)) for s in wanted}
            done_tasks, pending_tasks = await asyncio.wait(task_map.values(), timeout=3.0)
            for t in pending_tasks:
                t.cancel()
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)
            for sec_name, task in task_map.items():
                if task in done_tasks and not task.cancelled():
                    try:
                        _, sec_data = task.result()
                        spec_payload[sec_name] = sec_data
                    except Exception as exc:
                        spec_payload[sec_name] = {"ok": False, "error": ctx.redact(str(exc))}
                else:
                    spec_payload[sec_name] = {
                        "ok": False,
                        "timed_out": True,
                        "error": f"Section '{sec_name}' timed out (>3.0s budget)",
                    }

    if "memory" not in spec_payload:
        try:
            def _collect_auto_handoff() -> dict[str, Any] | None:
                beacon = ctx.collab.get_hot_handoff_beacon(max_age_hours=24.0)
                if not beacon:
                    return None
                collab_s = ctx.collab.get_spec_summary(project=eff_project, max_tokens=150)
                pinned_s: list[dict[str, Any]] = []
                if ctx.runtime.is_builtin_memory_enabled():
                    mem_d = ctx.memory.get_spec_digest(project=eff_project, max_tokens=180)
                    pinned_s = list(mem_d.get("pinned_rules") or [])[:4]
                return {
                    "beacon": beacon,
                    "pinned_rules": pinned_s,
                    "recent_handoffs": collab_s.get("items") or [],
                    "recent_activity": collab_s.get("recent_activity") or [],
                    "active_leases_count": collab_s.get("active_leases_count", 0),
                    "trust_note": collab_s.get("trust_note", ""),
                    "hint": "Call collab_board(action='resume') for full handoff details and checkpoints.",
                }

            auto_h = await asyncio.to_thread(_collect_auto_handoff)
            if auto_h is not None:
                spec_payload["auto_handoff"] = auto_h
        except Exception:
            pass

    try:
        await asyncio.wait_for(
            asyncio.to_thread(
                attach_workspace_context,
                ctx,
                request,
                spec_payload,
                trigger="spec",
                project_res=proj_res,
                skip_skills=("skills" in spec_payload),
            ),
            timeout=1.5,
        )
    except Exception:
        pass

    return JSONResponse(spec_payload)


async def handle_memory_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    qp = request.query_params
    try:
        if _parse_bool_flag(qp.get("stats"), False):
            st = await asyncio.to_thread(ctx.memory.stats)
            return JSONResponse({"ok": True, **st})
        q = (qp.get("q") or "").strip()
        scope = (qp.get("scope") or "").strip()
        kind = (qp.get("kind") or "").strip()
        tag = (qp.get("tag") or "").strip()
        author = (qp.get("author") or "").strip()
        pinned_only = _parse_bool_flag(qp.get("pinned"), False)
        since_seq = int(qp.get("since_seq") or 0)
        status = (qp.get("status") or "active").strip() or "active"
        limit = int(qp.get("limit") or 20)
        raw_inc = qp.get("include_content")
        explicit_include = ("include_content" in qp) and (str(raw_inc or "").strip() != "")
        include_content = _parse_bool_flag(raw_inc, False) if explicit_include else False
        res = await asyncio.to_thread(
            ctx.memory.search_memories,
            query=q,
            scope=scope,
            kind=kind,
            tag=tag,
            author=author,
            pinned_only=pinned_only,
            since_seq=since_seq,
            status=status,
            limit=limit,
            include_content=include_content,
            auto_inline_small=(not explicit_include),
        )
        return JSONResponse({"ok": True, **res})
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_get(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        raw_ids = body.get("ids")
        if isinstance(raw_ids, str) and raw_ids.strip():
            ids = [raw_ids.strip()]
        elif isinstance(raw_ids, list):
            ids = [str(x).strip() for x in raw_ids if str(x).strip()]
        else:
            return _error_json(ctx, 400, "'ids' must be a non-empty list of memory IDs")
        if not ids:
            return _error_json(ctx, 400, "'ids' must be a non-empty list of memory IDs")
        max_total_chars = int(body.get("max_total_chars", 16000) or 16000)
        res = await asyncio.to_thread(ctx.memory.get_memories, ids, max_total_chars=max_total_chars)
        return JSONResponse({"ok": True, **res})
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_save(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/memory")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        title = body.get("title")
        content = body.get("content")
        if not isinstance(title, str) or not isinstance(content, str):
            return _error_json(ctx, 400, "'title' and 'content' must be strings")
        summary = body.get("summary")
        if summary is not None and not isinstance(summary, str):
            return _error_json(ctx, 400, "'summary' must be a string")
        scope = str(body.get("scope") or "global")
        kind = str(body.get("kind") or "fact")
        tags = body.get("tags")
        mem_id_raw = body.get("id") if body.get("id") is not None else body.get("mem_id")
        mem_id = str(mem_id_raw).strip() if isinstance(mem_id_raw, str) and mem_id_raw.strip() else None
        sup_raw = body.get("supersede_id")
        supersede_id = str(sup_raw).strip() if isinstance(sup_raw, str) and sup_raw.strip() else None
        ttl_raw = body.get("ttl_hours")
        ttl_hours = float(ttl_raw) if ttl_raw is not None else None
        pinned_arg = bool(body["pinned"]) if "pinned" in body and body["pinned"] is not None else None
        res = await asyncio.to_thread(
            ctx.memory.save_memory,
            title=title,
            content=content,
            summary=summary,
            scope=scope,
            kind=kind,
            tags=tags,
            author=caller.author,
            principal_id=caller.principal_id,
            trust_tier=caller.trust,
            pinned=pinned_arg,
            mem_id=mem_id,
            supersede_id=supersede_id,
            ttl_hours=ttl_hours,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/memory",
            200,
            {"action": res.get("action"), "id": res.get("id"), "scope": scope, "author": caller.author},
        )
        return JSONResponse({"ok": True, **res})
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/memory", 403, {"error": str(e), "author": caller.author})
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_delete(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    ip = _client_ip(ctx, request)
    mem_id = (request.path_params.get("mem_id") or "").strip()
    w_err = require_write_access(ctx, request, endpoint=f"/v1/memory/{mem_id}")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        hard = _parse_bool_flag(request.query_params.get("hard"), False)
        res = await asyncio.to_thread(
            ctx.memory.delete_memory,
            mem_id,
            hard=hard,
            trust_tier=caller.trust,
        )
        if not res.get("ok") and res.get("reason") == "not_found":
            return JSONResponse(
                {"ok": False, "deleted": False, "id": mem_id, "reason": "not_found", "error": f"Memory not found: {mem_id}"},
                status_code=404,
            )
        audit_event(
            ctx,
            ip,
            "DELETE",
            f"/v1/memory/{mem_id}",
            200,
            {"id": mem_id, "hard": hard, "author": caller.author},
        )
        return JSONResponse(res)
    except PermissionError as e:
        audit_event(ctx, ip, "DELETE", f"/v1/memory/{mem_id}", 403, {"error": str(e), "author": caller.author})
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_export(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    qp = request.query_params
    try:
        scope = (qp.get("scope") or "").strip()
        include_archived = _parse_bool_flag(qp.get("include_archived"), False)
        md = await asyncio.to_thread(
            ctx.memory.export_markdown,
            scope=scope,
            include_archived=include_archived,
        )
        return JSONResponse({"ok": True, "scope": scope, "markdown": md})
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


_TUNNEL_PROXY_HDR_PREFIXES = ("x-forwarded-", "cf-", "tailscale-")
_TUNNEL_PROXY_HDR_EXACT = frozenset(
    {
        "forwarded",
        "via",
        "x-real-ip",
        "true-client-ip",
        "cdn-loop",
        "x-nginx-proxy",
        "x-original-forwarded-for",
        "fly-client-ip",
        "fastly-client-ip",
        "x-envoy-external-address",
    }
)


def _is_direct_loopback_worker(request: Request) -> bool:
    """True only when request came directly from 127.0.0.1/::1 without any tunnel or reverse-proxy headers."""
    client = request.client
    host = (client.host if client else "").strip()
    if host not in ("127.0.0.1", "::1"):
        return False
    for raw_k, _ in request.headers.raw:
        k = raw_k.decode("latin-1").lower()
        if k in _TUNNEL_PROXY_HDR_EXACT or any(k.startswith(p) for p in _TUNNEL_PROXY_HDR_PREFIXES):
            return False
    return True


def _notify_ui_collab(ctx: GatewayContext) -> None:
    cb = getattr(ctx, "notify_ui_changed", None)
    if callable(cb):
        try:
            cb("collab")
        except Exception:
            pass


async def handle_collab_posts_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    qp = request.query_params
    try:
        scope = (qp.get("scope") or "").strip()
        if _parse_bool_flag(qp.get("dag_only"), False):
            task_id = (qp.get("task_id") or "").strip()
            batch_id = (qp.get("batch_id") or "").strip()
            if task_id:
                res = await asyncio.to_thread(ctx.collab.dag.get_task_detail, task_id, home_dir=ctx.home_dir)
            else:
                from .. import collab_runner as collab_runner_mod
                from .. import config as cfg_mod
                from .. import worktree_ops

                def _list_dag_with_targets() -> dict[str, Any]:
                    snap = ctx.runtime.snapshot()
                    eff_hub = bool(snap.get("hub_only", False))
                    ws_internal = eff_hub or cfg_mod._paths_same_or_inside(snap["workspace_root"], ctx.home_dir)
                    ws_for_repos = None if ws_internal else snap["workspace_root"]
                    mounts_for_repos = [] if eff_hub else snap["extra_mounts"]
                    dag_res = ctx.collab.dag.list_batches_and_active(batch_id=batch_id, scope=scope)
                    prefs_l = dag_res.get("prefs") or {}
                    repos = worktree_ops.list_workspace_git_repos(
                        ws_for_repos,
                        extra_mounts=mounts_for_repos,
                        home_dir=ctx.home_dir,
                        recent_repos=prefs_l.get("recent_repos"),
                    )
                    runners = [
                        {
                            "engine": r["engine"],
                            "label": r["label"],
                            "kind": r.get("kind", "cli"),
                            "installed": bool(r.get("installed")),
                        }
                        for r in collab_runner_mod.discover_headless_runners(ctx.home_dir)
                    ]
                    return {**dag_res, "repos": repos, "runners": runners}

                res = await asyncio.to_thread(_list_dag_with_targets)
            return JSONResponse(res)
        thread_id = (qp.get("thread_id") or "").strip()
        kind = (qp.get("kind") or "").strip()
        since_seq = int(qp.get("since_seq") or 0)
        limit = int(qp.get("limit") or 30)
        threads_only = _parse_bool_flag(qp.get("threads_only"), False)
        if _parse_bool_flag(qp.get("blockers_only"), False):
            include_resolved = _parse_bool_flag(qp.get("include_resolved"), False)
            res = await asyncio.to_thread(
                ctx.collab.blocker_inbox,
                scope=scope,
                limit=limit,
                include_resolved=include_resolved,
            )
            return JSONResponse({"ok": True, **res})
        if threads_only:
            res = await asyncio.to_thread(ctx.collab.list_threads, scope=scope, limit=limit)
            return JSONResponse({"ok": True, **res})
        res = await asyncio.to_thread(
            ctx.collab.read_posts,
            scope=scope,
            thread_id=thread_id,
            kind=kind,
            since_seq=since_seq,
            limit=limit,
        )
        return JSONResponse({"ok": True, **res})
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_posts_create(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/collab/posts")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        dag_op = str(body.get("dag_op") or "").strip().lower()
        if dag_op:
            is_local_worker = _is_direct_loopback_worker(request)
            snap = ctx.runtime.snapshot()
            if dag_op == "dag_plan":
                from .. import collab_runner as collab_runner_mod

                b_title = str(body.get("body") or body.get("title") or "").strip()
                tasks_raw = body.get("tasks")
                if not isinstance(tasks_raw, list) or not tasks_raw:
                    return _error_json(ctx, 400, "'tasks' must be a non-empty list of task objects for dag_plan")
                res = await asyncio.to_thread(
                    ctx.collab.dag.create_batch_with_tasks,
                    home_dir=ctx.home_dir,
                    workspace_root=snap["workspace_root"],
                    extra_mounts=snap["extra_mounts"],
                    title=b_title or "Chat Dispatched Task",
                    scope=str(body.get("scope") or "global"),
                    repo_hint=str(body.get("repo_hint") or "."),
                    tasks=tasks_raw,
                    author=caller.author,
                    trust_tier="agent",
                )
                prefs = res.get("prefs") or {}
                runner = collab_runner_mod.get_or_create_collab_runner(ctx)
                started_ids: list[str] = []
                judge_scheduled_ids: list[str] = []
                active_bid = str((res.get("active_batch") or {}).get("batch_id") or "")
                if active_bid and bool(prefs.get("auto_execute_chat", False)):
                    res = await asyncio.to_thread(ctx.collab.dag.approve_dispatch, batch_id=active_bid)
                    def_eng = str(prefs.get("default_engine") or "").strip()
                    for tk in (res.get("tasks") or [])[:4]:
                        if tk.get("status") == "queued":
                            try:
                                await asyncio.to_thread(
                                    runner.start_task_run,
                                    dag_mgr=ctx.collab.dag,
                                    home_dir=ctx.home_dir,
                                    task_id=str(tk["task_id"]),
                                    preferred_engine=str(tk.get("assigned_agent") or def_eng),
                                )
                                started_ids.append(str(tk["task_id"]))
                            except Exception:
                                break
                    if started_ids:
                        res = await asyncio.to_thread(ctx.collab.dag.list_batches_and_active, batch_id=active_bid)
                should_judge_inline = runner._review_override is not None or (
                    runner._command_override is None and bool(prefs.get("auto_ai_review", False))
                )
                if should_judge_inline:
                    pref_rev = str(prefs.get("default_reviewer") or "")
                    for tk_r in res.get("tasks") or []:
                        if tk_r.get("status") == "review" and int(tk_r.get("changed_count") or 0) > 0:
                            if runner.schedule_ai_review_async(
                                dag_mgr=ctx.collab.dag,
                                home_dir=ctx.home_dir,
                                task_id=str(tk_r["task_id"]),
                                preferred_reviewer=pref_rev,
                            ):
                                judge_scheduled_ids.append(str(tk_r["task_id"]))
                res["auto_started"] = started_ids
                if judge_scheduled_ids:
                    res["ai_review_scheduled"] = judge_scheduled_ids
                audit_event(
                    ctx,
                    ip,
                    "POST",
                    "/v1/collab/posts",
                    200,
                    {"dag_op": "dag_plan", "author": caller.author, "auto_started": len(started_ids)},
                )
                _notify_ui_collab(ctx)
                return JSONResponse(res)
            if dag_op == "dag_claim":
                from .. import collab_runner as collab_runner_mod

                worker_name = str(body.get("to_author") or caller.author or ("local-worker" if is_local_worker else "web-worker")).strip()
                res = await asyncio.to_thread(
                    ctx.collab.dag.claim_task,
                    home_dir=ctx.home_dir,
                    task_id=str(body.get("task_id") or ""),
                    batch_id=str(body.get("batch_id") or ""),
                    worker_agent=worker_name,
                )
                if not is_local_worker and res.get("claimed") and isinstance(res.get("task"), dict):
                    wt_p = str(res["task"].get("worktree_path") or "").strip()
                    if wt_p:
                        res["worktree_context"] = await asyncio.to_thread(
                            collab_runner_mod._collect_worktree_context,
                            Path(wt_p),
                            res["task"],
                            redact_fn=ctx.redact,
                            max_chars=32_000,
                        )
                        res["submit_hint"] = (
                            "Submit edits safely to this isolated copy in 1 call via "
                            "collab_board(action='dag_submit', task_id=..., body='summary', changes=[{path, content} or {path, search, replace}])."
                        )
                audit_event(ctx, ip, "POST", "/v1/collab/posts", 200, {"dag_op": "dag_claim", "worker": worker_name, "local": is_local_worker})
                _notify_ui_collab(ctx)
                return JSONResponse(res)
            if dag_op == "dag_ask":
                tid = str(body.get("task_id") or "").strip()
                q_txt = str(body.get("body") or "").strip()
                res = await asyncio.to_thread(
                    ctx.collab.dag.ask_question,
                    task_id=tid,
                    question=q_txt,
                    actor=caller.author,
                )
                audit_event(ctx, ip, "POST", "/v1/collab/posts", 200, {"dag_op": "dag_ask", "task_id": tid})
                _notify_ui_collab(ctx)
                return JSONResponse(res)
            if dag_op == "dag_submit":
                from .. import collab_runner as collab_runner_mod

                tid = str(body.get("task_id") or "").strip()
                sum_txt = str(body.get("body") or "").strip()
                raw_changes = body.get("changes") if isinstance(body.get("changes"), list) else None
                res = await asyncio.to_thread(
                    ctx.collab.dag.submit_for_review,
                    home_dir=ctx.home_dir,
                    task_id=tid,
                    summary=sum_txt,
                    changes=raw_changes,
                    actor=caller.author,
                )
                prefs_sub = await asyncio.to_thread(ctx.collab.dag.get_cockpit_prefs)
                runner = collab_runner_mod.get_or_create_collab_runner(ctx)
                tk_sub = res.get("task") if isinstance(res.get("task"), dict) else {}
                should_judge_sub = int(tk_sub.get("changed_count") or 0) > 0 and (
                    runner._review_override is not None
                    or (runner._command_override is None and bool(prefs_sub.get("auto_ai_review", False)))
                )
                if should_judge_sub:
                    res["ai_review_scheduled"] = runner.schedule_ai_review_async(
                        dag_mgr=ctx.collab.dag,
                        home_dir=ctx.home_dir,
                        task_id=tid,
                        preferred_reviewer=str(prefs_sub.get("default_reviewer") or ""),
                    )
                audit_event(ctx, ip, "POST", "/v1/collab/posts", 200, {"dag_op": "dag_submit", "task_id": tid, "has_changes": bool(raw_changes)})
                _notify_ui_collab(ctx)
                return JSONResponse(res)
            return _error_json(ctx, 400, f"Unknown dag_op: {dag_op!r}")

        post_body = body.get("body")
        if not isinstance(post_body, str) or not post_body.strip():
            return _error_json(ctx, 400, "'body' must be a non-empty string")
        scope = str(body.get("scope") or "global")
        thread_id = str(body.get("thread_id") or "default")
        kind = str(body.get("kind") or "finding")
        to_author = str(body.get("to_author") or "")
        refs = body.get("refs")
        if refs is not None and not isinstance(refs, list):
            return _error_json(ctx, 400, "'refs' must be a list of strings")
        worktree_path = str(body.get("worktree_path") or "")
        branch = str(body.get("branch") or "")
        ttl_raw = body.get("ttl_hours")
        ttl_hours = float(ttl_raw) if ttl_raw is not None else None
        structured = body.get("structured")
        if structured is not None and not isinstance(structured, dict):
            return _error_json(ctx, 400, "'structured' must be an object of string fields")
        require_structured = _parse_bool_flag(body.get("require_structured"), False)
        res = await asyncio.to_thread(
            ctx.collab.post_message,
            body=post_body,
            scope=scope,
            thread_id=thread_id,
            kind=kind,
            author=caller.author,
            principal_id=caller.principal_id,
            trust_tier=caller.trust,
            to_author=to_author,
            refs=refs,
            worktree_path=worktree_path,
            branch=branch,
            ttl_hours=ttl_hours,
            structured=structured,
            require_structured=require_structured,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/collab/posts",
            200,
            {"seq": res.get("seq"), "thread_id": thread_id, "kind": kind, "author": caller.author},
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/collab/posts", 403, {"error": str(e), "author": caller.author})
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_resume(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    qp = request.query_params
    scope = (qp.get("scope") or "").strip()
    thread_id = (qp.get("thread_id") or "").strip()
    path_raw = (qp.get("path") or "").strip()
    resume_target_rel = ""
    if path_raw:
        def _resolve_resume_path() -> tuple[str, bool]:
            r_dir, r_rel, _rb, _rp = resolve_workspace_path_with_root(
                ctx, path_raw, must_exist=True, reject_links=True
            )
            return r_rel, r_dir.is_dir()

        try:
            resume_target_rel, is_dir_r = await asyncio.to_thread(_resolve_resume_path)
        except PermissionError as e:
            return _error_json(
                ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT.")
            )
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))
        if not is_dir_r:
            return _error_json(ctx, 400, "Target path is not a directory")
    try:
        stale_after_sec = _parse_stale_after_sec_param(qp)

        def _collect_resume() -> dict[str, Any]:
            path_scope = ""
            if path_raw:
                path_scope = resolve_project_root_and_scope(ctx, [resume_target_rel]).scope
            norm_req_scope = memory_store.normalize_scope(scope, allow_empty=True) if scope else ""
            if scope:
                bundle_scope = norm_req_scope
            elif path_raw:
                bundle_scope = path_scope
            else:
                bundle_scope = ""
            bundle = ctx.collab.get_resume_bundle(
                scope=bundle_scope,
                thread_id=thread_id,
                stale_after_sec=stale_after_sec,
            )
            ws = ctx.runtime.get_workspace_root()
            is_broad_ws = cfg.is_broad_root_dir(ws)
            is_multi_parent = (not is_broad_ws) and is_multi_repo_parent_dir(ws)
            eff_proj_scope = ""
            if scope:
                eff_proj_scope = norm_req_scope if norm_req_scope.startswith("project:") else ""
            elif path_raw:
                eff_proj_scope = path_scope if path_scope.startswith("project:") else ""
            else:
                ho = bundle.get("latest_handoff")
                ho_sc = str(ho.get("scope") or "") if isinstance(ho, dict) else ""
                acts = bundle.get("recent_activity") or []
                act_sc = str(acts[-1].get("scope") or "") if (acts and isinstance(acts[-1], dict)) else ""
                if ho_sc.startswith("project:"):
                    eff_proj_scope = ho_sc
                elif act_sc.startswith("project:"):
                    eff_proj_scope = act_sc
                else:
                    ws_sc = resolve_project_root_and_scope(ctx).scope
                    eff_proj_scope = ws_sc if ws_sc.startswith("project:") else ""

            cp_filter_scope = ""
            if eff_proj_scope.startswith("project:") and (
                bool(scope) or bool(path_raw) or is_broad_ws or is_multi_parent
            ):
                cp_filter_scope = eff_proj_scope
            elif bundle_scope == "global":
                cp_filter_scope = "global"

            if cp_filter_scope:
                target_low = cp_filter_scope.lower()
                raw_cps = ctx.checkpoints.list_checkpoints(limit=30)
                recent_cps: list[dict[str, Any]] = []
                for cp in raw_cps:
                    cp_paths = cp.get("files") or cp.get("paths") or []
                    matched_proj = False
                    for cp_p in cp_paths:
                        p_str = str(cp_p.get("path") if isinstance(cp_p, dict) else cp_p or "").strip()
                        if p_str and derive_project_scope_for_paths(ctx, [p_str]).lower() == target_low:
                            matched_proj = True
                            break
                    if matched_proj:
                        recent_cps.append(cp)
                        if len(recent_cps) >= 5:
                            break
            else:
                recent_cps = ctx.checkpoints.list_checkpoints(limit=5)
            pinned_rules: list[dict[str, Any]] = []
            if ctx.runtime.is_builtin_memory_enabled():
                mem_dig = ctx.memory.get_spec_digest(project=eff_proj_scope, max_tokens=250)
                pinned_rules = list(mem_dig.get("pinned_rules") or [])
            return {
                "ok": True,
                **bundle,
                "recent_checkpoints": recent_cps,
                "pinned_rules": pinned_rules,
            }

        res = await asyncio.to_thread(_collect_resume)
        return JSONResponse(res)
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_leases_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    try:
        include_expired = _parse_bool_flag(request.query_params.get("include_expired"), False)
        res = await asyncio.to_thread(ctx.collab.list_leases, include_expired=include_expired)
        return JSONResponse({"ok": True, **res})
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_leases_claim(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/collab/leases")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        paths = body.get("paths")
        if isinstance(paths, str):
            paths = [paths]
        if not isinstance(paths, list) or not paths:
            return _error_json(ctx, 400, "'paths' must be a non-empty list of workspace paths")
        ttl_sec = int(body.get("ttl_sec", 600) or 600)
        thread_id = str(body.get("thread_id") or "")
        worktree_path = str(body.get("worktree_path") or "")
        note = str(body.get("note") or "")
        takeover = _parse_bool_flag(body.get("takeover"), False)
        res = await asyncio.to_thread(
            ctx.collab.claim_lease,
            paths=paths,
            owner_principal=caller.principal_id,
            owner_author=caller.author,
            ttl_sec=ttl_sec,
            thread_id=thread_id,
            worktree_path=worktree_path,
            note=note,
            takeover=takeover,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/collab/leases",
            200,
            {"count": len(res.get("claimed") or []), "conflicts": len(res.get("conflicts") or []), "author": caller.author},
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_leases_release(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/collab/leases/release")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        lease_id = str(body.get("lease_id") or "").strip()
        paths = body.get("paths")
        all_mine = _parse_bool_flag(body.get("all_mine"), False)
        res = await asyncio.to_thread(
            ctx.collab.release_lease,
            owner_principal=caller.principal_id,
            lease_id=lease_id,
            paths=paths,
            all_mine=all_mine,
            force_human=False,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/collab/leases/release",
            200,
            {"released_count": res.get("released_count", 0), "author": caller.author},
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))
