#!/usr/bin/env python3
"""Sync exec, shell, persistent process, and async job REST handlers."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import secrets
import subprocess
import threading
import time
from typing import Any

from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response

from ..context import GatewayContext
from ..exec_policy import (
    _build_allowlisted_argv,
    _build_shell_argv,
    _format_proc_output,
    _is_pure_sleep_command,
    _is_tool_call_readonly,
    _run_sync_proc,
    _safe_subprocess_env,
    _timeout_partial_json,
    extract_wt_merge_repo_from_argv,
    filter_rg_sensitive_output,
    get_repo_merge_lock,
)
from ..jobs_store import (
    _cancel_job_by_id,
    _db_exec,
    _get_active_wait_targets,
    _get_or_create_job_event,
    _prune_old_jobs,
    _run_job_worker,
    _wait_for_job_done,
)
from ..security import (
    BodyTooLargeError,
    GatewayPermissionError,
    _check_auth_async,
    _client_ip,
    _error_json,
    _format_display_rel,
    _get_mount_mode,
    _read_json_body,
    _sanitize_args_for_audit,
    audit_event,
    get_caller_identity,
    resolve_effective_profile,
    resolve_workspace_path_with_root,
)
from .. import rtk_adapter
from .. import verify_and_compact
from ..verify_and_compact import MAX_COMPACT_OUTPUT_CHARS
from ._common import (
    _compact_command_output,
    _parse_bool_flag,
    _record_auto_activity_async,
    require_write_access,
)

_AUTO_COMPACT_THRESHOLD_CHARS = 12000
_AUTO_COMPACT_EXEMPT_SHELL_RE = re.compile(
    r"^\s*"
    r"(?:(?:cd|chdir|pushd|set-location)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+)\s*(?:&&|;)\s*)*"
    r"(?:&\s*)?"
    r"(?:"
    r"git(?:\.exe)?\s+(?:(?:--no-pager|--no-optional-locks|-P|-C[^\s;&|]+|(?:-C|-c)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+))\s+)*(?:diff|show|blame|grep|status|ls-files)\b"
    r"|git(?:\.exe)?\s+(?:(?:--no-pager|--no-optional-locks|-P|-C[^\s;&|]+|(?:-C|-c)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+))\s+)*log\b[^\r\n;&|]*\s(?:-p|--patch|-u|--raw|-L\S*)(?:\s|$)"
    r"|gh(?:\.exe)?\s+pr\s+diff\b"
    r"|diff(?:\.exe)?\b"
    r"|rg(?:\.exe)?\b"
    r")",
    re.IGNORECASE,
)
_SYNC_SEM_DISCONNECT_POLL_S = 0.25
_MISSING_SAFE_EXEC_RE = re.compile(r"Executable for '([^']+)'")


def _missing_exec_runtime_hint(err_msg: str) -> str:
    """Return a concise JIT hint when `_find_safe_exec` raises RuntimeError for a missing executable."""
    m = _MISSING_SAFE_EXEC_RE.search(err_msg or "")
    if not m:
        return ""
    label = m.group(1).strip().lower()
    if label == "go":
        return "Install Go and ensure 'go' is on system PATH outside WORKSPACE_ROOT."
    if label == "cargo":
        return "Install Rust/Cargo and ensure 'cargo' is on system PATH outside WORKSPACE_ROOT."
    if label in ("npm", "bun"):
        return f"Install {label} and ensure '{label}' is on system PATH outside WORKSPACE_ROOT."
    if label == "git":
        return "Install Git and ensure 'git' is on system PATH outside WORKSPACE_ROOT."
    if label == "rg":
        return "Install ripgrep (rg) or use files_search which falls back to built-in Python search."
    return (
        f"Install '{m.group(1).strip()}' and ensure it is available on system PATH outside WORKSPACE_ROOT "
        "(project-local workspace executables are excluded for safety)."
    )


async def _is_client_disconnected(req: Any) -> bool:
    fn = getattr(req, "is_disconnected", None)
    if not callable(fn):
        return False
    try:
        return bool(await fn())
    except Exception:
        return False


def _preserved_compact_stderr(
    out_s: str,
    err_s: str,
    *,
    exit_code: int,
    max_chars: int,
) -> str:
    """Keep bounded stderr visible on failing commands when it carries error info not already in stdout."""
    if exit_code == 0:
        return ""
    err_clean = (err_s or "").strip()
    if not err_clean:
        return ""
    if err_clean in (out_s or ""):
        return ""
    cap = max(300, min(2000, max_chars // 2))
    if len(err_clean) <= cap:
        return err_clean
    prefix = "... [stderr head omitted]\n"
    tail = err_clean[-(cap - len(prefix)) :]
    # Avoid slicing inside a [REDACTED...] token at the tail boundary.
    close_idx = tail.find("]")
    open_idx = tail.find("[REDACTED")
    if close_idx >= 0 and (open_idx < 0 or close_idx < open_idx):
        tail = tail[close_idx + 1 :].lstrip()
    return prefix + tail


@contextlib.asynccontextmanager
async def _acquire_sync_semaphore(
    ctx: GatewayContext,
    request: Request | None = None,
    *,
    poll_interval: float = _SYNC_SEM_DISCONNECT_POLL_S,
):
    """Acquire ctx.get_sync_semaphore() while polling client disconnect so queued clients bail with 499."""
    sem = ctx.get_sync_semaphore()
    disc_req: Any = None
    if request is not None:
        scope = getattr(request, "scope", None)
        disc_req = scope.get("_orig_request") if isinstance(scope, dict) else None
        if disc_req is None:
            disc_req = request
    if disc_req is not None and await disc_req.is_disconnected():
        raise ClientDisconnect()
    acq_task = asyncio.create_task(sem.acquire())
    handed_off = False
    try:
        while True:
            done, _ = await asyncio.wait({acq_task}, timeout=poll_interval)
            if done:
                acq_task.result()
                if disc_req is not None and await disc_req.is_disconnected():
                    raise ClientDisconnect()
                handed_off = True
                break
            if disc_req is not None and await disc_req.is_disconnected():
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
    try:
        yield
    finally:
        sem.release()


async def handle_shell(ctx: GatewayContext, request: Request) -> Response:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, require_shell=True, endpoint="/v1/shell")
    if w_err is not None:
        return w_err
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return _error_json(ctx, 400, "'command' must be a non-empty string")
        if _is_pure_sleep_command(command):
            active_jobs, active_procs = await asyncio.to_thread(_get_active_wait_targets, ctx)
            sanitized_sleep = _sanitize_args_for_audit(ctx, [command])
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/shell",
                400,
                {"reason": "sleep_rejected", "cmd": sanitized_sleep, "command": sanitized_sleep[0]},
            )
            return JSONResponse(
                {
                    "ok": False,
                    "code": "sleep_rejected",
                    "error": "Pure sleep commands in shell_exec are rejected to avoid wasting roundtrips.",
                    "active_jobs": active_jobs,
                    "active_procs": active_procs,
                    "hint": "Use job_status(job_id=..., wait_sec=25), job_submit(..., wait_sec=25), or proc_manage(action='read', proc_id=..., wait_sec=25, wait_pattern='...') instead of sleeping.",
                },
                status_code=400,
            )
        timeout_sec = max(1, min(ctx.max_sync_timeout, int(body.get("timeout_sec", 20))))
        cwd_raw = str(body.get("cwd", "."))
        caller = get_caller_identity(request)
        explicit_compact = "compact" in body and body.get("compact") is not None
        explicit_compact_val = _parse_bool_flag(body.get("compact"), False) if explicit_compact else False
        rtk_bypass = explicit_compact and (not explicit_compact_val)

        def _prep_shell() -> tuple[Any, str, Any, str, list[str], dict[str, str], list[str], dict[str, str], bool] | None:
            cwd_res, rel_c, b_root, r_pref = resolve_workspace_path_with_root(
                ctx, cwd_raw, must_exist=True, reject_links=True
            )
            if not cwd_res.is_dir():
                return None
            if r_pref and _get_mount_mode(ctx, r_pref) == "ro":
                raise GatewayPermissionError(
                    f"Mount {r_pref} is read-only (:ro); shell execution is blocked there",
                    hint=f"Switch {r_pref} to Read-Write (:rw) in /ui -> Workspace to run shell commands inside it.",
                )
            raw_cmd_argv = _build_shell_argv(ctx, command)
            raw_env_sh = _safe_subprocess_env(ctx, for_internal_tool=False, base_root=b_root, caller_author=caller.author)
            cmd_argv = raw_cmd_argv
            env_sh = raw_env_sh
            rtk_used = False
            if not rtk_bypass:
                rtk_bin = ctx.runtime.get_rtk_binary()
                if rtk_bin:
                    effective_cmd, rtk_used = rtk_adapter.rewrite_shell_command(
                        rtk_bin,
                        command,
                        env=raw_env_sh,
                        shell_bin=raw_cmd_argv[0],
                    )
                    if rtk_used:
                        cmd_argv = _build_shell_argv(ctx, effective_cmd)
                        env_sh = rtk_adapter.apply_rtk_safe_env(raw_env_sh)
            return cwd_res, rel_c, b_root, r_pref, cmd_argv, env_sh, raw_cmd_argv, raw_env_sh, rtk_used

        prep_sh = await asyncio.to_thread(_prep_shell)
        if prep_sh is None:
            return _error_json(ctx, 400, "cwd is not a directory")
        cwd_resolved, rel_cwd, _base_root, _root_prefix, argv, env_shell, raw_argv_sh, raw_env_shell, rtk_used = prep_sh

        t0 = time.monotonic()
        async with _acquire_sync_semaphore(ctx, request):
            rc, out_b, err_b = await asyncio.to_thread(
                _run_sync_proc,
                argv,
                cwd_resolved,
                env_shell,
                timeout_sec,
                max_buf_bytes=ctx.max_sync_proc_buf_bytes,
            )
            if rtk_used and rc != 0 and rtk_adapter.is_rtk_exec_failure(rc, out_b, err_b):
                rtk_used = False
                rc, out_b, err_b = await asyncio.to_thread(
                    _run_sync_proc,
                    raw_argv_sh,
                    cwd_resolved,
                    raw_env_shell,
                    timeout_sec,
                    max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                )
        elapsed = round(time.monotonic() - t0, 2)
        raw_max_compact_chars = body.get("max_compact_chars")

        def _postprocess_shell() -> tuple[dict[str, Any], list[str]]:
            out_s, tr1 = _format_proc_output(ctx, out_b)
            err_s, tr2 = _format_proc_output(ctx, err_b)
            raw_total_chars = len(out_s) + len(err_s)
            auto_compacted = False
            medium_noise_auto = False
            if rtk_used:
                compact_flag = False
            elif explicit_compact:
                compact_flag = explicit_compact_val
            elif ctx.runtime.is_auto_compact_enabled() and not _AUTO_COMPACT_EXEMPT_SHELL_RE.match(command):
                if raw_total_chars > _AUTO_COMPACT_THRESHOLD_CHARS:
                    compact_flag = True
                    auto_compacted = True
                elif verify_and_compact.is_medium_noise_auto_compact_candidate("shell", command, out_s, err_s):
                    compact_flag = True
                    auto_compacted = True
                    medium_noise_auto = True
                else:
                    compact_flag = False
            else:
                compact_flag = False
            resp_local: dict[str, Any] = {
                "ok": rc == 0,
                "cwd": rel_cwd,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
            if rtk_used:
                resp_local["compacted"] = True
                resp_local["framework"] = "rtk"
                resp_local["rtk_compacted"] = True
            if compact_flag:
                default_mc = 6000 if auto_compacted else MAX_COMPACT_OUTPUT_CHARS
                max_c = max(300, min(16000, int(raw_max_compact_chars or default_mc)))
                comp = _compact_command_output(out_s, err_s, tool="shell", exit_code=rc, max_chars=max_c)
                if (not medium_noise_auto) or (
                    comp["compacted"] and comp["saved_pct"] >= verify_and_compact.MEDIUM_NOISE_MIN_SAVED_PCT
                ):
                    summary_text = comp["summary"]
                    if auto_compacted and comp["compacted"]:
                        summary_text = (
                            f"{summary_text}\n[auto-compacted: {comp['original_chars']} -> {comp['compacted_chars']} chars; "
                            "rerun with compact=false for full output]"
                        )
                    resp_local["stdout"] = summary_text
                    resp_local["stderr"] = _preserved_compact_stderr(
                        out_s, err_s, exit_code=rc, max_chars=max_c
                    )
                    resp_local["compacted"] = comp["compacted"]
                    resp_local["framework"] = comp["framework"]
                    resp_local["saved_pct"] = comp["saved_pct"]
                    resp_local["original_chars"] = comp["original_chars"]
                    if auto_compacted:
                        resp_local["auto_compacted"] = True
            if rc != 0:
                fail_hint = verify_and_compact.infer_exec_failure_hint("shell", rc, out_s, err_s)
                if fail_hint:
                    resp_local["hint"] = fail_hint
            sanitized = _sanitize_args_for_audit(ctx, [command])
            return resp_local, sanitized

        shell_resp, sanitized_cmd = await asyncio.to_thread(_postprocess_shell)
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/shell",
            200,
            {
                "cwd": rel_cwd,
                "cmd": sanitized_cmd,
                "command": sanitized_cmd[0] if sanitized_cmd else "",
                "rc": rc,
                "elapsed_s": elapsed,
            },
        )
        await _record_auto_activity_async(
            ctx,
            caller,
            "shell",
            rel_paths=[rel_cwd] if rel_cwd and rel_cwd != "." else [],
            summary=f"shell({rel_cwd}) rc={rc}: {command[:120]}",
            ok=(rc == 0),
        )
        return JSONResponse(shell_resp)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except subprocess.TimeoutExpired as exc:
        return _timeout_partial_json(
            ctx,
            "Sync shell command timed out; use POST /jobs with tool='shell' for long tasks",
            "Submit long-running shell commands (<=600s) to POST /jobs with tool='shell' and args=['<command>'], or use proc_manage for persistent processes.",
            exc,
        )
    except ClientDisconnect:
        audit_event(ctx, ip, "POST", "/v1/shell", 499, {"reason": "client_disconnected"})
        return Response(status_code=499)
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/shell", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check cwd stays inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_exec(ctx: GatewayContext, request: Request) -> Response:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return _error_json(ctx, 400, "args must be a list of strings")
        eff_profile = resolve_effective_profile(ctx, request)
        is_ro_call = _is_tool_call_readonly(tool, args)
        if not is_ro_call:
            w_err = require_write_access(ctx, request, require_shell=(tool == "shell"), endpoint="/v1/exec")
            if w_err is not None:
                return w_err
        timeout_sec = max(1, min(ctx.max_sync_timeout, int(body.get("timeout_sec", 20))))
        cwd_raw = str(body.get("cwd", "."))
        caller = get_caller_identity(request)
        explicit_compact = "compact" in body and body.get("compact") is not None
        explicit_compact_val = _parse_bool_flag(body.get("compact"), False) if explicit_compact else False
        rtk_bypass = explicit_compact and (not explicit_compact_val)

        def _prep_exec() -> tuple[list[str], Any, str, dict[str, str], Any, list[str], dict[str, str], bool] | None:
            cwd_res, _rel_c, b_root, r_pref = resolve_workspace_path_with_root(
                ctx, cwd_raw, must_exist=True
            )
            if not cwd_res.is_dir():
                return None
            if not is_ro_call and r_pref and _get_mount_mode(ctx, r_pref) == "ro":
                raise GatewayPermissionError(
                    f"Mount {r_pref} is read-only (:ro); mutating tool '{tool}' is blocked there",
                    hint=f"Switch {r_pref} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
                )
            raw_cmd_argv, eff_cwd, eff_root = _build_allowlisted_argv(
                ctx,
                tool,
                args,
                cwd_res,
                base_root=b_root,
                root_prefix=r_pref,
                effective_profile=eff_profile,
            )
            rel_e = _format_display_rel(ctx, eff_cwd)
            raw_env_e = _safe_subprocess_env(
                ctx,
                for_internal_tool=tool in ("session_sync", "wt"),
                base_root=eff_root,
                caller_author=caller.author,
            )
            r_merge = extract_wt_merge_repo_from_argv(raw_cmd_argv) if tool == "wt" else None
            cmd_argv = raw_cmd_argv
            env_e = raw_env_e
            rtk_used = False
            if not rtk_bypass:
                rtk_bin = ctx.runtime.get_rtk_binary()
                if rtk_bin:
                    if tool == "shell" and len(args) == 1:
                        rewritten_cmd, rtk_used = rtk_adapter.rewrite_shell_command(
                            rtk_bin,
                            args[0],
                            env=raw_env_e,
                            shell_bin=raw_cmd_argv[0],
                        )
                        if rtk_used:
                            cmd_argv = _build_shell_argv(ctx, rewritten_cmd)
                    else:
                        cmd_argv, rtk_used = rtk_adapter.wrap_allowlisted_argv(rtk_bin, tool, raw_cmd_argv, args)
                    if rtk_used:
                        env_e = rtk_adapter.apply_rtk_safe_env(raw_env_e)
            return cmd_argv, eff_cwd, rel_e, env_e, r_merge, raw_cmd_argv, raw_env_e, rtk_used

        prep_ex = await asyncio.to_thread(_prep_exec)
        if prep_ex is None:
            return _error_json(ctx, 400, "cwd is not a directory")
        argv, effective_cwd, rel_eff, env_exec, repo_merge, raw_argv_ex, raw_env_exec, rtk_used = prep_ex

        def _run_exec_sync(run_argv: list[str], run_env: dict[str, str]) -> tuple[int, bytes, bytes]:
            if repo_merge is not None:
                with get_repo_merge_lock(ctx, repo_merge):
                    return _run_sync_proc(
                        run_argv,
                        effective_cwd,
                        run_env,
                        timeout_sec,
                        max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                    )
            return _run_sync_proc(
                run_argv,
                effective_cwd,
                run_env,
                timeout_sec,
                max_buf_bytes=ctx.max_sync_proc_buf_bytes,
            )

        t0 = time.monotonic()
        async with _acquire_sync_semaphore(ctx, request):
            rc, out_b, err_b = await asyncio.to_thread(_run_exec_sync, argv, env_exec)
            if rtk_used and rc != 0 and rtk_adapter.is_rtk_exec_failure(rc, out_b, err_b):
                rtk_used = False
                rc, out_b, err_b = await asyncio.to_thread(_run_exec_sync, raw_argv_ex, raw_env_exec)
        elapsed = round(time.monotonic() - t0, 2)
        raw_max_compact_chars = body.get("max_compact_chars")

        def _postprocess_exec() -> tuple[dict[str, Any], list[str]]:
            out_s, tr1 = _format_proc_output(ctx, out_b)
            if tool == "rg" and out_s:
                out_s = filter_rg_sensitive_output(ctx, effective_cwd, out_s)
            err_s, tr2 = _format_proc_output(ctx, err_b)
            _EXEMPT_GIT_SUBS = frozenset({"diff", "show", "blame", "grep", "status", "ls-files"})
            _git_sub = rtk_adapter.extract_git_subcommand(args) if tool == "git" else ""
            _git_log_has_patch = _git_sub == "log" and any(
                str(a).strip().lower() in ("-p", "--patch", "-u", "--raw") or str(a).strip().startswith("-L")
                for a in args
            )
            exempt_exec = (tool == "rg") or (tool == "git" and (_git_sub in _EXEMPT_GIT_SUBS or _git_log_has_patch))
            raw_total_chars = len(out_s) + len(err_s)
            auto_compacted = False
            medium_noise_auto = False
            if rtk_used:
                compact_flag = False
            elif explicit_compact:
                compact_flag = explicit_compact_val
            elif (not exempt_exec) and ctx.runtime.is_auto_compact_enabled():
                if raw_total_chars > _AUTO_COMPACT_THRESHOLD_CHARS:
                    compact_flag = True
                    auto_compacted = True
                elif verify_and_compact.is_medium_noise_auto_compact_candidate(
                    tool, args[0] if (tool == "shell" and len(args) == 1) else args, out_s, err_s
                ):
                    compact_flag = True
                    auto_compacted = True
                    medium_noise_auto = True
                else:
                    compact_flag = False
            else:
                compact_flag = False
            resp_local: dict[str, Any] = {
                "ok": rc == 0,
                "tool": tool,
                "cwd": rel_eff,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
            if rtk_used:
                resp_local["compacted"] = True
                resp_local["framework"] = "rtk"
                resp_local["rtk_compacted"] = True
            if compact_flag:
                default_mc = 6000 if auto_compacted else MAX_COMPACT_OUTPUT_CHARS
                max_c = max(300, min(16000, int(raw_max_compact_chars or default_mc)))
                comp = _compact_command_output(out_s, err_s, tool=tool, exit_code=rc, max_chars=max_c)
                if (not medium_noise_auto) or (
                    comp["compacted"] and comp["saved_pct"] >= verify_and_compact.MEDIUM_NOISE_MIN_SAVED_PCT
                ):
                    summary_text = comp["summary"]
                    if auto_compacted and comp["compacted"]:
                        summary_text = (
                            f"{summary_text}\n[auto-compacted: {comp['original_chars']} -> {comp['compacted_chars']} chars; "
                            "rerun with compact=false for full output]"
                        )
                    resp_local["stdout"] = summary_text
                    resp_local["stderr"] = _preserved_compact_stderr(
                        out_s, err_s, exit_code=rc, max_chars=max_c
                    )
                    resp_local["compacted"] = comp["compacted"]
                    resp_local["framework"] = comp["framework"]
                    resp_local["saved_pct"] = comp["saved_pct"]
                    resp_local["original_chars"] = comp["original_chars"]
                    if auto_compacted:
                        resp_local["auto_compacted"] = True
            if rc != 0:
                fail_hint = verify_and_compact.infer_exec_failure_hint(tool, rc, out_s, err_s)
                if fail_hint:
                    resp_local["hint"] = fail_hint
            sanitized_a = _sanitize_args_for_audit(ctx, args)
            return resp_local, sanitized_a

        exec_resp, sanitized_args = await asyncio.to_thread(_postprocess_exec)
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/exec",
            200,
            {"tool": tool, "cwd": rel_eff, "args": sanitized_args, "rc": rc, "elapsed_s": elapsed},
        )
        if tool in ("pytest", "python_check", "go_test", "cargo_check", "npm_test", "bun_test", "wt") or (
            tool == "git" and not is_ro_call
        ):
            await _record_auto_activity_async(
                ctx,
                caller,
                "wt" if tool == "wt" else "exec",
                rel_paths=[rel_eff] if rel_eff and rel_eff != "." else [],
                summary=f"{tool} {' '.join(args[:4])} rc={rc}".strip(),
                ok=(rc == 0),
            )
        return JSONResponse(exec_resp)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except subprocess.TimeoutExpired as exc:
        return _timeout_partial_json(
            ctx,
            "Sync command timed out; use POST /jobs for long tasks",
            "Submit long-running tests/builds to POST /jobs and poll GET /jobs/{job_id}.",
            exc,
        )
    except ClientDisconnect:
        audit_event(ctx, ip, "POST", "/v1/exec", 499, {"reason": "client_disconnected"})
        return Response(status_code=499)
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/exec", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
    except RuntimeError as e:
        return _error_json(ctx, 400, str(e), hint=_missing_exec_runtime_hint(str(e)))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_jobs_create(ctx: GatewayContext, request: Request) -> Response:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        tool = str(body.get("tool", "")).strip()
        args = body.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return _error_json(ctx, 400, "args must be a list of strings")
        eff_profile = resolve_effective_profile(ctx, request)
        is_ro_call = _is_tool_call_readonly(tool, args)
        if not is_ro_call:
            w_err = require_write_access(ctx, request, require_shell=(tool == "shell"), endpoint="/jobs")
            if w_err is not None:
                return w_err
        timeout_sec = max(5, min(ctx.max_job_timeout, int(body.get("timeout_sec", 300))))
        raw_wait = body.get("wait_sec", 0)
        try:
            wait_sec = float(raw_wait) if raw_wait is not None else 0.0
        except (TypeError, ValueError):
            return _error_json(ctx, 400, "Invalid 'wait_sec' (must be a number 0..25)")
        if wait_sec != wait_sec or wait_sec < 0.0:
            return _error_json(ctx, 400, "Invalid 'wait_sec' (must be a number 0..25)")
        wait_sec = min(25.0, wait_sec)
        cwd_resolved, _, base_root, root_prefix = resolve_workspace_path_with_root(
            ctx, str(body.get("cwd", ".")), must_exist=True
        )
        if not cwd_resolved.is_dir():
            return _error_json(ctx, 400, "cwd is not a directory")
        if not is_ro_call and root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); mutating job '{tool}' is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
            )
        argv, effective_cwd, effective_root = _build_allowlisted_argv(
            ctx,
            tool,
            args,
            cwd_resolved,
            base_root=base_root,
            root_prefix=root_prefix,
            effective_profile=eff_profile,
        )
        raw_job_argv = list(argv)
        rel_eff = _format_display_rel(ctx, effective_cwd)
        caller = get_caller_identity(request)
        job_explicit_compact = "compact" in body and body.get("compact") is not None
        job_rtk_bypass = job_explicit_compact and (not _parse_bool_flag(body.get("compact"), False))
        job_rtk_used = False
        if not job_rtk_bypass:
            rtk_bin_job = ctx.runtime.get_rtk_binary()
            if rtk_bin_job:
                if tool == "shell" and len(args) == 1:
                    def _prep_job_rtk_shell() -> tuple[str, bool]:
                        safe_jenv = _safe_subprocess_env(
                            ctx,
                            for_internal_tool=False,
                            base_root=effective_root,
                            caller_author=caller.author,
                        )
                        return rtk_adapter.rewrite_shell_command(
                            rtk_bin_job,
                            args[0],
                            env=safe_jenv,
                            shell_bin=raw_job_argv[0],
                        )

                    rewritten_jcmd, job_rtk_used = await asyncio.to_thread(_prep_job_rtk_shell)
                    if job_rtk_used:
                        argv = _build_shell_argv(ctx, rewritten_jcmd)
                else:
                    argv, job_rtk_used = rtk_adapter.wrap_allowlisted_argv(rtk_bin_job, tool, raw_job_argv, args)

        q_row = await asyncio.to_thread(
            _db_exec,
            ctx,
            "SELECT COUNT(*) AS cnt FROM jobs WHERE status = 'queued'",
            (),
            fetchone=True,
        )
        if q_row and int(q_row["cnt"]) >= ctx.max_queued_jobs:
            return _error_json(
                ctx,
                429,
                f"Too many queued jobs (max {ctx.max_queued_jobs})",
                hint="Wait for running jobs to finish or cancel unneeded jobs via POST /jobs/{job_id}/cancel.",
                headers={"Retry-After": "5"},
            )

        job_id = f"job_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
        redacted_args = [ctx.redact(a) for a in args]
        await asyncio.to_thread(
            _db_exec,
            ctx,
            "INSERT INTO jobs (job_id, tool, args_json, cwd, status, created_at, timeout_sec, rtk_used) VALUES (?,?,?,?,?,?,?,?)",
            (
                job_id,
                tool,
                json.dumps(redacted_args, ensure_ascii=False),
                rel_eff,
                "queued",
                time.time(),
                timeout_sec,
                1 if job_rtk_used else 0,
            ),
        )
        _get_or_create_job_event(ctx, job_id)
        await asyncio.to_thread(_prune_old_jobs, ctx)
        repo_merge_job = extract_wt_merge_repo_from_argv(raw_job_argv) if tool == "wt" else None
        fb_job_argv = raw_job_argv if job_rtk_used else None

        def _job_worker_entry() -> None:
            if repo_merge_job is not None:
                with get_repo_merge_lock(ctx, repo_merge_job):
                    _run_job_worker(
                        ctx,
                        job_id,
                        tool,
                        argv,
                        effective_cwd,
                        timeout_sec,
                        effective_root,
                        caller_author=caller.author,
                        rtk_used=job_rtk_used,
                        fallback_argv=fb_job_argv,
                    )
            else:
                _run_job_worker(
                    ctx,
                    job_id,
                    tool,
                    argv,
                    effective_cwd,
                    timeout_sec,
                    effective_root,
                    caller_author=caller.author,
                    rtk_used=job_rtk_used,
                    fallback_argv=fb_job_argv,
                )

        threading.Thread(target=_job_worker_entry, daemon=True).start()
        audit_event(
            ctx,
            ip,
            "POST",
            "/jobs",
            202,
            {"job_id": job_id, "tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(ctx, args)},
        )
        next_hint = f"Use job_status(job_id='{job_id}', wait_sec=25) to wait for completion (returns early when done); do not sleep in shell_exec."
        if wait_sec > 0.0:
            disc_req = request.scope.get("_orig_request") or request
            await _wait_for_job_done(ctx, job_id, wait_sec, disc_req)
            if await _is_client_disconnected(disc_req):
                return Response(status_code=499)
            row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
            if row:
                raw_jargs = json.loads(row.pop("args_json", "[]"))
                row["args"] = [ctx.redact(str(a)) for a in raw_jargs] if isinstance(raw_jargs, list) else []
                if row.get("error"):
                    row["error"] = ctx.redact(str(row["error"]))
                row["truncated"] = bool(row["truncated"])
                row["running_live"] = row["status"] == "running"
                row_rtk_used = bool(row.pop("rtk_used", 0))
                out_s_val = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
                err_s_val = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
                out_total = max(len(out_s_val), int(row.pop("stdout_total_chars", 0) or 0))
                err_total = max(len(err_s_val), int(row.pop("stderr_total_chars", 0) or 0))
                row["stdout_total_len"] = out_total
                row["stderr_total_len"] = err_total
                row["stdout_next_offset"] = out_total
                row["stderr_next_offset"] = err_total
                if row.get("started_at"):
                    row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
                done = row["status"] not in ("queued", "running")
                if done and row_rtk_used:
                    row["compacted"] = True
                    row["framework"] = "rtk"
                    row["rtk_compacted"] = True
                elif done and _parse_bool_flag(body.get("compact"), False):
                    max_c = max(300, min(16000, int(body.get("max_compact_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
                    comp = _compact_command_output(
                        out_s_val,
                        err_s_val,
                        tool=str(row.get("tool") or tool),
                        exit_code=int(row.get("exit_code") if row.get("exit_code") is not None else 0),
                        max_chars=max_c,
                    )
                    row["stdout"] = comp["summary"]
                    row["stderr"] = ""
                    row["compacted"] = comp["compacted"]
                    row["framework"] = comp["framework"]
                    row["saved_pct"] = comp["saved_pct"]
                    row["original_chars"] = comp["original_chars"]
                j_rc = row.get("exit_code")
                if done and isinstance(j_rc, int) and j_rc != 0:
                    fail_hint = verify_and_compact.infer_exec_failure_hint(
                        str(row.get("tool") or tool),
                        j_rc,
                        out_s_val,
                        err_s_val,
                    )
                    if fail_hint:
                        row["hint"] = fail_hint
                resp_payload: dict[str, Any] = {
                    "ok": True,
                    "job_id": job_id,
                    "status": row["status"],
                    "poll_url": f"/jobs/{job_id}",
                    "job": row,
                }
                if not done:
                    resp_payload["hint"] = next_hint
                elif row.get("hint"):
                    resp_payload["hint"] = row["hint"]
                return JSONResponse(resp_payload, status_code=200 if done else 202)
        return JSONResponse(
            {"ok": True, "job_id": job_id, "status": "queued", "poll_url": f"/jobs/{job_id}", "hint": next_hint},
            status_code=202,
        )
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/jobs", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
    except RuntimeError as e:
        return _error_json(ctx, 400, str(e), hint=_missing_exec_runtime_hint(str(e)))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_jobs_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    try:
        limit = max(1, min(100, int(request.query_params.get("limit", "20"))))
    except ValueError:
        return _error_json(ctx, 400, "Invalid 'limit' query parameter (must be an integer 1..100)")
    rows = await asyncio.to_thread(
        _db_exec,
        ctx,
        "SELECT job_id, tool, cwd, status, exit_code, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT ?",
        (limit,),
        fetchall=True,
    )
    for r in rows:
        if r.get("error"):
            r["error"] = ctx.redact(str(r["error"]))
    hub_rows = ctx.mcp_hub.list_hub_jobs(limit) if ctx.mcp_hub is not None else []
    merged = sorted([*rows, *hub_rows], key=lambda item: float(item.get("created_at") or 0.0), reverse=True)[:limit]
    return JSONResponse({"ok": True, "count": len(merged), "jobs": merged})


async def handle_jobs_get(ctx: GatewayContext, request: Request) -> Response:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    job_id = request.path_params["job_id"]
    wait_raw = request.query_params.get("wait_sec", "").strip()
    wait_sec = 0.0
    if wait_raw:
        try:
            wait_sec = float(wait_raw)
        except ValueError:
            return _error_json(ctx, 400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
        if wait_sec != wait_sec or wait_sec < 0.0:
            return _error_json(ctx, 400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
        wait_sec = min(25.0, wait_sec)

    stdout_offset: int | None = None
    stderr_offset: int | None = None
    out_off_raw = request.query_params.get("stdout_offset", "").strip()
    if out_off_raw:
        try:
            stdout_offset = int(out_off_raw)
            if stdout_offset < 0:
                raise ValueError()
        except ValueError:
            return _error_json(ctx, 400, "Invalid 'stdout_offset' query parameter (must be a non-negative integer)")
    err_off_raw = request.query_params.get("stderr_offset", "").strip()
    if err_off_raw:
        try:
            stderr_offset = int(err_off_raw)
            if stderr_offset < 0:
                raise ValueError()
        except ValueError:
            return _error_json(ctx, 400, "Invalid 'stderr_offset' query parameter (must be a non-negative integer)")

    if job_id.startswith("hub_") and ctx.mcp_hub is not None:
        disc_req = request.scope.get("_orig_request") or request
        hub_row = await ctx.mcp_hub.get_hub_job(
            job_id,
            wait_sec=wait_sec,
            disconnect_check=disc_req.is_disconnected,
        )
        if wait_sec > 0.0 and await _is_client_disconnected(disc_req):
            return Response(status_code=499)
        if hub_row is None:
            return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
        full_stdout = hub_row.get("stdout") if isinstance(hub_row.get("stdout"), str) else ""
        out_total = len(full_stdout)
        if stdout_offset is not None:
            hub_row["stdout"] = full_stdout[min(stdout_offset, out_total) :]
        tail_raw = request.query_params.get("tail_chars", "").strip()
        if tail_raw:
            try:
                tail_n = max(100, min(ctx.max_output_chars, int(tail_raw)))
                if len(hub_row["stdout"]) > tail_n:
                    hub_row["stdout"] = hub_row["stdout"][-tail_n:]
                    hub_row["truncated"] = True
            except ValueError:
                pass
        hub_row["stdout_total_len"] = out_total
        hub_row["stderr_total_len"] = 0
        hub_row["stdout_next_offset"] = out_total
        hub_row["stderr_next_offset"] = 0
        return JSONResponse({"ok": True, "job": hub_row})

    row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
    if wait_sec > 0.0 and row["status"] in ("queued", "running"):
        disc_req = request.scope.get("_orig_request") or request
        await _wait_for_job_done(ctx, job_id, wait_sec, disc_req)
        if await _is_client_disconnected(disc_req):
            return Response(status_code=499)
        row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row:
            return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
    raw_args = json.loads(row.pop("args_json", "[]"))
    row["args"] = [ctx.redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
    if row.get("error"):
        row["error"] = ctx.redact(str(row["error"]))
    row["truncated"] = bool(row["truncated"])
    row["running_live"] = row["status"] == "running"
    row_rtk_used = bool(row.pop("rtk_used", 0))

    full_stdout = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
    full_stderr = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
    stored_out_total = int(row.pop("stdout_total_chars", 0) or 0)
    stored_err_total = int(row.pop("stderr_total_chars", 0) or 0)
    out_total = max(len(full_stdout), stored_out_total)
    err_total = max(len(full_stderr), stored_err_total)
    if stdout_offset is not None:
        if out_total <= len(full_stdout):
            row["stdout"] = full_stdout[min(stdout_offset, out_total) :]
        elif stdout_offset >= out_total:
            row["stdout"] = ""
        else:
            delta = min(len(full_stdout), out_total - stdout_offset)
            row["stdout"] = full_stdout[-delta:] if delta > 0 else ""
    if stderr_offset is not None:
        if err_total <= len(full_stderr):
            row["stderr"] = full_stderr[min(stderr_offset, err_total) :]
        elif stderr_offset >= err_total:
            row["stderr"] = ""
        else:
            delta = min(len(full_stderr), err_total - stderr_offset)
            row["stderr"] = full_stderr[-delta:] if delta > 0 else ""

    tail_raw = request.query_params.get("tail_chars", "").strip()
    if tail_raw:
        try:
            tail_n = max(100, min(ctx.max_output_chars, int(tail_raw)))
            if isinstance(row.get("stdout"), str) and len(row["stdout"]) > tail_n:
                row["stdout"] = row["stdout"][-tail_n:]
                row["truncated"] = True
            if isinstance(row.get("stderr"), str) and len(row["stderr"]) > tail_n:
                row["stderr"] = row["stderr"][-tail_n:]
                row["truncated"] = True
        except ValueError:
            pass
    row["stdout_total_len"] = out_total
    row["stderr_total_len"] = err_total
    row["stdout_next_offset"] = out_total
    row["stderr_next_offset"] = err_total
    if row["started_at"]:
        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
    compact_q = _parse_bool_flag(request.query_params.get("compact"), False)
    if row_rtk_used and row["status"] not in ("queued", "running") and stdout_offset is None and stderr_offset is None:
        row["compacted"] = True
        row["framework"] = "rtk"
        row["rtk_compacted"] = True
    elif compact_q and row["status"] not in ("queued", "running") and stdout_offset is None and stderr_offset is None:
        max_c_raw = request.query_params.get("max_compact_chars", "").strip()
        try:
            max_c = max(300, min(16000, int(max_c_raw))) if max_c_raw else MAX_COMPACT_OUTPUT_CHARS
        except ValueError:
            max_c = MAX_COMPACT_OUTPUT_CHARS
        comp = _compact_command_output(
            str(row.get("stdout") or ""),
            str(row.get("stderr") or ""),
            tool=str(row.get("tool") or ""),
            exit_code=int(row.get("exit_code") if row.get("exit_code") is not None else 0),
            max_chars=max_c,
        )
        row["compact_output"] = comp["summary"]
        row["compact_source"] = (
            "stderr"
            if (out_total == 0 and err_total > 0)
            else ("stdout+stderr" if (out_total > 0 and err_total > 0) else "stdout")
        )
        row["stdout"] = comp["summary"]
        row["stderr"] = ""
        row["compacted"] = comp["compacted"]
        row["framework"] = comp["framework"]
        row["saved_pct"] = comp["saved_pct"]
        row["original_chars"] = comp["original_chars"]
    j_rc = row.get("exit_code")
    if row["status"] not in ("queued", "running") and isinstance(j_rc, int) and j_rc != 0:
        fail_hint = verify_and_compact.infer_exec_failure_hint(
            str(row.get("tool") or ""),
            j_rc,
            full_stdout,
            full_stderr,
        )
        if fail_hint:
            row["hint"] = fail_hint
    resp_get: dict[str, Any] = {"ok": True, "job": row}
    if row.get("hint"):
        resp_get["hint"] = row["hint"]
    return JSONResponse(resp_get)


async def handle_jobs_cancel(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint=f"/jobs/{request.path_params['job_id']}/cancel")
    if w_err is not None:
        return w_err
    job_id = request.path_params["job_id"]
    if job_id.startswith("hub_") and ctx.mcp_hub is not None:
        hres = await ctx.mcp_hub.cancel_hub_job(job_id)
        if hres is None:
            return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
        audit_event(ctx, ip, "POST", f"/jobs/{job_id}/cancel", 200, {"job_id": job_id, "status": hres.get("status")})
        return JSONResponse(hres)
    res = await _cancel_job_by_id(ctx, job_id, ip)
    if not res.get("ok"):
        return _error_json(ctx, 404, str(res.get("error", "Unknown job_id")))
    return JSONResponse(res)


async def _check_proc_power_gate(
    ctx: GatewayContext,
    request: Request,
    endpoint: str,
) -> JSONResponse | None:
    return require_write_access(ctx, request, require_shell=True, endpoint=endpoint)


async def _do_procs_start(
    ctx: GatewayContext,
    request: Request,
    ip: str,
    endpoint: str,
    body: dict[str, Any],
) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, request, endpoint)
    if gate is not None:
        return gate
    command = body.get("command")
    if not isinstance(command, str) or not command.strip():
        return _error_json(ctx, 400, "'command' must be a non-empty string")
    cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
        ctx, str(body.get("cwd", ".")), must_exist=True, reject_links=True
    )
    if not cwd_resolved.is_dir():
        return _error_json(ctx, 400, "cwd is not a directory")
    if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
        raise GatewayPermissionError(
            f"Mount {root_prefix} is read-only (:ro); starting persistent processes is blocked there",
            hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run processes inside it.",
        )
    wait_port = int(body.get("wait_port", 0) or 0)
    if wait_port == ctx.bind_port:
        return _error_json(ctx, 403, f"Refusing wait_port on gateway control port ({ctx.bind_port})")
    argv = _build_shell_argv(ctx, command, interactive_stdin=True)
    res = await asyncio.to_thread(
        ctx.procs.start,
        argv,
        cwd_resolved,
        rel_cwd,
        label=str(body.get("label", "") or ""),
        ready_pattern=str(body.get("ready_pattern", "") or ""),
        wait_port=wait_port,
        wait_timeout_sec=float(body.get("wait_timeout_sec", 0.0) or 0.0),
        base_root=base_root,
        display_command=command,
    )
    audit_event(
        ctx,
        ip,
        "POST",
        endpoint,
        200,
        {"proc_id": res.get("proc_id"), "cwd": rel_cwd, "cmd": _sanitize_args_for_audit(ctx, [command])},
    )
    return JSONResponse(res)


async def _do_procs_read(
    ctx: GatewayContext,
    request: Request,
    ip: str,
    endpoint: str,
    body: dict[str, Any],
) -> JSONResponse:
    _ = ip
    gate = await _check_proc_power_gate(ctx, request, endpoint)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(ctx, 400, "'proc_id' is required")
    cursor = max(0, int(body.get("cursor", 0) or 0))
    max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
    wait_sec = max(0.0, min(25.0, float(body.get("wait_sec", 0.0) or 0.0)))
    wait_pattern = str(body.get("wait_pattern", "") or "")
    res = await asyncio.to_thread(
        ctx.procs.read,
        proc_id,
        cursor=cursor,
        max_chars=max_chars,
        wait_sec=wait_sec,
        wait_pattern=wait_pattern,
    )
    return JSONResponse(res)


async def _do_procs_write(
    ctx: GatewayContext,
    request: Request,
    ip: str,
    endpoint: str,
    body: dict[str, Any],
) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, request, endpoint)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(ctx, 400, "'proc_id' is required")
    text = str(body.get("input") if "input" in body else body.get("data", ""))
    send_ctrl_c = bool(body.get("send_ctrl_c", False))
    wait_sec = max(0.0, min(15.0, float(body.get("wait_sec", 0.0) or 0.0)))
    wait_pattern = str(body.get("wait_pattern", "") or "")
    max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
    res = await asyncio.to_thread(
        ctx.procs.write,
        proc_id,
        text,
        send_ctrl_c=send_ctrl_c,
        wait_sec=wait_sec,
        wait_pattern=wait_pattern,
        max_chars=max_chars,
    )
    audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id, "ctrl_c": send_ctrl_c, "bytes": res.get("bytes_written", 0)})
    return JSONResponse(res)


async def _do_procs_list(
    ctx: GatewayContext,
    request: Request,
    ip: str,
    endpoint: str,
) -> JSONResponse:
    _ = ip
    gate = await _check_proc_power_gate(ctx, request, endpoint)
    if gate is not None:
        return gate
    items = await asyncio.to_thread(ctx.procs.list_procs)
    return JSONResponse({"ok": True, "count": len(items), "procs": items})


async def _do_procs_stop(
    ctx: GatewayContext,
    request: Request,
    ip: str,
    endpoint: str,
    body: dict[str, Any],
) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, request, endpoint)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(ctx, 400, "'proc_id' is required")
    res = await asyncio.to_thread(ctx.procs.stop, proc_id)
    audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id})
    return JSONResponse(res)


async def handle_procs_start(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        return await _do_procs_start(ctx, request, ip, "/v1/procs/start", body)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/procs/start", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
    except RuntimeError as e:
        return _error_json(ctx, 429 if "maximum" in str(e).lower() else 400, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_read(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        pp_id = (request.path_params.get("proc_id") or "").strip()
        if pp_id and not str(body.get("proc_id", "")).strip():
            body = {**body, "proc_id": pp_id}
        return await _do_procs_read(ctx, request, ip, "/v1/procs/read", body)
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_write(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        pp_id = (request.path_params.get("proc_id") or "").strip()
        if pp_id and not str(body.get("proc_id", "")).strip():
            body = {**body, "proc_id": pp_id}
        return await _do_procs_write(ctx, request, ip, "/v1/procs/write", body)
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except RuntimeError as e:
        return _error_json(ctx, 409, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    return await _do_procs_list(ctx, request, _client_ip(ctx, request), "/v1/procs/list")


async def handle_procs_stop(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        return await _do_procs_stop(ctx, request, ip, "/v1/procs/stop", body)
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_manage(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        action = str(body.get("action", "")).strip().lower()
        if action == "start":
            return await _do_procs_start(ctx, request, ip, "/v1/procs/start", body)
        if action == "read":
            return await _do_procs_read(ctx, request, ip, "/v1/procs/read", body)
        if action == "write":
            return await _do_procs_write(ctx, request, ip, "/v1/procs/write", body)
        if action == "list":
            return await _do_procs_list(ctx, request, ip, "/v1/procs/list")
        if action == "stop":
            return await _do_procs_stop(ctx, request, ip, "/v1/procs/stop", body)
        return _error_json(ctx, 400, f"Invalid proc_manage action: {action!r} (expected start, read, write, list, or stop)")
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
    except RuntimeError as e:
        msg = str(e)
        return _error_json(ctx, 429 if "maximum" in msg.lower() else 409, msg)
    except Exception as e:
        return _error_json(ctx, 400, str(e))
