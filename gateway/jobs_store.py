#!/usr/bin/env python3
"""
SQLite WAL async jobs store (`task_jobs.db`), event-driven completion signaling,
background job runner, and job cancellation helpers.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import threading
import time
from typing import Any

from starlette.requests import Request

from . import rtk_adapter
from .context import GatewayContext
from .exec_policy import (
    _decode_bytes,
    _format_proc_output,
    _kill_proc_tree,
    _safe_subprocess_env,
    _trim_bounded_utf8,
)
from .security import audit_event


_SQLITE_LOCK_RETRIES = 4
_SQLITE_BUSY_TIMEOUT_MS = 10000


def _connect_jobs_db(ctx: GatewayContext, *, busy_timeout_ms: int = _SQLITE_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    """Open a WAL-tuned SQLite connection to `task_jobs.db` with bounded busy_timeout and lock retry."""
    ctx.jobs_db.parent.mkdir(parents=True, exist_ok=True)
    timeout_s = max(10.0, (busy_timeout_ms / 1000.0))
    for attempt in range(4):
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(ctx.jobs_db), timeout=timeout_s)
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)};")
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


def _init_jobs_db(ctx: GatewayContext) -> None:
    conn = _connect_jobs_db(ctx)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=1000;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                tool TEXT NOT NULL,
                args_json TEXT NOT NULL,
                cwd TEXT NOT NULL,
                status TEXT NOT NULL,
                pid INTEGER DEFAULT 0,
                exit_code INTEGER,
                stdout TEXT DEFAULT '',
                stderr TEXT DEFAULT '',
                truncated INTEGER DEFAULT 0,
                created_at REAL NOT NULL,
                started_at REAL,
                finished_at REAL,
                timeout_sec INTEGER NOT NULL,
                error TEXT DEFAULT '',
                stdout_total_chars INTEGER DEFAULT 0,
                stderr_total_chars INTEGER DEFAULT 0,
                rtk_used INTEGER DEFAULT 0
            )
            """
        )
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
        if "stdout_total_chars" not in cols:
            conn.execute("ALTER TABLE jobs ADD COLUMN stdout_total_chars INTEGER DEFAULT 0")
        if "stderr_total_chars" not in cols:
            conn.execute("ALTER TABLE jobs ADD COLUMN stderr_total_chars INTEGER DEFAULT 0")
        if "rtk_used" not in cols:
            conn.execute("ALTER TABLE jobs ADD COLUMN rtk_used INTEGER DEFAULT 0")
        conn.execute(
            "UPDATE jobs SET status='failed', error='gateway restarted', finished_at=? WHERE status IN ('queued','running')",
            (time.time(),),
        )
        conn.commit()
    finally:
        conn.close()


def _get_or_create_job_event(ctx: GatewayContext, job_id: str) -> threading.Event:
    with ctx.jobs_lock:
        ev = ctx.job_events.get(job_id)
        if ev is None:
            ev = threading.Event()
            ctx.job_events[job_id] = ev
        if len(ctx.job_events) > 256:
            # Prune completed events that are no longer running
            stale = [
                jid
                for jid, e in ctx.job_events.items()
                if e.is_set() and jid not in ctx.running_procs and jid != job_id
            ]
            for jid in stale[:128]:
                ctx.job_events.pop(jid, None)
        return ev


def _get_job_async_waiters_locked(
    ctx: GatewayContext,
) -> dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Event]]]:
    """Return lazily initialized loop-aware asyncio.Event waiter registry (caller MUST hold ctx.jobs_lock)."""
    waiters = getattr(ctx, "_job_async_waiters", None)
    if waiters is None:
        waiters = {}
        setattr(ctx, "_job_async_waiters", waiters)
    return waiters


def _signal_job_event(ctx: GatewayContext, job_id: str) -> None:
    with ctx.jobs_lock:
        ev = ctx.job_events.get(job_id)
        if ev is None:
            ev = threading.Event()
            ctx.job_events[job_id] = ev
        ev.set()
        waiters_map = getattr(ctx, "_job_async_waiters", None)
        pending = list(waiters_map.pop(job_id, ())) if waiters_map is not None else []
    for loop, aev in pending:
        try:
            if not loop.is_closed():
                loop.call_soon_threadsafe(aev.set)
        except RuntimeError:
            pass


async def _wait_for_job_done(
    ctx: GatewayContext,
    job_id: str,
    wait_sec: float,
    disc_req: Request,
) -> None:
    """Zero-thread event-driven wait on job completion via loop-aware asyncio.Event (wakes <1ms)."""
    if wait_sec <= 0.0:
        return
    deadline = time.monotonic() + wait_sec
    loop = asyncio.get_running_loop()
    aev = asyncio.Event()
    waiter = (loop, aev)

    with ctx.jobs_lock:
        ev = ctx.job_events.get(job_id)
        if ev is None:
            ev = threading.Event()
            ctx.job_events[job_id] = ev
        if len(ctx.job_events) > 256:
            stale = [
                jid
                for jid, e in ctx.job_events.items()
                if e.is_set() and jid not in ctx.running_procs and jid != job_id
            ]
            for jid in stale[:128]:
                ctx.job_events.pop(jid, None)
        if ev.is_set():
            return
        waiters_map = _get_job_async_waiters_locked(ctx)
        waiters_map.setdefault(job_id, set()).add(waiter)

    try:
        while not ctx.shutdown_event.is_set():
            if ev.is_set() or aev.is_set():
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return
            try:
                if await disc_req.is_disconnected():
                    return
            except Exception:
                pass
            try:
                await asyncio.wait_for(aev.wait(), timeout=min(0.5, remaining))
                return
            except asyncio.TimeoutError:
                continue
    finally:
        with ctx.jobs_lock:
            waiters_map = getattr(ctx, "_job_async_waiters", None)
            if waiters_map is not None:
                bucket = waiters_map.get(job_id)
                if bucket is not None:
                    bucket.discard(waiter)
                    if not bucket:
                        waiters_map.pop(job_id, None)


def _db_exec(
    ctx: GatewayContext,
    sql: str,
    params: tuple = (),
    *,
    fetchone: bool = False,
    fetchall: bool = False,
):
    for attempt in range(_SQLITE_LOCK_RETRIES):
        conn: sqlite3.Connection | None = None
        try:
            conn = _connect_jobs_db(ctx)
            cur = conn.execute(sql, params)
            if fetchone:
                row = cur.fetchone()
                return dict(row) if row else None
            if fetchall:
                return [dict(r) for r in cur.fetchall()]
            conn.commit()
            return None
        except sqlite3.OperationalError as exc:
            if conn is not None:
                try:
                    conn.rollback()
                except Exception:
                    pass
            msg = str(exc).lower()
            if attempt + 1 < _SQLITE_LOCK_RETRIES and ("locked" in msg or "busy" in msg):
                time.sleep(0.03 * (attempt + 1))
                continue
            raise
        finally:
            if conn is not None:
                conn.close()


def _prune_old_jobs(ctx: GatewayContext) -> None:
    cutoff = time.time() - ctx.job_retention_days * 86400
    conn = _connect_jobs_db(ctx)
    try:
        conn.execute(
            "DELETE FROM jobs WHERE status NOT IN ('queued','running') AND finished_at IS NOT NULL AND finished_at < ?",
            (cutoff,),
        )
        conn.execute(
            """
            DELETE FROM jobs
            WHERE status NOT IN ('queued','running')
              AND job_id NOT IN (
                  SELECT job_id FROM jobs
                  WHERE status NOT IN ('queued','running')
                  ORDER BY COALESCE(finished_at, created_at) DESC
                  LIMIT ?
              )
            """,
            (ctx.job_max_finished_rows,),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _run_job_worker(
    ctx: GatewayContext,
    job_id: str,
    tool: str,
    argv: list[str],
    cwd_resolved: Path,
    timeout_sec: int,
    base_root: Path | None = None,
    caller_author: str = "",
    rtk_used: bool = False,
    fallback_argv: list[str] | None = None,
) -> None:
    queue_wait_cap = min(max(30.0, float(timeout_sec)), 300.0)
    queue_deadline = time.monotonic() + queue_wait_cap
    acquired = False
    while time.monotonic() < queue_deadline:
        if ctx.shutdown_event.is_set():
            break
        q_row = _db_exec(ctx, "SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not q_row or q_row["status"] == "cancelled":
            return
        if ctx.job_semaphore.acquire(timeout=0.5):
            acquired = True
            break
    if not acquired:
        _db_exec(
            ctx,
            "UPDATE jobs SET status='failed', error='concurrency queue timeout', finished_at=? WHERE job_id=? AND status='queued'",
            (time.time(), job_id),
        )
        _signal_job_event(ctx, job_id)
        return
    try:
        row = _db_exec(ctx, "SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row or row["status"] == "cancelled":
            return
        base_job_env = _safe_subprocess_env(
            ctx,
            for_internal_tool=tool in ("session_sync", "wt"),
            base_root=base_root,
            caller_author=caller_author,
        )
        deadline = time.monotonic() + timeout_sec

        def _spawn_and_collect(run_argv: list[str], use_rtk_env: bool) -> tuple[subprocess.Popen[bytes], bool, bytes, bytes, bool, int, int]:
            job_env = rtk_adapter.apply_rtk_safe_env(base_job_env) if use_rtk_env else base_job_env
            kwargs: dict[str, Any] = {
                "cwd": str(cwd_resolved),
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "bufsize": 0,
                "env": job_env,
            }
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            else:
                kwargs["start_new_session"] = True
            proc_local = subprocess.Popen(run_argv, **kwargs)
            with ctx.jobs_lock:
                ctx.running_procs[job_id] = proc_local
            started_at = time.time()
            _db_exec(
                ctx,
                "UPDATE jobs SET status='running', pid=?, started_at=? WHERE job_id=?",
                (proc_local.pid, started_at, job_id),
            )

            buf_lock = threading.Lock()
            out_buf = bytearray()
            err_buf = bytearray()
            buf_state = {
                "dirty": False,
                "overflow": False,
                "out_chars": 0,
                "err_chars": 0,
            }
            max_live_buf = ctx.max_live_job_buf_bytes
            marker_live = b"\n... [live buffer truncated] ...\n"

            def _append_bounded(buf: bytearray, chunk: bytes, count_key: str) -> None:
                buf_state[count_key] = int(buf_state[count_key]) + len(_decode_bytes(chunk))
                buf.extend(chunk)
                if len(buf) > max_live_buf:
                    buf_state["overflow"] = True
                    _trim_bounded_utf8(buf, max_live_buf, marker_live)

            def _drain_stream(stream: Any, target_buf: bytearray, count_key: str) -> None:
                if stream is None:
                    return
                read_fn = getattr(stream, "read1", stream.read)
                try:
                    while True:
                        chunk = read_fn(4096)
                        if not chunk:
                            break
                        with buf_lock:
                            _append_bounded(target_buf, chunk, count_key)
                            buf_state["dirty"] = True
                except Exception:
                    pass
                finally:
                    try:
                        stream.close()
                    except Exception:
                        pass

            t_out = threading.Thread(target=_drain_stream, args=(proc_local.stdout, out_buf, "out_chars"), daemon=True)
            t_err = threading.Thread(target=_drain_stream, args=(proc_local.stderr, err_buf, "err_chars"), daemon=True)
            t_out.start()
            t_err.start()

            timed_out_local = False
            last_flush = 0.0

            def _safe_live_prefix(raw_bytes: bytes) -> bytes:
                if not raw_bytes:
                    return b""
                last_nl = raw_bytes.rfind(b"\n")
                if last_nl >= 0:
                    return raw_bytes[: last_nl + 1]
                if len(raw_bytes) > 4096:
                    last_ws = max(raw_bytes.rfind(b" "), raw_bytes.rfind(b"\t"))
                    if last_ws > 0:
                        return raw_bytes[: last_ws + 1]
                return b""

            while proc_local.poll() is None:
                now_m = time.monotonic()
                if now_m >= deadline:
                    timed_out_local = True
                    _kill_proc_tree(proc_local.pid)
                    break
                if now_m - last_flush >= 0.5:
                    with buf_lock:
                        dirty = buf_state["dirty"]
                        if dirty:
                            snap_out = _safe_live_prefix(bytes(out_buf))
                            snap_err = _safe_live_prefix(bytes(err_buf))
                            overflow = buf_state["overflow"]
                            live_out_chars = int(buf_state["out_chars"])
                            live_err_chars = int(buf_state["err_chars"])
                            buf_state["dirty"] = False
                    if dirty and (snap_out or snap_err):
                        s_out, t1 = _format_proc_output(ctx, snap_out)
                        s_err, t2 = _format_proc_output(ctx, snap_err)
                        if tool == "rg" and s_out:
                            from .exec_policy import filter_rg_sensitive_output
                            s_out = filter_rg_sensitive_output(ctx, cwd_resolved, s_out)
                        eff_out_total = max(len(s_out), live_out_chars if (t1 or overflow) else len(s_out))
                        eff_err_total = max(len(s_err), live_err_chars if (t2 or overflow) else len(s_err))
                        _db_exec(
                            ctx,
                            "UPDATE jobs SET stdout=?, stderr=?, truncated=?, stdout_total_chars=?, stderr_total_chars=? WHERE job_id=? AND status='running'",
                            (s_out, s_err, int(t1 or t2 or overflow), eff_out_total, eff_err_total, job_id),
                        )
                        last_flush = now_m
                time.sleep(0.15)

            try:
                proc_local.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _kill_proc_tree(proc_local.pid)
                try:
                    proc_local.wait(timeout=2)
                except Exception:
                    pass
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

            with buf_lock:
                return (
                    proc_local,
                    timed_out_local,
                    bytes(out_buf),
                    bytes(err_buf),
                    bool(buf_state["overflow"]),
                    int(buf_state["out_chars"]),
                    int(buf_state["err_chars"]),
                )

        proc, timed_out, final_out_b, final_err_b, overflow_any, final_out_chars, final_err_chars = _spawn_and_collect(
            argv, rtk_used
        )
        if (
            rtk_used
            and (not timed_out)
            and fallback_argv is not None
            and proc.returncode != 0
            and rtk_adapter.is_rtk_exec_failure(proc.returncode, final_out_b, final_err_b)
        ):
            chk_row = _db_exec(ctx, "SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
            if chk_row and chk_row["status"] != "cancelled" and time.monotonic() < deadline:
                _db_exec(
                    ctx,
                    "UPDATE jobs SET rtk_used=0, stdout='', stderr='', truncated=0, stdout_total_chars=0, stderr_total_chars=0 WHERE job_id=?",
                    (job_id,),
                )
                proc, timed_out, final_out_b, final_err_b, overflow_any, final_out_chars, final_err_chars = _spawn_and_collect(
                    fallback_argv, False
                )

        out_s, tr1 = _format_proc_output(ctx, final_out_b)
        if tool == "rg" and out_s:
            from .exec_policy import filter_rg_sensitive_output
            out_s = filter_rg_sensitive_output(ctx, cwd_resolved, out_s)
        err_s, tr2 = _format_proc_output(ctx, final_err_b)
        trunc_flag = int(tr1 or tr2 or overflow_any)
        fin_out_total = max(len(out_s), final_out_chars if (tr1 or overflow_any) else len(out_s))
        fin_err_total = max(len(err_s), final_err_chars if (tr2 or overflow_any) else len(err_s))
        row_after = _db_exec(ctx, "SELECT status FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if row_after and row_after["status"] == "cancelled":
            _db_exec(
                ctx,
                "UPDATE jobs SET stdout=?, stderr=?, truncated=?, stdout_total_chars=?, stderr_total_chars=?, exit_code=?, finished_at=? WHERE job_id=?",
                (out_s, err_s, trunc_flag, fin_out_total, fin_err_total, proc.returncode, time.time(), job_id),
            )
            return

        final_status = "timed_out" if timed_out else ("succeeded" if proc.returncode == 0 else "failed")
        err_msg = f"Timed out after {timeout_sec}s" if timed_out else ""
        _db_exec(
            ctx,
            "UPDATE jobs SET status=?, exit_code=?, stdout=?, stderr=?, truncated=?, stdout_total_chars=?, stderr_total_chars=?, error=?, finished_at=? WHERE job_id=?",
            (final_status, proc.returncode, out_s, err_s, trunc_flag, fin_out_total, fin_err_total, ctx.redact(err_msg), time.time(), job_id),
        )
    except Exception as exc:
        ctx.log.exception("Job %s error", job_id)
        _db_exec(
            ctx,
            "UPDATE jobs SET status='failed', error=?, finished_at=? WHERE job_id=?",
            (ctx.redact(str(exc)), time.time(), job_id),
        )
    finally:
        with ctx.jobs_lock:
            ctx.running_procs.pop(job_id, None)
        _signal_job_event(ctx, job_id)
        ctx.job_semaphore.release()


async def _ui_get_job_output(ctx: GatewayContext, job_id: str) -> dict[str, Any]:
    row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return {"ok": False, "error": f"Unknown job_id: {job_id}"}
    raw_args = json.loads(row.pop("args_json", "[]"))
    row.pop("rtk_used", None)
    row["args"] = [ctx.redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
    if row.get("stdout"):
        row["stdout"] = ctx.redact(str(row["stdout"]))[-16000:]
    if row.get("stderr"):
        row["stderr"] = ctx.redact(str(row["stderr"]))[-8000:]
    if row.get("error"):
        row["error"] = ctx.redact(str(row["error"]))
    row["truncated"] = bool(row.get("truncated"))
    row["running_live"] = row["status"] in ("queued", "running")
    if row.get("started_at"):
        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
    return {"ok": True, "job": row}


async def _cancel_job_by_id(ctx: GatewayContext, job_id: str, ip: str) -> dict[str, Any]:
    row = await asyncio.to_thread(_db_exec, ctx, "SELECT status, pid FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
    if not row:
        return {"ok": False, "error": f"Unknown job_id: {job_id}"}
    if row["status"] not in ("queued", "running"):
        return {"ok": True, "job_id": job_id, "status": row["status"], "note": "already finished"}
    await asyncio.to_thread(
        _db_exec,
        ctx,
        "UPDATE jobs SET status='cancelled', error='cancelled by client', finished_at=? WHERE job_id=?",
        (time.time(), job_id),
    )
    with ctx.jobs_lock:
        proc = ctx.running_procs.get(job_id)
    if proc and proc.poll() is None:
        await asyncio.to_thread(_kill_proc_tree, proc.pid)
    _signal_job_event(ctx, job_id)
    audit_event(ctx, ip, "POST", f"/jobs/{job_id}/cancel", 200, {})
    return {"ok": True, "job_id": job_id, "status": "cancelled"}


def _get_active_wait_targets(ctx: GatewayContext) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    active_jobs = (
        _db_exec(
            ctx,
            "SELECT job_id, tool, status FROM jobs WHERE status IN ('queued','running') ORDER BY created_at DESC LIMIT 10",
            (),
            fetchall=True,
        )
        or []
    )
    active_procs = [
        {"proc_id": p.get("proc_id"), "label": p.get("label"), "status": p.get("status")}
        for p in ctx.procs.list_procs()
        if p.get("status") == "running"
    ]
    return active_jobs, active_procs
