#!/usr/bin/env python3
"""
Multi-Agent DAG Workflow & Task State Machine (`collab_dag_batches`, `collab_dag_tasks`)
stored inside `state/collab.db` for GemBridge v0.13.0.

Enforces:
- Kahn topological sort & strict cycle rejection on all `depends_on` edges.
- Zero-trust remote sentinel boundary: non-human proposals enter `pending_approval`
  and cannot create local worktrees or merge without local human `/ui` approval.
- Automatic downstream cascade unlocking (`blocked_dep` -> `queued`) and circuit-breaker
  round caps (`R1/3` .. `R3/3`).
- Objective Git evidence collection via `gateway.worktree_ops`.
"""

from __future__ import annotations

import collections
from collections.abc import Sequence
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any, Callable

from . import config as cfg
from . import worktree_ops
from .memory_store import normalize_scope

VALID_DAG_STATUSES: tuple[str, ...] = (
    "pending_approval",
    "blocked_dep",
    "queued",
    "running",
    "waiting_input",
    "review",
    "failed",
    "accepted",
)

ACTIVE_BADGE_STATUSES: tuple[str, ...] = (
    "pending_approval",
    "queued",
    "running",
    "waiting_input",
    "review",
    "failed",
)

VALID_AGENT_TARGETS: tuple[str, ...] = (
    "antigravity",
    "claude-code",
    "codex",
    "cursor",
    "gemini-cli",
    "opencode",
    "any",
)

_SAFE_BATCH_ID_RE = re.compile(r"^bat_[a-z0-9_]{4,32}$")
_SAFE_CUSTOM_AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,47}$")


class CollabMergeConflictError(ValueError):
    """Raised when merging a worktree pauses safely due to overlapping main-repo edits."""

    def __init__(self, message: str, *, conflict_files: list[str] | None = None) -> None:
        super().__init__(message)
        self.conflict_files: list[str] = list(conflict_files or [])


def init_dag_tables(conn: sqlite3.Connection) -> None:
    """Create DAG workflow & cockpit preference tables inside an active `BEGIN IMMEDIATE` transaction on `collab.db`."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collab_cockpit_prefs (
            pref_key TEXT PRIMARY KEY,
            pref_val TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collab_dag_batches (
            batch_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            scope TEXT NOT NULL DEFAULT 'global',
            repo_hint TEXT NOT NULL DEFAULT '.',
            repo_root TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT 'human',
            trust_tier TEXT NOT NULL DEFAULT 'human',
            is_demo INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_dag_batches_updated
        ON collab_dag_batches (updated_at DESC)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collab_dag_tasks (
            task_id TEXT PRIMARY KEY,
            batch_id TEXT NOT NULL,
            ord INTEGER NOT NULL DEFAULT 0,
            title TEXT NOT NULL,
            goal TEXT NOT NULL DEFAULT '',
            criteria_json TEXT NOT NULL DEFAULT '[]',
            depends_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'queued',
            dispatcher TEXT NOT NULL DEFAULT 'Gemini',
            assigned_agent TEXT NOT NULL DEFAULT 'claude-code',
            claimed_by TEXT NOT NULL DEFAULT '',
            round_cur INTEGER NOT NULL DEFAULT 1,
            round_max INTEGER NOT NULL DEFAULT 3,
            repo_root TEXT NOT NULL DEFAULT '',
            worktree_path TEXT NOT NULL DEFAULT '',
            worktree_branch TEXT NOT NULL DEFAULT '',
            target_branch TEXT NOT NULL DEFAULT '',
            base_commit TEXT NOT NULL DEFAULT '',
            head_commit TEXT NOT NULL DEFAULT '',
            merged_commit TEXT NOT NULL DEFAULT '',
            verify_cmd TEXT NOT NULL DEFAULT '',
            verify_exit_code INTEGER,
            verify_output TEXT NOT NULL DEFAULT '',
            summary TEXT NOT NULL DEFAULT '',
            question TEXT NOT NULL DEFAULT '',
            answer TEXT NOT NULL DEFAULT '',
            review_note TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            history_json TEXT NOT NULL DEFAULT '[]',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_dag_tasks_batch_ord
        ON collab_dag_tasks (batch_id, ord ASC)
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_dag_tasks_status
        ON collab_dag_tasks (status, updated_at DESC)
        """
    )


def query_dag_stats(conn: sqlite3.Connection) -> dict[str, int]:
    """Fast aggregate counts for `/ui` left-rail badge and Overview metrics."""
    try:
        batches = int(conn.execute("SELECT COUNT(*) FROM collab_dag_batches").fetchone()[0])
        total_tasks = int(conn.execute("SELECT COUNT(*) FROM collab_dag_tasks").fetchone()[0])
        actionable = int(
            conn.execute(
                "SELECT COUNT(*) FROM collab_dag_tasks WHERE status IN ('pending_approval','waiting_input','review','failed')"
            ).fetchone()[0]
        )
        active = int(
            conn.execute(
                "SELECT COUNT(*) FROM collab_dag_tasks WHERE status NOT IN ('accepted')"
            ).fetchone()[0]
        )
        return {
            "dag_batches": batches,
            "dag_total_tasks": total_tasks,
            "dag_actionable": actionable,
            "dag_active_tasks": active,
        }
    except sqlite3.OperationalError:
        return {
            "dag_batches": 0,
            "dag_total_tasks": 0,
            "dag_actionable": 0,
            "dag_active_tasks": 0,
        }


def compute_topological_layout(
    task_ids: Sequence[str],
    depends_map: dict[str, list[str]],
) -> dict[str, tuple[int, int]]:
    """Validate DAG acyclicity via Kahn's algorithm and return `{task_id: (col, row)}`."""
    id_set = set(task_ids)
    in_deg: dict[str, int] = {tid: 0 for tid in task_ids}
    children: dict[str, list[str]] = {tid: [] for tid in task_ids}
    order_index = {tid: idx for idx, tid in enumerate(task_ids)}

    for tid in task_ids:
        deps = depends_map.get(tid) or []
        seen_d: set[str] = set()
        for d in deps:
            if d == tid:
                raise ValueError(f"Task {tid!r} cannot depend on itself")
            if d not in id_set:
                raise ValueError(f"Task {tid!r} references unknown dependency {d!r}")
            if d in seen_d:
                continue
            seen_d.add(d)
            in_deg[tid] += 1
            children[d].append(tid)

    queue: collections.deque[str] = collections.deque(
        sorted((tid for tid, deg in in_deg.items() if deg == 0), key=lambda x: order_index[x])
    )
    col_of: dict[str, int] = {tid: 0 for tid in queue}
    visited = 0

    while queue:
        cur = queue.popleft()
        visited += 1
        cur_col = col_of[cur]
        for nxt in sorted(children[cur], key=lambda x: order_index[x]):
            col_of[nxt] = max(col_of.get(nxt, 0), cur_col + 1)
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                queue.append(nxt)

    if visited != len(task_ids):
        raise ValueError("Cyclic task dependency detected; DAG workflow must be acyclic")

    by_col: dict[int, list[str]] = collections.defaultdict(list)
    for tid in sorted(task_ids, key=lambda x: order_index[x]):
        by_col[col_of[tid]].append(tid)

    layout: dict[str, tuple[int, int]] = {}
    for col_idx, tids in by_col.items():
        for row_idx, tid in enumerate(tids):
            layout[tid] = (col_idx, row_idx)
    return layout


class CollabDagManager:
    """High-level DAG task & isolated Git worktree coordinator sharing `CollabStore` connection & locks."""

    def __init__(
        self,
        *,
        connect_fn: Callable[[], sqlite3.Connection],
        lock: Any,
        redact_fn: Callable[[str], str] | None = None,
        extra_secrets_fn: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self._connect = connect_fn
        self._lock = lock
        self._redact_fn = redact_fn
        self._extra_secrets_fn = extra_secrets_fn

    def _sanitize_text(self, text: str, *, field_name: str, max_chars: int) -> str:
        s = str(text or "").strip()
        if len(s) > max_chars:
            s = s[:max_chars]
        extras = list(self._extra_secrets_fn() or ()) if callable(self._extra_secrets_fn) else ()
        if cfg.has_raw_secret(s, extras):
            if callable(self._redact_fn):
                s = self._redact_fn(s)
            else:
                raise ValueError(f"Refusing raw credential literal in {field_name}")
        elif callable(self._redact_fn):
            s = self._redact_fn(s)
        return s

    @staticmethod
    def _normalize_agent(raw: Any, *, fallback: str = "claude-code") -> str:
        s = str(raw or "").strip().lower()
        aliases = {
            "agy": "antigravity",
            "claude": "claude-code",
            "claude_code": "claude-code",
            "openai-codex": "codex",
            "gemini": "gemini-cli",
        }
        s = aliases.get(s, s)
        if s in VALID_AGENT_TARGETS or _SAFE_CUSTOM_AGENT_RE.fullmatch(s):
            return s
        return fallback

    @staticmethod
    def _read_cockpit_prefs_conn(conn: sqlite3.Connection) -> dict[str, Any]:
        prefs: dict[str, Any] = {
            "default_repo": "",
            "default_engine": "",
            "default_reviewer": "",
            "auto_execute_chat": False,
            "auto_ai_review": False,
            "recent_repos": [],
        }
        try:
            rows = conn.execute("SELECT pref_key, pref_val FROM collab_cockpit_prefs").fetchall()
        except sqlite3.OperationalError:
            return prefs
        kv = {str(r["pref_key"]): str(r["pref_val"]) for r in rows}
        prefs["default_repo"] = kv.get("default_repo", "").strip()
        prefs["default_engine"] = kv.get("default_engine", "").strip()
        prefs["default_reviewer"] = kv.get("default_reviewer", "").strip()
        prefs["auto_execute_chat"] = kv.get("auto_execute_chat", "0").strip().lower() in ("1", "true", "yes", "on")
        prefs["auto_ai_review"] = kv.get("auto_ai_review", "0").strip().lower() in ("1", "true", "yes", "on")
        try:
            rec = json.loads(kv.get("recent_repos", "[]"))
            if isinstance(rec, list):
                prefs["recent_repos"] = [str(x).strip() for x in rec if str(x).strip()][:12]
        except Exception:
            prefs["recent_repos"] = []
        return prefs

    @staticmethod
    def _record_recent_repo_locked(conn: sqlite3.Connection, repo_root: str, *, set_default: bool = False) -> None:
        rp = str(repo_root or "").strip()
        if not rp or rp == "_demo":
            return
        cur = CollabDagManager._read_cockpit_prefs_conn(conn)
        rec = [x for x in cur["recent_repos"] if (x.lower() != rp.lower() if worktree_ops.IS_WIN else x != rp)]
        rec.insert(0, rp)
        conn.execute(
            "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('recent_repos', ?)",
            (json.dumps(rec[:12], ensure_ascii=False),),
        )
        if set_default or not cur["default_repo"]:
            conn.execute(
                "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('default_repo', ?)",
                (rp,),
            )

    def get_cockpit_prefs(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            return self._read_cockpit_prefs_conn(conn)
        finally:
            conn.close()

    def update_cockpit_prefs(
        self,
        *,
        home_dir: Path,
        workspace_root: Path | None,
        extra_mounts: list[dict[str, Any]] | None = None,
        default_repo: str | None = None,
        default_engine: str | None = None,
        default_reviewer: str | None = None,
        auto_execute_chat: bool | None = None,
        auto_ai_review: bool | None = None,
    ) -> dict[str, Any]:
        resolved_repo: str | None = None
        if default_repo is not None:
            raw_r = str(default_repo).strip()
            if not raw_r:
                resolved_repo = ""
            elif raw_r == "_demo":
                worktree_ops.ensure_demo_git_repo(home_dir)
                resolved_repo = "_demo"
            else:
                cur_p = self.get_cockpit_prefs()
                r_dir = worktree_ops.resolve_target_repo_dir(
                    home_dir=home_dir,
                    workspace_root=workspace_root,
                    repo_hint=raw_r,
                    extra_mounts=extra_mounts,
                    recent_repos=cur_p.get("recent_repos"),
                )
                resolved_repo = str(r_dir)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    if resolved_repo is not None:
                        conn.execute(
                            "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('default_repo', ?)",
                            (resolved_repo,),
                        )
                        if resolved_repo and resolved_repo != "_demo":
                            self._record_recent_repo_locked(conn, resolved_repo, set_default=True)
                    if default_engine is not None:
                        eng_clean = str(default_engine).strip().lower()
                        if eng_clean and not (eng_clean in VALID_AGENT_TARGETS or _SAFE_CUSTOM_AGENT_RE.fullmatch(eng_clean)):
                            raise ValueError(f"Invalid default worker engine: {default_engine!r}")
                        conn.execute(
                            "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('default_engine', ?)",
                            (eng_clean,),
                        )
                    if auto_execute_chat is not None:
                        conn.execute(
                            "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('auto_execute_chat', ?)",
                            ("1" if bool(auto_execute_chat) else "0",),
                        )
                    if default_reviewer is not None:
                        rev_clean = str(default_reviewer).strip().lower()
                        if rev_clean and rev_clean != "auto" and not (rev_clean in VALID_AGENT_TARGETS or _SAFE_CUSTOM_AGENT_RE.fullmatch(rev_clean)):
                            raise ValueError(f"Invalid reviewer engine: {default_reviewer!r}")
                        conn.execute(
                            "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('default_reviewer', ?)",
                            ("" if rev_clean == "auto" else rev_clean,),
                        )
                    if auto_ai_review is not None:
                        conn.execute(
                            "INSERT OR REPLACE INTO collab_cockpit_prefs (pref_key, pref_val) VALUES ('auto_ai_review', ?)",
                            ("1" if bool(auto_ai_review) else "0",),
                        )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
                return self._read_cockpit_prefs_conn(conn)
            finally:
                conn.close()

    def _row_to_task(
        self,
        row: sqlite3.Row,
        *,
        layout: dict[str, tuple[int, int]] | None = None,
        status_by_id: dict[str, str] | None = None,
        include_diff_text: bool = False,
    ) -> dict[str, Any]:
        tid = str(row["task_id"])
        deps = json.loads(row["depends_json"] or "[]")
        criteria = json.loads(row["criteria_json"] or "[]")
        evidence = json.loads(row["evidence_json"] or "{}")
        history = json.loads(row["history_json"] or "[]")
        col, r_idx = (layout or {}).get(tid, (0, int(row["ord"])))
        st_map = status_by_id or {}
        upstream_failed = any(st_map.get(d) == "failed" for d in deps)
        upstream_done = all(st_map.get(d) == "accepted" for d in deps) if deps else True

        ev_out = dict(evidence) if isinstance(evidence, dict) else {}
        if not include_diff_text and "diff_text" in ev_out:
            ev_out["has_diff_text"] = bool(ev_out.get("diff_text"))
            ev_out.pop("diff_text", None)

        handoff_files = ev_out.get("handoff_files") if isinstance(ev_out.get("handoff_files"), list) else []
        changed_files = ev_out.get("changed_files") if isinstance(ev_out.get("changed_files"), list) else []

        return {
            "task_id": tid,
            "batch_id": str(row["batch_id"]),
            "ord": int(row["ord"]),
            "topo_col": col,
            "topo_row": r_idx,
            "title": str(row["title"]),
            "goal": str(row["goal"]),
            "criteria": criteria,
            "depends_on": deps,
            "status": str(row["status"]),
            "upstream_failed": upstream_failed,
            "upstream_done": upstream_done,
            "dispatcher": str(row["dispatcher"]),
            "assigned_agent": str(row["assigned_agent"]),
            "claimed_by": str(row["claimed_by"]),
            "round_cur": int(row["round_cur"]),
            "round_max": int(row["round_max"]),
            "repo_root": str(row["repo_root"]),
            "worktree_path": str(row["worktree_path"]),
            "worktree_branch": str(row["worktree_branch"]),
            "target_branch": str(row["target_branch"]),
            "base_commit": str(row["base_commit"]),
            "short_base": str(row["base_commit"])[:7],
            "head_commit": str(row["head_commit"]),
            "short_head": str(row["head_commit"])[:7],
            "merged_commit": str(row["merged_commit"]),
            "short_merged": str(row["merged_commit"])[:7],
            "has_worktree": bool(str(row["worktree_path"]).strip()),
            "handoff_count": len(handoff_files),
            "changed_count": len(changed_files),
            "verify_cmd": str(row["verify_cmd"]),
            "verify_exit_code": row["verify_exit_code"],
            "verify_output": str(row["verify_output"]) if include_diff_text else str(row["verify_output"])[:600],
            "summary": str(row["summary"]),
            "question": str(row["question"]),
            "answer": str(row["answer"]),
            "review_note": str(row["review_note"]),
            "evidence": ev_out,
            "history": history[-30:] if include_diff_text else history[-6:],
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def _recompute_batch_cascades_locked(self, conn: sqlite3.Connection, batch_id: str, now: float) -> None:
        rows = conn.execute(
            "SELECT task_id, depends_json, status, history_json FROM collab_dag_tasks WHERE batch_id = ? ORDER BY ord ASC",
            (batch_id,),
        ).fetchall()
        if not rows:
            return
        status_map: dict[str, str] = {str(r["task_id"]): str(r["status"]) for r in rows}
        changed = True
        while changed:
            changed = False
            for r in rows:
                tid = str(r["task_id"])
                cur_st = status_map[tid]
                deps: list[str] = json.loads(r["depends_json"] or "[]")
                all_accepted = all(status_map.get(d) == "accepted" for d in deps) if deps else True
                if cur_st == "blocked_dep" and all_accepted:
                    hist = json.loads(r["history_json"] or "[]")
                    hist.append({"ts": now, "actor": "gateway", "event": "unlocked", "detail": "Upstream dependencies accepted"})
                    conn.execute(
                        "UPDATE collab_dag_tasks SET status = 'queued', history_json = ?, updated_at = ? WHERE task_id = ?",
                        (json.dumps(hist, ensure_ascii=False), now, tid),
                    )
                    status_map[tid] = "queued"
                    changed = True
                elif cur_st == "queued" and not all_accepted:
                    conn.execute(
                        "UPDATE collab_dag_tasks SET status = 'blocked_dep', updated_at = ? WHERE task_id = ?",
                        (now, tid),
                    )
                    status_map[tid] = "blocked_dep"
                    changed = True
        conn.execute("UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?", (now, batch_id))

    def list_batches_and_active(
        self,
        *,
        batch_id: str = "",
        scope: str = "",
    ) -> dict[str, Any]:
        norm_sc = normalize_scope(scope, allow_empty=True) if scope else ""
        conn = self._connect()
        try:
            if norm_sc:
                b_rows = conn.execute(
                    "SELECT * FROM collab_dag_batches WHERE scope = ? ORDER BY updated_at DESC LIMIT 40",
                    (norm_sc,),
                ).fetchall()
            else:
                b_rows = conn.execute(
                    "SELECT * FROM collab_dag_batches ORDER BY updated_at DESC LIMIT 40"
                ).fetchall()

            batches: list[dict[str, Any]] = []
            for br in b_rows:
                bid = str(br["batch_id"])
                cnt_rows = conn.execute(
                    "SELECT status, COUNT(*) AS c FROM collab_dag_tasks WHERE batch_id = ? GROUP BY status",
                    (bid,),
                ).fetchall()
                counts = {str(r["status"]): int(r["c"]) for r in cnt_rows}
                total = sum(counts.values())
                batches.append(
                    {
                        "batch_id": bid,
                        "title": str(br["title"]),
                        "scope": str(br["scope"]),
                        "repo_hint": str(br["repo_hint"]),
                        "repo_root": str(br["repo_root"]),
                        "created_by": str(br["created_by"]),
                        "trust_tier": str(br["trust_tier"]),
                        "is_demo": bool(br["is_demo"]),
                        "total_tasks": total,
                        "accepted_tasks": counts.get("accepted", 0),
                        "counts": counts,
                        "created_at": float(br["created_at"]),
                        "updated_at": float(br["updated_at"]),
                    }
                )

            target_bid = batch_id.strip()
            if not target_bid and batches:
                target_bid = batches[0]["batch_id"]

            active_batch: dict[str, Any] | None = next((b for b in batches if b["batch_id"] == target_bid), None)
            batch_by_id = {b["batch_id"]: b for b in batches}
            tasks_out: list[dict[str, Any]] = []
            if active_batch is not None:
                t_rows = conn.execute(
                    "SELECT * FROM collab_dag_tasks WHERE batch_id = ? ORDER BY ord ASC",
                    (target_bid,),
                ).fetchall()
                tids = [str(r["task_id"]) for r in t_rows]
                dep_map = {str(r["task_id"]): json.loads(r["depends_json"] or "[]") for r in t_rows}
                st_map = {str(r["task_id"]): str(r["status"]) for r in t_rows}
                try:
                    layout = compute_topological_layout(tids, dep_map)
                except ValueError:
                    layout = {tid: (0, idx) for idx, tid in enumerate(tids)}
                for r in t_rows:
                    tk_obj = self._row_to_task(r, layout=layout, status_by_id=st_map, include_diff_text=False)
                    tk_obj["batch_title"] = active_batch["title"]
                    tk_obj["batch_total"] = active_batch["total_tasks"]
                    tk_obj["is_demo"] = active_batch["is_demo"]
                    tasks_out.append(tk_obj)

            # Unified task inbox across recent batches so tasks never disappear behind a dropdown
            all_tasks_out: list[dict[str, Any]] = []
            if batches:
                bid_list = [b["batch_id"] for b in batches[:25]]
                ph = ",".join("?" for _ in bid_list)
                all_rows = conn.execute(
                    f"SELECT * FROM collab_dag_tasks WHERE batch_id IN ({ph}) ORDER BY updated_at DESC, ord ASC LIMIT 50",
                    tuple(bid_list),
                ).fetchall()
                for r in all_rows:
                    b_meta = batch_by_id.get(str(r["batch_id"])) or {}
                    tk_u = self._row_to_task(r, include_diff_text=False)
                    tk_u["batch_title"] = str(b_meta.get("title") or "")
                    tk_u["batch_total"] = int(b_meta.get("total_tasks") or 1)
                    tk_u["is_demo"] = bool(b_meta.get("is_demo", False))
                    all_tasks_out.append(tk_u)

            return {
                "ok": True,
                "batches": batches,
                "active_batch": active_batch,
                "tasks": tasks_out,
                "all_tasks": all_tasks_out,
                "stats": query_dag_stats(conn),
                "prefs": self._read_cockpit_prefs_conn(conn),
            }
        finally:
            conn.close()

    @staticmethod
    def _preserve_evidence_metadata(
        prev_ev: Any,
        new_ev: dict[str, Any],
        *,
        keep_merge_status_on_same_diff: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(prev_ev, dict):
            return new_ev
        cur_dsha = hashlib.sha1(str(new_ev.get("diff_text") or "").encode("utf-8")).hexdigest()[:12]
        prev_rev = prev_ev.get("ai_review")
        if isinstance(prev_rev, dict) and prev_rev.get("diff_sha") == cur_dsha:
            new_ev["ai_review"] = prev_rev
        ws_sync = prev_ev.get("workspace_sync")
        if isinstance(ws_sync, dict):
            ws_copy = dict(ws_sync)
            base_dirty_set = set(ws_copy.get("base_dirty_files") or [])
            changed_paths = [
                str(f.get("path") or "")
                for f in (new_ev.get("changed_files") or [])
                if isinstance(f, dict) and f.get("path")
            ]
            ws_copy["overlapping_dirty_files"] = [p for p in changed_paths if p in base_dirty_set]
            new_ev["workspace_sync"] = ws_copy
        if keep_merge_status_on_same_diff:
            prev_ms = prev_ev.get("merge_status")
            if isinstance(prev_ms, dict) and prev_ms.get("diff_sha") == cur_dsha:
                new_ev["merge_status"] = prev_ms
        return new_ev

    def get_task_detail(
        self,
        task_id: str,
        *,
        home_dir: Path | None = None,
        refresh_evidence: bool = False,
    ) -> dict[str, Any]:
        tid = worktree_ops.validate_task_id(task_id)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown task_id: {tid}")
                if refresh_evidence and home_dir is not None and str(row["worktree_path"]).strip():
                    prev_ev = json.loads(row["evidence_json"] or "{}")
                    ev = worktree_ops.capture_objective_evidence(
                        home_dir=home_dir,
                        task_id=tid,
                        worktree_path=str(row["worktree_path"]),
                        base_commit=str(row["base_commit"]),
                        redact_fn=self._redact_fn,
                    )
                    self._preserve_evidence_metadata(prev_ev, ev, keep_merge_status_on_same_diff=True)
                    head_sha = str(ev.get("head_commit") or row["head_commit"] or "")
                    now = time.time()
                    conn.execute(
                        "UPDATE collab_dag_tasks SET head_commit = ?, evidence_json = ?, updated_at = ? WHERE task_id = ?",
                        (head_sha, json.dumps(ev, ensure_ascii=False), now, tid),
                    )
                    row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    assert row is not None

                b_rows = conn.execute(
                    "SELECT task_id, depends_json, status FROM collab_dag_tasks WHERE batch_id = ? ORDER BY ord ASC",
                    (str(row["batch_id"]),),
                ).fetchall()
                tids = [str(r["task_id"]) for r in b_rows]
                dep_map = {str(r["task_id"]): json.loads(r["depends_json"] or "[]") for r in b_rows}
                st_map = {str(r["task_id"]): str(r["status"]) for r in b_rows}
                try:
                    layout = compute_topological_layout(tids, dep_map)
                except ValueError:
                    layout = {}
                return {
                    "ok": True,
                    "task": self._row_to_task(row, layout=layout, status_by_id=st_map, include_diff_text=True),
                }
            finally:
                conn.close()

    def create_batch_with_tasks(
        self,
        *,
        home_dir: Path,
        workspace_root: Path | None,
        extra_mounts: list[dict[str, Any]] | None = None,
        title: str,
        scope: str = "global",
        repo_hint: str = ".",
        tasks: list[dict[str, Any]],
        author: str = "human",
        trust_tier: str = "human",
        is_demo: bool = False,
    ) -> dict[str, Any]:
        clean_title = self._sanitize_text(title, field_name="batch title", max_chars=120)
        if not clean_title:
            raise ValueError("Batch title must not be empty")
        if not isinstance(tasks, list) or not (1 <= len(tasks) <= 24):
            raise ValueError("tasks must be a list of 1..24 task definitions")

        norm_scope = normalize_scope(scope or "global")
        prefs = self.get_cockpit_prefs()
        repo_dir = worktree_ops.resolve_target_repo_dir(
            home_dir=home_dir,
            workspace_root=workspace_root,
            repo_hint=repo_hint,
            extra_mounts=extra_mounts,
            default_repo=str(prefs.get("default_repo") or ""),
            recent_repos=prefs.get("recent_repos"),
        )
        pref_engine = str(prefs.get("default_engine") or "").strip() or "claude-code"
        is_human = str(trust_tier).lower() == "human"
        batch_id = f"bat_{secrets.token_hex(5)}"
        now = time.time()

        # Assign canonical task IDs and resolve symbolic keys/indices in `depends_on`
        key_to_tid: dict[str, str] = {}
        prepared: list[dict[str, Any]] = []
        for idx, raw_t in enumerate(tasks):
            if not isinstance(raw_t, dict):
                raise ValueError(f"Task #{idx + 1} must be an object")
            raw_id = str(raw_t.get("id") or raw_t.get("key") or f"step_{idx + 1}").strip()
            tid = f"tsk_{secrets.token_hex(5)}"
            if raw_id in key_to_tid:
                raise ValueError(f"Duplicate task key in batch: {raw_id!r}")
            key_to_tid[raw_id] = tid
            key_to_tid[str(idx)] = tid
            prepared.append({"raw": raw_t, "task_id": tid, "ord": idx})

        dep_map: dict[str, list[str]] = {}
        for item in prepared:
            raw_t = item["raw"]
            tid = item["task_id"]
            raw_deps = raw_t.get("depends_on") or []
            if isinstance(raw_deps, str):
                raw_deps = [s.strip() for s in raw_deps.split(",") if s.strip()]
            if not isinstance(raw_deps, list):
                raise ValueError("'depends_on' must be a list of task keys")
            resolved_deps: list[str] = []
            for d in raw_deps:
                ds = str(d).strip()
                if not ds:
                    continue
                mapped = key_to_tid.get(ds, ds)
                if mapped not in [p["task_id"] for p in prepared]:
                    raise ValueError(f"Task {raw_t.get('title', tid)!r} depends on unknown key {ds!r}")
                if mapped not in resolved_deps:
                    resolved_deps.append(mapped)
            dep_map[tid] = resolved_deps

        all_tids = [p["task_id"] for p in prepared]
        compute_topological_layout(all_tids, dep_map)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        """
                        INSERT INTO collab_dag_batches (
                            batch_id, title, scope, repo_hint, repo_root,
                            created_by, trust_tier, is_demo, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            batch_id,
                            clean_title,
                            norm_scope,
                            str(repo_hint or ".").strip(),
                            str(repo_dir),
                            self._sanitize_text(author, field_name="author", max_chars=48) or "agent",
                            "human" if is_human else "agent",
                            1 if is_demo else 0,
                            now,
                            now,
                        ),
                    )

                    for item in prepared:
                        raw_t = item["raw"]
                        tid = item["task_id"]
                        t_title = self._sanitize_text(str(raw_t.get("title") or ""), field_name="task title", max_chars=120)
                        if not t_title:
                            raise ValueError("Every task must have a non-empty title")
                        t_goal = self._sanitize_text(str(raw_t.get("goal") or t_title), field_name="task goal", max_chars=2000)
                        raw_crit = raw_t.get("criteria") or []
                        if isinstance(raw_crit, str):
                            raw_crit = [ln.strip() for ln in raw_crit.splitlines() if ln.strip()]
                        criteria_list = [
                            {"text": self._sanitize_text(str(c), field_name="criteria", max_chars=240), "passed": False}
                            for c in (raw_crit if isinstance(raw_crit, list) else [])[:12]
                            if str(c).strip()
                        ]
                        deps = dep_map[tid]
                        # Zero-Trust Rule: remote agent proposals ALWAYS require human approval first!
                        if not is_human:
                            init_status = "pending_approval"
                        else:
                            init_status = "blocked_dep" if deps else "queued"

                        disp = self._sanitize_text(
                            str(raw_t.get("dispatcher") or ("Chief" if is_human else author or "Gemini")),
                            field_name="dispatcher",
                            max_chars=40,
                        )
                        raw_ag = str(raw_t.get("assigned_agent") or "").strip()
                        if not raw_ag or raw_ag.lower() == "any":
                            agent_target = self._normalize_agent(pref_engine, fallback="claude-code")
                        else:
                            agent_target = self._normalize_agent(raw_ag, fallback=pref_engine)
                        round_max = max(1, min(5, int(raw_t.get("round_max", 3) or 3)))
                        verify_cmd = self._sanitize_text(
                            str(raw_t.get("verify_cmd") or ""),
                            field_name="verify_cmd",
                            max_chars=300,
                        )
                        hist = [
                            {
                                "ts": now,
                                "actor": disp,
                                "event": "created",
                                "detail": f"Created task ({init_status}) targeting {agent_target}",
                            }
                        ]
                        conn.execute(
                            """
                            INSERT INTO collab_dag_tasks (
                                task_id, batch_id, ord, title, goal, criteria_json, depends_json,
                                status, dispatcher, assigned_agent, round_cur, round_max,
                                repo_root, verify_cmd, history_json, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                tid,
                                batch_id,
                                int(item["ord"]),
                                t_title,
                                t_goal,
                                json.dumps(criteria_list, ensure_ascii=False),
                                json.dumps(deps),
                                init_status,
                                disp,
                                agent_target,
                                round_max,
                                str(repo_dir),
                                verify_cmd,
                                json.dumps(hist, ensure_ascii=False),
                                now,
                                now,
                            ),
                        )
                    if not is_demo and str(repo_dir) != str((worktree_ops.managed_collab_root(home_dir) / "_demo_repo").resolve()):
                        self._record_recent_repo_locked(conn, str(repo_dir), set_default=is_human)
                    self._recompute_batch_cascades_locked(conn, batch_id, now)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

        # Zero-CLI Cloud-Direct Patch Mode: if any root task included `changes`, apply them safely inside an isolated worktree immediately!
        for item in prepared:
            raw_t = item["raw"]
            inline_changes = raw_t.get("changes")
            if isinstance(inline_changes, list) and inline_changes and not dep_map.get(item["task_id"]):
                tid_c = item["task_id"]
                self.approve_dispatch(task_id=tid_c)
                self.claim_task(
                    home_dir=home_dir,
                    task_id=tid_c,
                    worker_agent=str(raw_t.get("assigned_agent") or author or "chat-direct"),
                )
                self.submit_for_review(
                    home_dir=home_dir,
                    task_id=tid_c,
                    summary=str(raw_t.get("summary") or raw_t.get("goal") or raw_t.get("title") or ""),
                    changes=inline_changes,
                    actor=author or "chat-direct",
                )

        return self.list_batches_and_active(batch_id=batch_id)

    def add_task_to_batch(
        self,
        *,
        batch_id: str,
        title: str,
        goal: str = "",
        criteria: list[str] | str | None = None,
        depends_on: list[str] | None = None,
        assigned_agent: str = "claude-code",
        verify_cmd: str = "",
        author: str = "human",
        trust_tier: str = "human",
    ) -> dict[str, Any]:
        bid = str(batch_id or "").strip()
        if not _SAFE_BATCH_ID_RE.fullmatch(bid):
            raise ValueError(f"Invalid batch_id: {batch_id!r}")
        t_title = self._sanitize_text(title, field_name="task title", max_chars=120)
        if not t_title:
            raise ValueError("Task title must not be empty")
        t_goal = self._sanitize_text(goal or t_title, field_name="task goal", max_chars=2000)
        if isinstance(criteria, str):
            raw_c = [ln.strip() for ln in criteria.splitlines() if ln.strip()]
        elif isinstance(criteria, list):
            raw_c = [str(x).strip() for x in criteria if str(x).strip()]
        else:
            raw_c = []
        crit_objs = [
            {"text": self._sanitize_text(c, field_name="criteria", max_chars=240), "passed": False}
            for c in raw_c[:12]
        ]
        deps = [worktree_ops.validate_task_id(d) for d in (depends_on or []) if str(d).strip()]
        is_human = str(trust_tier).lower() == "human"
        tid = f"tsk_{secrets.token_hex(5)}"
        now = time.time()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    b_row = conn.execute("SELECT * FROM collab_dag_batches WHERE batch_id = ?", (bid,)).fetchone()
                    if b_row is None:
                        raise KeyError(f"Unknown batch_id: {bid}")
                    existing = conn.execute(
                        "SELECT task_id, depends_json, ord FROM collab_dag_tasks WHERE batch_id = ? ORDER BY ord ASC",
                        (bid,),
                    ).fetchall()
                    if len(existing) >= 32:
                        raise ValueError("Maximum 32 tasks per DAG batch")
                    tids = [str(r["task_id"]) for r in existing] + [tid]
                    dep_map = {str(r["task_id"]): json.loads(r["depends_json"] or "[]") for r in existing}
                    dep_map[tid] = deps
                    compute_topological_layout(tids, dep_map)

                    next_ord = (max((int(r["ord"]) for r in existing), default=-1)) + 1
                    init_st = "pending_approval" if not is_human else ("blocked_dep" if deps else "queued")
                    agent_norm = self._normalize_agent(assigned_agent)
                    v_cmd = self._sanitize_text(verify_cmd, field_name="verify_cmd", max_chars=300)
                    disp = "Chief" if is_human else (self._sanitize_text(author, field_name="author", max_chars=40) or "Gemini")
                    hist = [{"ts": now, "actor": disp, "event": "created", "detail": f"Added node ({init_st})"}]

                    conn.execute(
                        """
                        INSERT INTO collab_dag_tasks (
                            task_id, batch_id, ord, title, goal, criteria_json, depends_json,
                            status, dispatcher, assigned_agent, round_cur, round_max,
                            repo_root, verify_cmd, history_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 3, ?, ?, ?, ?, ?)
                        """,
                        (
                            tid,
                            bid,
                            next_ord,
                            t_title,
                            t_goal,
                            json.dumps(crit_objs, ensure_ascii=False),
                            json.dumps(deps),
                            init_st,
                            disp,
                            agent_norm,
                            str(b_row["repo_root"]),
                            v_cmd,
                            json.dumps(hist, ensure_ascii=False),
                            now,
                            now,
                        ),
                    )
                    self._recompute_batch_cascades_locked(conn, bid, now)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid)

    def approve_dispatch(self, *, task_id: str = "", batch_id: str = "") -> dict[str, Any]:
        """Human-only action: approve `pending_approval` node(s) into `queued`/`blocked_dep`."""
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    if task_id:
                        tid = worktree_ops.validate_task_id(task_id)
                        row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                        if row is None:
                            raise KeyError(f"Unknown task_id: {tid}")
                        target_bid = str(row["batch_id"])
                        rows = [row] if str(row["status"]) == "pending_approval" else []
                    elif batch_id:
                        target_bid = str(batch_id).strip()
                        rows = conn.execute(
                            "SELECT * FROM collab_dag_tasks WHERE batch_id = ? AND status = 'pending_approval'",
                            (target_bid,),
                        ).fetchall()
                    else:
                        raise ValueError("Provide task_id or batch_id to approve")

                    for r in rows:
                        deps = json.loads(r["depends_json"] or "[]")
                        nxt = "blocked_dep" if deps else "queued"
                        hist = json.loads(r["history_json"] or "[]")
                        hist.append({"ts": now, "actor": "Chief", "event": "approved", "detail": "Approved task dispatch"})
                        conn.execute(
                            "UPDATE collab_dag_tasks SET status = ?, history_json = ?, updated_at = ? WHERE task_id = ?",
                            (nxt, json.dumps(hist, ensure_ascii=False), now, str(r["task_id"])),
                        )
                    self._recompute_batch_cascades_locked(conn, target_bid, now)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.list_batches_and_active(batch_id=target_bid)

    def claim_task(
        self,
        *,
        home_dir: Path,
        task_id: str = "",
        batch_id: str = "",
        worker_agent: str = "claude-code",
    ) -> dict[str, Any]:
        """Claim a `queued` task and provision its isolated Git worktree."""
        w_norm = self._sanitize_text(worker_agent, field_name="worker_agent", max_chars=48) or "local-worker"
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                if task_id:
                    tid = worktree_ops.validate_task_id(task_id)
                    row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if row is None:
                        raise KeyError(f"Unknown task_id: {tid}")
                    if str(row["status"]) not in ("queued", "running"):
                        raise ValueError(f"Task {tid} is in status {row['status']!r} and cannot be claimed right now")
                else:
                    q_sql = "SELECT * FROM collab_dag_tasks WHERE status = 'queued'"
                    q_args: list[Any] = []
                    if batch_id:
                        q_sql += " AND batch_id = ?"
                        q_args.append(batch_id.strip())
                    q_sql += " ORDER BY created_at ASC, ord ASC"
                    candidates = conn.execute(q_sql, tuple(q_args)).fetchall()
                    row = None
                    w_low = w_norm.lower()
                    for c in candidates:
                        asg = str(c["assigned_agent"]).lower()
                        if asg in ("any", w_low) or w_low in asg:
                            row = c
                            break
                    if row is None and candidates:
                        row = candidates[0]
                    if row is None:
                        return {"ok": True, "claimed": False, "task": None, "message": "No queued tasks waiting to be claimed"}

                tid = str(row["task_id"])
                repo_root = Path(str(row["repo_root"]))
                wt_info = worktree_ops.create_task_worktree(
                    home_dir=home_dir,
                    repo_dir=repo_root,
                    task_id=tid,
                )
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    ev_claim = json.loads(row["evidence_json"] or "{}")
                    if not isinstance(ev_claim, dict):
                        ev_claim = {}
                    if not wt_info.get("reused"):
                        base_dirty_list = list(wt_info.get("base_dirty_files") or [])
                        ev_claim["workspace_sync"] = {
                            "dirty_synced": bool(wt_info.get("dirty_synced")),
                            "repo_head_commit": str(wt_info.get("repo_head_commit") or wt_info["base_commit"]),
                            "base_dirty_files": base_dirty_list[:50],
                            "dirty_count": len(base_dirty_list),
                            "skipped_dirty_files": list(wt_info.get("skipped_dirty_files") or [])[:20],
                            "overlapping_dirty_files": [],
                        }
                    dirty_cnt = len(wt_info.get("base_dirty_files") or [])
                    claim_detail = f"Provisioned isolated worktree ({wt_info['worktree_branch']})"
                    if wt_info.get("dirty_synced") and dirty_cnt > 0:
                        claim_detail += f" and synced {dirty_cnt} uncommitted local file(s)"
                    hist = json.loads(row["history_json"] or "[]")
                    hist.append(
                        {
                            "ts": now,
                            "actor": w_norm,
                            "event": "claimed",
                            "detail": claim_detail,
                        }
                    )
                    conn.execute(
                        """
                        UPDATE collab_dag_tasks
                        SET status = 'running',
                            claimed_by = ?,
                            worktree_path = ?,
                            worktree_branch = ?,
                            target_branch = ?,
                            base_commit = CASE WHEN base_commit = '' THEN ? ELSE base_commit END,
                            head_commit = ?,
                            evidence_json = ?,
                            history_json = ?,
                            updated_at = ?
                        WHERE task_id = ?
                        """,
                        (
                            w_norm,
                            wt_info["worktree_path"],
                            wt_info["worktree_branch"],
                            wt_info["target_branch"],
                            wt_info["base_commit"],
                            wt_info["head_commit"],
                            json.dumps(ev_claim, ensure_ascii=False),
                            json.dumps(hist, ensure_ascii=False),
                            now,
                            tid,
                        ),
                    )
                    conn.execute(
                        "UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?",
                        (now, str(row["batch_id"])),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        detail = self.get_task_detail(tid)
        return {"ok": True, "claimed": True, "handoff_dir": wt_info["handoff_dir"], **detail}

    def ask_question(self, *, task_id: str, question: str, actor: str = "worker") -> dict[str, Any]:
        tid = worktree_ops.validate_task_id(task_id)
        q_clean = self._sanitize_text(question, field_name="question", max_chars=1200)
        if not q_clean:
            raise ValueError("Question text must not be empty")
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if row is None:
                        raise KeyError(f"Unknown task_id: {tid}")
                    if str(row["status"]) not in ("running", "queued", "waiting_input"):
                        raise ValueError(f"Task {tid} cannot ask a blocking question from status {row['status']!r}")
                    hist = json.loads(row["history_json"] or "[]")
                    hist.append({"ts": now, "actor": actor, "event": "question", "detail": q_clean[:160]})
                    conn.execute(
                        """
                        UPDATE collab_dag_tasks
                        SET status = 'waiting_input', question = ?, answer = '', history_json = ?, updated_at = ?
                        WHERE task_id = ?
                        """,
                        (q_clean, json.dumps(hist, ensure_ascii=False), now, tid),
                    )
                    conn.execute("UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?", (now, str(row["batch_id"])))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid)

    def answer_question(self, *, task_id: str, answer: str) -> dict[str, Any]:
        tid = worktree_ops.validate_task_id(task_id)
        a_clean = self._sanitize_text(answer, field_name="answer", max_chars=1200)
        if not a_clean:
            raise ValueError("Answer text must not be empty")
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if row is None:
                        raise KeyError(f"Unknown task_id: {tid}")
                    nxt_status = "running" if str(row["worktree_path"]).strip() else "queued"
                    hist = json.loads(row["history_json"] or "[]")
                    hist.append({"ts": now, "actor": "Chief", "event": "answered", "detail": a_clean[:160]})
                    conn.execute(
                        """
                        UPDATE collab_dag_tasks
                        SET status = ?, answer = ?, history_json = ?, updated_at = ?
                        WHERE task_id = ?
                        """,
                        (nxt_status, a_clean, json.dumps(hist, ensure_ascii=False), now, tid),
                    )
                    conn.execute("UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?", (now, str(row["batch_id"])))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid)

    def submit_for_review(
        self,
        *,
        home_dir: Path,
        task_id: str,
        summary: str = "",
        handoff_files: list[dict[str, str]] | None = None,
        changes: list[dict[str, Any]] | None = None,
        actor: str = "worker",
    ) -> dict[str, Any]:
        """Apply optional structured `changes` strictly inside the task worktree, capture Git diff, and transition to `review`."""
        tid = worktree_ops.validate_task_id(task_id)
        sum_clean = self._sanitize_text(summary, field_name="summary", max_chars=2000)

        for hf in handoff_files or []:
            if isinstance(hf, dict) and hf.get("name") and hf.get("content") is not None:
                c_txt = self._sanitize_text(str(hf["content"]), field_name="handoff content", max_chars=200_000)
                worktree_ops.save_handoff_file(
                    home_dir=home_dir,
                    task_id=tid,
                    filename=str(hf["name"]),
                    content_bytes=c_txt.encode("utf-8"),
                )

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown task_id: {tid}")
                if str(row["status"]) not in ("running", "review", "waiting_input", "failed"):
                    raise ValueError(f"Task {tid} cannot submit review from status {row['status']!r}")
                wt_path_cur = str(row["worktree_path"]).strip()
            finally:
                conn.close()

        if isinstance(changes, list) and changes:
            if not wt_path_cur:
                claim_r = self.claim_task(home_dir=home_dir, task_id=tid, worker_agent=actor)
                wt_path_cur = str(claim_r["task"]["worktree_path"]).strip()
            worktree_ops.apply_worktree_file_changes(
                home_dir=home_dir,
                worktree_path=wt_path_cur,
                changes=changes,
            )

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown task_id: {tid}")

                prev_ev_sub = json.loads(row["evidence_json"] or "{}")
                ev = worktree_ops.capture_objective_evidence(
                    home_dir=home_dir,
                    task_id=tid,
                    worktree_path=str(row["worktree_path"]),
                    base_commit=str(row["base_commit"]),
                    redact_fn=self._redact_fn,
                )
                self._preserve_evidence_metadata(prev_ev_sub, ev, keep_merge_status_on_same_diff=False)
                now = time.time()
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    criteria = json.loads(row["criteria_json"] or "[]")
                    if ev.get("changed_files"):
                        for c_item in criteria:
                            if isinstance(c_item, dict):
                                c_item["passed"] = True
                    eff_summary = sum_clean or str(row["summary"] or "") or f"Edited {len(ev.get('changed_files', []))} files in isolated worktree."
                    hist = json.loads(row["history_json"] or "[]")
                    hist.append(
                        {
                            "ts": now,
                            "actor": actor,
                            "event": "submitted_review",
                            "detail": f"Gateway captured {len(ev.get('changed_files', []))} changed files (+{ev.get('total_additions', 0)}/-{ev.get('total_deletions', 0)})",
                        }
                    )
                    prev_claimed = str(row["claimed_by"] or "").strip()
                    actor_clean = self._sanitize_text(actor, field_name="actor", max_chars=64) if actor else ""
                    eff_claimed = (
                        actor_clean
                        if (actor_clean and (not prev_claimed or prev_claimed.lower().endswith("-auto")))
                        else prev_claimed
                    )
                    conn.execute(
                        """
                        UPDATE collab_dag_tasks
                        SET status = 'review',
                            claimed_by = ?,
                            summary = ?,
                            head_commit = ?,
                            criteria_json = ?,
                            evidence_json = ?,
                            history_json = ?,
                            updated_at = ?
                        WHERE task_id = ?
                        """,
                        (
                            eff_claimed,
                            eff_summary,
                            str(ev.get("head_commit") or row["head_commit"] or ""),
                            json.dumps(criteria, ensure_ascii=False),
                            json.dumps(ev, ensure_ascii=False),
                            json.dumps(hist, ensure_ascii=False),
                            now,
                            tid,
                        ),
                    )
                    conn.execute("UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?", (now, str(row["batch_id"])))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid)

    def save_ai_review(self, *, task_id: str, review: dict[str, Any]) -> dict[str, Any]:
        """Persist plain-language Independent AI Judge verdict inside `evidence_json['ai_review']`."""
        tid = worktree_ops.validate_task_id(task_id)
        verdict = str(review.get("verdict") or "caution").strip().lower()
        if verdict not in ("safe", "caution", "reject"):
            verdict = "caution"
        headline = self._sanitize_text(str(review.get("headline") or ""), field_name="ai_review headline", max_chars=400)
        what_changed = [
            self._sanitize_text(str(x), field_name="ai_review item", max_chars=240)
            for x in (review.get("what_changed") or [])[:5]
            if str(x).strip()
        ]
        risks = [
            self._sanitize_text(str(x), field_name="ai_review risk", max_chars=240)
            for x in (review.get("risks") or [])[:5]
            if str(x).strip()
        ]
        fix_prompt = self._sanitize_text(str(review.get("fix_prompt") or ""), field_name="ai_review fix_prompt", max_chars=500)
        reviewer = self._sanitize_text(str(review.get("reviewer") or "judge"), field_name="reviewer", max_chars=48)
        reviewer_label = self._sanitize_text(str(review.get("reviewer_label") or reviewer), field_name="reviewer_label", max_chars=80)
        coder_engine = self._sanitize_text(str(review.get("coder_engine") or ""), field_name="coder_engine", max_chars=48)
        cross_checked = bool(review.get("cross_checked", True))
        review_mode = "cross_model" if cross_checked else "clean_room_same_engine"
        now = time.time()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute("SELECT batch_id, evidence_json, history_json FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if row is None:
                        raise KeyError(f"Unknown task_id: {tid}")
                    ev = json.loads(row["evidence_json"] or "{}")
                    if not isinstance(ev, dict):
                        ev = {}
                    dsha = hashlib.sha1(str(ev.get("diff_text") or "").encode("utf-8")).hexdigest()[:12]
                    ev["ai_review"] = {
                        "verdict": verdict,
                        "reviewer": reviewer,
                        "reviewer_label": reviewer_label,
                        "coder_engine": coder_engine,
                        "cross_checked": cross_checked,
                        "review_mode": review_mode,
                        "headline": headline,
                        "what_changed": what_changed,
                        "risks": risks,
                        "fix_prompt": fix_prompt,
                        "diff_sha": dsha,
                        "reviewed_at": now,
                    }
                    hist = json.loads(row["history_json"] or "[]")
                    hist.append(
                        {
                            "ts": now,
                            "actor": reviewer_label,
                            "event": "ai_reviewed",
                            "detail": f"Verdict [{verdict}]: {headline[:140]}",
                        }
                    )
                    conn.execute(
                        "UPDATE collab_dag_tasks SET evidence_json = ?, history_json = ?, updated_at = ? WHERE task_id = ?",
                        (json.dumps(ev, ensure_ascii=False), json.dumps(hist, ensure_ascii=False), now, tid),
                    )
                    conn.execute("UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?", (now, str(row["batch_id"])))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid)

    def run_task_verification(self, *, home_dir: Path, task_id: str, verify_cmd: str = "") -> dict[str, Any]:
        """Execute `verify_cmd` inside the task's isolated Git worktree (human `/ui` triggered)."""
        tid = worktree_ops.validate_task_id(task_id)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown task_id: {tid}")
                cmd = self._sanitize_text(verify_cmd, field_name="verify_cmd", max_chars=300) if verify_cmd.strip() else str(row["verify_cmd"])
                if not cmd:
                    raise ValueError("Enter a verification command to run inside the isolated worktree")
                wt_path = str(row["worktree_path"]).strip()
                if not wt_path:
                    raise ValueError("Task does not have an active isolated worktree yet")
            finally:
                conn.close()

        vres = worktree_ops.run_worktree_verify_command(
            home_dir=home_dir,
            worktree_path=wt_path,
            verify_cmd=cmd,
            redact_fn=self._redact_fn,
        )
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute("SELECT batch_id, history_json FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if row is not None:
                        hist = json.loads(row["history_json"] or "[]")
                        hist.append(
                            {
                                "ts": now,
                                "actor": "Chief",
                                "event": "verified",
                                "detail": f"Ran `{cmd}` -> exit {vres['exit_code']} ({vres['duration_ms']}ms)",
                            }
                        )
                        conn.execute(
                            """
                            UPDATE collab_dag_tasks
                            SET verify_cmd = ?, verify_exit_code = ?, verify_output = ?, history_json = ?, updated_at = ?
                            WHERE task_id = ?
                            """,
                            (cmd, vres["exit_code"], vres["output"], json.dumps(hist, ensure_ascii=False), now, tid),
                        )
                        conn.execute("UPDATE collab_dag_batches SET updated_at = ? WHERE batch_id = ?", (now, str(row["batch_id"])))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid, home_dir=home_dir, refresh_evidence=True)

    def request_rework(
        self,
        *,
        task_id: str,
        review_note: str,
        assigned_agent: str = "",
        force_reset_rounds: bool = False,
        human_steer: bool = False,
    ) -> dict[str, Any]:
        """Reject review (`R1/3 -> R2/3`) or trip circuit breaker (`failed`) if `round_max` exceeded."""
        tid = worktree_ops.validate_task_id(task_id)
        note = self._sanitize_text(review_note, field_name="review_note", max_chars=1200)
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if row is None:
                        raise KeyError(f"Unknown task_id: {tid}")
                    cur_r = int(row["round_cur"])
                    max_r = int(row["round_max"])
                    new_agent = self._normalize_agent(assigned_agent, fallback=str(row["assigned_agent"])) if assigned_agent.strip() else str(row["assigned_agent"])
                    hist = json.loads(row["history_json"] or "[]")

                    if force_reset_rounds:
                        next_r = 1
                        next_st = "running" if str(row["worktree_path"]).strip() else "queued"
                        hist.append({"ts": now, "actor": "Chief", "event": "reset_rounds", "detail": note or "Reset round counter and reopened"})
                    elif human_steer:
                        next_r = cur_r + 1
                        if next_r > max_r:
                            max_r = min(15, next_r)
                        next_st = "running" if str(row["worktree_path"]).strip() else "queued"
                        hist.append(
                            {
                                "ts": now,
                                "actor": "Chief",
                                "event": "steered",
                                "detail": f"Steered R{next_r}/{max_r} ({new_agent}): {note or 'Continue adjustment'}",
                            }
                        )
                    elif cur_r >= max_r:
                        next_r = cur_r
                        next_st = "failed"
                        hist.append(
                            {
                                "ts": now,
                                "actor": "Chief",
                                "event": "circuit_breaker",
                                "detail": f"Reached max round R{cur_r}/{max_r}; halted downstream cascade. {note}".strip(),
                            }
                        )
                    else:
                        next_r = cur_r + 1
                        next_st = "running" if str(row["worktree_path"]).strip() else "queued"
                        hist.append(
                            {
                                "ts": now,
                                "actor": "Chief",
                                "event": "rework",
                                "detail": f"Sent back for R{next_r}/{max_r} ({new_agent}): {note or 'Adjust implementation'}",
                            }
                        )

                    conn.execute(
                        """
                        UPDATE collab_dag_tasks
                        SET status = ?, round_cur = ?, round_max = ?, assigned_agent = ?, review_note = ?, history_json = ?, updated_at = ?
                        WHERE task_id = ?
                        """,
                        (next_st, next_r, max_r, new_agent, note, json.dumps(hist, ensure_ascii=False), now, tid),
                    )
                    self._recompute_batch_cascades_locked(conn, str(row["batch_id"]), now)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.get_task_detail(tid)

    def accept_and_merge(self, *, home_dir: Path, task_id: str) -> dict[str, Any]:
        """Accept deliverable, merge isolated Git worktree back into target repo, and unlock downstream DAG nodes."""
        tid = worktree_ops.validate_task_id(task_id)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown task_id: {tid}")
                if str(row["status"]) == "accepted":
                    return self.get_task_detail(tid)
                wt_path = str(row["worktree_path"]).strip()
                wt_branch = str(row["worktree_branch"]).strip()
                repo_root = str(row["repo_root"]).strip()
                base_commit = str(row["base_commit"]).strip()
                t_title = str(row["title"])
                bid = str(row["batch_id"])
                ev_pre = json.loads(row["evidence_json"] or "{}")
                ws_sync = ev_pre.get("workspace_sync") if isinstance(ev_pre, dict) else None
                dirty_synced = bool(ws_sync.get("dirty_synced")) if isinstance(ws_sync, dict) else False
            finally:
                conn.close()

        merged_sha = ""
        merge_mode = "git_commit"
        applied_files: list[str] = []
        if wt_path and Path(wt_path).exists() and repo_root:
            mres = worktree_ops.merge_and_cleanup_worktree(
                home_dir=home_dir,
                repo_dir=Path(repo_root),
                task_id=tid,
                worktree_path=wt_path,
                worktree_branch=wt_branch,
                task_title=t_title,
                base_commit=base_commit,
                dirty_synced=dirty_synced,
                cleanup_after=True,
            )
            if not mres.get("ok"):
                err_msg = str(mres.get("error") or "Merge paused safely to protect your main project files.")
                conflict_files = [str(x) for x in (mres.get("conflict_files") or []) if str(x).strip()]
                now_err = time.time()
                with self._lock:
                    conn = self._connect()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        try:
                            r_err = conn.execute(
                                "SELECT evidence_json, history_json FROM collab_dag_tasks WHERE task_id = ?",
                                (tid,),
                            ).fetchone()
                            if r_err is not None:
                                ev_err = json.loads(r_err["evidence_json"] or "{}")
                                if not isinstance(ev_err, dict):
                                    ev_err = {}
                                dsha_err = hashlib.sha1(str(ev_err.get("diff_text") or "").encode("utf-8")).hexdigest()[:12]
                                ev_err["merge_status"] = {
                                    "conflict": True,
                                    "conflict_files": conflict_files,
                                    "message": err_msg,
                                    "diff_sha": dsha_err,
                                    "updated_at": now_err,
                                }
                                hist_err = json.loads(r_err["history_json"] or "[]")
                                hist_err.append(
                                    {
                                        "ts": now_err,
                                        "actor": "GemBridge",
                                        "event": "merge_paused",
                                        "detail": err_msg,
                                    }
                                )
                                conn.execute(
                                    "UPDATE collab_dag_tasks SET evidence_json = ?, history_json = ?, updated_at = ? WHERE task_id = ?",
                                    (
                                        json.dumps(ev_err, ensure_ascii=False),
                                        json.dumps(hist_err, ensure_ascii=False),
                                        now_err,
                                        tid,
                                    ),
                                )
                            conn.execute("COMMIT;")
                        except Exception:
                            conn.execute("ROLLBACK;")
                            raise
                    finally:
                        conn.close()
                raise CollabMergeConflictError(err_msg, conflict_files=conflict_files)
            merged_sha = str(mres.get("merged_commit") or "")
            merge_mode = str(mres.get("merge_mode") or "git_commit")
            applied_files = [str(x) for x in (mres.get("applied_files") or []) if str(x).strip()]

        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute(
                        "SELECT criteria_json, evidence_json, history_json FROM collab_dag_tasks WHERE task_id = ?",
                        (tid,),
                    ).fetchone()
                    if row is not None:
                        criteria = json.loads(row["criteria_json"] or "[]")
                        for c_item in criteria:
                            if isinstance(c_item, dict):
                                c_item["passed"] = True
                        ev_ok = json.loads(row["evidence_json"] or "{}")
                        if not isinstance(ev_ok, dict):
                            ev_ok = {}
                        ev_ok.pop("merge_status", None)
                        ev_ok["merge_result"] = {
                            "mode": merge_mode,
                            "applied_files": applied_files,
                            "merged_commit": merged_sha,
                            "merged_at": now,
                        }
                        hist = json.loads(row["history_json"] or "[]")
                        if merge_mode == "working_tree":
                            acc_detail = (
                                f"Merged {len(applied_files)} changed file(s) safely into working directory "
                                "(preserved uncommitted project edits) and pruned isolated worktree"
                            )
                        else:
                            acc_detail = f"Accepted & merged ({merged_sha[:7] or 'no-op'}) and pruned isolated worktree"
                        hist.append(
                            {
                                "ts": now,
                                "actor": "Chief",
                                "event": "accepted",
                                "detail": acc_detail,
                            }
                        )
                        conn.execute(
                            """
                            UPDATE collab_dag_tasks
                            SET status = 'accepted',
                                merged_commit = ?,
                                worktree_path = '',
                                criteria_json = ?,
                                evidence_json = ?,
                                history_json = ?,
                                updated_at = ?
                            WHERE task_id = ?
                            """,
                            (
                                merged_sha,
                                json.dumps(criteria, ensure_ascii=False),
                                json.dumps(ev_ok, ensure_ascii=False),
                                json.dumps(hist, ensure_ascii=False),
                                now,
                                tid,
                            ),
                        )
                        self._recompute_batch_cascades_locked(conn, bid, now)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.list_batches_and_active(batch_id=bid)

    def discard_task(self, *, home_dir: Path, task_id: str) -> dict[str, Any]:
        """Cleanly discard a task's isolated Git worktree without touching the target repository."""
        tid = worktree_ops.validate_task_id(task_id)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                if row is None:
                    raise KeyError(f"Unknown task_id: {tid}")
                bid = str(row["batch_id"])
                wt_path = str(row["worktree_path"]).strip()
                wt_branch = str(row["worktree_branch"]).strip()
                repo_root = str(row["repo_root"]).strip()
            finally:
                conn.close()

        if wt_path:
            worktree_ops.cleanup_task_worktree(
                home_dir=home_dir,
                repo_dir=repo_root,
                task_id=tid,
                worktree_path=wt_path,
                worktree_branch=wt_branch,
            )

        now = time.time()
        target_bid = bid
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    siblings = conn.execute(
                        "SELECT task_id, depends_json FROM collab_dag_tasks WHERE batch_id = ?",
                        (bid,),
                    ).fetchall()
                    has_dependents = any(
                        tid in (json.loads(s["depends_json"] or "[]"))
                        for s in siblings
                        if str(s["task_id"]) != tid
                    )
                    if len(siblings) <= 1:
                        conn.execute("DELETE FROM collab_dag_tasks WHERE batch_id = ?", (bid,))
                        conn.execute("DELETE FROM collab_dag_batches WHERE batch_id = ?", (bid,))
                        target_bid = ""
                    elif not has_dependents:
                        conn.execute("DELETE FROM collab_dag_tasks WHERE task_id = ?", (tid,))
                        self._recompute_batch_cascades_locked(conn, bid, now)
                    else:
                        row2 = conn.execute("SELECT history_json FROM collab_dag_tasks WHERE task_id = ?", (tid,)).fetchone()
                        hist = json.loads(row2["history_json"] or "[]") if row2 else []
                        hist.append({"ts": now, "actor": "Chief", "event": "discarded", "detail": "Discarded isolated worktree"})
                        conn.execute(
                            """
                            UPDATE collab_dag_tasks
                            SET status = 'failed', worktree_path = '', summary = 'Discarded by operator.', history_json = ?, updated_at = ?
                            WHERE task_id = ?
                            """,
                            (json.dumps(hist, ensure_ascii=False), now, tid),
                        )
                        self._recompute_batch_cascades_locked(conn, bid, now)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        res = self.list_batches_and_active(batch_id=target_bid)
        res["discarded_task_id"] = tid
        return res

    def clear_merged_tasks(self, *, home_dir: Path) -> dict[str, Any]:
        """Remove completed (`accepted`) tasks whose batches have no active dependent nodes."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    b_rows = conn.execute("SELECT batch_id FROM collab_dag_batches").fetchall()
                    removed = 0
                    for br in b_rows:
                        bid = str(br["batch_id"])
                        t_rows = conn.execute("SELECT task_id, status FROM collab_dag_tasks WHERE batch_id = ?", (bid,)).fetchall()
                        if not t_rows or all(str(r["status"]) == "accepted" for r in t_rows):
                            removed += len(t_rows)
                            conn.execute("DELETE FROM collab_dag_tasks WHERE batch_id = ?", (bid,))
                            conn.execute("DELETE FROM collab_dag_batches WHERE batch_id = ?", (bid,))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        res = self.list_batches_and_active()
        res["cleared_count"] = removed
        return res

    def delete_batch(self, *, home_dir: Path, batch_id: str) -> dict[str, Any]:
        bid = str(batch_id or "").strip()
        with self._lock:
            conn = self._connect()
            try:
                t_rows = conn.execute(
                    "SELECT task_id, repo_root, worktree_path, worktree_branch FROM collab_dag_tasks WHERE batch_id = ?",
                    (bid,),
                ).fetchall()
                for r in t_rows:
                    if str(r["worktree_path"]).strip():
                        worktree_ops.cleanup_task_worktree(
                            home_dir=home_dir,
                            repo_dir=str(r["repo_root"]),
                            task_id=str(r["task_id"]),
                            worktree_path=str(r["worktree_path"]),
                            worktree_branch=str(r["worktree_branch"]),
                        )
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute("DELETE FROM collab_dag_tasks WHERE batch_id = ?", (bid,))
                    conn.execute("DELETE FROM collab_dag_batches WHERE batch_id = ?", (bid,))
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.list_batches_and_active()

    def seed_showcase_demo_batch(self, *, home_dir: Path, lang: str = "zh") -> dict[str, Any]:
        """Create an interactive 6-node DAG showcase backed by a real local sandbox Git repository and real isolated worktrees."""
        demo_info = worktree_ops.ensure_demo_git_repo(home_dir)
        demo_root = Path(demo_info["repo_root"])
        base_sha = demo_info["head_sha"]
        is_zh = str(lang or "zh").lower().startswith("zh")

        batch_id = f"bat_demo_{secrets.token_hex(3)}"
        t1 = f"tsk_01_{secrets.token_hex(3)}"
        t2 = f"tsk_02_{secrets.token_hex(3)}"
        t3 = f"tsk_03_{secrets.token_hex(3)}"
        t4 = f"tsk_04_{secrets.token_hex(3)}"
        t5 = f"tsk_05_{secrets.token_hex(3)}"
        t6 = f"tsk_06_{secrets.token_hex(3)}"
        now = time.time()

        # Provision 3 genuine isolated Git worktrees with real code diffs & handoff files!
        wt1 = worktree_ops.create_task_worktree(home_dir=home_dir, repo_dir=demo_root, task_id=t1)
        worktree_ops.populate_demo_worktree_edits(home_dir=home_dir, task_id=t1, worktree_path=wt1["worktree_path"], variant="tokens")
        ev1 = worktree_ops.capture_objective_evidence(home_dir=home_dir, task_id=t1, worktree_path=wt1["worktree_path"], base_commit=base_sha)
        m1 = worktree_ops.merge_and_cleanup_worktree(
            home_dir=home_dir,
            repo_dir=demo_root,
            task_id=t1,
            worktree_path=wt1["worktree_path"],
            worktree_branch=wt1["worktree_branch"],
            task_title="Unify dark theme & hairline borders",
            cleanup_after=True,
        )
        post_t1_sha = str(m1.get("merged_commit") or base_sha)

        wt3 = worktree_ops.create_task_worktree(home_dir=home_dir, repo_dir=demo_root, task_id=t3)
        worktree_ops.populate_demo_worktree_edits(home_dir=home_dir, task_id=t3, worktree_path=wt3["worktree_path"], variant="collapsible_rail")
        ev3 = worktree_ops.capture_objective_evidence(home_dir=home_dir, task_id=t3, worktree_path=wt3["worktree_path"], base_commit=post_t1_sha)
        ev3["ai_review"] = {
            "verdict": "safe",
            "reviewer": "claude-code",
            "reviewer_label": "Claude Code (独立交叉裁判)" if is_zh else "Claude Code (Independent Judge)",
            "cross_checked": True,
            "headline": (
                "已按要求给左侧栏加上展开/收起按钮与键盘无障碍属性，只动了导航栏组件，未影响任何其他功能，可放心合并。"
                if is_zh
                else "Added accessible collapse toggle strictly inside the rail component with zero unintended side effects. Safe to merge."
            ),
            "what_changed": [
                "新增左侧导航栏展开 (224px) 与收起 (56px) 状态切换开关" if is_zh else "Added 56px/224px collapse toggle button to LeftRail",
            ],
            "risks": [
                "未触碰任何配置文件、密钥或删除原有页面逻辑" if is_zh else "No config, credential, or unrelated logic touched",
            ],
            "fix_prompt": "",
            "diff_sha": hashlib.sha1(str(ev3.get("diff_text") or "").encode("utf-8")).hexdigest()[:12],
            "reviewed_at": now,
        }

        wt5 = worktree_ops.create_task_worktree(home_dir=home_dir, repo_dir=demo_root, task_id=t5)
        worktree_ops.populate_demo_worktree_edits(home_dir=home_dir, task_id=t5, worktree_path=wt5["worktree_path"], variant="sandbox_audit")
        ev5 = worktree_ops.capture_objective_evidence(home_dir=home_dir, task_id=t5, worktree_path=wt5["worktree_path"], base_commit=post_t1_sha)
        ev5["ai_review"] = {
            "verdict": "caution",
            "reviewer": "codex",
            "reviewer_label": "Codex CLI (独立交叉裁判)" if is_zh else "Codex CLI (Independent Judge)",
            "cross_checked": True,
            "headline": (
                "路径校验逻辑本身已修好，但还没补一行针对空路径输入的防御判断，建议微调一下再合并。"
                if is_zh
                else "Path containment logic is fixed, but empty-string input handling is missing; consider one quick tweak before merging."
            ),
            "what_changed": [
                "改用严格真实路径解析拦截同名目录越权访问" if is_zh else "Switched to strict Path.resolve() parent containment check",
            ],
            "risks": [
                "当传入空字符串路径时可能直接抛出异常而非返回 False" if is_zh else "Empty target string may raise an exception instead of returning False",
            ],
            "fix_prompt": (
                "给 verify_sandbox_path 补上空字符串与异常兜底判断，传入空路径时安全返回 False"
                if is_zh
                else "Add empty-string guard in verify_sandbox_path so blank inputs safely return False"
            ),
            "diff_sha": hashlib.sha1(str(ev5.get("diff_text") or "").encode("utf-8")).hexdigest()[:12],
            "reviewed_at": now,
        }

        nodes = [
            {
                "task_id": t1,
                "ord": 0,
                "title": "统一暗色主题与细边框" if is_zh else "Unify dark theme & hairline borders",
                "goal": "统一暗色画布背景、卡片表面色阶与 1px 细分隔线。" if is_zh else "Unify obsidian canvas background, card surface ramp, and 1px hairline borders.",
                "criteria": [{"text": "统一暗色背景、卡片和分隔线的色阶 (src/index.css)" if is_zh else "Unify dark palette tokens in src/index.css", "passed": True}],
                "depends": [],
                "status": "accepted",
                "dispatcher": "Gemini Sentinel",
                "agent": "claude-code",
                "claimed_by": "claude-code",
                "round_cur": 1,
                "wt_path": "",
                "wt_branch": f"gembridge/{t1}",
                "base_sha": base_sha,
                "head_sha": ev1["head_commit"],
                "merged_sha": post_t1_sha,
                "verify_cmd": "git status --short",
                "verify_rc": 0,
                "verify_out": "0 errors, CSS tokens & TaskCard hairline border verified.",
                "summary": "统一了暗色背景、卡片和分隔线的色阶，并输出了设计令牌交接文档。" if is_zh else "Unified dark background, card ramp, and hairline border tokens.",
                "question": "",
                "evidence": ev1,
            },
            {
                "task_id": t2,
                "ord": 1,
                "title": "补齐本地 Agent 回环接入探针" if is_zh else "Add local agent loopback probe",
                "goal": "自动识别本机已安装的 Antigravity、Claude Code、Codex 与 Cursor。" if is_zh else "Auto-detect local Antigravity, Claude Code, Codex, and Cursor.",
                "criteria": [{"text": "零凭据读取完成本机二进制与目录探测" if is_zh else "Zero-credential binary & install path probe", "passed": True}],
                "depends": [],
                "status": "accepted",
                "dispatcher": "Gemini Sentinel",
                "agent": "antigravity",
                "claimed_by": "antigravity",
                "round_cur": 1,
                "wt_path": "",
                "wt_branch": f"gembridge/{t2}",
                "base_sha": base_sha,
                "head_sha": post_t1_sha,
                "merged_sha": post_t1_sha,
                "verify_cmd": "python -m unittest",
                "verify_rc": 0,
                "verify_out": "Ran 5 loopback agent discovery checks in 0.04s - OK",
                "summary": "已完成 127.0.0.1 回环 MCP 接入面板探针。" if is_zh else "Completed 127.0.0.1 loopback MCP connector probe.",
                "question": "",
                "evidence": {"changed_files": [], "handoff_files": [], "total_additions": 0, "total_deletions": 0},
            },
            {
                "task_id": t3,
                "ord": 2,
                "title": "实现可折叠导航栏" if is_zh else "Implement collapsible navigation rail",
                "goal": "基于新暗色细边框规范，实现支持键盘无障碍切换的可折叠左侧栏。" if is_zh else "Implement keyboard-accessible collapsible left navigation rail.",
                "criteria": [{"text": "折叠态 56px / 展开态 224px 且不遮挡角标" if is_zh else "56px collapsed / 224px expanded without clipping badges", "passed": True}],
                "depends": [t1],
                "status": "review",
                "dispatcher": "Gemini Sentinel",
                "agent": "codex",
                "claimed_by": "codex",
                "round_cur": 2,
                "wt_path": wt3["worktree_path"],
                "wt_branch": wt3["worktree_branch"],
                "base_sha": post_t1_sha,
                "head_sha": ev3["head_commit"],
                "merged_sha": "",
                "verify_cmd": "git diff --stat",
                "verify_rc": 0,
                "verify_out": "src/rail.tsx | 11 +++++++++--\n1 file changed, 9 insertions(+), 2 deletions(-)",
                "summary": "已在独立 Worktree 完成可折叠左栏与无障碍按钮，请审阅真实行级 Diff 并点击验收合并！" if is_zh else "Implemented collapsible rail in isolated worktree. Inspect live Git diff and click Accept & Merge!",
                "question": "",
                "evidence": ev3,
            },
            {
                "task_id": t4,
                "ord": 3,
                "title": "确认多客户端任务认领展示策略" if is_zh else "Confirm multi-client claim display policy",
                "goal": "对齐多个本地 Agent 同时在线时的默认派单亲和度。" if is_zh else "Align dispatch affinity when multiple local agents are online.",
                "criteria": [{"text": "确认指派 Agent 忙碌时是否允许其他空闲 Agent 抢单" if is_zh else "Confirm fallback claim policy when target agent is busy", "passed": False}],
                "depends": [t1, t2],
                "status": "waiting_input",
                "dispatcher": "Gemini Sentinel",
                "agent": "claude-code",
                "claimed_by": "claude-code",
                "round_cur": 1,
                "wt_path": "",
                "wt_branch": "",
                "base_sha": post_t1_sha,
                "head_sha": post_t1_sha,
                "merged_sha": "",
                "verify_cmd": "",
                "verify_rc": None,
                "verify_out": "",
                "summary": "",
                "question": "当指定给 Claude Code 的任务超过 15 分钟未认领时，是否允许空闲的 Codex 自动接管，还是保持严格锁单？" if is_zh else "If a Claude Code task stays unclaimed for 15 min, should idle Codex auto-claim it or keep strict affinity?",
                "evidence": {},
            },
            {
                "task_id": t5,
                "ord": 4,
                "title": "复核沙箱路径隔离边界" if is_zh else "Audit sandbox path containment boundary",
                "goal": "修复前缀字符串匹配绕过漏洞，强制使用 Path.resolve() 校验父目录包含关系。" if is_zh else "Replace string startswith check with strict Path.resolve() containment.",
                "criteria": [{"text": "拦截同名兄弟目录前缀逃逸 (src/sandbox_guard.py)" if is_zh else "Block sibling prefix traversal in src/sandbox_guard.py", "passed": True}],
                "depends": [t2],
                "status": "running",
                "dispatcher": "Gemini Sentinel",
                "agent": "antigravity",
                "claimed_by": "antigravity",
                "round_cur": 1,
                "wt_path": wt5["worktree_path"],
                "wt_branch": wt5["worktree_branch"],
                "base_sha": post_t1_sha,
                "head_sha": ev5["head_commit"],
                "merged_sha": "",
                "verify_cmd": "python -c \"import src.sandbox_guard; print('guard_ok')\"",
                "verify_rc": None,
                "verify_out": "",
                "summary": "已在安全副本完成路径边界加固，可直接在右侧审阅红绿代码对比并一键合并。" if is_zh else "Completed path containment hardening in safe isolated copy; ready for inline diff review and merge.",
                "question": "",
                "evidence": ev5,
            },
            {
                "task_id": t6,
                "ord": 5,
                "title": "六语界面与发布前全量预检" if is_zh else "Six-locale & pre-release gate check",
                "goal": "等待上游 3 个分支全部验收合并后，统一跑六语键对齐与打包门禁。" if is_zh else "Run 6-locale key parity and packaging gates once all 3 upstream branches merge.",
                "criteria": [{"text": "上游节点全部合并后自动解锁" if is_zh else "Auto-unlocks once all 3 upstream dependencies are accepted", "passed": False}],
                "depends": [t3, t4, t5],
                "status": "blocked_dep",
                "dispatcher": "Gemini Sentinel",
                "agent": "codex",
                "claimed_by": "",
                "round_cur": 1,
                "wt_path": "",
                "wt_branch": "",
                "base_sha": "",
                "head_sha": "",
                "merged_sha": "",
                "verify_cmd": "python -m unittest",
                "verify_rc": None,
                "verify_out": "",
                "summary": "",
                "question": "",
                "evidence": {},
            },
        ]

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        """
                        INSERT INTO collab_dag_batches (
                            batch_id, title, scope, repo_hint, repo_root,
                            created_by, trust_tier, is_demo, created_at, updated_at
                        ) VALUES (?, ?, 'global', '_demo', ?, 'Gemini Sentinel', 'human', 1, ?, ?)
                        """,
                        (
                            batch_id,
                            "v0.13.0 协作工作台沙盒演练" if is_zh else "v0.13.0 Workbench Sandbox Walkthrough",
                            str(demo_root),
                            now,
                            now,
                        ),
                    )
                    for nd in nodes:
                        hist = [
                            {
                                "ts": now - 180 + nd["ord"] * 20,
                                "actor": nd["dispatcher"],
                                "event": "dispatched",
                                "detail": f"Assigned to {nd['agent']} (R{nd['round_cur']}/3)",
                            }
                        ]
                        conn.execute(
                            """
                            INSERT INTO collab_dag_tasks (
                                task_id, batch_id, ord, title, goal, criteria_json, depends_json,
                                status, dispatcher, assigned_agent, claimed_by, round_cur, round_max,
                                repo_root, worktree_path, worktree_branch, target_branch,
                                base_commit, head_commit, merged_commit,
                                verify_cmd, verify_exit_code, verify_output,
                                summary, question, evidence_json, history_json, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 3, ?, ?, ?, 'main', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                nd["task_id"],
                                batch_id,
                                nd["ord"],
                                nd["title"],
                                nd["goal"],
                                json.dumps(nd["criteria"], ensure_ascii=False),
                                json.dumps(nd["depends"]),
                                nd["status"],
                                nd["dispatcher"],
                                nd["agent"],
                                nd["claimed_by"],
                                nd["round_cur"],
                                str(demo_root),
                                nd["wt_path"],
                                nd["wt_branch"],
                                nd["base_sha"],
                                nd["head_sha"],
                                nd["merged_sha"],
                                nd["verify_cmd"],
                                nd["verify_rc"],
                                nd["verify_out"],
                                nd["summary"],
                                nd["question"],
                                json.dumps(nd["evidence"], ensure_ascii=False),
                                json.dumps(hist, ensure_ascii=False),
                                now,
                                now,
                            ),
                        )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return self.list_batches_and_active(batch_id=batch_id)
