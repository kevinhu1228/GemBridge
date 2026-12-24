"""First-principles UX regression & E2E tests for GemBridge v0.13.1 Collab Mode, Dirty-Repo Worktrees, Live Phases & Doctor."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from typing import Any

from gateway import (
    collab_dag,
    collab_runner,
    collab_store,
    doctor,
    task_gateway,
    ui_bridge,
    worktree_ops,
)
from gateway.routes import build_rest_routes

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ASSETS_DIR = REPO_ROOT / "gateway" / "ui_assets"
LOCALES_DIR = UI_ASSETS_DIR / "locales"
EXPECTED_LOCALES: tuple[str, ...] = ("en", "zh", "zh-TW", "ja", "es", "ko")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: str = "",
    headers: list[tuple[bytes, bytes]] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw_body = json.dumps(json_body, ensure_ascii=False).encode("utf-8") if json_body is not None else b""
    hdrs = list(headers or [])
    hdrs.append((b"host", b"127.0.0.1:8787"))
    if json_body is not None:
        hdrs.append((b"content-type", b"application/json"))
        hdrs.append((b"content-length", str(len(raw_body)).encode("ascii")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": hdrs,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status_code = 500
    chunks: list[bytes] = []

    async def _recv() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    txt = b"".join(chunks).decode("utf-8", errors="replace")
    try:
        parsed = json.loads(txt) if txt.strip() else {}
    except json.JSONDecodeError:
        parsed = {"_raw": txt}
    return status_code, parsed


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    (repo_dir / "app.py").write_text(
        "def calc(a: int, b: int) -> int:\n"
        "    return a + b\n\n"
        "def footer() -> str:\n"
        "    return 'v1'\n",
        encoding="utf-8",
    )
    (repo_dir / "obsolete.txt").write_text("remove me\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
        text=True,
    )
    return head.stdout.strip()


class TestCollabFirstPrinciplesUxV0131(unittest.TestCase):
    def test_01_dirty_repo_worktree_sync_clean_diff_isolation_and_safe_working_tree_merge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_dirty_ux_") as td:
            root = Path(td).resolve()
            ws = root / "project"
            home = root / "home"
            home.mkdir()
            init_head = _init_git_repo(ws)

            # Simulate real-world dirty working directory:
            # 1) User has uncommitted bug in app.py
            (ws / "app.py").write_text(
                "def calc(a: int, b: int) -> int:\n"
                "    return a - b  # oops uncommitted local bug!\n\n"
                "def footer() -> str:\n"
                "    return 'v1'\n",
                encoding="utf-8",
            )
            # 2) User has unrelated uncommitted WIP file + untracked helper + deleted obsolete.txt
            (ws / "wip_notes.py").write_text("WIP_FLAG = True\n", encoding="utf-8")
            (ws / "new_helper.py").write_text("def bonus() -> int:\n    return 10\n", encoding="utf-8")
            (ws / "obsolete.txt").unlink()

            dirty_st = worktree_ops.inspect_repo_dirty_state(ws)
            self.assertTrue(dirty_st["is_dirty"])
            self.assertIn("app.py", dirty_st["dirty_files"])
            self.assertIn("wip_notes.py", dirty_st["dirty_files"])
            self.assertIn("new_helper.py", dirty_st["untracked_files"])
            self.assertIn("obsolete.txt", dirty_st["deleted_files"])

            tok = "tok_ux_" + secrets.token_hex(20)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            ctx = app.state.ctx
            csrf = ui_bridge._extract_local_ui_csrf(app.routes)
            ui_hdrs = [
                (b"origin", b"http://127.0.0.1:8787"),
                (b"x-gembridge-ui-csrf", csrf.encode("ascii")),
            ]
            try:
                async def _flow() -> None:
                    # 1. GET /_local/api/collab/dag exposes active_repo_dirty metadata without adding routes
                    st_dag, dag0 = await _asgi_request(app, "GET", "/_local/api/collab/dag")
                    self.assertEqual(st_dag, 200, dag0)
                    self.assertTrue(dag0["active_repo_dirty"]["is_dirty"])
                    self.assertGreaterEqual(dag0["active_repo_dirty"]["dirty_count"], 3)

                    # 2. Dispatch a 2-step sequential DAG on the dirty repo
                    st_b, b_res = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={
                            "title": "Fix uncommitted calc bug",
                            "repo_hint": ".",
                            "tasks": [
                                {"id": "step1", "title": "Fix calc() using new_helper", "assigned_agent": "codex"},
                                {"id": "step2", "title": "Add downstream docstring", "depends_on": ["step1"]},
                            ],
                        },
                    )
                    self.assertEqual(st_b, 200, b_res)
                    t1_id = b_res["tasks"][0]["task_id"]
                    t2_id = b_res["tasks"][1]["task_id"]

                    # 3. Provision isolated worktree for step1 -> must include uncommitted app.py & new_helper.py!
                    st_c, c_res = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t1_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "start_worktree", "agent": "codex"},
                    )
                    self.assertEqual(st_c, 200, c_res)
                    wt1 = Path(c_res["task"]["worktree_path"])
                    self.assertIn("oops uncommitted local bug", (wt1 / "app.py").read_text(encoding="utf-8"))
                    self.assertTrue((wt1 / "new_helper.py").is_file())
                    self.assertFalse((wt1 / "obsolete.txt").exists())

                    # Worker fixes ONLY app.py inside wt1
                    (wt1 / "app.py").write_text(
                        "from new_helper import bonus\n\n"
                        "def calc(a: int, b: int) -> int:\n"
                        "    return a + b + bonus()\n\n"
                        "def footer() -> str:\n"
                        "    return 'v1'\n",
                        encoding="utf-8",
                    )

                    # 4. Capture evidence -> diff MUST ONLY contain app.py (NOT wip_notes.py or new_helper.py!)
                    st_ev, ev_res = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t1_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "capture_evidence", "summary": "Fixed calc() with bonus()"},
                    )
                    self.assertEqual(st_ev, 200, ev_res)
                    tk1_ev = ev_res["task"]["evidence"]
                    changed_paths = [f["path"] for f in tk1_ev["changed_files"]]
                    self.assertEqual(changed_paths, ["app.py"])
                    self.assertTrue(tk1_ev["workspace_sync"]["dirty_synced"])
                    self.assertEqual(tk1_ev["workspace_sync"]["overlapping_dirty_files"], ["app.py"])

                    # 5. Merge step1 back into dirty main workspace -> app.py updated, wip_notes.py untouched, HEAD not polluted!
                    st_m, m_res = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t1_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "accept"},
                    )
                    self.assertEqual(st_m, 200, m_res)
                    self.assertIn("a + b + bonus()", (ws / "app.py").read_text(encoding="utf-8"))
                    self.assertEqual((ws / "wip_notes.py").read_text(encoding="utf-8"), "WIP_FLAG = True\n")
                    head_after = subprocess.run(
                        ["git", "rev-parse", "HEAD"], cwd=str(ws), check=True, capture_output=True, text=True
                    ).stdout.strip()
                    self.assertEqual(head_after, init_head, "Dirty working-tree merge must not sweep unrelated WIP into a commit")

                    # 6. Downstream step2 unlocks and sees step1's merged working-tree edits!
                    st_c2, c2_res = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t2_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "start_worktree", "agent": "codex"},
                    )
                    self.assertEqual(st_c2, 200, c2_res)
                    wt2 = Path(c2_res["task"]["worktree_path"])
                    self.assertIn("a + b + bonus()", (wt2 / "app.py").read_text(encoding="utf-8"))

                    # 7. Simulate overlapping edit on step2 -> HTTP 409 merge_conflict with conflict_files
                    (wt2 / "app.py").write_text(
                        (wt2 / "app.py").read_text(encoding="utf-8").replace("'v1'", "'wt_v2'"),
                        encoding="utf-8",
                    )
                    await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t2_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "capture_evidence", "summary": "Updated footer"},
                    )
                    (ws / "app.py").write_text(
                        (ws / "app.py").read_text(encoding="utf-8").replace("'v1'", "'user_local_v9'"),
                        encoding="utf-8",
                    )
                    st_cf, cf_res = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t2_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "accept"},
                    )
                    self.assertEqual(st_cf, 409, cf_res)
                    self.assertEqual(cf_res.get("error_code"), "merge_conflict")
                    self.assertEqual(cf_res.get("conflict_files"), ["app.py"])
                    self.assertIn("app.py", cf_res.get("error", ""))

                asyncio.run(_flow())
            finally:
                ctx.collab_runner.stop_all()
                ctx.notify_hub.close_all()
                ctx.procs.close_all()
                if ctx.memory is not None:
                    ctx.memory.close()
                if ctx.collab is not None:
                    ctx.collab.close()
                ctx.close_loggers()

    def test_02_three_way_non_overlapping_merge_vs_overlapping_conflict_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_conflict_ux_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)

            # Start with uncommitted edit in app.py
            (ws / "app.py").write_text(
                "def calc(a: int, b: int) -> int:\n"
                "    return a + b\n\n"
                "# middle spacer\n"
                "# line 5\n"
                "# line 6\n"
                "# line 7\n\n"
                "def footer() -> str:\n"
                "    return 'local_dirty_v1'\n",
                encoding="utf-8",
            )

            store = collab_store.CollabStore(home / "collab.db")
            try:
                # Case A: Non-overlapping concurrent edit while worker ran -> 3-way merge succeeds cleanly!
                b1 = store.dag.create_batch_with_tasks(
                    home_dir=home,
                    workspace_root=ws,
                    title="3-way non-overlapping merge",
                    tasks=[{"id": "t1", "title": "Update calc()"}],
                )
                tid1 = b1["tasks"][0]["task_id"]
                c1 = store.dag.claim_task(home_dir=home, task_id=tid1, worker_agent="codex")
                wt1 = Path(c1["task"]["worktree_path"])
                # Worker edits top function calc()
                (wt1 / "app.py").write_text(
                    "def calc(a: int, b: int) -> int:\n"
                    "    return (a + b) * 2\n\n"
                    "# middle spacer\n"
                    "# line 5\n"
                    "# line 6\n"
                    "# line 7\n\n"
                    "def footer() -> str:\n"
                    "    return 'local_dirty_v1'\n",
                    encoding="utf-8",
                )
                store.dag.submit_for_review(home_dir=home, task_id=tid1, summary="Doubled calc")
                # Meanwhile user edits bottom function footer() in main repo!
                (ws / "app.py").write_text(
                    "def calc(a: int, b: int) -> int:\n"
                    "    return a + b\n\n"
                    "# middle spacer\n"
                    "# line 5\n"
                    "# line 6\n"
                    "# line 7\n\n"
                    "def footer() -> str:\n"
                    "    return 'user_concurrent_v2'\n",
                    encoding="utf-8",
                )
                store.dag.accept_and_merge(home_dir=home, task_id=tid1)
                merged_text = (ws / "app.py").read_text(encoding="utf-8")
                self.assertIn("(a + b) * 2", merged_text)
                self.assertIn("'user_concurrent_v2'", merged_text)

                # Case B: Overlapping concurrent edit on same line -> safe pause, plain-language message, worktree intact!
                b2 = store.dag.create_batch_with_tasks(
                    home_dir=home,
                    workspace_root=ws,
                    title="Overlapping conflict pause",
                    tasks=[{"id": "t2", "title": "Change calc multiplier"}],
                )
                tid2 = b2["tasks"][0]["task_id"]
                c2 = store.dag.claim_task(home_dir=home, task_id=tid2, worker_agent="codex")
                wt2 = Path(c2["task"]["worktree_path"])
                (wt2 / "app.py").write_text(
                    merged_text.replace("(a + b) * 2", "(a + b) * 99"),
                    encoding="utf-8",
                )
                store.dag.submit_for_review(home_dir=home, task_id=tid2, summary="99x multiplier")

                user_latest = merged_text.replace("(a + b) * 2", "(a + b) * 777")
                (ws / "app.py").write_text(user_latest, encoding="utf-8")

                with self.assertRaises(collab_dag.CollabMergeConflictError) as cm:
                    store.dag.accept_and_merge(home_dir=home, task_id=tid2)
                self.assertEqual(cm.exception.conflict_files, ["app.py"])
                self.assertIn("app.py", str(cm.exception))
                self.assertIn("untouched", str(cm.exception))
                # Main repo file MUST remain 100% untouched and isolated worktree MUST stay intact!
                self.assertEqual((ws / "app.py").read_text(encoding="utf-8"), user_latest)
                self.assertTrue(wt2.is_dir())
                det2 = store.dag.get_task_detail(tid2, home_dir=home)["task"]
                self.assertEqual(det2["status"], "review")
                self.assertTrue(det2["evidence"]["merge_status"]["conflict"])
                self.assertEqual(det2["evidence"]["merge_status"]["conflict_files"], ["app.py"])
            finally:
                store.close()

        # Also unit-test raw git merge stderr translation
        msg_raw, files_raw = worktree_ops.translate_git_merge_error(
            "error: Your local changes to the following files would be overwritten by merge:\n"
            "\tsrc/auth.py\n"
            "\tsrc/db.py\n"
            "Please commit your changes or stash them before you merge.\nAborting"
        )
        self.assertEqual(files_raw, ["src/auth.py", "src/db.py"])
        self.assertIn("src/auth.py, src/db.py", msg_raw)

    def test_03_live_phase_transitions_single_cli_honesty_resume_summary_and_doctor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_phases_ux_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            (home / "state").mkdir(parents=True)
            _init_git_repo(ws)

            # Mock MCP patch worker that triggers Turn-1 verify fail -> self_healing -> pass, plus AI Judge
            mock_srv = home / "mock_phase_worker.py"
            mock_srv.write_text(
                "import json, sys, time\n"
                "turn = 0\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    msg = json.loads(s)\n"
                "    mid = msg.get('id')\n"
                "    if mid is None:\n"
                "        continue\n"
                "    method = msg.get('method')\n"
                "    if method == 'initialize':\n"
                "        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'm', 'version': '1.0'}}\n"
                "    elif method == 'tools/call':\n"
                "        turn += 1\n"
                "        time.sleep(0.06)\n"
                "        if turn == 1:\n"
                "            rep = '````text\\n<<<WRITE: app.py>>>\\ndef calc(a: int, b: int) -> int:\\n    return 0\\n<<<END>>>\\n````'\n"
                "        else:\n"
                "            rep = '````text\\n<<<WRITE: app.py>>>\\ndef calc(a: int, b: int) -> int:\\n    return 42\\n<<<END>>>\\n<<<SUMMARY>>>\\n- Repaired calc.\\n<<<END>>>\\n````'\n"
                "        res = {'content': [{'type': 'text', 'text': rep}], 'structuredContent': {'ok': True, 'reply': rep}}\n"
                "    else:\n"
                "        res = {}\n"
                "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': mid, 'result': res}) + '\\n')\n"
                "    sys.stdout.flush()\n",
                encoding="utf-8",
            )
            (home / "collab_workers.json").write_text(
                json.dumps(
                    {
                        "workers": [
                            {
                                "id": "solo-worker",
                                "label": "Solo Worker",
                                "command": sys.executable,
                                "args": ["-u", str(mock_srv)],
                                "tool": "ask",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            store = collab_store.CollabStore(home / "state" / "collab.db")
            seen_phases: list[str] = []
            seen_lock = threading.Lock()
            runner_ref: list[collab_runner.CollabAutoRunner] = []
            target_tid: list[str] = []

            def _on_notify(_topic: str) -> None:
                if not runner_ref or not target_tid:
                    return
                snap = runner_ref[0].get_run_snapshot(target_tid[0], include_output=False)
                if snap and snap.get("phase"):
                    with seen_lock:
                        if not seen_phases or seen_phases[-1] != snap["phase"]:
                            seen_phases.append(str(snap["phase"]))

            def _fake_judge(task_d: dict[str, Any], _diff: str, _pref: str) -> dict[str, Any]:
                time.sleep(0.06)
                return {
                    "verdict": "safe",
                    "reviewer": "solo-worker",
                    "reviewer_label": "Solo Worker",
                    "cross_checked": False,
                    "headline": "Clean-room read-only check passed.",
                    "what_changed": ["Updated calc() to return 42"],
                    "risks": [],
                    "fix_prompt": "",
                }

            runner = collab_runner.CollabAutoRunner(notify_fn=_on_notify, review_override=_fake_judge)
            runner_ref.append(runner)
            try:
                store.dag.update_cockpit_prefs(home_dir=home, workspace_root=ws, auto_ai_review=True)
                batch = store.dag.create_batch_with_tasks(
                    home_dir=home,
                    workspace_root=ws,
                    title="Live Phase Pipeline",
                    tasks=[
                        {
                            "id": "t1",
                            "title": "Return 42",
                            "assigned_agent": "solo-worker",
                            "verify_cmd": f'"{sys.executable}" -c "import app; assert app.calc(1, 2) == 42"',
                        }
                    ],
                )
                tid = batch["tasks"][0]["task_id"]
                target_tid.append(tid)

                # Verify /v1/collab/resume bundle exposes queued DAG task before start
                res_before = store.get_resume_bundle()
                self.assertEqual(res_before["dag_summary"]["queued_count"], 1)

                runner.start_task_run(dag_mgr=store.dag, home_dir=home, task_id=tid)
                for _ in range(100):
                    snap = runner.get_run_snapshot(tid, include_output=False)
                    if snap and snap["status"] in ("succeeded", "failed", "stopped"):
                        break
                    time.sleep(0.08)

                final_snap = runner.get_run_snapshot(tid, include_output=False)
                assert final_snap is not None
                self.assertEqual(final_snap["status"], "succeeded", final_snap)
                self.assertEqual(final_snap["phase"], "completed")
                self.assertGreater(final_snap["phase_started_at"], 0)
                for expected_ph in ("worktree_prep", "worker_running", "verifying", "self_healing", "judging", "completed"):
                    self.assertIn(expected_ph, seen_phases, f"Missing live phase {expected_ph!r} in {seen_phases}")

                # Verify single-engine clean-room honesty metadata on saved ai_review
                det = store.dag.get_task_detail(tid, home_dir=home)["task"]
                ai_rev = det["evidence"]["ai_review"]
                self.assertFalse(ai_rev["cross_checked"])
                self.assertEqual(ai_rev["review_mode"], "clean_room_same_engine")

                # Verify select_independent_reviewer with only 1 engine installed sets cross_checked=False
                with mock.patch.object(collab_runner, "_find_cli_binary", return_value=""):
                    j_eng, _, _, cross_ok = collab_runner.select_independent_reviewer("solo-worker", home_dir=home)
                    self.assertEqual(j_eng, "solo-worker")
                    self.assertFalse(cross_ok)

                # Verify gembridge doctor reports collab.readiness & state.integrity collab_db cleanly with zero secret leak
                secret_tok = "tok_doc_" + secrets.token_hex(24)
                (home / "gateway.env").write_text(
                    f"TASK_GATEWAY_TOKEN={secret_tok}\nTASK_GATEWAY_WORKSPACE_ROOT={ws}\n",
                    encoding="utf-8",
                )
                with mock.patch.object(collab_runner, "_find_cli_binary", return_value=""):
                    rep = doctor.collect_doctor_report(home_dir=home, live=False)
                raw_rep = json.dumps(rep, ensure_ascii=False)
                self.assertNotIn(secret_tok, raw_rep)
                by_id = {c["id"]: c for c in rep["checks"]}
                self.assertIn("collab.readiness", by_id)
                self.assertEqual(by_id["collab.readiness"]["status"], "pass")
                self.assertEqual(by_id["collab.readiness"]["meta"]["mode"], "clean_room_single_cli")
                self.assertEqual(by_id["state.integrity"]["meta"]["collab_db"]["status"], "ok")
            finally:
                runner.stop_all()
                store.close()

    def test_04_route_budget_six_locale_parity_zero_em_dashes_and_js_syntax(self) -> None:
        # 1. 46 REST routes / 44 handlers invariant
        with tempfile.TemporaryDirectory(prefix="gb_route_inv_") as td:
            root = Path(td).resolve()
            ws, home = root / "ws", root / "home"
            ws.mkdir()
            home.mkdir()
            tok = "tok_inv_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            ctx = app.state.ctx
            try:
                routes, handlers = build_rest_routes(ctx)
                self.assertEqual(len(routes), 46)
                self.assertEqual(len(handlers), 44)
            finally:
                ctx.notify_hub.close_all()
                ctx.procs.close_all()
                if ctx.memory is not None:
                    ctx.memory.close()
                if ctx.collab is not None:
                    ctx.collab.close()
                ctx.close_loggers()

        # 2. node --check gateway/ui_assets/app.js
        node = shutil.which("node")
        if node:
            res = subprocess.run(
                [node, "--check", str(UI_ASSETS_DIR / "app.js")],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

        # 3. 6-locale deep parity, placeholder parity, required v0.13.1 Collab UX keys, and ZERO em-dashes (\u2014)
        for p in sorted(UI_ASSETS_DIR.rglob("*")):
            if p.is_file():
                self.assertNotIn("\u2014", p.read_text(encoding="utf-8"), f"Em-dash found in {p.name}")
        for py_name in ("worktree_ops.py", "collab_dag.py", "collab_runner.py", "collab_store.py", "doctor.py", "ui_bridge.py"):
            py_txt = (REPO_ROOT / "gateway" / py_name).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", py_txt, f"Em-dash found in gateway/{py_name}")

        locales: dict[str, dict[str, Any]] = {}
        for code in EXPECTED_LOCALES:
            locales[code] = json.loads((LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))

        required_cw_keys = (
            "dirtyRepoPill",
            "dirtySyncOverlapNote",
            "dirtySyncBaseNote",
            "mergeConflictTitle",
            "mergeConflictHint",
            "phasePrep",
            "phaseWorker",
            "phaseVerify",
            "phaseSelfHeal",
            "phaseJudge",
            "stageStepCopy",
            "stageStepEdit",
            "stageStepVerify",
            "stageStepJudge",
            "stageDescPrep",
            "stageDescWorker",
            "stageDescVerify",
            "stageDescSelfHeal",
            "stageDescJudge",
            "cleanRoomBadge",
            "singleCliJudgeNote",
            "judgeSingleCliDesc",
            "judgeNoCliDesc",
            "toastQueuedForChat",
            "chatDirectQueuedHint",
            "toastMergedWorkingTree",
        )
        base_cw = locales["en"]["cw"]
        for req_k in required_cw_keys:
            self.assertIn(req_k, base_cw, f"Missing cw.{req_k} in en.json")

        for code in EXPECTED_LOCALES:
            cw_map = locales[code]["cw"]
            self.assertEqual(set(base_cw.keys()), set(cw_map.keys()), f"cw key mismatch in {code}.json")
            for k, en_v in base_cw.items():
                if isinstance(en_v, str):
                    self.assertEqual(
                        set(_PLACEHOLDER_RE.findall(en_v)),
                        set(_PLACEHOLDER_RE.findall(cw_map[k])),
                        f"Placeholder mismatch in {code}.json cw.{k}",
                    )

    def test_05_node_dom_runtime_dirty_pill_live_stage_conflict_card_and_judge_modes(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not found on PATH")

        locales_bundle = {
            code: json.loads((LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
            for code in EXPECTED_LOCALES
        }
        i18n_js = (UI_ASSETS_DIR / "i18n.js").read_text(encoding="utf-8")
        app_js = (UI_ASSETS_DIR / "app.js").read_text(encoding="utf-8")

        harness = r"""
const assert = require("assert");
const byId = new Map();
const allEls = [];

class FakeClassList {
  constructor(el) { this._el = el; }
  _set() { return new Set(String(this._el.className || "").split(/\s+/).filter(Boolean)); }
  _save(s) { this._el.className = Array.from(s).join(" "); }
  add(...cs) { const s = this._set(); cs.forEach(c => s.add(c)); this._save(s); }
  remove(...cs) { const s = this._set(); cs.forEach(c => s.delete(c)); this._save(s); }
  toggle(c, force) {
    const s = this._set();
    const next = force === undefined ? !s.has(c) : !!force;
    if (next) s.add(c); else s.delete(c);
    this._save(s);
    return next;
  }
  contains(c) { return this._set().has(c); }
}

class FakeEl {
  constructor(tag, id) {
    this.tagName = tag.toUpperCase();
    this.id = id || "";
    this.className = "";
    this.classList = new FakeClassList(this);
    this.dataset = {};
    this.attributes = {};
    this.hidden = false;
    this.open = false;
    this.disabled = false;
    this.value = "";
    this.placeholder = "";
    this.title = "";
    this.textContent = "";
    this._innerHTML = "";
    this.style = {};
    this.options = [];
    this.children = [];
    this.parentElement = null;
    if (this.id) byId.set(this.id, this);
    allEls.push(this);
  }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(v) { this._innerHTML = String(v || ""); }
  appendChild(child) { child.parentElement = this; this.children.push(child); return child; }
  replaceChildren(...nodes) { this.children = []; nodes.forEach(n => this.appendChild(n)); }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener() {}
  focus() {}
  select() {}
  scrollIntoView() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
  contains() { return false; }
  closest() { return null; }
  getBoundingClientRect() { return { width: 900, height: 600 }; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
}

const storage = new Map([["gembridge-lang", "en"], ["gembridge-view", "collab"]]);
global.localStorage = {
  getItem: k => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: k => storage.delete(k)
};
Object.defineProperty(global, "navigator", {
  value: { languages: ["en-US"], language: "en-US", clipboard: { writeText: async () => {} } },
  configurable: true,
  writable: true
});
global.window = { location: { protocol: "http:", hostname: "127.0.0.1", port: "8787" }, addEventListener: () => {} };
global.document = {
  title: "",
  hidden: false,
  activeElement: null,
  documentElement: { dataset: {}, lang: "en" },
  body: new FakeEl("body", ""),
  getElementById: id => {
    if (!byId.has(id)) new FakeEl("div", id);
    return byId.get(id);
  },
  createElement: tag => new FakeEl(tag, ""),
  querySelector: sel => (sel === "dialog[open]" ? null : new FakeEl("div", "")),
  querySelectorAll: () => [],
  addEventListener: () => {}
};
global.setInterval = () => 1;
global.clearInterval = () => {};
global.setTimeout = () => 1;
global.clearTimeout = () => {};
global.EventSource = undefined;

let mockDagPayload = {
  ok: true,
  batches: [{ batch_id: "bat_ux01", title: "UX Flow", accepted_tasks: 0, total_tasks: 1 }],
  active_batch: { batch_id: "bat_ux01", title: "UX Flow" },
  tasks: [],
  all_tasks: [],
  repos: [{ label: "my-app", repo_path: ".", repo_root: "D:/dev/my-app", branch: "main", head_sha: "abc1234", short_sha: "abc1234" }],
  active_repo_dirty: { repo_root: "D:/dev/my-app", is_dirty: true, dirty_count: 3, dirty_files: ["app.py", "wip.py", "new.py"] },
  agents: [],
  runners: [],
  judging_tasks: [],
  judging_map: {},
  collab_toolset_enabled: true,
  prefs: { default_repo: "D:/dev/my-app", default_engine: "codex", auto_execute_chat: false, auto_ai_review: true }
};
let mockTaskDetail = null;

global.fetch = async (url) => {
  if (url.startsWith("/_local/api/collab/dag/tasks/")) {
    return { ok: true, status: 200, headers: { get: () => "" }, json: async () => ({ ok: true, task: mockTaskDetail }) };
  }
  if (url.startsWith("/_local/api/collab/dag")) {
    return { ok: true, status: 200, headers: { get: () => "" }, json: async () => mockDagPayload };
  }
  return {
    ok: true,
    status: 200,
    headers: { get: () => "" },
    json: async () => ({ ok: true, setup_required: false, hub_only: false, security_profile: "power", mcp_hub: { servers: [] } })
  };
};

const UI_CSRF = "csrf_ux_test";
const DEFAULT_VERSION = "0.13.0";
const UI_AUTH_REQUIRED = false;
const UI_ACCESS_MODE = "loopback";
const I18N_LOCALES = __LOCALES_JSON__;

__I18N_JS__
__APP_JS__

(async () => {
  await new Promise(r => Promise.resolve().then(r));
  await new Promise(r => Promise.resolve().then(r));
  cwLoading = false;
  const nowSec = Math.floor(Date.now() / 1000) - 14;
  // 1. Active self_healing task on dirty repo with 0 CLIs -> verify dirty pill + live 4-step stage card
  const baseTask = {
    task_id: "tsk_ux001",
    batch_id: "bat_ux01",
    ord: 0,
    topo_col: 0,
    topo_row: 0,
    title: "Fix uncommitted calc()",
    goal: "Fix calc()",
    status: "running",
    assigned_agent: "codex",
    claimed_by: "codex",
    repo_root: "D:/dev/my-app",
    worktree_path: "D:/home/collab_worktrees/wt/tsk_ux001",
    worktree_branch: "gembridge/tsk_ux001",
    short_base: "111aaaa",
    short_head: "222bbbb",
    changed_count: 1,
    runner: {
      task_id: "tsk_ux001",
      engine: "codex",
      engine_label: "Codex CLI",
      pid: 4321,
      status: "running",
      phase: "self_healing",
      phase_started_at: nowSec,
      started_at: nowSec,
      elapsed_sec: 14,
      phase_elapsed_sec: 5,
      phase_detail: "1-turn auto-repair",
      output: "[Self-Heal] repairing..."
    },
    evidence: {
      changed_files: [{ path: "app.py", status: "M", additions: 3, deletions: 1 }],
      total_additions: 3,
      total_deletions: 1,
      diff_text: "diff --git a/app.py b/app.py\n+fixed",
      workspace_sync: {
        dirty_synced: true,
        dirty_count: 3,
        base_dirty_files: ["app.py", "wip.py", "new.py"],
        overlapping_dirty_files: ["app.py"]
      }
    },
    history: []
  };
  mockDagPayload.tasks = [baseTask];
  mockDagPayload.all_tasks = [baseTask];
  mockTaskDetail = baseTask;

  await loadCollabDag(false);
  assert.strictEqual(byId.get("cw-repo-dirty-pill").hidden, false);
  assert.ok(byId.get("cw-repo-dirty-pill").textContent.includes("3 uncommitted"), byId.get("cw-repo-dirty-pill").textContent);
  assert.strictEqual(byId.get("cw-dr-stage-card").hidden, false);
  assert.ok(byId.get("cw-dr-stage-card").innerHTML.includes("Auto-fixing"), byId.get("cw-dr-stage-card").innerHTML);
  assert.ok(byId.get("cw-dr-stage-card").innerHTML.includes("3. Test &amp; heal"), byId.get("cw-dr-stage-card").innerHTML);
  assert.strictEqual(byId.get("cw-dr-sync-box").hidden, false);
  assert.ok(byId.get("cw-dr-sync-box").textContent.includes("app.py"), byId.get("cw-dr-sync-box").textContent);

  // 2. Task enters review with 0 installed CLIs -> Judge card explains 0-CLI honestly + Merge Conflict card renders
  const reviewTask = Object.assign({}, baseTask, {
    status: "review",
    runner: null,
    evidence: Object.assign({}, baseTask.evidence, {
      merge_status: {
        conflict: true,
        conflict_files: ["app.py"],
        message: "Merge paused safely because app.py also changed in your main project."
      }
    })
  });
  mockDagPayload.tasks = [reviewTask];
  mockDagPayload.all_tasks = [reviewTask];
  mockTaskDetail = reviewTask;
  await loadCollabDag(false);

  assert.strictEqual(byId.get("cw-dr-stage-card").hidden, true);
  assert.strictEqual(byId.get("cw-dr-conflict-box").hidden, false);
  assert.ok(byId.get("cw-dr-conflict-box").innerHTML.includes("app.py"), byId.get("cw-dr-conflict-box").innerHTML);
  assert.strictEqual(byId.get("cw-dr-judge-card").hidden, false);
  assert.ok(byId.get("cw-dr-judge-card").innerHTML.includes("No local AI CLI"), byId.get("cw-dr-judge-card").innerHTML);

  // 3. Single-CLI clean-room AI Judge verdict (cross_checked: false) -> renders Clean-room badge & transparency note
  mockDagPayload.runners = [{ engine: "codex", label: "Codex CLI", installed: true }];
  const singleJudgeTask = Object.assign({}, reviewTask, {
    evidence: Object.assign({}, reviewTask.evidence, {
      ai_review: {
        verdict: "safe",
        reviewer: "codex",
        reviewer_label: "Codex CLI",
        cross_checked: false,
        headline: "Looks safe to merge.",
        what_changed: ["Fixed calc()"],
        risks: []
      }
    })
  });
  mockDagPayload.tasks = [singleJudgeTask];
  mockDagPayload.all_tasks = [singleJudgeTask];
  mockTaskDetail = singleJudgeTask;
  await loadCollabDag(false);

  const jHtml = byId.get("cw-dr-judge-card").innerHTML;
  assert.ok(jHtml.includes("Clean-room read-only review"), jHtml);
  assert.ok(jHtml.includes("Only one local AI CLI (Codex CLI)"), jHtml);
  console.log("DOM_UX_OK");
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
        script = (
            harness.replace("__LOCALES_JSON__", json.dumps(locales_bundle, ensure_ascii=False))
            .replace("__I18N_JS__", i18n_js)
            .replace("__APP_JS__", app_js)
        )
        with tempfile.TemporaryDirectory(prefix="gb_dom_ux_") as td:
            js_file = Path(td) / "dom_ux_sim.js"
            js_file.write_text(script, encoding="utf-8")
            cp = subprocess.run(
                [node, str(js_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, f"Node DOM UX simulation failed:\nSTDOUT:\n{cp.stdout}\nSTDERR:\n{cp.stderr}")
            self.assertIn("DOM_UX_OK", cp.stdout)


if __name__ == "__main__":
    unittest.main()
