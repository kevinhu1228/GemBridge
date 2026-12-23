"""End-to-end tests for v0.13.0 Multi-Agent DAG Collaboration Workbench & Isolated Git Worktrees."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any

from gateway import collab_dag, collab_runner, collab_store, task_gateway, ui_bridge, worktree_ops


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: str = "",
    headers: list[tuple[bytes, bytes]] | None = None,
    json_body: dict[str, Any] | None = None,
    client_host: str = "127.0.0.1",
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
        "client": (client_host, 54321),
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


def _mcp_payload(rpc: dict[str, Any]) -> dict[str, Any]:
    res = rpc.get("result") or {}
    if isinstance(res.get("structuredContent"), dict):
        return res["structuredContent"]
    content = res.get("content") or []
    if content and isinstance(content[0], dict) and content[0].get("text"):
        return json.loads(content[0]["text"])
    return res


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    (repo_dir / "app.py").write_text("def greet() -> str:\n    return 'hello'\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )


class TestCollabDagAndWorktreeEngine(unittest.TestCase):
    def test_01_topological_cycle_rejection_and_layout(self) -> None:
        layout = collab_dag.compute_topological_layout(
            ["a", "b", "c", "d"],
            {"a": [], "b": ["a"], "c": ["a"], "d": ["b", "c"]},
        )
        self.assertEqual(layout["a"][0], 0)
        self.assertEqual(layout["b"][0], 1)
        self.assertEqual(layout["c"][0], 1)
        self.assertEqual(layout["d"][0], 2)

        with self.assertRaisesRegex(ValueError, "Cyclic task dependency"):
            collab_dag.compute_topological_layout(
                ["a", "b"],
                {"a": ["b"], "b": ["a"]},
            )

    def test_02_zero_trust_remote_sentinel_vs_loopback_worker_and_git_merge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_dag_e2e_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)
            tok = "tok_dag_" + secrets.token_hex(20)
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
            try:
                async def _flow() -> None:
                    # 1. Tunnel proxy header MUST get 404 on /_local/api/collab/dag
                    st_tun, _ = await _asgi_request(
                        app,
                        "GET",
                        "/_local/api/collab/dag",
                        headers=[(b"tailscale-funnel-request", b"?1")],
                    )
                    self.assertEqual(st_tun, 404)

                    # 2. Remote Sentinel proposing a 2-node DAG over /mcp (via tunnel header) -> forced pending_approval
                    remote_hdrs = [
                        (b"authorization", f"Bearer {tok}".encode("ascii")),
                        (b"x-forwarded-for", b"203.0.113.9"),
                    ]
                    st_plan, rpc_plan = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {
                                    "action": "dag_plan",
                                    "body": "Sentinel Nightly Refactor",
                                    "tasks": [
                                        {"id": "step1", "title": "Upgrade greet()", "assigned_agent": "codex"},
                                        {"id": "step2", "title": "Downstream check", "depends_on": ["step1"]},
                                    ],
                                },
                            },
                        },
                    )
                    self.assertEqual(st_plan, 200, rpc_plan)
                    plan_sc = _mcp_payload(rpc_plan)
                    self.assertTrue(plan_sc.get("ok"), plan_sc)
                    tasks = plan_sc["tasks"]
                    self.assertEqual(len(tasks), 2)
                    self.assertEqual(tasks[0]["status"], "pending_approval")
                    self.assertEqual(tasks[1]["status"], "pending_approval")
                    t1_id = tasks[0]["task_id"]
                    t2_id = tasks[1]["task_id"]
                    batch_id = plan_sc["active_batch"]["batch_id"]

                    # 3. Remote client attempting dag_claim MUST be rejected (403 -> MCP isError=True)
                    _, rpc_forbid = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {"action": "dag_claim", "task_id": t1_id},
                            },
                        },
                    )
                    self.assertTrue(rpc_forbid["result"].get("isError"), rpc_forbid)

                    # 4. Human approves batch in local /ui -> step1 becomes queued, step2 stays blocked_dep!
                    ui_hdrs = [
                        (b"x-gembridge-ui-csrf", csrf.encode("ascii")),
                        (b"origin", b"http://127.0.0.1:8787"),
                    ]
                    st_app, d_app = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t1_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "approve_batch", "batch_id": batch_id},
                    )
                    self.assertEqual(st_app, 200, d_app)
                    st_by_id = {t["task_id"]: t["status"] for t in d_app["tasks"]}
                    self.assertEqual(st_by_id[t1_id], "queued")
                    self.assertEqual(st_by_id[t2_id], "blocked_dep")

                    # 5. Direct loopback local Coding Agent claims step1 -> isolated worktree created, main ws untouched!
                    local_mcp_hdrs = [(b"authorization", f"Bearer {tok}".encode("ascii"))]
                    _, rpc_claim = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=local_mcp_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {"action": "dag_claim", "task_id": t1_id, "to_author": "codex"},
                            },
                        },
                    )
                    claim_sc = _mcp_payload(rpc_claim)
                    self.assertTrue(claim_sc.get("claimed"), claim_sc)
                    wt_path = Path(claim_sc["task"]["worktree_path"])
                    self.assertTrue(wt_path.is_dir())

                    # Worker edits app.py + adds untracked note WITHOUT even committing; main ws stays 'hello'!
                    (wt_path / "app.py").write_text("def greet() -> str:\n    return 'hello_from_worktree'\n", encoding="utf-8")
                    (wt_path / "notes.txt").write_text("new helper note\n", encoding="utf-8")
                    self.assertIn("'hello'", (ws / "app.py").read_text(encoding="utf-8"))

                    # 6. Local worker submits -> Gateway independently captures both modified & untracked diffs!
                    _, rpc_sub = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=local_mcp_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {
                                    "action": "dag_submit",
                                    "task_id": t1_id,
                                    "body": "Updated greeting in isolated worktree",
                                },
                            },
                        },
                    )
                    sub_task = _mcp_payload(rpc_sub)["task"]
                    self.assertEqual(sub_task["status"], "review")
                    self.assertEqual(sub_task["changed_count"], 2)
                    self.assertIn("hello_from_worktree", sub_task["evidence"]["diff_text"])
                    self.assertIn("new helper note", sub_task["evidence"]["diff_text"])

                    # 7. Human clicks Accept & Merge -> merges into main ws, cleans up worktree, AND unlocks step2 to queued!
                    st_acc, d_acc = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t1_id}/action",
                        headers=ui_hdrs,
                        json_body={"op": "accept"},
                    )
                    self.assertEqual(st_acc, 200, d_acc)
                    self.assertIn("hello_from_worktree", (ws / "app.py").read_text(encoding="utf-8"))
                    self.assertFalse(wt_path.exists())
                    post_merge_st = {t["task_id"]: t["status"] for t in d_acc["tasks"]}
                    self.assertEqual(post_merge_st[t1_id], "accepted")
                    self.assertEqual(post_merge_st[t2_id], "queued")

                    # 8. Test 1-click Sandbox Demo Walkthrough & round circuit breaker (R1 -> R2 -> R3 -> failed)
                    st_demo, d_demo = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={"mode": "seed_demo", "lang": "zh"},
                    )
                    self.assertEqual(st_demo, 200, d_demo)
                    self.assertEqual(len(d_demo["tasks"]), 6)
                    rev_task = next(t for t in d_demo["tasks"] if t["status"] == "review")
                    # rev_task starts at R2/3 -> rework once moves to R3/3 -> rework again trips failed circuit breaker!
                    _, rw1 = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{rev_task['task_id']}/action",
                        headers=ui_hdrs,
                        json_body={"op": "rework", "review_note": "Fix padding"},
                    )
                    self.assertEqual(rw1["task"]["round_cur"], 3)
                    _, rw2 = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{rev_task['task_id']}/action",
                        headers=ui_hdrs,
                        json_body={"op": "rework", "review_note": "Still broken"},
                    )
                    self.assertEqual(rw2["task"]["status"], "failed")

                asyncio.run(_flow())
            finally:
                if hasattr(ctx, "collab_runner") and ctx.collab_runner is not None:
                    ctx.collab_runner.stop_all()
                ctx.notify_hub.close_all()
                ctx.procs.close_all()
                if ctx.memory is not None:
                    ctx.memory.close()
                if ctx.collab is not None:
                    ctx.collab.close()
                ctx.close_loggers()

    def test_03_zero_config_auto_runner_executes_and_submits_review(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_autorun_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)

            store = collab_store.CollabStore(home / "collab.db")
            try:
                batch_res = store.dag.create_batch_with_tasks(
                    home_dir=home,
                    workspace_root=ws,
                    title="Auto-Runner E2E",
                    repo_hint=".",
                    tasks=[
                        {
                            "id": "t1",
                            "title": "Auto-edit app.py via background CLI",
                            "goal": "Change greet() return value to auto_runner_ok",
                            "assigned_agent": "codex",
                            "verify_cmd": f'"{sys.executable}" -c "import app; assert app.greet() == \'auto_runner_ok\'"',
                        }
                    ],
                )
                tid = batch_res["tasks"][0]["task_id"]

                def _fake_cli_override(
                    _engine: str, wt_dir: Path, _ho_dir: Path, _prompt: str
                ) -> tuple[list[str], str | None, dict[str, str]]:
                    code = (
                        "import sys; from pathlib import Path; "
                        "prompt = sys.stdin.read(); "
                        "assert 'Auto-edit app.py' in prompt; "
                        "Path('app.py').write_text(\"def greet() -> str:\\n    return 'auto_runner_ok'\\n\", encoding='utf-8'); "
                        "print('Patched app.py cleanly in isolated worktree.')"
                    )
                    return [sys.executable, "-c", code], _prompt, {}

                runner = collab_runner.CollabAutoRunner(command_override=_fake_cli_override)
                start_res = runner.start_task_run(
                    dag_mgr=store.dag,
                    home_dir=home,
                    task_id=tid,
                    preferred_engine="codex",
                )
                self.assertTrue(start_res["started"])

                # Wait for background CLI process + automatic verification + objective Git diff submission
                for _ in range(150):
                    snap = runner.get_run_snapshot(tid, include_output=True)
                    if snap and snap["status"] in ("succeeded", "failed", "stopped"):
                        break
                    time.sleep(0.1)

                snap = runner.get_run_snapshot(tid, include_output=True)
                assert snap is not None
                self.assertEqual(snap["status"], "succeeded", snap)
                self.assertIn("Patched app.py cleanly", snap["output"])

                # Main workspace is STILL untouched until human clicks Accept & Merge!
                self.assertIn("'hello'", (ws / "app.py").read_text(encoding="utf-8"))

                detail = store.dag.get_task_detail(tid, home_dir=home)["task"]
                self.assertEqual(detail["status"], "review")
                self.assertEqual(detail["verify_exit_code"], 0)
                self.assertEqual(detail["changed_count"], 1)
                self.assertIn("auto_runner_ok", detail["evidence"]["diff_text"])
                ho_names = {f["name"] for f in detail["evidence"]["handoff_files"]}
                self.assertIn("auto-runner.log", ho_names)

                # Now human merges -> main workspace receives the auto-runner's change!
                store.dag.accept_and_merge(home_dir=home, task_id=tid)
                self.assertIn("auto_runner_ok", (ws / "app.py").read_text(encoding="utf-8"))
            finally:
                store.close()

    def test_04_nested_repo_selection_agy_spec_and_mcp_patch_worker_self_heal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_mcp_patch_") as td:
            root = Path(td).resolve()
            drive_root = root / "drive_d"
            nested_repo = drive_root / "projects" / "my_service"
            home = root / "home"
            home.mkdir()
            _init_git_repo(nested_repo)

            # Verify agy CLI launch spec uses headless print + accept-edits + UTF-8 stdin
            argv_agy, stdin_agy, _ = collab_runner.build_engine_launch_spec(
                engine="antigravity",
                binary_path=collab_runner._find_cli_binary("antigravity") or sys.executable,
                worktree_dir=nested_repo,
                handoff_dir=home,
                prompt_text="Fix bug",
            )
            self.assertIn("-p", argv_agy)
            self.assertIn("accept-edits", argv_agy)
            self.assertEqual(stdin_agy, "Fix bug")

            # Create a real local stdio JSON-RPC MCP Patch Worker script that fails Turn 1 verify and self-heals on Turn 2
            fake_mcp_script = home / "fake_patch_worker_mcp.py"
            fake_mcp_script.write_text(
                "import json, sys\n"
                "turn = 0\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    req = json.loads(s)\n"
                "    rid = req.get('id')\n"
                "    m = req.get('method')\n"
                "    if m == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'protocolVersion': '2024-11-05'}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif m == 'tools/call':\n"
                "        turn += 1\n"
                "        if turn == 1:\n"
                "            patch = (\n"
                "                '<<<FILE: app.py>>>\\n<<<SEARCH>>>\\nreturn \\'hello\\'\\n<<<REPLACE>>>\\nreturn \\'wrong_turn1\\'\\n<<<END>>>\\n'\n"
                "                '<<<SUMMARY>>>\\n- First attempt\\n<<<END>>>'\n"
                "            )\n"
                "        else:\n"
                "            patch = (\n"
                "                '<<<FILE: app.py>>>\\n<<<SEARCH>>>\\nreturn \\'wrong_turn1\\'\\n<<<REPLACE>>>\\nreturn \\'healed_v2\\'\\n<<<END>>>\\n'\n"
                "                '<<<WRITE: helper.py>>>\\nVAL = 42\\n<<<END>>>\\n'\n"
                "                '<<<SUMMARY>>>\\n- Self-healed greet() and added helper.py\\n<<<END>>>'\n"
                "            )\n"
                "        body = json.dumps({'ok': True, 'account': 'worker-slot-2', 'reply': patch})\n"
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': {'content': [{'type': 'text', 'text': body}], 'isError': False}}) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
            )
            (home / "collab_workers.json").write_text(
                json.dumps(
                    {
                        "workers": [
                            {
                                "id": "mcp-slot-2",
                                "label": "External Patch Worker #2",
                                "quota_tag": "Independent Pool",
                                "command": sys.executable,
                                "args": [str(fake_mcp_script)],
                                "tool": "ask_patch",
                                "prompt_arg": "prompt",
                                "fixed_args": {"new_chat": True},
                                "followup_args": {"new_chat": False},
                                "reply_field": "reply",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            store = collab_store.CollabStore(home / "collab.db")
            try:
                # Arbitrary subfolder inside nested_repo resolves cleanly to nested_repo top-level!
                prefs = store.dag.update_cockpit_prefs(
                    home_dir=home,
                    workspace_root=drive_root,
                    default_repo=str(nested_repo),
                    default_engine="mcp-slot-2",
                    auto_execute_chat=True,
                )
                self.assertEqual(Path(prefs["default_repo"]).resolve(), nested_repo.resolve())

                # Creating batch with repo_hint="." automatically uses saved default_repo & default_engine!
                batch_res = store.dag.create_batch_with_tasks(
                    home_dir=home,
                    workspace_root=drive_root,
                    title="MCP Patch Self-Heal Test",
                    repo_hint=".",
                    tasks=[
                        {
                            "id": "t1",
                            "title": "Heal app.py via stdio MCP patch worker",
                            "goal": "Make greet() return healed_v2 and create helper.py",
                            "verify_cmd": f'"{sys.executable}" -c "import app, helper; assert app.greet() == \'healed_v2\' and helper.VAL == 42"',
                        }
                    ],
                )
                tid = batch_res["tasks"][0]["task_id"]
                self.assertEqual(batch_res["tasks"][0]["assigned_agent"], "mcp-slot-2")

                runner = collab_runner.CollabAutoRunner()
                runner.start_task_run(dag_mgr=store.dag, home_dir=home, task_id=tid)
                for _ in range(80):
                    snap = runner.get_run_snapshot(tid, include_output=True)
                    if snap and snap["status"] in ("succeeded", "failed", "stopped"):
                        break
                    time.sleep(0.1)

                snap = runner.get_run_snapshot(tid, include_output=True)
                assert snap is not None
                self.assertEqual(snap["status"], "succeeded", snap)
                self.assertIn("[Self-Heal]", snap["output"])

                detail = store.dag.get_task_detail(tid, home_dir=home)["task"]
                self.assertEqual(detail["status"], "review")
                self.assertEqual(detail["verify_exit_code"], 0)
                self.assertEqual(detail["changed_count"], 2)
                self.assertIn("healed_v2", detail["evidence"]["diff_text"])
                # Main nested_repo STILL untouched before merge!
                self.assertIn("'hello'", (nested_repo / "app.py").read_text(encoding="utf-8"))

                store.dag.accept_and_merge(home_dir=home, task_id=tid)
                self.assertIn("healed_v2", (nested_repo / "app.py").read_text(encoding="utf-8"))
                self.assertTrue((nested_repo / "helper.py").is_file())
            finally:
                store.close()

    def test_05_chat_auto_execute_conversational_steer_and_discard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_steer_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)
            tok = "tok_steer_" + secrets.token_hex(20)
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

            def _steer_cli_override(
                _engine: str, _wt_dir: Path, _ho_dir: Path, prompt: str
            ) -> tuple[list[str], str | None, dict[str, str]]:
                val = "STEERED_UPPER" if "Make it uppercase" in prompt else "chat_auto_v1"
                code = (
                    "from pathlib import Path; "
                    f"Path('app.py').write_text(\"def greet() -> str:\\n    return '{val}'\\n\", encoding='utf-8'); "
                    f"print('Applied {val}')"
                )
                return [sys.executable, "-c", code], prompt, {}

            ctx.collab_runner._command_override = _steer_cli_override
            try:
                async def _flow() -> None:
                    ui_hdrs = [
                        (b"x-gembridge-ui-csrf", csrf.encode("ascii")),
                        (b"origin", b"http://127.0.0.1:8787"),
                    ]
                    # 1. Turn ON Auto-run chat plans in Cockpit prefs
                    st_p, d_p = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={"mode": "save_prefs", "auto_execute_chat": True, "default_engine": "codex"},
                    )
                    self.assertEqual(st_p, 200, d_p)
                    self.assertTrue(d_p["prefs"]["auto_execute_chat"])

                    # 2. Remote Gemini Chat dispatches dag_plan -> auto-approves & auto-runs in isolated worktree!
                    remote_hdrs = [
                        (b"authorization", f"Bearer {tok}".encode("ascii")),
                        (b"x-forwarded-for", b"203.0.113.9"),
                    ]
                    st_plan, rpc_plan = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 11,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {
                                    "action": "dag_plan",
                                    "body": "Chat Quick Feature",
                                    "tasks": [{"id": "t1", "title": "Initial feature"}],
                                },
                            },
                        },
                    )
                    self.assertEqual(st_plan, 200, rpc_plan)
                    plan_sc = _mcp_payload(rpc_plan)
                    self.assertEqual(len(plan_sc.get("auto_started") or []), 1, plan_sc)
                    tid = plan_sc["auto_started"][0]

                    for _ in range(60):
                        snap = ctx.collab_runner.get_run_snapshot(tid, include_output=False)
                        if snap and snap["status"] in ("succeeded", "failed"):
                            break
                        await asyncio.sleep(0.08)

                    _, det1 = await _asgi_request(app, "GET", f"/_local/api/collab/dag/tasks/{tid}")
                    self.assertEqual(det1["task"]["status"], "review")
                    self.assertIn("chat_auto_v1", det1["task"]["evidence"]["diff_text"])
                    wt_dir = Path(det1["task"]["worktree_path"])
                    self.assertTrue(wt_dir.is_dir())
                    self.assertIn("'hello'", (ws / "app.py").read_text(encoding="utf-8"))

                    # 3. Conversational 1-sentence steer -> revises inside existing isolated worktree immediately!
                    st_st, _ = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{tid}/action",
                        headers=ui_hdrs,
                        json_body={"op": "steer", "review_note": "Make it uppercase", "engine": "codex"},
                    )
                    self.assertEqual(st_st, 200)
                    for _ in range(60):
                        snap2 = ctx.collab_runner.get_run_snapshot(tid, include_output=False)
                        if snap2 and snap2["status"] in ("succeeded", "failed"):
                            break
                        await asyncio.sleep(0.08)

                    _, det2 = await _asgi_request(app, "GET", f"/_local/api/collab/dag/tasks/{tid}")
                    self.assertEqual(det2["task"]["status"], "review")
                    self.assertEqual(det2["task"]["round_cur"], 2)
                    self.assertIn("STEERED_UPPER", det2["task"]["evidence"]["diff_text"])

                    # 4. Discard isolated copy -> deletes worktree and leaves main branch untouched!
                    st_disc, _ = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{tid}/action",
                        headers=ui_hdrs,
                        json_body={"op": "discard"},
                    )
                    self.assertEqual(st_disc, 200)
                    self.assertFalse(wt_dir.exists())
                    self.assertIn("'hello'", (ws / "app.py").read_text(encoding="utf-8"))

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

    def test_06_zero_cli_cloud_direct_patch_and_second_web_window_worker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_cloud_direct_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)
            tok = "tok_cd_" + secrets.token_hex(20)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            csrf = ui_bridge._extract_local_ui_csrf(app.routes)
            try:
                async def _flow() -> None:
                    remote_hdrs = [
                        (b"authorization", f"Bearer {tok}".encode("ascii")),
                        (b"x-forwarded-for", b"198.51.100.42"),
                    ]
                    ui_hdrs = [
                        (b"x-gembridge-ui-csrf", csrf.encode("ascii")),
                        (b"origin", b"http://127.0.0.1:8787"),
                    ]

                    # Mode A: Zero-CLI Cloud Direct Patch (1 single MCP call stages edits in isolated copy, main repo untouched!)
                    st_p1, rpc_p1 = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 21,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {
                                    "action": "dag_plan",
                                    "body": "Direct Web Safe Patch",
                                    "tasks": [
                                        {
                                            "id": "t1",
                                            "title": "Update greeting without local CLI",
                                            "changes": [
                                                {
                                                    "path": "app.py",
                                                    "search": "return 'hello'",
                                                    "replace": "return 'zero_cli_safe_copy'",
                                                }
                                            ],
                                        }
                                    ],
                                },
                            },
                        },
                    )
                    self.assertEqual(st_p1, 200, rpc_p1)
                    sc1 = _mcp_payload(rpc_p1)
                    t1 = sc1["tasks"][0]
                    self.assertEqual(t1["status"], "review")
                    self.assertEqual(t1["changed_count"], 1)
                    # Main repo is STILL 100% untouched!
                    self.assertIn("'hello'", (ws / "app.py").read_text(encoding="utf-8"))

                    # Human merges t1 in /ui -> lands in main repo!
                    st_m1, _ = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{t1['task_id']}/action",
                        headers=ui_hdrs,
                        json_body={"op": "accept"},
                    )
                    self.assertEqual(st_m1, 200)
                    self.assertIn("zero_cli_safe_copy", (ws / "app.py").read_text(encoding="utf-8"))

                    # Mode B: Human creates a task with chat-direct (no local CLI) -> Second Browser Window claims & submits!
                    st_qd, d_qd = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={
                            "mode": "quick_dispatch",
                            "prompt": "Add version constant via second web window",
                            "engine": "chat-direct",
                        },
                    )
                    self.assertEqual(st_qd, 200, d_qd)
                    t2_id = d_qd["tasks"][0]["task_id"]
                    self.assertEqual(d_qd["tasks"][0]["status"], "queued")

                    # Unified all_tasks feed contains BOTH tasks across separate batches!
                    _, dag_feed = await _asgi_request(app, "GET", "/_local/api/collab/dag")
                    self.assertGreaterEqual(len(dag_feed.get("all_tasks") or []), 2)

                    # Second Web window claims t2_id -> receives packed worktree_context in 1 call!
                    _, rpc_claim2 = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 22,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {"action": "dag_claim", "task_id": t2_id, "to_author": "gemini-family-2"},
                            },
                        },
                    )
                    claim2 = _mcp_payload(rpc_claim2)
                    self.assertTrue(claim2.get("claimed"), claim2)
                    self.assertIn("zero_cli_safe_copy", claim2.get("worktree_context", ""))

                    # Second Web window submits changes in 1 call -> ready to merge in /ui!
                    _, rpc_sub2 = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 23,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {
                                    "action": "dag_submit",
                                    "task_id": t2_id,
                                    "body": "Added VERSION = '2.0'",
                                    "changes": [{"path": "version.py", "content": "VERSION = '2.0'\n"}],
                                },
                            },
                        },
                    )
                    sub2 = _mcp_payload(rpc_sub2)["task"]
                    self.assertEqual(sub2["status"], "review")
                    self.assertFalse((ws / "version.py").exists())

                    # Clear merged tasks cleans up t1 while preserving active t2!
                    st_clr, d_clr = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={"mode": "clear_merged"},
                    )
                    self.assertEqual(st_clr, 200)
                    self.assertEqual(d_clr["cleared_count"], 1)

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

    def test_07_independent_ai_cross_review_judge_and_auto_fix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_judge_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)

            # 1. Verify select_independent_reviewer strictly separates coder vs judge when >=2 lanes exist
            (home / "collab_workers.json").write_text(
                json.dumps(
                    {
                        "workers": [
                            {
                                "id": "mcp-lane-a",
                                "label": "Lane A Worker",
                                "command": sys.executable,
                                "args": ["-V"],
                                "tool": "ask",
                            },
                            {
                                "id": "mcp-lane-b",
                                "label": "Lane B Judge",
                                "command": sys.executable,
                                "args": ["-V"],
                                "tool": "ask",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            j_eng, _, j_spec, cross_ok = collab_runner.select_independent_reviewer("mcp-lane-a", home_dir=home)
            self.assertEqual(j_eng, "mcp-lane-b")
            self.assertIsNotNone(j_spec)
            self.assertTrue(cross_ok)

            # 2. Verify parse_cross_review_reply handles <<<REVIEW_JSON>>> markers & prose fallback
            parsed = collab_runner.parse_cross_review_reply(
                "Sure! Here is the audit:\n<<<REVIEW_JSON>>>\n"
                + json.dumps(
                    {
                        "verdict": "caution",
                        "headline": "功能已实现，但缺少空值保护。",
                        "what_changed": ["新增了折叠按钮回调"],
                        "risks": ["未传入回调时点击可能报错"],
                        "fix_prompt": "Add null guard before invoking callback",
                    },
                    ensure_ascii=False,
                )
                + "\n<<<END>>>"
            )
            self.assertEqual(parsed["verdict"], "caution")
            self.assertEqual(parsed["fix_prompt"], "Add null guard before invoking callback")
            self.assertEqual(len(parsed["what_changed"]), 1)

            tok = "tok_judge_" + secrets.token_hex(20)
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

            def _judge_cli_override(
                _engine: str, _wt_dir: Path, _ho_dir: Path, prompt: str
            ) -> tuple[list[str], str | None, dict[str, str]]:
                val = "NULL_GUARDED_V2" if "Add null guard" in prompt else "RAW_DRAFT_V1"
                code = (
                    "from pathlib import Path; "
                    f"Path('app.py').write_text(\"def greet() -> str:\\n    return '{val}'\\n\", encoding='utf-8')"
                )
                return [sys.executable, "-c", code], prompt, {}

            def _mock_independent_judge(
                _detail: dict[str, object], diff_text: str, preferred_rev: str
            ) -> dict[str, object]:
                is_fixed = "NULL_GUARDED_V2" in diff_text
                return {
                    "verdict": "safe" if is_fixed else "caution",
                    "reviewer": preferred_rev or "mcp-lane-b",
                    "reviewer_label": "Lane B Judge",
                    "cross_checked": True,
                    "headline": "已补齐空值保护，可放心合并。" if is_fixed else "缺少空值保护，建议一键微调。",
                    "what_changed": ["更新了问候返回值逻辑"],
                    "risks": ["无已知风险"] if is_fixed else ["空输入未兜底"],
                    "fix_prompt": "" if is_fixed else "Add null guard",
                }

            ctx.collab_runner._command_override = _judge_cli_override
            ctx.collab_runner._review_override = _mock_independent_judge
            try:
                async def _flow() -> None:
                    ui_hdrs = [
                        (b"x-gembridge-ui-csrf", csrf.encode("ascii")),
                        (b"origin", b"http://127.0.0.1:8787"),
                    ]
                    st_p, d_p = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={
                            "mode": "save_prefs",
                            "auto_ai_review": True,
                            "default_reviewer": "mcp-lane-b",
                        },
                    )
                    self.assertEqual(st_p, 200, d_p)
                    self.assertTrue(d_p["prefs"]["auto_ai_review"])
                    self.assertEqual(d_p["prefs"]["default_reviewer"], "mcp-lane-b")

                    # Dispatch Round 1 -> auto-runs worker AND auto-runs independent AI Judge
                    st_q, d_q = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={
                            "mode": "quick_dispatch",
                            "prompt": "Update greeting text",
                            "engine": "codex",
                            "auto_run": True,
                        },
                    )
                    self.assertEqual(st_q, 200, d_q)
                    tid = d_q["tasks"][0]["task_id"]

                    for _ in range(80):
                        snap = ctx.collab_runner.get_run_snapshot(tid, include_output=False)
                        if snap and snap["status"] in ("succeeded", "failed"):
                            break
                        await asyncio.sleep(0.08)

                    _, det1 = await _asgi_request(app, "GET", f"/_local/api/collab/dag/tasks/{tid}")
                    rev1 = det1["task"]["evidence"].get("ai_review")
                    self.assertIsNotNone(rev1, det1)
                    self.assertEqual(rev1["verdict"], "caution")
                    self.assertTrue(rev1["cross_checked"])
                    self.assertEqual(rev1["fix_prompt"], "Add null guard")

                    # 1-Click Judge Auto-Fix (op="steer" with fix_prompt) -> Round 2 becomes verdict="safe"!
                    st_fix, _ = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{tid}/action",
                        headers=ui_hdrs,
                        json_body={"op": "steer", "review_note": rev1["fix_prompt"], "engine": "codex"},
                    )
                    self.assertEqual(st_fix, 200)
                    for _ in range(80):
                        snap2 = ctx.collab_runner.get_run_snapshot(tid, include_output=False)
                        if snap2 and snap2["status"] in ("succeeded", "failed"):
                            break
                        await asyncio.sleep(0.08)

                    _, det2 = await _asgi_request(app, "GET", f"/_local/api/collab/dag/tasks/{tid}")
                    rev2 = det2["task"]["evidence"].get("ai_review")
                    self.assertIsNotNone(rev2)
                    self.assertEqual(rev2["verdict"], "safe")
                    self.assertEqual(rev2["fix_prompt"], "")

                    # Explicit manual re-audit action endpoint also works cleanly
                    st_man, d_man = await _asgi_request(
                        app,
                        "POST",
                        f"/_local/api/collab/dag/tasks/{tid}/action",
                        headers=ui_hdrs,
                        json_body={"op": "ai_review", "reviewer": "mcp-lane-b", "lang": "zh"},
                    )
                    self.assertEqual(st_man, 200, d_man)
                    self.assertEqual(d_man["task"]["evidence"]["ai_review"]["verdict"], "safe")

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

    def test_08_probe_fixes_instructions_schema_dag_list_and_inline_judge(self) -> None:
        from gateway import mcp_server
        from gateway.mcp import instructions as mcp_instructions
        from gateway.mcp import schemas as mcp_schemas

        # 1. Instruction branches: all 4 memory/external-memory combinations expose action='dag_plan' when collab is enabled
        fake_rt = type("FakeRT", (), {"mcp_hub": None})()
        for builtin_mem, ext_mem in (
            (True, []),
            (True, ["magpie-memory"]),
            (False, ["magpie-memory"]),
            (False, []),
        ):
            instr = mcp_instructions.build_initialize_instructions(
                fake_rt,
                {
                    "workspace_root": Path("D:/Code"),
                    "allow_shell": True,
                    "read_only": False,
                    "builtin_memory_enabled": builtin_mem,
                    "disabled_toolsets": [] if builtin_mem else ["memory"],
                    "external_memory_servers": ext_mem,
                },
                endpoint_path="/mcp",
            )
            self.assertIn("action='dag_plan'", instr, (builtin_mem, ext_mem, instr))
            self.assertLessEqual(len(instr), 1400)

        # 2. Schema clarity: collab_board declares title & self-documenting descriptions within strict 20,500 budget
        cb_def = next(t for t in mcp_schemas.MCP_TOOL_DEFINITIONS if t["name"] == "collab_board")
        cb_props = cb_def["inputSchema"]["properties"]
        for key_req in ("title", "body", "repo_hint", "tasks", "changes"):
            self.assertIn(key_req, cb_props)
            self.assertTrue(str(cb_props[key_req].get("description") or "").strip(), key_req)

        with tempfile.TemporaryDirectory(prefix="gb_probe_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(ws)
            tok = "tok_probe_" + secrets.token_hex(20)
            # Start in Solo Lite (collab initially hidden!) to verify save_prefs auto-unblocks collab_board
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_DISABLED_TOOLSETS": ",".join(mcp_server.LITE_DISABLED_TOOLSETS),
                },
            )
            ctx = app.state.ctx
            csrf = ui_bridge._extract_local_ui_csrf(app.routes)
            ctx.collab_runner._review_override = lambda _det, diff_txt, _pref: {
                "verdict": "safe" if "INLINE_PATCHED" in diff_txt else "caution",
                "reviewer": "independent-judge",
                "reviewer_label": "Independent Judge",
                "cross_checked": True,
                "headline": "Inline changes verified cleanly.",
                "what_changed": ["Updated app.py via inline changes"],
                "risks": [],
                "fix_prompt": "",
            }
            try:
                async def _flow() -> None:
                    ui_hdrs = [
                        (b"x-gembridge-ui-csrf", csrf.encode("ascii")),
                        (b"origin", b"http://127.0.0.1:8787"),
                    ]
                    remote_hdrs = [
                        (b"authorization", f"Bearer {tok}".encode("ascii")),
                        (b"x-forwarded-for", b"198.51.100.77"),
                    ]

                    # Initially collab_toolset_enabled is False under Solo Lite
                    _, dag0 = await _asgi_request(app, "GET", "/_local/api/collab/dag")
                    self.assertFalse(dag0["collab_toolset_enabled"])

                    # Turning ON auto_execute_chat in Collab automatically re-enables collab_board while keeping other 5 Lite savings!
                    st_sp, d_sp = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/collab/dag/batch",
                        headers=ui_hdrs,
                        json_body={"mode": "save_prefs", "auto_execute_chat": True, "auto_ai_review": True},
                    )
                    self.assertEqual(st_sp, 200, d_sp)
                    self.assertTrue(d_sp["collab_toolset_enabled"])
                    _, ov = await _asgi_request(app, "GET", "/_local/api/overview")
                    self.assertNotIn("collab", ov["disabled_toolsets"])
                    self.assertIn("office", ov["disabled_toolsets"])

                    # Remote Agent calls dag_list -> discovers repos & runners without binary_path leak!
                    st_dl, rpc_dl = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 31,
                            "method": "tools/call",
                            "params": {"name": "collab_board", "arguments": {"action": "dag_list"}},
                        },
                    )
                    self.assertEqual(st_dl, 200, rpc_dl)
                    dl_sc = _mcp_payload(rpc_dl)
                    self.assertTrue(isinstance(dl_sc.get("repos"), list) and len(dl_sc["repos"]) >= 1, dl_sc)
                    self.assertTrue(isinstance(dl_sc.get("runners"), list) and len(dl_sc["runners"]) >= 1, dl_sc)
                    self.assertNotIn("binary_path", dl_sc["runners"][0])

                    # Remote Agent calls dag_plan passing `title` (not `body`!) + inline `changes` -> succeeds & auto-triggers AI Judge!
                    st_dp, rpc_dp = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        headers=remote_hdrs,
                        json_body={
                            "jsonrpc": "2.0",
                            "id": 32,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {
                                    "action": "dag_plan",
                                    "title": "Explicit Title Batch",
                                    "tasks": [
                                        {
                                            "id": "t_inline",
                                            "title": "Inline patch with auto AI judge",
                                            "changes": [
                                                {
                                                    "path": "app.py",
                                                    "search": "return 'hello'",
                                                    "replace": "return 'INLINE_PATCHED'",
                                                }
                                            ],
                                        }
                                    ],
                                },
                            },
                        },
                    )
                    self.assertEqual(st_dp, 200, rpc_dp)
                    dp_sc = _mcp_payload(rpc_dp)
                    self.assertEqual(dp_sc["active_batch"]["title"], "Explicit Title Batch")
                    tid_in = dp_sc["tasks"][0]["task_id"]
                    self.assertIn(tid_in, dp_sc.get("ai_review_scheduled") or [])

                    # Wait briefly for async background AI Judge to populate evidence.ai_review
                    for _ in range(40):
                        _, det_in = await _asgi_request(app, "GET", f"/_local/api/collab/dag/tasks/{tid_in}")
                        if det_in["task"]["evidence"].get("ai_review"):
                            break
                        await asyncio.sleep(0.05)

                    _, det_fin = await _asgi_request(app, "GET", f"/_local/api/collab/dag/tasks/{tid_in}")
                    self.assertEqual(det_fin["task"]["evidence"]["ai_review"]["verdict"], "safe")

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

    def test_09_quad_backtick_fence_dom_mangled_patch_recovery_and_self_heal_account_pin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_fence_pin_") as td:
            root = Path(td).resolve()
            wt = root / "wt"
            wt.mkdir()

            # 1. 4-backtick ````text wrapper preserves exact 4/8-space Python try/except indentation
            fenced_reply = (
                "Here is the safe patch:\n"
                "````text\n"
                "<<<WRITE: src/sandbox_guard.py>>>\n"
                "from pathlib import Path\n\n"
                "def verify_sandbox_path(base: str, target: str) -> bool:\n"
                "    if not target or not target.strip():\n"
                "        return False\n"
                "    try:\n"
                "        bp = Path(base).resolve()\n"
                "        tp = Path(target).resolve()\n"
                "        return tp == bp or bp in tp.parents\n"
                "    except Exception:\n"
                "        return False\n"
                "<<<END>>>\n"
                "<<<SUMMARY>>>\n"
                "- Fixed path prefix escape and empty string guard.\n"
                "<<<END>>>\n"
                "````\n"
            )
            r1 = collab_runner.apply_structured_patch_reply(wt, fenced_reply)
            self.assertEqual(r1["applied_files"], ["src/sandbox_guard.py"])
            self.assertEqual(r1["errors"], [])
            code1 = (wt / "src" / "sandbox_guard.py").read_text(encoding="utf-8")
            compile(code1, "src/sandbox_guard.py", "exec")
            self.assertNotIn("```", code1)
            self.assertNotIn("<<>>", code1)

            # 2. Even if an un-fenced DOM reply had inner ``` fences injected and <<<END>>> eaten to <<>>, parser cleans both!
            dom_mangled = (
                "<<<WRITE: src/mangled.py>>>\n"
                "def run_check(x: str) -> bool:\n"
                "    ```python\n"
                "    try:\n"
                "        return bool(x.strip())\n"
                "    except Exception:\n"
                "        return False\n"
                "    ```\n"
                "<<>>\n"
            )
            r2 = collab_runner.apply_structured_patch_reply(wt, dom_mangled)
            self.assertEqual(r2["applied_files"], ["src/mangled.py"])
            code2 = (wt / "src" / "mangled.py").read_text(encoding="utf-8")
            compile(code2, "src/mangled.py", "exec")
            self.assertNotIn("```", code2)
            self.assertNotIn("<<>>", code2)

            # 3. Auto-pool Self-Heal pins follow-up strictly to Turn 1's actual account (`lane-3`), AND Judge picks `lane-2`!
            repo = root / "repo"
            home = root / "home"
            home.mkdir()
            _init_git_repo(repo)
            mock_pool_srv = home / "mock_pool_mcp.py"
            mock_pool_srv.write_text(
                "import json, sys\n"
                "turn = 0\n"
                "seen_accounts = []\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    msg = json.loads(s)\n"
                "    mid = msg.get('id')\n"
                "    method = msg.get('method')\n"
                "    if mid is None:\n"
                "        continue\n"
                "    if method == 'initialize':\n"
                "        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'pool', 'version': '1.0'}}\n"
                "    elif method == 'tools/call':\n"
                "        args = (msg.get('params') or {}).get('arguments') or {}\n"
                "        req_acc = args.get('account')\n"
                "        turn += 1\n"
                "        if turn == 1:\n"
                "            # Turn 1 arrives with account='auto', pool picks 'lane-3' and intentionally triggers Self-Heal\n"
                "            assert req_acc == 'auto', f'Expected auto on turn 1, got {req_acc}'\n"
                "            rep = '````text\\n<<<WRITE: app.py>>>\\ndef greet() -> str:\\n    return \\'draft_fail\\'\\n<<<END>>>\\n````'\n"
                "            res = {'content': [{'type': 'text', 'text': rep}], 'structuredContent': {'ok': True, 'account': 'lane-3', 'reply': rep}}\n"
                "        else:\n"
                "            # Turn 2 MUST be pinned to 'lane-3' (never 'auto'!), otherwise Least-Used would jump to 'lane-2'!\n"
                "            assert req_acc == 'lane-3', f'Self-Heal jumped account! Expected lane-3, got {req_acc}'\n"
                "            rep = '````text\\n<<<WRITE: app.py>>>\\ndef greet() -> str:\\n    return \\'pinned_ok\\'\\n<<<END>>>\\n<<<SUMMARY>>>\\n- Pinned repair succeeded.\\n<<<END>>>\\n````'\n"
                "            res = {'content': [{'type': 'text', 'text': rep}], 'structuredContent': {'ok': True, 'account': 'lane-3', 'reply': rep}}\n"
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
                                "id": "pool-lane-2",
                                "label": "Pool Lane 2",
                                "command": sys.executable,
                                "args": ["-u", str(mock_pool_srv)],
                                "tool": "ask",
                                "fixed_args": {"account": "lane-2", "new_chat": True},
                                "followup_args": {"new_chat": False},
                            },
                            {
                                "id": "pool-lane-3",
                                "label": "Pool Lane 3",
                                "command": sys.executable,
                                "args": ["-u", str(mock_pool_srv)],
                                "tool": "ask",
                                "fixed_args": {"account": "lane-3", "new_chat": True},
                                "followup_args": {"new_chat": False},
                            },
                            {
                                "id": "pool-auto",
                                "label": "Pool Auto",
                                "command": sys.executable,
                                "args": ["-u", str(mock_pool_srv)],
                                "tool": "ask",
                                "fixed_args": {"account": "auto", "new_chat": True},
                                "followup_args": {"new_chat": False},
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            # Independent reviewer for pool-auto when actual worker_account=='lane-3' MUST pick pool-lane-2 (NOT pool-lane-3!)
            j_eng, _, _, cross_ok = collab_runner.select_independent_reviewer(
                "pool-auto", home_dir=home, worker_account="lane-3"
            )
            self.assertEqual(j_eng, "pool-lane-2")
            self.assertTrue(cross_ok)

            store = collab_store.CollabStore(home / "collab.db")
            try:
                batch_res = store.dag.create_batch_with_tasks(
                    home_dir=home,
                    workspace_root=repo,
                    title="Auto Pool Self-Heal Pin Test",
                    tasks=[
                        {
                            "id": "t1",
                            "title": "Pin self-heal to lane-3",
                            "assigned_agent": "pool-auto",
                            "verify_cmd": f'"{sys.executable}" -c "import app; assert app.greet() == \'pinned_ok\'"',
                        }
                    ],
                )
                tid = batch_res["tasks"][0]["task_id"]
                runner = collab_runner.CollabAutoRunner()
                runner.start_task_run(dag_mgr=store.dag, home_dir=home, task_id=tid)
                for _ in range(80):
                    snap = runner.get_run_snapshot(tid, include_output=True)
                    if snap and snap["status"] in ("succeeded", "failed", "stopped"):
                        break
                    time.sleep(0.1)
                snap = runner.get_run_snapshot(tid, include_output=True)
                assert snap is not None
                self.assertEqual(snap["status"], "succeeded", snap)
                self.assertIn("(lane-3)", snap["output"])
                det = store.dag.get_task_detail(tid, home_dir=home)["task"]
                self.assertEqual(det["verify_exit_code"], 0)
                # And effective actor was resolved from 'pool-auto' -> concrete 'pool-lane-3'!
                self.assertEqual(det["claimed_by"], "pool-lane-3")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
