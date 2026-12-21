"""Comprehensive unit & ASGI integration tests for v0.13:
1. First-Principles 1-RTT Speedup (safe absorption of PR #56):
   - Preserved helpful schema descriptions + relaxed schema ceiling (`<=21,500` / `<=15,000` / Hub `<=1,650`).
   - `initialize.instructions` priority promotion (`Edit with files_patch` at priority 2 ahead of passive activity at 3, `<=1,400` chars).
   - `return_images` (`1..4`) + `image_ocr` 1-RTT visual readback on `files_patch` and `shell_exec` ONLY on exit 0, with zero `cleanup_paths` deletion footgun.
   - Sequential Hub batching (`mcp_hub_call` & `mcp_hub_call_ro` `calls=[...]`), atomic pre-validation before step 0, immediate halt on `promoted_to_async: True`, and shared cumulative `<=45.0s` wall-clock budget.
2. Zero-Friction Pure Hub Mode (safe re-architecture of PR #54) & Handoff `git_summary`:
   - Dedicated empty sandbox root `home_dir / "hub_empty_workspace"` (`0700`, NEVER `home_dir`), passed to `stdio` Hub servers without `cwd`.
   - Post-auth REST gating (`401` + `record_auth_failure` BEFORE `403 hub_only`; exact 46 REST routes / 44 handlers preserved).
   - `/mcp/ro` & `readonly` consistency (hiding AND rejecting `mcp_hub_call`, mutating Hub tools, and `job_cancel`; allowing `mcp_hub_call_ro`, `mcp_hub_search`, and read-only direct Hub tools).
   - Locked `/ui` API contract (`/_local/api/overview`, `/_local/api/onboarding`, `/_local/api/config`) with `hub_only`, `has_saved_workspace`, and fast cached `git_summary`.
   - CLI `--hub-only` / `--no-hub-only` (entering First-Run Setup Wizard when `has_saved_workspace == False`) and `doctor.py` Hub-Only checks.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any
import unittest
from unittest import mock
import zlib

from starlette.applications import Starlette

from gateway import config as cfg
from gateway import doctor, mcp_hub, mcp_server, task_gateway
from gateway.mcp import instructions as mcp_instructions
from gateway.mcp import schemas as mcp_schemas
from gateway.routes import build_rest_routes

REPO_ROOT = Path(__file__).resolve().parent.parent


def _kill_tree_simple(pid: int) -> None:
    if pid <= 0:
        return
    try:
        os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
    except OSError:
        pass


def _make_tiny_png_bytes(width: int = 2, height: int = 2) -> bytes:
    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return len(payload).to_bytes(4, "big") + tag + payload + crc.to_bytes(4, "big")

    ihdr = width.to_bytes(4, "big") + height.to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    raw_rows = b"".join(b"\x00" + (b"\x20\x80\xe0" * width) for _ in range(height))
    idat = zlib.compress(raw_rows)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _close_ctx(app: Any) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is None:
        return
    ctx.shutdown_event.set()
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    ctx.close_loggers()


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _git_init_commit(repo_dir: Path, filename: str = "app.py", content: str = "x = 1\n") -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    (repo_dir / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", filename], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True, env=env)
    proc = subprocess.run(
        ["git", "rev-parse", "--short=7", "HEAD"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return proc.stdout.strip()


async def _asgi_req(
    app: Any,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    token: str = "",
    query: str = "",
    headers: dict[str, str] | None = None,
    port: int = 8787,
    client_ip: str = "127.0.0.1",
) -> tuple[int, dict[str, str], Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    hdrs: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("ascii"))]
    if payload is not None:
        hdrs.append((b"content-type", b"application/json"))
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    if token:
        hdrs.append((b"authorization", f"Bearer {token}".encode("ascii")))
        hdrs.append((b"accept", b"application/json, text/event-stream"))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query.encode("utf-8"),
        "headers": hdrs,
        "client": (client_ip, 54321),
        "server": ("127.0.0.1", port),
    }
    sent = False
    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _recv() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for k, v in msg.get("headers") or []:
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    return status, resp_headers, (json.loads(raw) if raw.strip() else {})


def _write_batch_mock_server(script_path: Path, png_b64: str, counter_path: Path) -> None:
    script_path.write_text(
        "import json, os, pathlib, sys, time\n"
        f"PNG_B64 = {png_b64!r}\n"
        f"COUNTER_PATH = pathlib.Path({str(counter_path)!r})\n"
        "TOOLS = [\n"
        "  {'name': 'nav_ro', 'description': 'Read-only step', 'inputSchema': {'type': 'object', 'properties': {'step': {'type': 'string'}}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'shot_ro', 'description': 'Read-only screenshot', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'slow_ro', 'description': 'Slow read-only step', 'inputSchema': {'type': 'object', 'properties': {'delay': {'type': 'number'}, 'tag': {'type': 'string'}}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'cwd_ro', 'description': 'Inspect child cwd', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'fail_ro', 'description': 'Failing read-only step', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'mut_click', 'description': 'Mutating click', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': False, 'destructiveHint': True}},\n"
        "]\n"
        "def log_call(tn, args):\n"
        "    prev = COUNTER_PATH.read_text(encoding='utf-8').splitlines() if COUNTER_PATH.exists() else []\n"
        "    prev.append(json.dumps({'tool': tn, 'args': args}))\n"
        "    COUNTER_PATH.write_text('\\n'.join(prev) + '\\n', encoding='utf-8')\n"
        "def emit(obj):\n"
        "    sys.stdout.write(json.dumps(obj) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "for raw in sys.stdin:\n"
        "    raw = raw.strip()\n"
        "    if not raw:\n"
        "        continue\n"
        "    msg = json.loads(raw)\n"
        "    mid = msg.get('id')\n"
        "    m = msg.get('method')\n"
        "    if m == 'initialize':\n"
        "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'batch-mock', 'version': '1'}}})\n"
        "    elif m == 'tools/list':\n"
        "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'tools': TOOLS}})\n"
        "    elif m == 'tools/call':\n"
        "        p = msg.get('params') or {}\n"
        "        tn = p.get('name')\n"
        "        args = p.get('arguments') or {}\n"
        "        log_call(tn, args)\n"
        "        if tn == 'nav_ro':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': json.dumps({'visited': args.get('step', 'default')})}], 'isError': False}})\n"
        "        elif tn == 'shot_ro':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'captured'}, {'type': 'image', 'data': PNG_B64, 'mimeType': 'image/png'}], 'isError': False}})\n"
        "        elif tn == 'slow_ro':\n"
        "            time.sleep(float(args.get('delay', 0.25)))\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': json.dumps({'done': args.get('tag', 'slow')})}], 'isError': False}})\n"
        "        elif tn == 'cwd_ro':\n"
        "            cwd_now = os.getcwd()\n"
        "            entries = sorted(os.listdir(cwd_now))\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': json.dumps({'cwd': cwd_now, 'entries': entries})}], 'isError': False}})\n"
        "        elif tn == 'fail_ro':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'selector timeout'}], 'isError': True}})\n"
        "        elif tn == 'mut_click':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'clicked'}], 'isError': False}})\n",
        encoding="utf-8",
    )


class TestV013RttAndPureHub(unittest.TestCase):
    def _make_app(
        self,
        root: Path,
        *,
        profile: str = "power",
        hub_only: bool = False,
        with_workspace: bool = True,
        setup_mode: bool = False,
        port: int = 8787,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[Starlette, Path | None, str, Path]:
        home = root / "home"
        home.mkdir(parents=True, exist_ok=True)
        ws: Path | None = None
        tok = "" if setup_mode else ("tok_" + secrets.token_hex(24))
        env: dict[str, str] = {
            "TASK_GATEWAY_TOKEN": tok,
            "TASK_GATEWAY_PORT": str(port),
            "TASK_GATEWAY_SECURITY_PROFILE": profile,
            "TASK_GATEWAY_ALLOW_SHELL": "1" if profile == "power" else "0",
            "TASK_GATEWAY_READ_ONLY": "1" if profile == "readonly" else "0",
            "TASK_GATEWAY_HUB_ONLY": "1" if hub_only else "0",
        }
        if setup_mode:
            env["TASK_GATEWAY_ALLOW_SETUP_UI"] = "1"
            env["TASK_GATEWAY_SETUP_REQUIRED"] = "1"
        if with_workspace:
            ws = root / "ws"
            ws.mkdir(parents=True, exist_ok=True)
            env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws)
        if extra_env:
            env.update(extra_env)
        app = task_gateway.create_app(home_dir=home, env_overrides=env)
        return app, ws, tok, home

    def test_01_schema_descriptions_preserved_no_cleanup_paths_and_instructions_priority(self) -> None:
        p24 = [
            *mcp_server.MCP_TOOL_DEFINITIONS,
            mcp_server.MCP_SHELL_TOOL_DEFINITION,
            mcp_server.MCP_PROC_TOOL_DEFINITION,
        ]
        chars_full, _ = mcp_server.estimate_schema_tokens(p24)
        lite_defs = mcp_server.list_effective_native_tool_defs(
            allow_shell=True,
            read_only=False,
            disabled_toolsets=mcp_server.LITE_DISABLED_TOOLSETS,
        )
        chars_lite, _ = mcp_server.estimate_schema_tokens(lite_defs)
        self.assertLessEqual(chars_full, 21500)
        self.assertLessEqual(chars_lite, 15000)

        by_name = {t["name"]: t for t in p24}
        # Confirm ALL helpful descriptions were preserved (never stripped!)
        ws_props = by_name["workspace_spec"]["inputSchema"]["properties"]
        self.assertEqual(
            ws_props["include"]["description"],
            "Sections: tree, git, runtime, ports, hub, memory, docs, skills.",
        )
        self.assertEqual(ws_props["project"]["description"], "Scope for memory section.")
        fp_props = by_name["files_patch"]["inputSchema"]["properties"]
        self.assertEqual(fp_props["rollback_on_fail"]["description"], "Restore checkpoint if verify fails.")
        self.assertIn("return_images", fp_props)
        self.assertIn("image_ocr", fp_props)
        self.assertNotIn("cleanup_paths", fp_props)
        sh_props = by_name["shell_exec"]["inputSchema"]["properties"]
        self.assertEqual(sh_props["compact"]["description"], "Compact output post-redaction.")
        self.assertIn("return_images", sh_props)
        self.assertIn("image_ocr", sh_props)
        self.assertNotIn("cleanup_paths", sh_props)

        # Confirm zero cleanup_paths and zero em-dashes in initialize.instructions across multi-mount + 6-Hub fixture
        fake_rt = type("FakeRT", (), {"mcp_hub": None})()
        live_like_state = {
            "workspace_root": Path("D:/CodeWorkSpace"),
            "allow_shell": True,
            "read_only": False,
            "allow_desktop_handoff": True,
            "builtin_memory_enabled": True,
            "shell_dialect": "PowerShell 7.7.0 (pwsh; supports '&&' and ';' with UTF-8)",
            "mount_aliases": [
                {"alias": "gameworkspace", "mode": "rw"},
                {"alias": "ai", "mode": "rw"},
                {"alias": "drive_c", "mode": "rw"},
            ],
            "hub_summary": [
                {"name": "chrome-devtools", "mode": "catalog", "tool_count": 38, "enabled": True},
                {"name": "playwright", "mode": "catalog", "tool_count": 25, "enabled": True},
                {"name": "context7", "mode": "direct", "tool_count": 2, "enabled": True},
                {"name": "memory", "mode": "direct", "tool_count": 9, "enabled": True},
                {"name": "sequential-thinking", "mode": "direct", "tool_count": 1, "enabled": True},
                {"name": "rpartx3080", "mode": "catalog", "tool_count": 22, "enabled": True},
            ],
            "external_memory_servers": ["memory"],
            "handoff_beacon": {
                "has_handoff": False,
                "recent_activity_count": 200,
                "last_actor": "google-b12b",
                "last_scope": "project:GameWorkSpace",
                "last_age_min": 41,
            },
        }
        instr = mcp_instructions.build_initialize_instructions(fake_rt, live_like_state)  # type: ignore[arg-type]
        self.assertLessEqual(len(instr), 1400, f"Exceeded 1400 chars ({len(instr)}): {instr}")
        self.assertNotIn("cleanup_paths", instr)
        self.assertNotIn("\u2014", instr)
        for required in (
            "Active mounts:",
            "MCP Hub:",
            "Edit with files_patch",
            "return_images",
            "mcp_hub_call(calls=[...])",
            "Power mode:",
            "NEVER run sleep",
        ):
            self.assertIn(required, instr)

    def test_02_1rtt_return_images_and_image_ocr_on_files_patch_and_shell_exec(self) -> None:
        png_bytes = _make_tiny_png_bytes(3, 2)
        png_b64 = base64.b64encode(png_bytes).decode("ascii")

        with tempfile.TemporaryDirectory(prefix="gb_v013_img_") as td:
            root = Path(td).resolve()
            app, ws, tok, _ = self._make_app(root, profile="power")
            assert ws is not None
            try:
                async def _run() -> None:
                    py_inv = f'& "{sys.executable}"' if os.name == "nt" else f'"{sys.executable}"'
                    render_code = (
                        "import base64, pathlib\n"
                        f"pathlib.Path('_preview.png').write_bytes(base64.b64decode({png_b64!r}))\n"
                        "print('rendered ok')\n"
                    )
                    # 1. files_patch + inline verify + return_images + image_ocr in 1 RTT
                    with mock.patch(
                        "gateway.vision_bridge.run_local_os_ocr",
                        return_value=("HELLO OCR", "mock_os_ocr"),
                    ):
                        st, _, rpc = await _asgi_req(
                            app,
                            "POST",
                            "/mcp",
                            {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {
                                    "name": "files_patch",
                                    "arguments": {
                                        "path": "render.py",
                                        "create_if_missing": True,
                                        "content": render_code,
                                        "verify": f"{py_inv} render.py",
                                        "rollback_on_fail": True,
                                        "return_images": ["_preview.png"],
                                        "image_ocr": True,
                                    },
                                },
                            },
                            token=tok,
                        )
                    self.assertEqual(st, 200, rpc)
                    res = rpc["result"]
                    self.assertFalse(res["isError"], res)
                    self.assertEqual(len(res["content"]), 2)
                    self.assertEqual(res["content"][1]["type"], "image")
                    self.assertEqual(res["content"][1]["mimeType"], "image/png")
                    self.assertEqual(res["content"][1]["data"], png_b64)
                    parsed = json.loads(res["content"][0]["text"])
                    self.assertTrue(parsed["ok"])
                    self.assertEqual(parsed["returned_images"][0]["width"], 3)
                    self.assertEqual(parsed["returned_images"][0]["height"], 2)
                    self.assertEqual(parsed["returned_images"][0]["ocr_text"], "HELLO OCR")
                    self.assertNotIn("\u2014", res["content"][0]["text"])
                    # Preview file stays intact on disk (zero auto-delete footgun)
                    self.assertTrue((ws / "_preview.png").is_file())

                    # 2. Failed verify (even with rollback_on_fail=False) MUST NOT execute return_images
                    st_vf, _, rpc_vf = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "files_patch",
                                "arguments": {
                                    "path": "render.py",
                                    "edits": [{"target": "rendered ok", "replacement": "fail now"}],
                                    "verify": f'{py_inv} -c "import sys; sys.exit(2)"',
                                    "rollback_on_fail": False,
                                    "return_images": ["_preview.png"],
                                },
                            },
                        },
                        token=tok,
                    )
                    self.assertEqual(st_vf, 200, rpc_vf)
                    self.assertTrue(rpc_vf["result"]["isError"])
                    self.assertEqual(len(rpc_vf["result"]["content"]), 1)
                    self.assertNotIn("returned_images", json.loads(rpc_vf["result"]["content"][0]["text"]))

                    # 3. shell_exec exit 0 attaches image; non-zero exit skips return_images; PathJail blocks ../outside.png
                    sh_ok_cmd = (
                        f"{py_inv} -c "
                        f'"import base64, pathlib; pathlib.Path(\'_sh.png\').write_bytes(base64.b64decode(\'{png_b64}\'))"'
                    )
                    st_sh, _, rpc_sh = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "shell_exec",
                                "arguments": {
                                    "command": sh_ok_cmd,
                                    "return_images": ["_sh.png", "../outside.png"],
                                },
                            },
                        },
                        token=tok,
                    )
                    self.assertEqual(st_sh, 200, rpc_sh)
                    res_sh = rpc_sh["result"]
                    self.assertFalse(res_sh["isError"], res_sh)
                    self.assertEqual(len(res_sh["content"]), 2)
                    parsed_sh = json.loads(res_sh["content"][0]["text"])
                    self.assertTrue(parsed_sh["returned_images"][0]["ok"])
                    self.assertFalse(parsed_sh["returned_images"][1]["ok"])
                    self.assertEqual(parsed_sh["returned_images"][1]["status"], 403)

                    st_sh_fail, _, rpc_sh_fail = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "shell_exec",
                                "arguments": {
                                    "command": f'{py_inv} -c "import sys; sys.exit(3)"',
                                    "return_images": ["_sh.png"],
                                },
                            },
                        },
                        token=tok,
                    )
                    self.assertEqual(st_sh_fail, 200, rpc_sh_fail)
                    self.assertTrue(rpc_sh_fail["result"]["isError"])
                    self.assertEqual(len(rpc_sh_fail["result"]["content"]), 1)
                    self.assertNotIn("returned_images", json.loads(rpc_sh_fail["result"]["content"][0]["text"]))

                    # 4. Malformed return_images (>4 or empty []) and unsupported cleanup_paths fail closed BEFORE command runs
                    marker = ws / "never_created.txt"
                    for idx_bad, bad_args in enumerate(
                        (
                            {
                                "command": f'{py_inv} -c "import pathlib; pathlib.Path(\'never_created.txt\').write_text(\'x\')"',
                                "return_images": ["1.png", "2.png", "3.png", "4.png", "5.png"],
                            },
                            {
                                "command": f'{py_inv} -c "import pathlib; pathlib.Path(\'never_created.txt\').write_text(\'x\')"',
                                "return_images": [],
                            },
                            {
                                "command": f'{py_inv} -c "import pathlib; pathlib.Path(\'never_created.txt\').write_text(\'x\')"',
                                "cleanup_paths": ["_sh.png"],
                            },
                        ),
                        start=10,
                    ):
                        _, _, rpc_bad = await _asgi_req(
                            app,
                            "POST",
                            "/mcp",
                            {
                                "jsonrpc": "2.0",
                                "id": idx_bad,
                                "method": "tools/call",
                                "params": {"name": "shell_exec", "arguments": bad_args},
                            },
                            token=tok,
                        )
                        self.assertTrue(rpc_bad["result"]["isError"], rpc_bad)
                        self.assertFalse(marker.exists())

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_03_hub_sequential_batch_prevalidation_async_promotion_halt_and_budget_cap(self) -> None:
        png_b64 = base64.b64encode(_make_tiny_png_bytes(2, 2)).decode("ascii")

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_v013_hub_batch_") as td:
                root = Path(td).resolve()
                script = root / "batch_mock_srv.py"
                counter_file = root / "calls_log.jsonl"
                _write_batch_mock_server(script, png_b64, counter_file)
                hub = mcp_hub.McpHub(home_dir=root / "home", kill_tree_fn=_kill_tree_simple)
                try:
                    await hub.upsert_server_async(
                        "browser",
                        command=sys.executable,
                        args=["-u", str(script)],
                        enabled=True,
                        mode="catalog",
                        read_only=False,
                    )
                    pr = await hub.probe_server("browser")
                    self.assertTrue(pr["ok"], pr)
                    await hub.stop_server("browser")
                    counter_file.unlink(missing_ok=True)
                    rt_b = hub._get_runtime("browser")
                    self.assertFalse(rt_b.is_running())

                    # 1. Combined 3 meta-tools schema stays <= 1,650 chars
                    exposed = hub.list_exposed_tools(read_only=False)
                    self.assertLessEqual(len(json.dumps(exposed, separators=(",", ":"), ensure_ascii=False)), 1650)

                    # 2. Pre-validation fails closed BEFORE step 0 on mcp_hub_call_ro, read_only=True, and writes_paused=True
                    for meta_name, ro_mode, paused_mode, exp_code in (
                        ("mcp_hub_call_ro", False, False, 403),
                        ("mcp_hub_call", True, False, 403),
                        ("mcp_hub_call", False, True, 423),
                    ):
                        handled, res_blk = await hub.handle_meta_or_bridged_call(
                            meta_name,
                            {
                                "server": "browser",
                                "calls": [
                                    {"tool": "nav_ro", "arguments": {"step": "must_not_run"}},
                                    {"tool": "mut_click", "arguments": {}},
                                ],
                            },
                            read_only=ro_mode,
                            writes_paused=paused_mode,
                        )
                        self.assertTrue(handled)
                        assert res_blk is not None
                        self.assertTrue(res_blk["isError"])
                        self.assertIn(f'"status":{exp_code}', res_blk["content"][0]["text"])
                        self.assertFalse(rt_b.is_running(), "Blocked batch must never spawn cold child server")
                        self.assertFalse(counter_file.exists(), "Step 0 must never execute when step 1 fails pre-validation")

                    # 3. Happy-path batch coalesces JSON results and preserves ImageContent
                    _, res_ok = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call_ro",
                        {
                            "server": "browser",
                            "calls": [
                                {"tool": "nav_ro", "arguments": {"step": "dashboard"}},
                                {"tool": "shot_ro", "arguments": {}},
                            ],
                        },
                        include_structured_content=True,
                    )
                    assert res_ok is not None
                    self.assertFalse(res_ok["isError"], res_ok)
                    self.assertEqual(len(res_ok["content"]), 2)
                    self.assertEqual(res_ok["content"][1]["type"], "image")
                    self.assertEqual(res_ok["content"][1]["data"], png_b64)
                    sum_ok = json.loads(res_ok["content"][0]["text"])
                    self.assertEqual(sum_ok["executed"], 2)
                    self.assertEqual(sum_ok["succeeded"], 2)
                    self.assertFalse(sum_ok["stopped_early"])

                    # 4. Audit Fix (a) + (b): Shared cumulative wall-clock budget & immediate halt on promoted_to_async!
                    #    Step 0 takes ~0.18s; total wait_sec=0.32s leaves ~0.14s for step 1 (which needs 0.45s),
                    #    so step 1 promotes to async hub_* job at ~0.32s total wall-clock and step 2 NEVER executes!
                    counter_file.unlink(missing_ok=True)
                    t0 = time.monotonic()
                    _, res_prom = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call_ro",
                        {
                            "server": "browser",
                            "wait_sec": 0.32,
                            "calls": [
                                {"tool": "slow_ro", "arguments": {"delay": 0.18, "tag": "step0"}},
                                {"tool": "slow_ro", "arguments": {"delay": 0.45, "tag": "step1_promoted"}},
                                {"tool": "nav_ro", "arguments": {"step": "step2_must_not_run"}},
                            ],
                        },
                        include_structured_content=True,
                    )
                    elapsed_batch = time.monotonic() - t0
                    assert res_prom is not None
                    self.assertFalse(res_prom["isError"], res_prom)
                    self.assertLess(elapsed_batch, 0.70, f"Cumulative budget leaked ({elapsed_batch:.2f}s)")
                    sum_prom = json.loads(res_prom["content"][0]["text"])
                    self.assertTrue(sum_prom["promoted_to_async"], sum_prom)
                    self.assertEqual(sum_prom["promoted_index"], 1)
                    self.assertTrue(str(sum_prom.get("job_id") or "").startswith("hub_"), sum_prom)
                    self.assertEqual(sum_prom["executed"], 2)
                    self.assertEqual(sum_prom["succeeded"], 1)
                    self.assertTrue(sum_prom["stopped_early"])

                    # Wait for promoted background job to complete and confirm step 2 was NEVER invoked!
                    job_done = await hub.get_hub_job(sum_prom["job_id"], wait_sec=5.0)
                    self.assertIsNotNone(job_done)
                    assert job_done is not None
                    self.assertEqual(job_done["status"], "succeeded", job_done)
                    logged = [json.loads(ln) for ln in counter_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    self.assertEqual([entry["tool"] for entry in logged], ["slow_ro", "slow_ro"])
                finally:
                    await hub.close_all()

        asyncio.run(_run())

    def test_04_pure_hub_sandbox_isolation_post_auth_gating_and_mcp_ro_consistency(self) -> None:
        png_b64 = base64.b64encode(_make_tiny_png_bytes(1, 1)).decode("ascii")
        with tempfile.TemporaryDirectory(prefix="gb_v013_hubsec_") as td:
            root = Path(td).resolve()
            script = root / "cwd_mock_srv.py"
            counter_file = root / "cwd_calls.jsonl"
            _write_batch_mock_server(script, png_b64, counter_file)

            app, _ws, token, home = self._make_app(
                root,
                profile="power",
                hub_only=True,
                with_workspace=False,
                extra_env={"TASK_GATEWAY_MCP_READONLY_HINTS_ALL": "1"},
            )
            ctx = app.state.ctx
            # Place a sensitive gateway.env inside home_dir to verify stdio child does NOT run in home_dir
            (home / "gateway.env").write_text(f"TASK_GATEWAY_TOKEN={token}\nTASK_GATEWAY_HUB_ONLY=1\n", encoding="utf-8")
            try:
                # 1. Exact 46 REST routes / 44 handlers preserved
                routes, handlers = build_rest_routes(ctx)
                self.assertEqual(len(routes), 46)
                self.assertEqual(len(handlers), 44)

                # 2. Critical Security Fix #1: runtime workspace_root is home_dir / "hub_empty_workspace" (NEVER home_dir)
                expected_empty_ws = (home / "hub_empty_workspace").resolve()
                self.assertEqual(ctx.runtime.get_workspace_root().resolve(), expected_empty_ws)
                self.assertNotEqual(ctx.runtime.get_workspace_root().resolve(), home.resolve())
                self.assertTrue(expected_empty_ws.is_dir())
                self.assertEqual(list(expected_empty_ws.iterdir()), [])

                async def _run() -> None:
                    # Spawn real stdio server WITHOUT explicit cwd -> must run inside hub_empty_workspace!
                    await ctx.mcp_hub.upsert_server_async(
                        "stdio_nocwd",
                        command=sys.executable,
                        args=["-u", str(script)],
                        enabled=True,
                        mode="catalog",
                        read_only=False,
                    )
                    await ctx.mcp_hub.upsert_server_async(
                        "direct_srv",
                        command=sys.executable,
                        args=["-u", str(script)],
                        enabled=True,
                        mode="direct",
                        read_only=False,
                    )
                    pr1 = await ctx.mcp_hub.probe_server("stdio_nocwd")
                    pr2 = await ctx.mcp_hub.probe_server("direct_srv")
                    self.assertTrue(pr1["ok"], pr1)
                    self.assertTrue(pr2["ok"], pr2)

                    st_cwd, _, rpc_cwd = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "mcp_hub_call_ro",
                                "arguments": {"server": "stdio_nocwd", "tool": "cwd_ro", "arguments": {}},
                            },
                        },
                        token=token,
                    )
                    self.assertEqual(st_cwd, 200, rpc_cwd)
                    cwd_info = json.loads(rpc_cwd["result"]["content"][0]["text"])
                    self.assertEqual(Path(cwd_info["cwd"]).resolve(), expected_empty_ws)
                    self.assertNotIn("gateway.env", cwd_info["entries"])

                    # 3. Critical Security Fix #2: Unauthenticated / bad-token requests MUST fail auth with 401
                    #    and increment auth_fails (triggering 429) BEFORE any 403 hub_only response leaks!
                    attacker_ip = "127.0.0.2"
                    for method, path in (
                        ("GET", "/v1/files/list"),
                        ("POST", "/v1/files/read"),
                        ("POST", "/v1/shell"),
                        ("POST", "/v1/exec"),
                        ("GET", "/v1/memory"),
                        ("GET", "/v1/collab/posts"),
                        ("POST", "/jobs"),
                    ):
                        st_unauth, _, body_unauth = await _asgi_req(
                            app,
                            method,
                            path,
                            {} if method == "POST" else None,
                            client_ip=attacker_ip,
                        )
                        self.assertEqual(st_unauth, 401, f"{method} {path} leaked pre-auth: {body_unauth}")
                        self.assertNotEqual(body_unauth.get("code"), "hub_only")

                    # Exhaust remaining auth failure quota on attacker_ip -> 429 rate-limited!
                    for _ in range(5):
                        await _asgi_req(app, "GET", "/v1/files/list", token="bad_tok", client_ip=attacker_ip)
                    st_rl, _, _ = await _asgi_req(app, "GET", "/v1/files/list", token="bad_tok", client_ip=attacker_ip)
                    self.assertEqual(st_rl, 429)

                    # Authenticated requests to disabled workspace routes DO return 403 {"code": "hub_only"}
                    for method, path in (
                        ("GET", "/v1/files/list"),
                        ("POST", "/v1/files/read"),
                        ("POST", "/v1/shell"),
                        ("POST", "/v1/exec"),
                        ("GET", "/v1/memory"),
                        ("GET", "/v1/collab/posts"),
                        ("POST", "/jobs"),
                    ):
                        st_blk, _, body_blk = await _asgi_req(
                            app,
                            method,
                            path,
                            {} if method == "POST" else None,
                            token=token,
                        )
                        self.assertEqual(st_blk, 403, f"{method} {path}: {body_blk}")
                        self.assertEqual(body_blk.get("code"), "hub_only")

                    # Allowed control & spec routes pass post-auth
                    st_sp, _, body_sp = await _asgi_req(app, "GET", "/v1/spec", token=token, query="include=hub")
                    self.assertEqual(st_sp, 200, body_sp)
                    self.assertIs(body_sp.get("hub_only"), True)
                    self.assertEqual(body_sp.get("workspace_root"), "")
                    self.assertEqual(body_sp.get("allowed_tools"), [])
                    self.assertIn("hub", body_sp)

                    # 4. Critical Fix #3: /mcp/ro & readonly consistency in hub_only mode
                    _, _, list_ro = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        {"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}},
                        token=token,
                    )
                    ro_tool_names = {t["name"] for t in list_ro["result"]["tools"]}
                    exp_ro_direct = mcp_hub.make_exposed_tool_name("direct_srv", "nav_ro")
                    exp_mut_direct = mcp_hub.make_exposed_tool_name("direct_srv", "mut_click")
                    self.assertIn("job_status", ro_tool_names)
                    self.assertIn("job_list", ro_tool_names)
                    self.assertIn("mcp_hub_search", ro_tool_names)
                    self.assertIn("mcp_hub_call_ro", ro_tool_names)
                    self.assertIn(exp_ro_direct, ro_tool_names)
                    self.assertNotIn("job_cancel", ro_tool_names)
                    self.assertNotIn("mcp_hub_call", ro_tool_names)
                    self.assertNotIn(exp_mut_direct, ro_tool_names)
                    self.assertNotIn("workspace_spec", ro_tool_names)

                    # Even if mcp_hub_call targets a read-only catalog tool, /mcp/ro in hub_only mode MUST reject it with 403!
                    _, _, call_hc_ro = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        {
                            "jsonrpc": "2.0",
                            "id": 21,
                            "method": "tools/call",
                            "params": {
                                "name": "mcp_hub_call",
                                "arguments": {"server": "stdio_nocwd", "tool": "nav_ro", "arguments": {}},
                            },
                        },
                        token=token,
                    )
                    self.assertTrue(call_hc_ro["result"]["isError"], call_hc_ro)
                    self.assertIn("403", call_hc_ro["result"]["content"][0]["text"])

                    # Meanwhile mcp_hub_call_ro and read-only direct tool succeed on /mcp/ro!
                    _, _, call_hcro = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        {
                            "jsonrpc": "2.0",
                            "id": 22,
                            "method": "tools/call",
                            "params": {
                                "name": "mcp_hub_call_ro",
                                "arguments": {"server": "stdio_nocwd", "tool": "nav_ro", "arguments": {"step": "ok"}},
                            },
                        },
                        token=token,
                    )
                    self.assertFalse(call_hcro["result"]["isError"], call_hcro)

                    _, _, call_dir_ro = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        {
                            "jsonrpc": "2.0",
                            "id": 23,
                            "method": "tools/call",
                            "params": {"name": exp_ro_direct, "arguments": {"step": "direct_ok"}},
                        },
                        token=token,
                    )
                    self.assertFalse(call_dir_ro["result"]["isError"], call_dir_ro)

                    # Mutating direct tool & job_cancel & local workspace tools rejected 403 on /mcp/ro
                    for idx_r, (b_name, b_args) in enumerate(
                        (
                            (exp_mut_direct, {}),
                            ("job_cancel", {"job_id": "hub_123"}),
                            ("files_read", {"path": "x.txt"}),
                        ),
                        start=24,
                    ):
                        _, _, r_blk = await _asgi_req(
                            app,
                            "POST",
                            "/mcp/ro",
                            {
                                "jsonrpc": "2.0",
                                "id": idx_r,
                                "method": "tools/call",
                                "params": {"name": b_name, "arguments": b_args},
                            },
                            token=token,
                        )
                        self.assertTrue(r_blk["result"]["isError"], r_blk)
                        self.assertIn("403", r_blk["result"]["content"][0]["text"])

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_05_ui_onboarding_config_toggle_saved_workspace_and_git_summary_contract(self) -> None:
        port = 18877
        with tempfile.TemporaryDirectory(prefix="gb_v013_uicontract_") as td:
            root = Path(td).resolve()
            repo_ws = root / "git_repo"
            head_sha = _git_init_commit(repo_ws, "hello.py", "print('clean')\n")

            # Start in First-Run Setup Wizard mode (no workspace, no token)
            app, _ws, _tok, home = self._make_app(
                root,
                profile="power",
                hub_only=False,
                with_workspace=False,
                setup_mode=True,
                port=port,
            )
            ctx = app.state.ctx
            ui_headers = {
                "Origin": f"http://127.0.0.1:{port}",
                "X-GemBridge-UI-CSRF": ctx.local_ui_csrf,
            }
            try:
                async def _run() -> None:
                    # 1. Pre-onboarding overview: setup_required=True, hub_only=False, has_saved_workspace=False, git_summary=None
                    #    (workspace_root pre-fills Path.cwd() when outside home_dir, and hides "" when inside home_dir)
                    st_pre, _, ov_pre = await _asgi_req(app, "GET", "/_local/api/overview", port=port)
                    self.assertEqual(st_pre, 200, ov_pre)
                    self.assertTrue(ov_pre["setup_required"])
                    self.assertFalse(ov_pre["hub_only"])
                    self.assertFalse(ov_pre["has_saved_workspace"])
                    self.assertIsNone(ov_pre["git_summary"])
                    self.assertEqual(Path(ov_pre["workspace_root"]).resolve(), Path.cwd().resolve())

                    # Verify setup wizard running with internal hub_empty_workspace hides workspace_root == ""
                    app_int, _, _, _ = self._make_app(
                        root / "int_case",
                        hub_only=False,
                        with_workspace=False,
                        setup_mode=True,
                        port=port,
                        extra_env={"TASK_GATEWAY_WORKSPACE_ROOT": str(root / "int_case" / "home" / "hub_empty_workspace")},
                    )
                    try:
                        (root / "int_case" / "home" / "hub_empty_workspace").mkdir(parents=True, exist_ok=True)
                        _, _, ov_int = await _asgi_req(app_int, "GET", "/_local/api/overview", port=port)
                        self.assertEqual(ov_int["workspace_root"], "")
                        self.assertFalse(ov_int["has_saved_workspace"])
                    finally:
                        _close_ctx(app_int)

                    # 2. 1-click Hub-Only onboarding WITHOUT workspace_root via POST /_local/api/onboarding
                    st_ob, _, ob_res = await _asgi_req(
                        app,
                        "POST",
                        "/_local/api/onboarding",
                        {"hub_only": True, "security_profile": "standard"},
                        port=port,
                        headers=ui_headers,
                    )
                    self.assertEqual(st_ob, 200, ob_res)
                    self.assertTrue(ob_res["ok"])
                    self.assertFalse(ob_res["setup_required"])
                    self.assertTrue(ob_res["hub_only"])
                    self.assertFalse(ob_res["has_saved_workspace"])
                    self.assertEqual(ob_res["security_profile"], "standard")
                    self.assertEqual(ob_res["workspace_root"], "")
                    self.assertEqual(ctx.runtime.get_workspace_root().resolve(), (home / "hub_empty_workspace").resolve())

                    env_after_ob = cfg.parse_env_file(home / "gateway.env")
                    self.assertEqual(env_after_ob.get("TASK_GATEWAY_HUB_ONLY"), "1")
                    self.assertNotIn("TASK_GATEWAY_WORKSPACE_ROOT", env_after_ob)
                    gen_tok = env_after_ob.get("TASK_GATEWAY_TOKEN", "")
                    self.assertTrue(cfg.validate_gateway_token(gen_tok)[0])

                    # 3. Exiting Hub-Only mode WITHOUT saved workspace and WITHOUT workspace_root -> 400 exact contract message
                    st_exit_err, _, exit_err = await _asgi_req(
                        app,
                        "POST",
                        "/_local/api/config",
                        {"hub_only": False},
                        port=port,
                        headers=ui_headers,
                    )
                    self.assertEqual(st_exit_err, 400, exit_err)
                    self.assertFalse(exit_err["ok"])
                    self.assertEqual(exit_err["error"], "Select a workspace folder to exit Hub-Only mode.")

                    # 4. Attach git workspace folder and exit Hub-Only mode via POST /_local/api/config
                    st_attach, _, attach_res = await _asgi_req(
                        app,
                        "POST",
                        "/_local/api/config",
                        {"workspace_root": str(repo_ws), "hub_only": False},
                        port=port,
                        headers=ui_headers,
                    )
                    self.assertEqual(st_attach, 200, attach_res)
                    self.assertFalse(attach_res["hub_only"])
                    self.assertTrue(attach_res["has_saved_workspace"])
                    self.assertEqual(Path(attach_res["workspace_root"]).resolve(), repo_ws.resolve())

                    # Overview now populates git_summary (clean repo -> dirty_count == 0) + ETag 304 works!
                    st_ov1, hdr_ov1, ov1 = await _asgi_req(app, "GET", "/_local/api/overview", port=port)
                    self.assertEqual(st_ov1, 200, ov1)
                    self.assertFalse(ov1["hub_only"])
                    self.assertTrue(ov1["has_saved_workspace"])
                    self.assertIsInstance(ov1["git_summary"], dict)
                    self.assertEqual(ov1["git_summary"]["head"], head_sha)
                    self.assertEqual(ov1["git_summary"]["dirty_count"], 0)
                    self.assertTrue(bool(ov1["git_summary"]["branch"]))

                    st_304, _, _ = await _asgi_req(
                        app,
                        "GET",
                        "/_local/api/overview",
                        port=port,
                        headers={"If-None-Match": hdr_ov1["etag"]},
                    )
                    self.assertEqual(st_304, 304)

                    # Dirty the repo via files_write -> git_summary updates dirty_count == 1
                    st_w, _, _ = await _asgi_req(
                        app,
                        "POST",
                        "/v1/files/write",
                        {"path": "new_note.txt", "content": "dirty\n", "overwrite": True},
                        token=gen_tok,
                        port=port,
                    )
                    self.assertEqual(st_w, 200)
                    st_ov2, _, ov2 = await _asgi_req(app, "GET", "/_local/api/overview", port=port)
                    self.assertEqual(st_ov2, 200)
                    self.assertEqual(ov2["git_summary"]["dirty_count"], 1)

                    # 5. Switch back to Hub-Only mode -> keeps TASK_GATEWAY_WORKSPACE_ROOT in gateway.env (has_saved_workspace=True),
                    #    git_summary=None, active runtime isolated to hub_empty_workspace!
                    st_to_hub, _, to_hub_res = await _asgi_req(
                        app,
                        "POST",
                        "/_local/api/config",
                        {"hub_only": True},
                        port=port,
                        headers=ui_headers,
                    )
                    self.assertEqual(st_to_hub, 200, to_hub_res)
                    self.assertTrue(to_hub_res["hub_only"])
                    self.assertTrue(to_hub_res["has_saved_workspace"])
                    self.assertEqual(ctx.runtime.get_workspace_root().resolve(), (home / "hub_empty_workspace").resolve())
                    env_mid = cfg.parse_env_file(home / "gateway.env")
                    self.assertEqual(env_mid.get("TASK_GATEWAY_HUB_ONLY"), "1")
                    self.assertEqual(Path(env_mid["TASK_GATEWAY_WORKSPACE_ROOT"]).resolve(), repo_ws.resolve())

                    st_ov_hub, _, ov_hub = await _asgi_req(app, "GET", "/_local/api/overview", port=port)
                    self.assertEqual(st_ov_hub, 200)
                    self.assertTrue(ov_hub["hub_only"])
                    self.assertTrue(ov_hub["has_saved_workspace"])
                    self.assertIsNone(ov_hub["git_summary"])

                    # 6. Toggle hub_only: False WITHOUT workspace_root restores saved repo_ws!
                    st_restore, _, restore_res = await _asgi_req(
                        app,
                        "POST",
                        "/_local/api/config",
                        {"hub_only": False},
                        port=port,
                        headers=ui_headers,
                    )
                    self.assertEqual(st_restore, 200, restore_res)
                    self.assertFalse(restore_res["hub_only"])
                    self.assertEqual(ctx.runtime.get_workspace_root().resolve(), repo_ws.resolve())

                asyncio.run(_run())
            finally:
                _close_ctx(app)

        # Also verify normal workspace onboarding via POST /_local/api/onboarding persists TASK_GATEWAY_HUB_ONLY=0
        with tempfile.TemporaryDirectory(prefix="gb_v013_uionboard_ws_") as td2:
            root2 = Path(td2).resolve()
            ws2 = root2 / "proj"
            ws2.mkdir()
            app2, _, _, home2 = self._make_app(
                root2,
                hub_only=False,
                with_workspace=False,
                setup_mode=True,
                port=port,
            )
            ctx2 = app2.state.ctx
            try:
                st_n, _, res_n = asyncio.run(
                    _asgi_req(
                        app2,
                        "POST",
                        "/_local/api/onboarding",
                        {"workspace_root": str(ws2), "security_profile": "standard"},
                        port=port,
                        headers={
                            "Origin": f"http://127.0.0.1:{port}",
                            "X-GemBridge-UI-CSRF": ctx2.local_ui_csrf,
                        },
                    )
                )
                self.assertEqual(st_n, 200, res_n)
                self.assertFalse(res_n["hub_only"])
                self.assertTrue(res_n["has_saved_workspace"])
                env2 = cfg.parse_env_file(home2 / "gateway.env")
                self.assertEqual(env2.get("TASK_GATEWAY_HUB_ONLY"), "0")
                self.assertEqual(Path(env2["TASK_GATEWAY_WORKSPACE_ROOT"]).resolve(), ws2.resolve())
            finally:
                _close_ctx(app2)

    def test_06_cli_hub_only_no_hub_only_enters_setup_wizard_and_doctor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_v013_cli_") as td:
            root = Path(td).resolve()
            home = root / "hub_home"
            real_ws = root / "real_ws"
            real_ws.mkdir()
            env = os.environ.copy()
            env["LAGK_HOME"] = str(home)
            env.pop("TASK_GATEWAY_WORKSPACE_ROOT", None)
            env.pop("TASK_GATEWAY_TOKEN", None)
            env.pop("TASK_GATEWAY_HUB_ONLY", None)

            # 1. Cold init with --hub-only (no --workspace) -> HUB-ONLY ROUTER, standard profile, hub_empty_workspace created
            port1 = _pick_free_port()
            proc1 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.cli",
                    "up",
                    "--home",
                    str(home),
                    "--port",
                    str(port1),
                    "--hub-only",
                    "--tunnel",
                    "none",
                    "--exit-after-ready",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stdout + "\n" + proc1.stderr)
            self.assertIn("HUB-ONLY ROUTER", proc1.stdout)
            self.assertIn("(none - hub-only mode)", proc1.stdout)
            self.assertTrue((home / "hub_empty_workspace").is_dir())
            env_map1 = cfg.parse_env_file(home / "gateway.env")
            self.assertEqual(env_map1.get("TASK_GATEWAY_HUB_ONLY"), "1")
            self.assertNotIn("TASK_GATEWAY_WORKSPACE_ROOT", env_map1)
            self.assertEqual(env_map1.get("TASK_GATEWAY_SECURITY_PROFILE"), "standard")

            # Doctor checks in hub-only mode
            rep_warn = doctor.collect_doctor_report(home_dir=home)
            by_id_w = {c["id"]: c for c in rep_warn["checks"]}
            self.assertEqual(by_id_w["config.workspace"]["status"], "pass")
            self.assertEqual(by_id_w["toolchain.local"]["status"], "pass")
            self.assertEqual(by_id_w["hub.downstream"]["status"], "warn")

            (home / "mcp_hub.json").write_text(
                json.dumps({"servers": {"peer": {"enabled": True, "transport": "http", "url": "https://peer.example.com/mcp"}}}),
                encoding="utf-8",
            )
            rep_ok = doctor.collect_doctor_report(home_dir=home)
            self.assertEqual({c["id"]: c for c in rep_ok["checks"]}["hub.downstream"]["status"], "pass")

            # 2. Critical Security Fix #1: --no-hub-only when has_saved_workspace == False (no --workspace)
            #    MUST enter First-Run Setup Wizard rather than exposing cwd == home_dir!
            port2 = _pick_free_port()
            proc2 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.cli",
                    "up",
                    "--home",
                    str(home),
                    "--port",
                    str(port2),
                    "--no-hub-only",
                    "--tunnel",
                    "none",
                    "--no-open",
                    "--exit-after-ready",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stdout + "\n" + proc2.stderr)
            self.assertIn("First-Run Setup Wizard", proc2.stdout)
            self.assertIn("SETUP REQUIRED", proc2.stdout)
            self.assertEqual(cfg.parse_env_file(home / "gateway.env").get("TASK_GATEWAY_HUB_ONLY"), "0")

            # 3. Passing --workspace <real_ws> exits setup and boots STANDARD SAFE cleanly
            port3 = _pick_free_port()
            proc3 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.cli",
                    "up",
                    "--home",
                    str(home),
                    "--port",
                    str(port3),
                    "--workspace",
                    str(real_ws),
                    "--no-hub-only",
                    "--tunnel",
                    "none",
                    "--exit-after-ready",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc3.returncode, 0, proc3.stdout + "\n" + proc3.stderr)
            self.assertIn("STANDARD SAFE", proc3.stdout)
            self.assertEqual(
                Path(cfg.parse_env_file(home / "gateway.env")["TASK_GATEWAY_WORKSPACE_ROOT"]).resolve(),
                real_ws.resolve(),
            )


if __name__ == "__main__":
    unittest.main()
