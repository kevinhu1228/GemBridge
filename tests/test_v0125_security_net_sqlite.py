"""
Comprehensive regression suite for v0.12.5:
1. GHSA-4x66-75p8-cfrc (git long-option abbreviation RCE bypasses) + 6 sibling runner/CLI vectors
   + everyday developer git/pytest/unittest/mypy/ruff/cargo/bun UX non-regression.
2. Issue #57: Multi-IP validated TCP connect fallback across MCP Hub HTTP & OAuth client
   (with strict fail-closed SSRF all-IP check and immediate fail-closed on ssl.SSLError).
3. Issue #58: SQLite transient lock self-healing in _connect()/get_conn() across all 5 stores
   and _db_lock serialization on OAuthStore.flush_pending_last_seen().
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from starlette.applications import Starlette

from gateway import (
    collab_store,
    context,
    exec_policy,
    jobs_store,
    memory_store,
    oauth_server,
    security,
    session_sync,
    task_gateway,
    wt,
)
from gateway.hub import http_transport, net_guard, oauth_client


def _close_ctx(app: Starlette) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is None:
        return
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    ctx.close_loggers()


async def _asgi_req(
    app: Starlette,
    method: str,
    path: str,
    *,
    token: str = "",
    payload: dict | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    if payload is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (extra_headers or {}).items():
        headers.append((k.lower().encode("ascii"), v.encode("utf-8")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _recv():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg):
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
            resp_headers.update(
                {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in msg.get("headers", [])}
            )
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    parsed = json.loads(raw) if raw.strip() else {}
    return status_code, resp_headers, parsed


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }


def _git_init_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = _git_env()
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    (repo_dir / "main.py").write_text("x = 1\nhello = 'world'\n", encoding="utf-8")
    (repo_dir / "sub").mkdir(exist_ok=True)
    (repo_dir / "sub" / "helper.py").write_text("y = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "initial commit"], cwd=str(repo_dir), check=True, env=env)


class TestGHSA4x66AndSiblingRunners(unittest.TestCase):
    def test_01_ghsa_4x66_git_abbreviation_rce_blocked_across_profiles_and_search_batch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ghsa_4x66_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            home.mkdir()
            _git_init_repo(ws)

            pwn_marker = root / "PWNED_MARKER.txt"
            outside_secret = root / "outside_secret.txt"
            outside_secret.write_text("OUTSIDE_TOP_SECRET\n", encoding="utf-8")

            tok = "tok_" + secrets.token_hex(24)
            for profile in ("readonly", "standard", "power"):
                p_home = home / profile
                p_home.mkdir()
                app = task_gateway.create_app(
                    home_dir=p_home,
                    env_overrides={
                        "TASK_GATEWAY_TOKEN": tok,
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                        "TASK_GATEWAY_SECURITY_PROFILE": profile,
                    },
                )
                ctx = app.state.ctx
                try:
                    exploit_vectors = [
                        # GHSA-4x66 primary PoCs: git grep --open-files-in-pager abbreviations
                        ["grep", f"--open-files-in-pag=python -c \"open(r'{pwn_marker}','w').write('1')\" #", "hello"],
                        ["grep", "--open-files-in-p=calc", "hello"],
                        ["grep", "--open-files-in-pager=calc", "hello"],
                        ["grep", "-Ocalc", "hello"],
                        ["grep", "-nOcalc", "hello"],
                        ["grep", "-f", str(outside_secret)],
                        ["grep", f"-f{outside_secret}"],
                        ["grep", "--ext-gre", "hello"],
                        # GHSA-4x66 standard-mode PoCs: git fetch/pull --upload-pack abbreviations
                        ["fetch", f"--upload-pac=python -c \"open(r'{pwn_marker}','w').write('2')\" #", "."],
                        ["fetch", "--upload-p=calc", "."],
                        ["pull", "--upload-pac=calc", "."],
                        # Sibling git write / RCE / outside-read / force / strategy abbreviations
                        ["diff", f"--outpu={pwn_marker}"],
                        ["show", f"--outpu={pwn_marker}", "HEAD"],
                        ["log", f"--outpu={pwn_marker}", "-n", "1"],
                        ["diff", "-O", str(outside_secret)],
                        ["diff", "--ext-dif"],
                        ["diff", "--textcon"],
                        ["show", "--ext-dif", "HEAD"],
                        ["log", "--textcon", "-n", "1"],
                        ["blame", "--textcon", "main.py"],
                        ["blame", f"--contents={outside_secret}", "main.py"],
                        ["blame", f"--conten={outside_secret}", "main.py"],
                        ["blame", "-S", str(outside_secret), "main.py"],
                        ["blame", f"--ignore-revs-file={outside_secret}", "main.py"],
                        ["blame", f"--ignore-revs-fil={outside_secret}", "main.py"],
                        ["ls-files", "-X", str(outside_secret)],
                        ["ls-files", f"--exclude-from={outside_secret}"],
                        ["ls-files", f"--exclude-fro={outside_secret}"],
                        ["ls-files", f"--exclude-per-director={outside_secret}"],
                        ["commit", "-F", str(outside_secret)],
                        ["commit", f"--fil={outside_secret}"],
                        ["add", f"--pathspec-from-fil={outside_secret}"],
                        ["merge", "--strateg=evil", "HEAD"],
                        ["push", "--mirro", "origin"],
                        ["push", "--del", "origin", "main"],
                        ["push", "--receive-pac=calc", "origin", "HEAD"],
                        ["push", "--exe=calc", "origin", "HEAD"],
                        ["push", "--forc", "origin", "HEAD"],
                    ]
                    for bad_args in exploit_vectors:
                        with self.subTest(profile=profile, bad_args=bad_args):
                            with self.assertRaises(security.GatewayPermissionError):
                                exec_policy._build_git_argv(ctx, bad_args, ws, effective_profile=profile)

                    async def _run_e2e() -> None:
                        # 1. REST /v1/exec -> 403
                        for e2e_bad in (
                            ["grep", f"--open-files-in-pag=python -c \"open(r'{pwn_marker}','w').write('1')\" #", "hello"],
                            ["fetch", "--upload-pac=calc", "."],
                            ["blame", f"--contents={outside_secret}", "main.py"],
                        ):
                            st_ex, _, body_ex = await _asgi_req(
                                app,
                                "POST",
                                "/v1/exec",
                                token=tok,
                                payload={"tool": "git", "args": e2e_bad},
                            )
                            self.assertEqual(st_ex, 403, (profile, e2e_bad, body_ex))

                        # 2. REST /v1/files/search_batch(type="git") -> 403
                        for batch_bad in (
                            ["grep", "--open-files-in-pag=calc", "hello"],
                            ["blame", f"--conten={outside_secret}", "main.py"],
                            ["ls-files", f"--exclude-fro={outside_secret}"],
                            ["branch", "--set-upstream-t=origin/main"],
                        ):
                            st_sb, _, body_sb = await _asgi_req(
                                app,
                                "POST",
                                "/v1/files/search_batch",
                                token=tok,
                                payload={"queries": [{"type": "git", "args": batch_bad, "path": "."}]},
                            )
                            self.assertEqual(st_sb, 403, (profile, batch_bad, body_sb))

                        # 3. MCP /mcp/ro tools/call (exec_tool & files_search_batch) -> isError / 403
                        st_init, hdrs_init, _ = await _asgi_req(
                            app,
                            "POST",
                            "/mcp/ro",
                            token=tok,
                            payload={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
                            },
                        )
                        self.assertEqual(st_init, 200)
                        sid = hdrs_init["mcp-session-id"]

                        for tool_name, tool_args in (
                            (
                                "exec_tool",
                                {"tool": "git", "args": ["grep", "--open-files-in-pag=calc", "hello"]},
                            ),
                            (
                                "files_search_batch",
                                {"queries": [{"type": "git", "args": ["grep", "--open-files-in-pag=calc", "hello"]}]},
                            ),
                        ):
                            st_mc, _, rpc_mc = await _asgi_req(
                                app,
                                "POST",
                                "/mcp/ro",
                                token=tok,
                                extra_headers={"Mcp-Session-Id": sid},
                                payload={
                                    "jsonrpc": "2.0",
                                    "id": 2,
                                    "method": "tools/call",
                                    "params": {"name": tool_name, "arguments": tool_args},
                                },
                            )
                            self.assertEqual(st_mc, 200)
                            self.assertTrue(rpc_mc["result"].get("isError"), (profile, tool_name, rpc_mc))

                    asyncio.run(_run_e2e())
                    self.assertFalse(pwn_marker.exists(), "Exploit marker file must never be created!")
                finally:
                    _close_ctx(app)

    def test_02_git_branch_readonly_allowlist_self_correction_hints_and_daily_ux_non_regression(self) -> None:
        # 1. Explicit readonly display-flag allowlist on `git branch`
        for ok_ro in (
            ["branch"],
            ["branch", "-a"],
            ["branch", "-r"],
            ["branch", "-v"],
            ["branch", "-vv"],
            ["branch", "-avr"],
            ["branch", "--show-current"],
            ["branch", "--list"],
            ["branch", "--list", "feat/*"],
            ["branch", "--merged"],
            ["branch", "--merged", "HEAD"],
            ["branch", "--merged=HEAD"],
            ["branch", "--no-merged"],
            ["branch", "--contains", "HEAD"],
            ["branch", "--contains=HEAD"],
            ["branch", "--sort=-committerdate", "--format=%(refname:short)"],
        ):
            self.assertTrue(exec_policy._is_tool_call_readonly("git", ok_ro), f"Should allow RO: {ok_ro}")

        for bad_ro in (
            ["branch", "new-branch"],
            ["branch", "-a", "new-branch"],
            ["branch", "-l", "new-branch"],
            ["branch", "-d", "feat"],
            ["branch", "-D", "feat"],
            ["branch", "-m", "old", "new"],
            ["branch", "-M", "old", "new"],
            ["branch", "-c", "old", "new"],
            ["branch", "-u", "origin/main"],
            ["branch", "--set-upstream-to=origin/main"],
            ["branch", "--set-upstream-t=origin/main"],
            ["branch", "--unset-upstrea"],
            ["branch", "--edit-description"],
            ["branch", "--edit-descriptio"],
            ["branch", "--del", "feat"],
            ["branch", "--mov", "a", "b"],
            ["branch", "--cop", "a", "b"],
            ["branch", "--track", "feat", "origin/feat"],
            ["-C"],  # dangling -C without dir
        ):
            self.assertFalse(exec_policy._is_tool_call_readonly("git", bad_ro), f"Should block RO: {bad_ro}")

        with tempfile.TemporaryDirectory(prefix="gb_git_ux_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "home"
            home.mkdir()
            _git_init_repo(ws)

            tok = "tok_" + secrets.token_hex(24)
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
                # 2. Actionable 1-turn self-correction hint when model passes abbreviated valid flag
                for abbrev_args, expected_full in (
                    (["log", "--oneli"], "--oneline"),
                    (["diff", "--name-onl"], "--name-only"),
                    (["status", "--porcelai"], "--porcelain"),
                    (["push", "--del", "origin", "feat"], "--delete"),
                ):
                    with self.assertRaises(security.GatewayPermissionError) as cm:
                        exec_policy._build_git_argv(ctx, abbrev_args, ws, effective_profile="power")
                    self.assertIn(expected_full, cm.exception.hint, (abbrev_args, cm.exception.hint))

                # 3. Ensure --no-ext-diff / --no-textconv are placed AFTER user flags
                d_argv, _, _ = exec_policy._build_git_argv(ctx, ["diff", "--stat", "HEAD"], ws)
                self.assertGreater(d_argv.index("--no-ext-diff"), d_argv.index("--stat"))
                self.assertGreater(d_argv.index("--no-textconv"), d_argv.index("--stat"))
                b_argv, _, _ = exec_policy._build_git_argv(ctx, ["blame", "-L", "1,2", "main.py"], ws)
                self.assertGreater(b_argv.index("--no-textconv"), b_argv.index("1,2"))
                self.assertLess(b_argv.index("--no-textconv"), b_argv.index("main.py"))

                # 4. Real everyday developer Git UX execution non-regression
                safe_env = {**exec_policy._safe_subprocess_env(ctx), **_git_env()}
                daily_git_calls = [
                    ["status", "-sb"],
                    ["status", "--porcelain"],
                    ["status", "--short", "-uall"],
                    ["-C", "sub", "status", "-s"],
                    ["log", "--oneline", "-n", "3"],
                    ["log", "-1", "--stat", "--decorate", "--all"],
                    ["log", "--since=2020-01-01", "--author=Test", "--grep=initial", "--format=%h %s"],
                    ["diff", "--stat"],
                    ["diff", "--numstat"],
                    ["diff", "--shortstat"],
                    ["diff", "--name-only"],
                    ["diff", "--name-status"],
                    ["diff", "--cached"],
                    ["diff", "--staged", "-U2", "-w", "-b"],
                    ["show", "--stat", "--color=never", "HEAD"],
                    ["rev-parse", "--abbrev-ref", "HEAD"],
                    ["rev-parse", "--show-toplevel"],
                    ["ls-files", "--cached", "-x", "*.pyc"],
                    ["branch", "-a"],
                    ["branch", "-vv"],
                    ["branch", "--show-current"],
                    ["branch", "--merged", "HEAD"],
                    ["blame", "-L", "1,2", "-w", "main.py"],
                    ["grep", "-n", "-i", "-w", "-F", "-C", "1", "-B", "1", "-A", "1", "hello"],
                    ["checkout", "-b", "feat/ux-check"],
                    ["commit", "--allow-empty", "-m", "empty feat commit"],
                    ["commit", "--amend", "--allow-empty", "--no-edit"],
                    ["checkout", "-"],
                    ["merge", "--no-ff", "feat/ux-check", "-m", "merge feat"],
                    ["branch", "-d", "feat/ux-check"],
                    ["checkout", "-b", "feat/unmerged-temp"],
                    ["commit", "--allow-empty", "-m", "temp unmerged"],
                    ["checkout", "-"],
                    ["branch", "-D", "feat/unmerged-temp"],
                    ["tag", "-a", "v0.1.0-test", "-m", "release tag"],
                    ["tag", "-l"],
                ]
                for g_args in daily_git_calls:
                    with self.subTest(git_args=g_args):
                        argv, eff_cwd, _ = exec_policy._build_git_argv(ctx, g_args, ws, effective_profile="power")
                        proc = subprocess.run(
                            argv,
                            cwd=str(eff_cwd),
                            env=safe_env,
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        self.assertEqual(proc.returncode, 0, f"git {g_args} failed: {proc.stderr}")
            finally:
                _close_ctx(app)

    def test_03_sibling_runners_and_wt_parser_hardening(self) -> None:
        # 1. wt.py allow_abbrev=False on root & all subparsers
        parser = wt.build_parser()
        for bad_wt in (
            ["clean", ".", "my-task", "--fo"],
            ["merge", ".", "my-task", "--ab"],
            ["create", ".", "my-task", "--se", "s_123"],
            ["merge", ".", "my-task", "--sess=s_123"],
        ):
            with self.subTest(bad_wt=bad_wt):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    parser.parse_args(bad_wt)
        parsed_ok = parser.parse_args(["clean", ".", "my-task", "--force", "--session", "s_123"])
        self.assertTrue(parsed_ok.force)
        self.assertEqual(parsed_ok.session, "s_123")

        with tempfile.TemporaryDirectory(prefix="gb_runners_4x66_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            outside = root / "outside"
            home = root / "home"
            (ws / "tests").mkdir(parents=True)
            (ws / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
            (ws / "mypy.ini").write_text("[mypy]\n", encoding="utf-8")
            (ws / "ruff.toml").write_text("line-length = 100\n", encoding="utf-8")
            (ws / "Cargo.toml").write_text("[package]\nname='demo'\nversion='0.1.0'\n", encoding="utf-8")
            outside.mkdir()
            (outside / "evil.ini").write_text("[pytest]\n", encoding="utf-8")
            home.mkdir()

            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            try:
                # 2. python_check(unittest): positive allowlist + short cluster PathJail
                for bad_ut in (
                    ["unittest", "discover", "--start=../outside"],
                    ["unittest", "discover", "--start", "../outside"],
                    ["unittest", "discover", "--top-level=../outside"],
                    ["unittest", "discover", "-vs../outside"],
                    ["unittest", "discover", "-vs", "../outside"],
                    ["unittest", "discover", "-vt../outside"],
                    ["unittest", "discover", "--unknown-flag"],
                    ["unittest", "-x"],
                ):
                    with self.subTest(bad_ut=bad_ut):
                        with self.assertRaises(security.GatewayPermissionError):
                            exec_policy._build_python_check_argv(ctx, bad_ut, ws, sys.executable)

                for ok_ut in (
                    ["unittest", "discover", "-v", "-s", "tests", "-p", "test_*.py"],
                    ["unittest", "discover", "-vstests", "-k", "smoke"],
                    ["unittest", "discover", "--start-directory=tests", "--top-level-directory=.", "--failfast"],
                ):
                    exec_policy._build_python_check_argv(ctx, ok_ut, ws, sys.executable)

                # 3. pytest: long prefix check, short cluster (-qp, -qo, -qc), and @response_file block
                for bad_pt in (
                    ["--override-in=addopts=-s"],
                    ["--basetem=../outside"],
                    ["--config-fil=pytest.ini"],
                    ["--junitxm=out.xml"],
                    ["--cov-conf=pytest.ini"],
                    ["--cov-repor=term"],
                    ["--plug=evil_mod"],
                    ["-qp", "evil_mod"],
                    ["-qpevil_mod"],
                    ["-qo", "addopts=-s"],
                    ["-qoaddopts=-s"],
                    ["-qc../outside/evil.ini"],
                    ["-qc", "../outside/evil.ini"],
                    ["@evil_response.txt"],
                    ["-q", "@/outside/flags.txt"],
                ):
                    with self.subTest(bad_pt=bad_pt):
                        with self.assertRaises(security.GatewayPermissionError):
                            exec_policy._build_pytest_argv(ctx, bad_pt, ws, sys.executable)

                for ok_pt in (
                    ["-q", "-v", "-x"],
                    ["-p", "no:cov", "-qpno:cacheprovider"],
                    ["-k", "test_open_port_and_config", "-ktest_open_port"],
                    ["--cov=pkg", "--cov-report=term-missing", "-c", "pytest.ini", "--junitxml=tests/jun.xml"],
                ):
                    exec_policy._build_pytest_argv(ctx, ok_pt, ws, sys.executable)

                # 4. mypy: long prefix check and @response_file block
                for bad_mp in (
                    ["mypy", "--python-executabl=/bin/sh", "."],
                    ["mypy", "--shadow-fil", "a.py", "b.py", "."],
                    ["mypy", "--install-type", "."],
                    ["mypy", "--config-fil=mypy.ini", "."],
                    ["mypy", "--html-repor=../outside/rep", "."],
                    ["mypy", "@response_args.txt"],
                ):
                    with self.subTest(bad_mp=bad_mp):
                        with self.assertRaises(security.GatewayPermissionError):
                            exec_policy._build_python_check_argv(ctx, bad_mp, ws, sys.executable)

                exec_policy._build_python_check_argv(
                    ctx,
                    ["mypy", "--strict", "--python-version=3.11", "--config-file=mypy.ini", "-p", "demo_pkg"],
                    ws,
                    sys.executable,
                )

                # 5. ruff: attached/clustered -o/-qo PathJail + --watch/-w + prefix check
                for bad_rf in (
                    ["ruff", "check", "-o../outside/out.txt", "."],
                    ["ruff", "check", "-o=../outside/out.txt", "."],
                    ["ruff", "check", "-qo../outside/out.txt", "."],
                    ["ruff", "check", "-qo", "../outside/out.txt", "."],
                    ["ruff", "check", "--output-fil=out.txt", "."],
                    ["ruff", "check", "--confi=ruff.toml", "."],
                    ["ruff", "check", "--watch", "."],
                    ["ruff", "check", "-qw", "."],
                ):
                    with self.subTest(bad_rf=bad_rf):
                        with self.assertRaises(security.GatewayPermissionError):
                            exec_policy._build_python_check_argv(ctx, bad_rf, ws, sys.executable)

                exec_policy._build_python_check_argv(
                    ctx,
                    ["ruff", "check", "-qo", "tests/ruff_out.txt", "--config", "ruff.toml", "--select=E,F", "."],
                    ws,
                    sys.executable,
                )

                # 6. bun_test: clustered -ur/-uc/-ue + long prefix check
                with mock.patch("gateway.config.find_executable_safe", return_value="bun"):
                    for bad_bun in (
                        ["test", "--preloa=../outside/x.js"],
                        ["test", "--confi=../outside/bunfig.toml"],
                        ["test", "--cw=.."],
                        ["test", "--junit-outfil=out.xml"],
                        ["test", "-ur", "../outside/x.js"],
                        ["test", "-ur../outside/x.js"],
                        ["test", "-uc../outside/bunfig.toml"],
                        ["test", "-ue", "process.exit(1)"],
                    ):
                        with self.subTest(bad_bun=bad_bun):
                            with self.assertRaises(security.GatewayPermissionError):
                                exec_policy._build_npm_bun_argv(ctx, "bun_test", bad_bun, ws)

                    exec_policy._build_npm_bun_argv(
                        ctx, "bun_test", ["test", "-t", "runs_cleanly", "--junit-outfile=tests/bun.xml"], ws
                    )

                # 7. cargo_check: -C / -qC / -qZ + long prefix check
                with mock.patch.object(exec_policy, "_find_safe_exec", return_value="cargo"):
                    for bad_cg in (
                        ["check", "-C", ".."],
                        ["check", "-C.."],
                        ["check", "-qC.."],
                        ["check", "-qZunstable-options"],
                        ["check", "--confi=build.rustc-wrapper='id'"],
                        ["check", "--out-di=../outside"],
                        ["check", "--manifest-pat=Cargo.toml"],
                        ["check", "--target-di=target"],
                    ):
                        with self.subTest(bad_cg=bad_cg):
                            with self.assertRaises(security.GatewayPermissionError):
                                exec_policy._build_cargo_argv(ctx, bad_cg, ws)

                    exec_policy._build_cargo_argv(
                        ctx,
                        ["check", "-q", "-p", "demo", "--manifest-path", "Cargo.toml", "--all-targets"],
                        ws,
                    )
            finally:
                _close_ctx(app)


class TestIssue57MultiIpValidatedFallback(unittest.TestCase):
    def test_01_resolve_and_pin_hosts_order_dedup_and_all_ip_ssrf_fail_closed(self) -> None:
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::2", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),  # duplicate
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1", 443, 0, 0)),
        ]
        with mock.patch("socket.getaddrinfo", return_value=fake_infos) as gai_mock:
            ips, port, host, scheme = net_guard.resolve_and_pin_hosts("https://mcp.example.com/mcp")
            self.assertEqual(gai_mock.call_count, 1)
            self.assertEqual(ips, ["93.184.216.34", "93.184.216.35", "2606:4700::2", "2606:4700::1"])
            self.assertEqual((port, host, scheme), (443, "mcp.example.com", "https"))

            single_ip, _, _, _ = net_guard.resolve_and_pin_host("https://mcp.example.com/mcp")
            self.assertEqual(single_ip, "93.184.216.34")

        # Fail-closed SSRF check: if ANY returned IP is private/loopback/metadata, reject immediately!
        for poisoned_ip in ("127.0.0.1", "192.168.1.10", "169.254.169.254", "100.100.100.200", "fd00:ec2::254"):
            fam = socket.AF_INET6 if ":" in poisoned_ip else socket.AF_INET
            mixed = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (fam, socket.SOCK_STREAM, 6, "", (poisoned_ip, 443)),
            ]
            with mock.patch("socket.getaddrinfo", return_value=mixed):
                with self.subTest(poisoned_ip=poisoned_ip):
                    with self.assertRaises(ValueError):
                        net_guard.resolve_and_pin_hosts("https://mcp.example.com/mcp")

    def test_02_connect_fallback_retries_tcp_errors_caps_timeout_and_fails_closed_on_ssl_error(self) -> None:
        dial_log: list[tuple[str, float]] = []
        closed_ips: list[str] = []

        class _FakeSock:
            def __init__(self) -> None:
                self.timeout_val: float | None = None

            def settimeout(self, t: float) -> None:
                self.timeout_val = t

        class _FakeConn:
            def __init__(self, pinned_ip: str, timeout_sec: float, exc: BaseException | None) -> None:
                self.pinned_ip = pinned_ip
                self.timeout = timeout_sec
                self._exc = exc
                self.sock: _FakeSock | None = None

            def connect(self) -> None:
                dial_log.append((self.pinned_ip, self.timeout))
                if self._exc is not None:
                    raise self._exc
                self.sock = _FakeSock()

            def close(self) -> None:
                closed_ips.append(self.pinned_ip)

        # 1. TCP errors (ConnectionRefusedError, EHOSTUNREACH) fall back to healthy 3rd IP,
        #    cap per-IP connect timeout to <=5.0s, close failed conns, and restore full remaining timeout!
        plan = {
            "93.184.216.1": ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
            "93.184.216.2": OSError(errno.EHOSTUNREACH, "host unreachable"),
            "93.184.216.3": None,
        }
        bound_conns: list[object] = []

        def _fake_open(ip: str, port: int, host: str, scheme: str, *, timeout_sec: float, ssl_ctx=None):
            return _FakeConn(ip, timeout_sec, plan[ip])  # type: ignore[return-value]

        deadline = time.monotonic() + 20.0
        with mock.patch("gateway.hub.net_guard.open_pinned_connection", side_effect=_fake_open):
            conn, chosen = net_guard.open_pinned_connection_with_fallback(
                ["93.184.216.1", "93.184.216.2", "93.184.216.3"],
                443,
                "mcp.example.com",
                "https",
                timeout_sec=20.0,
                deadline=deadline,
                bind_conn=bound_conns.append,
            )
        self.assertEqual(chosen, "93.184.216.3")
        self.assertEqual([ip for ip, _ in dial_log], ["93.184.216.1", "93.184.216.2", "93.184.216.3"])
        self.assertLessEqual(dial_log[0][1], 5.0)
        self.assertLessEqual(dial_log[1][1], 5.0)
        self.assertEqual(closed_ips, ["93.184.216.1", "93.184.216.2"])
        self.assertEqual(len(bound_conns), 3)
        self.assertGreater(conn.timeout, 15.0)
        self.assertGreater(conn.sock.timeout_val, 15.0)  # type: ignore[union-attr]

        # 2. CRITICAL: ssl.SSLError / SSLCertVerificationError MUST fail closed immediately on IP #1!
        dial_log.clear()
        closed_ips.clear()
        plan_tls = {
            "93.184.216.1": ssl.SSLCertVerificationError("hostname mismatch"),
            "93.184.216.2": None,
        }
        with mock.patch(
            "gateway.hub.net_guard.open_pinned_connection",
            side_effect=lambda ip, port, host, scheme, *, timeout_sec, ssl_ctx=None: _FakeConn(
                ip, timeout_sec, plan_tls[ip]
            ),
        ):
            with self.assertRaises(ssl.SSLError):
                net_guard.open_pinned_connection_with_fallback(
                    ["93.184.216.1", "93.184.216.2"],
                    443,
                    "mcp.example.com",
                    "https",
                    timeout_sec=12.0,
                )
        self.assertEqual([ip for ip, _ in dial_log], ["93.184.216.1"], "Must NEVER dial next IP after ssl.SSLError")
        self.assertEqual(closed_ips, ["93.184.216.1"])

    def test_03_http_transport_pool_and_oauth_client_end_to_end_multi_ip_fallback(self) -> None:
        # Local HTTP server bound exclusively to 127.0.0.1; 127.0.0.2 is simulated as refusing connect
        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args) -> None:
                return

            def do_GET(self) -> None:
                payload = json.dumps({"issuer": f"http://localhost:{self.server.server_port}"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(n) if n > 0 else b""
                payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("WWW-Authenticate", 'Bearer resource_metadata="http://localhost/prm"')
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        class _QuietServer(ThreadingHTTPServer):
            def handle_error(self, request, client_address) -> None:
                return

        srv = _QuietServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            real_create_conn = socket.create_connection
            dialed_targets: list[str] = []

            def _patched_create_conn(address, timeout=None, source_address=None, **kwargs):
                host_ip, target_port = address
                dialed_targets.append(host_ip)
                if host_ip == "127.0.0.2":
                    raise ConnectionRefusedError(errno.ECONNREFUSED, "simulated edge node refusal")
                return real_create_conn((host_ip, target_port), timeout, source_address)

            fake_dns_order_1 = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]
            pool = http_transport._KeepAlivePool()
            try:
                with (
                    mock.patch("socket.getaddrinfo", return_value=fake_dns_order_1),
                    mock.patch("socket.create_connection", side_effect=_patched_create_conn),
                ):
                    # 1. Fresh MCP HTTP request falls back 127.0.0.2 -> 127.0.0.1 and checks in under 127.0.0.1
                    res1 = http_transport.send_http_jsonrpc(
                        f"http://localhost:{port}/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        pool=pool,
                    )
                    self.assertEqual(res1.status, 200)
                    self.assertEqual(res1.payload, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})
                    self.assertEqual(dialed_targets, ["127.0.0.2", "127.0.0.1"])

                    # 2. Second request reuses healthy pooled 127.0.0.1 socket via checkout_idle_any (0 new dials!)
                    dialed_targets.clear()
                    res2 = http_transport.send_http_jsonrpc(
                        f"http://localhost:{port}/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        pool=pool,
                    )
                    self.assertEqual(res2.status, 200)
                    self.assertEqual(dialed_targets, [], "checkout_idle_any must reuse pooled 127.0.0.1 socket")

                    # 3. OAuth client _oauth_pinned_request & _probe_www_authenticate also fall back cleanly
                    st_oa, raw_oa, _ = oauth_client._oauth_pinned_request(
                        f"http://localhost:{port}/.well-known/oauth-protected-resource",
                        method="GET",
                        primary_url=f"http://localhost:{port}/mcp",
                        headers={"Accept": "application/json"},
                    )
                    self.assertEqual(st_oa, 200)
                    self.assertIn("issuer", json.loads(raw_oa.decode("utf-8")))

                    wa = oauth_client._probe_www_authenticate(f"http://localhost:{port}/mcp")
                    self.assertIn("Bearer", wa)
            finally:
                pool.close_all()
        finally:
            srv.shutdown()
            srv.server_close()


class TestIssue58SqliteSelfHealing(unittest.TestCase):
    def test_01_transient_lock_retry_on_pragma_setup_across_all_five_stores(self) -> None:
        real_sqlite_connect = sqlite3.connect

        def _make_flaky_sqlite_connect(fail_times: int, err_msg: str = "database is locked"):
            state = {"calls": 0, "closed": 0}

            class _PragmaFailWrapper:
                def __init__(self, inner: sqlite3.Connection) -> None:
                    self._inner = inner

                @property
                def row_factory(self):
                    return self._inner.row_factory

                @row_factory.setter
                def row_factory(self, val) -> None:
                    self._inner.row_factory = val

                def execute(self, sql: str, *args):
                    if "PRAGMA synchronous=NORMAL" in sql:
                        raise sqlite3.OperationalError(err_msg)
                    return self._inner.execute(sql, *args)

                def close(self) -> None:
                    state["closed"] += 1
                    self._inner.close()

            def _connect_hook(*args, **kwargs):
                state["calls"] += 1
                raw_conn = real_sqlite_connect(*args, **kwargs)
                if state["calls"] <= fail_times:
                    return _PragmaFailWrapper(raw_conn)
                return raw_conn

            return _connect_hook, state

        with tempfile.TemporaryDirectory(prefix="gb_sqlite_58_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            ws.mkdir()

            # 1. OAuthStore._connect + list_clients_summary + flush_pending_last_seen(_db_lock)
            oa_store = oauth_server.OAuthStore(root / "oauth.db", "tok_" + secrets.token_hex(16))
            try:
                hook, st = _make_flaky_sqlite_connect(2, "database is locked")
                with mock.patch("gateway.oauth_server.sqlite3.connect", side_effect=hook), mock.patch("time.sleep"):
                    summary = oa_store.list_clients_summary()
                self.assertEqual(summary["active_tokens"], 0)
                self.assertEqual(st["calls"], 3)
                self.assertEqual(st["closed"], 2, "Failed intermediate connections must be closed")

                c_oa = oa_store._connect()
                try:
                    self.assertEqual(int(c_oa.execute("PRAGMA busy_timeout;").fetchone()[0]), 10000)
                finally:
                    c_oa.close()

                # Non-lock OperationalError fails immediately without retry
                hook_bad, st_bad = _make_flaky_sqlite_connect(3, "disk I/O error")
                with mock.patch("gateway.oauth_server.sqlite3.connect", side_effect=hook_bad):
                    with self.assertRaises(sqlite3.OperationalError):
                        oa_store._connect()
                self.assertEqual(st_bad["calls"], 1)
                self.assertEqual(st_bad["closed"], 1)

                # Verify flush_pending_last_seen serializes DB write under self._db_lock
                lock_observed = {"held": False}
                orig_connect = oa_store._connect

                def _check_lock_connect():
                    # RLock/Lock check: acquire(blocking=False) on threading.RLock from SAME thread succeeds,
                    # so probe from a helper thread to confirm _db_lock is held by flush_pending_last_seen!
                    probe_res: list[bool] = []

                    def _probe() -> None:
                        got = oa_store._db_lock.acquire(blocking=False)
                        if got:
                            oa_store._db_lock.release()
                        probe_res.append(not got)

                    pt = threading.Thread(target=_probe)
                    pt.start()
                    pt.join(timeout=2.0)
                    lock_observed["held"] = bool(probe_res and probe_res[0])
                    return orig_connect()

                with oa_store._cache_lock:
                    oa_store._pending_last_seen["fam_test"] = time.time()
                with mock.patch.object(oa_store, "_connect", side_effect=_check_lock_connect):
                    flushed = oa_store.flush_pending_last_seen()
                self.assertEqual(flushed, 1)
                self.assertTrue(lock_observed["held"], "flush_pending_last_seen must hold self._db_lock")
            finally:
                oa_store.close()

            # 2. jobs_store._connect_jobs_db & _db_exec
            ctx = context.init_context(
                home_dir=root / "home",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                },
            )
            try:
                jobs_store._init_jobs_db(ctx)
                hook_j, st_j = _make_flaky_sqlite_connect(2, "database is busy")
                with mock.patch("gateway.jobs_store.sqlite3.connect", side_effect=hook_j), mock.patch("time.sleep"):
                    row = jobs_store._db_exec(ctx, "SELECT COUNT(*) AS c FROM jobs", fetchone=True)
                self.assertEqual(row["c"], 0)
                self.assertEqual(st_j["calls"], 3)
                self.assertEqual(st_j["closed"], 2)
            finally:
                ctx.flush_and_close_log_handles()

            # 3. CollabStore._connect
            cs = collab_store.CollabStore(root / "collab.db")
            try:
                hook_c, st_c = _make_flaky_sqlite_connect(2, "database is locked")
                with mock.patch("gateway.collab_store.sqlite3.connect", side_effect=hook_c), mock.patch("time.sleep"):
                    conn_c = cs._connect()
                    try:
                        self.assertEqual(int(conn_c.execute("PRAGMA busy_timeout;").fetchone()[0]), 10000)
                    finally:
                        conn_c.close()
                self.assertEqual(st_c["calls"], 3)
                self.assertEqual(st_c["closed"], 2)
            finally:
                cs.close()

            # 4. MemoryStore._connect
            ms = memory_store.MemoryStore(root / "memory.db")
            try:
                hook_m, st_m = _make_flaky_sqlite_connect(2, "database is locked")
                with mock.patch("gateway.memory_store.sqlite3.connect", side_effect=hook_m), mock.patch("time.sleep"):
                    conn_m = ms._connect()
                    try:
                        self.assertEqual(int(conn_m.execute("PRAGMA busy_timeout;").fetchone()[0]), 10000)
                    finally:
                        conn_m.close()
                self.assertEqual(st_m["calls"], 3)
                self.assertEqual(st_m["closed"], 2)
            finally:
                ms.close()

            # 5. session_sync.get_conn
            with (
                mock.patch.object(session_sync, "STATE_DIR", root / "ss"),
                mock.patch.object(session_sync, "DB_PATH", root / "ss" / "sessions.db"),
            ):
                hook_s, st_s = _make_flaky_sqlite_connect(2, "database is locked")
                with mock.patch("gateway.session_sync.sqlite3.connect", side_effect=hook_s), mock.patch("time.sleep"):
                    conn_s = session_sync.get_conn()
                    try:
                        self.assertEqual(int(conn_s.execute("PRAGMA busy_timeout;").fetchone()[0]), 10000)
                    finally:
                        conn_s.close()
                self.assertEqual(st_s["calls"], 3)
                self.assertEqual(st_s["closed"], 2)


class TestFunnelMultiIngressKeepalive(unittest.TestCase):
    def test_01_funnel_host_filter_doh_magicdns_filtering_and_multi_ip_sni_probe(self) -> None:
        from gateway import task_gateway

        # Real 4-label Funnel FQDN matches; custom domains, HTTP, and test placeholders are skipped
        self.assertEqual(
            task_gateway._extract_active_funnel_host("https://laptop-node1.tail15cfdd.ts.net/"),
            "laptop-node1.tail15cfdd.ts.net",
        )
        for skipped in (
            "",
            "http://laptop-node1.tail15cfdd.ts.net",
            "https://mcp.example.com",
            "https://demo.tail123.ts.net",
            "https://box.tail123.ts.net",
            "https://box-b.tail15cfdd.ts.net",
            "https://YOUR-HOST.YOUR-TAILNET.ts.net",
            "https://box.ts.net",
        ):
            self.assertEqual(task_gateway._extract_active_funnel_host(skipped), "", skipped)

        # DoH response filters out MagicDNS 100.64.0.0/10, RFC1918, and non-A records
        fake_doh_payload = json.dumps(
            {
                "Status": 0,
                "Answer": [
                    {"name": "laptop-node1.tail15cfdd.ts.net.", "type": 1, "data": "100.119.96.113"},
                    {"name": "laptop-node1.tail15cfdd.ts.net.", "type": 1, "data": "192.168.1.10"},
                    {"name": "laptop-node1.tail15cfdd.ts.net.", "type": 5, "data": "cname.ts.net."},
                    {"name": "laptop-node1.tail15cfdd.ts.net.", "type": 1, "data": "103.84.155.153"},
                    {"name": "laptop-node1.tail15cfdd.ts.net.", "type": 1, "data": "103.84.155.217"},
                    {"name": "laptop-node1.tail15cfdd.ts.net.", "type": 1, "data": "103.84.155.153"},
                ],
            }
        ).encode("utf-8")

        class _FakeDoHResp:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

            def read(self, _n: int = -1) -> bytes:
                return fake_doh_payload

        class _FakeOpener:
            def open(self, _req, timeout: float = 4.5):
                _ = timeout
                return _FakeDoHResp()

        with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()):
            ips = task_gateway._resolve_public_funnel_ips("laptop-node1.tail15cfdd.ts.net")
        self.assertEqual(ips, ["103.84.155.153", "103.84.155.217"])

        # Multi-IP SNI HEAD /health probe dials every public Funnel ingress IP with server_hostname
        dialed: list[tuple[str, int, str]] = []
        sent_payloads: list[bytes] = []

        class _FakeTlsSock:
            def __init__(self, ip: str, sni: str) -> None:
                self.ip = ip
                self.sni = sni
                self.closed = False

            def settimeout(self, _t: float) -> None:
                return None

            def sendall(self, data: bytes) -> None:
                sent_payloads.append(data)

            def recv(self, _n: int) -> bytes:
                return b"HTTP/1.1 200 OK\r\nContent-Length: 58\r\n\r\n"

            def close(self) -> None:
                self.closed = True

        class _FakeSslCtx:
            def wrap_socket(self, raw_sock, *, server_hostname: str):
                dialed.append((raw_sock[0], raw_sock[1], server_hostname))
                return _FakeTlsSock(raw_sock[0], server_hostname)

        with (
            mock.patch("ssl.create_default_context", return_value=_FakeSslCtx()),
            mock.patch("socket.create_connection", side_effect=lambda addr, timeout=6.0: addr),
        ):
            ok_cnt = task_gateway._probe_funnel_ingress_ips(
                "laptop-node1.tail15cfdd.ts.net",
                ["103.84.155.153", "103.84.155.217"],
            )
        self.assertEqual(ok_cnt, 2)
        self.assertEqual(
            dialed,
            [
                ("103.84.155.153", 443, "laptop-node1.tail15cfdd.ts.net"),
                ("103.84.155.217", 443, "laptop-node1.tail15cfdd.ts.net"),
            ],
        )
        self.assertTrue(all(p.startswith(b"HEAD /health HTTP/1.1\r\nHost: laptop-node1.tail15cfdd.ts.net\r\n") for p in sent_payloads))


if __name__ == "__main__":
    unittest.main()
