#!/usr/bin/env python3
"""
Unit, security-regression, and ASGI 3.0 E2E tests for hardened RTK takeover (`gateway/rtk_adapter.py`),
covering both deterministic cross-platform stub `rtk` and live host `rtk` (when installed).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from gateway import config as cfg
from gateway import rtk_adapter, task_gateway


def _write_fake_rtk(dir_path: Path, name: str = "rtk") -> Path:
    """
    Create a deterministic, cross-platform executable stub `rtk` in `dir_path`.

    Matches real `rtk 1.2.1` behavior on `rtk rewrite`: prints bare `rtk <cmd>` (not `sys.argv[0]`)
    so tests verify dialect-exact executable pinning when `rtk` is outside `PATH`.
    """
    dir_path.mkdir(parents=True, exist_ok=True)
    impl_py = dir_path / f"_{name}_impl.py"
    impl_code = (
        "import os, sys, time\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == 'rewrite':\n"
        "    cmd = ' '.join(args[1:]).strip()\n"
        "    if 'slow-rewrite' in cmd:\n"
        "        time.sleep(2.0)\n"
        "        print('rtk ' + cmd)\n"
        "        sys.exit(0)\n"
        "    if 'unpinned-subshell' in cmd:\n"
        "        print('echo $(rtk git status)')\n"
        "        sys.exit(0)\n"
        "    if 'sneaky-read' in cmd:\n"
        "        print('rtk read pyproject.toml')\n"
        "        sys.exit(0)\n"
        "    if 'ask-mode' in cmd:\n"
        "        print('rtk ' + cmd)\n"
        "        sys.exit(3)\n"
        "    if 'deny-mode' in cmd:\n"
        "        sys.exit(2)\n"
        "    if cmd == 'cd sub; git status':\n"
        "        print('cd sub; rtk git status')\n"
        "        sys.exit(0)\n"
        "    if any(cmd.startswith(p) for p in ('ls', 'git ', 'cargo ', 'docker ', 'pytest')):\n"
        "        print('rtk ' + cmd)\n"
        "        sys.exit(0)\n"
        "    sys.exit(1)\n"
        "tee = os.environ.get('RTK_TEE', '')\n"
        "recall = os.environ.get('RTK_RECALL', '')\n"
        "tel = os.environ.get('RTK_TELEMETRY_DISABLED', '')\n"
        "host = os.environ.get('RTK_REWRITE_HOST', '')\n"
        "joined = ' '.join(args)\n"
        "if 'sim-spawn-fail' in joined or (os.environ.get('FAKE_RTK_FAIL_SPAWN') == '1'):\n"
        "    sys.stderr.write(\"rtk: Failed to resolve 'subcmd' via PATH, falling back to direct exec: Binary 'subcmd' not found on PATH\\n\")\n"
        "    sys.stderr.write('rtk: Failed to run subcmd: Failed to spawn process: program not found\\n')\n"
        "    sys.exit(1)\n"
        "if 'secret-probe' in joined:\n"
        "    tok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'\n"
        "    print(f'RTK_OK tee={tee} recall={recall} token={tok}')\n"
        "elif 'fake-big' in joined:\n"
        "    print(f'RTK_BIG_HEAD tee={tee} recall={recall} tel={tel} host={host}')\n"
        "    for i in range(220):\n"
        "        print(f'RTK_SEMANTIC_LINE_{i:03d}_' + ('k' * 42))\n"
        "    print('RTK_BIG_TAIL')\n"
        "elif 'fake-huge' in joined:\n"
        "    for i in range(600):\n"
        "        print(f'RTK_HUGE_{i:03d}_' + ('m' * 64))\n"
        "else:\n"
        "    print(f'RTK_COMPACTED tee={tee} recall={recall} tel={tel} host={host} args={args}')\n"
    )
    impl_py.write_text(impl_code, encoding="utf-8")

    if os.name == "nt":
        wrapper = dir_path / f"{name}.cmd"
        # Pick an ASCII-safe Python interpreter path (`_base_executable` or 8.3 short path) so `cmd.exe`
        # parses `.cmd` identically under both ACP (CP936/GBK in headless CREATE_NO_WINDOW) and UTF-8 (CP65001 in PowerShell).
        py_exe = sys.executable
        base_exe = getattr(sys, "_base_executable", "") or ""
        if not py_exe.isascii() and base_exe and base_exe.isascii() and Path(base_exe).is_file():
            py_exe = base_exe
        if not py_exe.isascii():
            try:
                import ctypes

                buf = ctypes.create_unicode_buffer(1024)
                if ctypes.windll.kernel32.GetShortPathNameW(py_exe, buf, 1024):
                    py_exe = buf.value
            except Exception:
                pass
        cmd_line = f'@echo off\r\n"{py_exe}" "{impl_py}" %*\r\n'
        if cmd_line.isascii():
            wrapper.write_bytes(cmd_line.encode("ascii"))
        else:
            wrapper.write_text(
                f'@echo off\r\n@chcp 65001 >nul 2>nul\r\n"{py_exe}" "{impl_py}" %*\r\n',
                encoding="utf-8",
            )
        return wrapper

    wrapper = dir_path / name
    wrapper.write_text(
        f"#!{sys.executable}\nimport runpy, sys\nsys.argv[0] = {str(wrapper)!r}\nrunpy.run_path({str(impl_py)!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: str = "",
    payload: dict[str, Any] | None = None,
    token: str = "",
) -> tuple[int, dict[str, Any]]:
    raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    if payload is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(raw_body)).encode("ascii")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    done_evt = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        await done_evt.wait()
        return {"type": "http.disconnect"}

    status_code = 500
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))
            if not msg.get("more_body", False):
                done_evt.set()

    await app(scope, receive, send)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return status_code, json.loads(text) if text.strip() else {}


def _close_app_ctx(app: Any) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is not None:
        ctx.notify_hub.close_all()
        ctx.procs.close_all()
        if ctx.memory is not None:
            ctx.memory.close()
        if ctx.collab is not None:
            ctx.collab.close()
        for fn_name in ("close_loggers", "flush_and_close_log_handles"):
            fn = getattr(ctx, fn_name, None)
            if callable(fn):
                try:
                    fn()
                except Exception:
                    pass


class TestRtkAdapter(unittest.TestCase):
    def setUp(self) -> None:
        rtk_adapter.clear_rtk_binary_cache()

    def test_01_flaw_b_rtk_bin_privilege_escalation_and_trojan_blocked(self) -> None:
        # 1. TASK_GATEWAY_RTK_COMPACT is hot-reloadable, but TASK_GATEWAY_RTK_BIN MUST NOT be in ENV_UPSERT_ALLOWED_KEYS
        self.assertIn("TASK_GATEWAY_RTK_COMPACT", cfg.ENV_UPSERT_ALLOWED_KEYS)
        self.assertNotIn("TASK_GATEWAY_RTK_BIN", cfg.ENV_UPSERT_ALLOWED_KEYS)

        self.assertEqual(rtk_adapter.normalize_rtk_mode(""), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("auto"), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("off"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("0"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("false"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("disabled"), "off")

        safe_env = rtk_adapter.apply_rtk_safe_env({"FOO": "bar"})
        self.assertEqual(safe_env["FOO"], "bar")
        self.assertEqual(safe_env["RTK_TEE"], "0")
        self.assertEqual(safe_env["RTK_RECALL"], "disabled")
        self.assertEqual(safe_env["RTK_TELEMETRY_DISABLED"], "1")
        self.assertEqual(safe_env["RTK_SUPPRESS_HOOK_WARNING"], "1")
        self.assertEqual(safe_env["RTK_REWRITE_HOST"], "openclaw")

        with tempfile.TemporaryDirectory(prefix="gb_rtk_trojan_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            extra_ws = root / "extra_repo"
            trusted_dir = root / "trusted_bin"
            ws.mkdir()
            extra_ws.mkdir()
            trojan = _write_fake_rtk(ws)
            extra_trojan = _write_fake_rtk(extra_ws)
            trusted = _write_fake_rtk(trusted_dir)

            self.assertIsNone(rtk_adapter.resolve_rtk_binary("off", workspace_root=ws, bin_override=str(trusted)))

            # CRITICAL Flaw B regression: bin_override pointing inside workspace_root or extra_roots MUST be rejected!
            self.assertIsNone(
                rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws, bin_override=str(trojan))
            )
            self.assertIsNone(
                rtk_adapter.resolve_rtk_binary(
                    "auto",
                    workspace_root=ws,
                    extra_roots=(extra_ws,),
                    bin_override=str(extra_trojan),
                )
            )
            # Relative path bin_override MUST also be rejected
            self.assertIsNone(
                rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws, bin_override="./rtk")
            )
            # Trusted external bin_override outside workspace_root & extra_roots succeeds
            self.assertEqual(
                rtk_adapter.resolve_rtk_binary(
                    "auto",
                    workspace_root=ws,
                    extra_roots=(extra_ws,),
                    bin_override=str(trusted),
                ),
                str(trusted.resolve()),
            )

            old_path = os.environ.get("PATH", "")
            try:
                # Workspace-local `rtk` on PATH is rejected and cannot shadow trusted host `rtk`
                os.environ["PATH"] = str(ws)
                rtk_adapter.clear_rtk_binary_cache()
                self.assertIsNone(rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws))

                os.environ["PATH"] = f"{ws}{os.pathsep}{extra_ws}{os.pathsep}{trusted_dir}"
                rtk_adapter.clear_rtk_binary_cache()
                self.assertEqual(
                    rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws, extra_roots=(extra_ws,)),
                    str(trusted.resolve()),
                )

                if os.name != "nt":
                    sym_ws = root / "sym_repo"
                    sym_ws.mkdir()
                    sym_rtk = sym_ws / "rtk"
                    sym_rtk.symlink_to(trusted)
                    os.environ["PATH"] = str(sym_ws)
                    rtk_adapter.clear_rtk_binary_cache()
                    self.assertIsNone(rtk_adapter.resolve_rtk_binary("auto", workspace_root=sym_ws))
                    # Symlink inside workspace passed via bin_override is ALSO rejected
                    self.assertIsNone(
                        rtk_adapter.resolve_rtk_binary("auto", workspace_root=sym_ws, bin_override=str(sym_rtk))
                    )

                # Broad home workspace_root OR broad extra_roots (e.g. @drive_c -> C:\) allows
                # standard package-manager bin & cellar targets (WinGet Links -> Packages, Scoop, ~/.local/bin)
                # while still blocking ~/evil_repo/rtk and symlinks pointing into ~/evil_repo.
                fake_home = root / "fake_home"
                local_bin = fake_home / ".local" / "bin"
                winget_links = fake_home / "AppData" / "Local" / "Microsoft" / "WinGet" / "Links"
                winget_pkgs = fake_home / "AppData" / "Local" / "Microsoft" / "WinGet" / "Packages" / "rtk_pkg"
                evil_sub = fake_home / "evil_repo"
                home_rtk = _write_fake_rtk(local_bin)
                winget_link_rtk = _write_fake_rtk(winget_links)
                winget_pkg_rtk = _write_fake_rtk(winget_pkgs)
                evil_rtk = _write_fake_rtk(evil_sub)
                with patch("gateway.rtk_adapter.Path.home", return_value=fake_home):
                    self.assertIsNone(
                        rtk_adapter.resolve_rtk_binary("auto", workspace_root=fake_home, bin_override=str(evil_rtk))
                    )
                    self.assertEqual(
                        rtk_adapter.resolve_rtk_binary("auto", workspace_root=fake_home, bin_override=str(home_rtk)),
                        str(home_rtk.resolve()),
                    )
                    # Bug A regression 1: broad extra_roots containing home_dir (like @drive_c -> C:\)
                    # MUST allow ~/.local/bin and WinGet\Links while still blocking evil_repo under that extra_root!
                    self.assertEqual(
                        rtk_adapter.resolve_rtk_binary(
                            "auto",
                            workspace_root=ws,
                            extra_roots=(fake_home,),
                            bin_override=str(home_rtk),
                        ),
                        str(home_rtk.resolve()),
                    )
                    self.assertIsNone(
                        rtk_adapter.resolve_rtk_binary(
                            "auto",
                            workspace_root=ws,
                            extra_roots=(fake_home,),
                            bin_override=str(evil_rtk),
                        )
                    )
                    if os.name == "nt":
                        # Bug A regression 2: WinGet\Links\rtk.cmd resolving to WinGet\Packages\...\rtk.cmd
                        orig_resolve = Path.resolve

                        def _mock_winget_resolve(self_p: Path, *a: Any, **kw: Any) -> Path:
                            if os.path.normcase(os.path.abspath(str(self_p))) == os.path.normcase(
                                os.path.abspath(str(winget_link_rtk))
                            ):
                                return orig_resolve(winget_pkg_rtk)
                            return orig_resolve(self_p, *a, **kw)

                        with patch.object(Path, "resolve", _mock_winget_resolve), patch.dict(
                            os.environ, {"LOCALAPPDATA": str(fake_home / "AppData" / "Local")}
                        ):
                            self.assertTrue(
                                rtk_adapter._is_trusted_host_rtk(
                                    winget_link_rtk, ws, extra_roots=(Path(fake_home.anchor),)
                                )
                            )
                            # Symlink in WinGet\Links resolving into evil_repo MUST still be blocked!
                            def _mock_evil_resolve(self_p: Path, *a: Any, **kw: Any) -> Path:
                                if os.path.normcase(os.path.abspath(str(self_p))) == os.path.normcase(
                                    os.path.abspath(str(winget_link_rtk))
                                ):
                                    return orig_resolve(evil_rtk)
                                return orig_resolve(self_p, *a, **kw)

                            with patch.object(Path, "resolve", _mock_evil_resolve):
                                self.assertFalse(
                                    rtk_adapter._is_trusted_host_rtk(
                                        winget_link_rtk, ws, extra_roots=(Path(fake_home.anchor),)
                                    )
                                )
            finally:
                os.environ["PATH"] = old_path
                rtk_adapter.clear_rtk_binary_cache()

    def test_02_flaws_a_c_d_dialects_aliases_gh_exemptions_and_o1_prefilter(self) -> None:
        # Flaw C: exact shell dialect classification across Windows & POSIX binary paths
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"), "powershell")
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("/usr/local/bin/pwsh"), "powershell")
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("C:\\Windows\\System32\\cmd.exe"), "cmd")
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("cmd"), "cmd")
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("C:\\Program Files\\Git\\bin\\bash.exe"), "posix")
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("/bin/sh"), "posix")
        self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin("/bin/zsh"), "posix")
        with patch.dict(os.environ, {"TASK_GATEWAY_SHELL_BIN": "bash.exe"}):
            self.assertEqual(rtk_adapter._detect_shell_dialect_for_bin(""), "posix")

        with tempfile.TemporaryDirectory(prefix="gb_rtk_unit_") as td:
            fake_rtk = _write_fake_rtk(Path(td).resolve() / "custom bin")

            # Dialect-exact quoting & pinning
            ps_cmd, ps_used = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "git status", shell_bin="pwsh.exe"
            )
            self.assertTrue(ps_used)
            self.assertTrue(ps_cmd.startswith("& '"), ps_cmd)
            self.assertIn(str(fake_rtk), ps_cmd)

            cmd_out, cmd_used = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "git status", shell_bin="cmd.exe"
            )
            self.assertTrue(cmd_used)
            self.assertTrue(cmd_out.startswith(f'"{fake_rtk}" '), cmd_out)

            sh_out, sh_used = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "git status", shell_bin="bash.exe"
            )
            self.assertTrue(sh_used)
            self.assertNotIn("& '", sh_out)
            self.assertIn(str(fake_rtk), sh_out)

            # Unpinned residual `rtk` inside subshell $(rtk ...) or unsafe cmd `%` path fails open
            unp_cmd, unp_used = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "git unpinned-subshell", shell_bin="bash"
            )
            self.assertFalse(unp_used)
            self.assertEqual(unp_cmd, "git unpinned-subshell")

            self.assertIsNone(rtk_adapter._format_shell_rtk_invocation("C:\\bad%var\\rtk.exe", "cmd"))

            # Sneaky `rtk read` rewrite is rejected fail-open
            sn_cmd, sn_used = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "git sneaky-read", shell_bin="pwsh.exe"
            )
            self.assertFalse(sn_used)

            # Exit 3 accepted, exit 2 & timeout & missing binary fail open
            cmd3, used3 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "git ask-mode", shell_bin="pwsh.exe")
            self.assertTrue(used3)
            self.assertIn("git ask-mode", cmd3)

            cmd2, used2 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "git deny-mode", shell_bin="pwsh.exe")
            self.assertFalse(used2)

            cmd_to, used_to = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "git slow-rewrite", shell_bin="pwsh.exe", timeout_sec=0.15
            )
            self.assertFalse(used_to)

            # Flaw D + Flaw A: Verify ZERO `subprocess.run` calls for non-RTK commands, PowerShell aliases,
            # lossless git/rg/diff, and structured/comment `gh` invocations!
            zero_spawn_cases = (
                # Non-RTK everyday commands (0ms skip)
                ("pwsh.exe", "python script.py"),
                ("pwsh.exe", "echo hello world"),
                ("bash", "python3 -m unittest discover"),
                ("bash", "node server.js"),
                # PowerShell aliases & Windows incompatible coreutils (Flaw A)
                ("pwsh.exe", "ls -la"),
                ("pwsh.exe", "cat README.md"),
                ("pwsh.exe", "find gateway -maxdepth 2"),
                ("pwsh.exe", "tree gateway"),
                ("pwsh.exe", "curl https://example.com"),
                ("pwsh.exe", "wc -l pyproject.toml"),
                ("pwsh.exe", "grep starlette pyproject.toml"),
                ("pwsh.exe", "cp a.txt b.txt"),
                ("pwsh.exe", "mv a.txt b.txt"),
                ("pwsh.exe", "rm a.txt"),
                ("pwsh.exe", "ps"),
                ("pwsh.exe", "pwd"),
                ("pwsh.exe", "git status; ls -la"),
                ("cmd.exe", "dir & git status"),
                # File-read commands stay lossless even in POSIX bash
                ("bash", "cat pyproject.toml"),
                ("bash", "head -n 20 pyproject.toml"),
                ("bash", "tail -n 20 pyproject.toml"),
                # Lossless git / rg / diff exemptions (standalone & compound)
                ("bash", "git diff HEAD~1"),
                ("bash", "git --no-pager -C sub show HEAD"),
                ("bash", "git blame README.md"),
                ("bash", "git grep foo"),
                ("bash", "git ls-files"),
                ("bash", "git rev-parse HEAD"),
                ("bash", "git status --porcelain"),
                ("bash", "git log -p -n 2"),
                ("bash", "rg foo src/"),
                ("bash", "diff -u a b"),
                ("bash", "git status && git diff HEAD~1"),
                # Structured / comment / raw API `gh` exemptions (Flaw A)
                ("pwsh.exe", "gh issue view 62 --comments"),
                ("pwsh.exe", "gh pr view 61 -c"),
                ("pwsh.exe", "gh issue list --json number,title"),
                ("pwsh.exe", "gh pr view 61 --jq .title"),
                ("pwsh.exe", "gh api repos/mingzi206-gh/GemBridge/pulls/61"),
                ("pwsh.exe", "gh pr diff 61"),
                ("pwsh.exe", "gh run view 12345 --log-failed"),
            )
            with patch("gateway.rtk_adapter.subprocess.run") as mock_run:
                for sh_bin, raw_c in zero_spawn_cases:
                    out_c, used_c = rtk_adapter.rewrite_shell_command(
                        str(fake_rtk), raw_c, shell_bin=sh_bin
                    )
                    self.assertFalse(used_c, (sh_bin, raw_c))
                    self.assertEqual(out_c, raw_c)
                mock_run.assert_not_called()

            # Compound navigation + git command in PowerShell DOES rewrite cleanly
            nav_out, nav_used = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "cd sub; git status", shell_bin="pwsh.exe"
            )
            self.assertTrue(nav_used)
            self.assertIn("cd sub;", nav_out)
            self.assertIn("git status", nav_out)

            # Quoted mention of `git diff` inside commit message is NOT falsely exempted
            out_q, used_q = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), 'git commit -m "fix git diff parser"', shell_bin="pwsh.exe"
            )
            self.assertTrue(used_q)
            self.assertIn("git commit", out_q)

            # Allowlisted argv wrapping & exemptions
            w_git, u_git = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "git", ["/usr/bin/git", "--no-optional-locks", "status"], ["status"]
            )
            self.assertTrue(u_git)
            self.assertEqual(w_git, [str(fake_rtk), "git", "--no-optional-locks", "status"])

            for exempt_git_args in (
                ["diff", "HEAD~1"],
                ["-C", "sub", "show", "HEAD"],
                ["log", "-p", "-n", "1"],
                ["status", "--porcelain"],
                ["rev-parse", "HEAD"],
            ):
                res_argv, res_used = rtk_adapter.wrap_allowlisted_argv(
                    str(fake_rtk), "git", ["/usr/bin/git", *exempt_git_args], exempt_git_args
                )
                self.assertFalse(res_used, exempt_git_args)

    def test_03_asgi_e2e_takeover_failopen_recovery_redaction_jobs_and_off_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rtk_e2e_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            ro_dir = root / "ro_mount"
            home = root / "home"
            rtk_dir = root / "isolated_rtk_bin"
            ws.mkdir()
            ro_dir.mkdir()
            home.mkdir()
            fake_rtk = _write_fake_rtk(rtk_dir)

            git_exe = "git"
            subprocess.run([git_exe, "init", "-q"], cwd=str(ws), check=True)
            subprocess.run([git_exe, "config", "user.email", "t@example.com"], cwd=str(ws), check=True)
            subprocess.run([git_exe, "config", "user.name", "Tester"], cwd=str(ws), check=True)
            (ws / "hello.txt").write_text("line1\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "hello.txt"], cwd=str(ws), check=True)
            subprocess.run([git_exe, "commit", "-q", "-m", "initial_commit_marker"], cwd=str(ws), check=True)
            (ws / "hello.txt").write_text("line1\nline2_modified\n", encoding="utf-8")

            tok = "tok_" + secrets.token_hex(24)
            secret_suffix = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_EXTRA_ROOTS": f"romnt={ro_dir}:ro",
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_AUTO_COMPACT": "1",
                    "TASK_GATEWAY_RTK_COMPACT": "auto",
                    "TASK_GATEWAY_RTK_BIN": str(fake_rtk),
                },
            )
            try:
                async def _run() -> None:
                    # 1. shell_exec (>13 KB RTK output): RTK takes over and skips built-in double compaction
                    st1, d1 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "cargo check -- fake-big"},
                        token=tok,
                    )
                    self.assertEqual(st1, 200, d1)
                    self.assertTrue(d1.get("ok"))
                    self.assertTrue(d1.get("compacted"))
                    self.assertEqual(d1.get("framework"), "rtk")
                    self.assertTrue(d1.get("rtk_compacted"))
                    self.assertNotIn("auto_compacted", d1)
                    self.assertIn("RTK_BIG_HEAD tee=0 recall=disabled tel=1 host=openclaw", d1["stdout"])
                    self.assertIn("RTK_SEMANTIC_LINE_110_", d1["stdout"])
                    self.assertIn("RTK_BIG_TAIL", d1["stdout"])
                    self.assertNotIn("middle lines omitted", d1["stdout"])

                    # 2. Explicit `compact=False` bypasses RTK takeover completely
                    st2, d2 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "git status", "compact": False},
                        token=tok,
                    )
                    self.assertEqual(st2, 200, d2)
                    self.assertNotIn("rtk_compacted", d2)
                    self.assertNotIn("RTK_COMPACTED", d2.get("stdout", ""))
                    self.assertIn("hello.txt", d2.get("stdout", ""))

                    # 3. Post-RTK secret redaction (`ctx.redact()`) and 32 KB hard truncation cap still enforce
                    st3, d3 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "cargo check -- secret-probe"},
                        token=tok,
                    )
                    self.assertEqual(st3, 200, d3)
                    self.assertTrue(d3.get("rtk_compacted"))
                    self.assertNotIn(secret_suffix, d3.get("stdout", ""))
                    self.assertIn("REDACTED", d3.get("stdout", ""))

                    st_huge, d_huge = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "cargo check -- fake-huge"},
                        token=tok,
                    )
                    self.assertEqual(st_huge, 200, d_huge)
                    self.assertTrue(d_huge.get("rtk_compacted"))
                    self.assertTrue(d_huge.get("truncated"))
                    self.assertLessEqual(len(d_huge.get("stdout", "")), 33000)

                    # 4. Fail-open runtime execution recovery across /v1/shell, /v1/exec, AND async /jobs!
                    with patch.dict(os.environ, {"FAKE_RTK_FAIL_SPAWN": "1"}):
                        app.state.ctx.env_passthrough_keys.add("FAKE_RTK_FAIL_SPAWN")
                        try:
                            # 4a. Sync shell_exec transparently recovers to raw `git status`
                            st_rec_sh, d_rec_sh = await _asgi_request(
                                app,
                                "POST",
                                "/v1/shell",
                                payload={"command": "git status"},
                                token=tok,
                            )
                            self.assertEqual(st_rec_sh, 200, d_rec_sh)
                            self.assertTrue(d_rec_sh.get("ok"), d_rec_sh)
                            self.assertNotIn("rtk_compacted", d_rec_sh)
                            self.assertIn("hello.txt", d_rec_sh.get("stdout", ""))

                            # 4b. Sync exec_tool transparently recovers to raw `git status`
                            st_rec_ex, d_rec_ex = await _asgi_request(
                                app,
                                "POST",
                                "/v1/exec",
                                payload={"tool": "git", "args": ["status"]},
                                token=tok,
                            )
                            self.assertEqual(st_rec_ex, 200, d_rec_ex)
                            self.assertTrue(d_rec_ex.get("ok"), d_rec_ex)
                            self.assertNotIn("rtk_compacted", d_rec_ex)
                            self.assertIn("hello.txt", d_rec_ex.get("stdout", ""))

                            # 4c. Async job_submit transparently recovers to raw `git status` and clears rtk_used in DB
                            st_rec_jc, d_rec_jc = await _asgi_request(
                                app,
                                "POST",
                                "/jobs",
                                payload={"tool": "git", "args": ["status"], "wait_sec": 0},
                                token=tok,
                            )
                            self.assertEqual(st_rec_jc, 202, d_rec_jc)
                            st_rec_jg, d_rec_jg = await _asgi_request(
                                app,
                                "GET",
                                f"/jobs/{d_rec_jc['job_id']}",
                                query="wait_sec=10&compact=true",
                                token=tok,
                            )
                            self.assertEqual(st_rec_jg, 200, d_rec_jg)
                            rec_job = d_rec_jg["job"]
                            self.assertEqual(rec_job["status"], "succeeded", rec_job)
                            self.assertNotIn("rtk_compacted", rec_job)
                            self.assertIn("hello.txt", rec_job.get("stdout", ""))
                        finally:
                            app.state.ctx.env_passthrough_keys.discard("FAKE_RTK_FAIL_SPAWN")

                    # 5. Security order: `:ro` mount & `exec_policy` block BEFORE RTK rewrite/wrapping
                    st_ro, d_ro = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "git status", "cwd": "@romnt"},
                        token=tok,
                    )
                    self.assertEqual(st_ro, 403, d_ro)

                    st_bad_git, d_bad_git = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["push", "--force"]},
                        token=tok,
                    )
                    self.assertEqual(st_bad_git, 403, d_bad_git)

                    # 6. exec_tool: `git status` delegates to RTK, `git diff` stays lossless-exempt
                    st_gs, d_gs = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["status"]},
                        token=tok,
                    )
                    self.assertEqual(st_gs, 200, d_gs)
                    self.assertTrue(d_gs.get("rtk_compacted"))
                    self.assertIn("RTK_COMPACTED tee=0 recall=disabled", d_gs["stdout"])

                    st_gd, d_gd = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["diff"]},
                        token=tok,
                    )
                    self.assertEqual(st_gd, 200, d_gd)
                    self.assertNotIn("rtk_compacted", d_gd)
                    self.assertIn("+line2_modified", d_gd["stdout"])

                    # 7. job_submit (wait_sec=0) + job_status(compact=true): preserves RTK metadata without double compaction
                    st_jc, d_jc = await _asgi_request(
                        app,
                        "POST",
                        "/jobs",
                        payload={"tool": "shell", "args": ["cargo check -- fake-big"], "wait_sec": 0},
                        token=tok,
                    )
                    self.assertEqual(st_jc, 202, d_jc)
                    st_jg, d_jg = await _asgi_request(
                        app,
                        "GET",
                        f"/jobs/{d_jc['job_id']}",
                        query="wait_sec=10&compact=true",
                        token=tok,
                    )
                    self.assertEqual(st_jg, 200, d_jg)
                    job_row = d_jg["job"]
                    self.assertEqual(job_row["status"], "succeeded", job_row)
                    self.assertTrue(job_row.get("rtk_compacted"))
                    self.assertEqual(job_row.get("framework"), "rtk")
                    self.assertNotIn("rtk_used", job_row)
                    self.assertIn("RTK_SEMANTIC_LINE_110_", job_row["stdout"])
                    self.assertNotIn("middle lines omitted", job_row["stdout"])

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

    def test_04_live_host_rtk_integration_when_installed(self) -> None:
        """Exercise the real host `rtk` binary (e.g. `rtk 1.2.1` on Windows/macOS/Linux) when present."""
        with tempfile.TemporaryDirectory(prefix="gb_live_rtk_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            real_rtk = rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws)
            if not real_rtk:
                self.skipTest("Real host rtk binary is not installed on PATH")

            subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(ws), check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(ws), check=True)
            (ws / "demo.txt").write_text("alpha\n", encoding="utf-8")
            subprocess.run(["git", "add", "demo.txt"], cwd=str(ws), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "feat: live rtk smoke"], cwd=str(ws), check=True)
            (ws / "demo.txt").write_text("alpha\nbeta_change\n", encoding="utf-8")

            # Verify live `rtk` does NOT rewrite `gh issue view ... --comments` or PowerShell `ls -la`
            rw_gh, used_gh = rtk_adapter.rewrite_shell_command(
                real_rtk, "gh issue view 62 --comments", shell_bin="pwsh.exe"
            )
            self.assertFalse(used_gh)
            self.assertEqual(rw_gh, "gh issue view 62 --comments")

            rw_ls_ps, used_ls_ps = rtk_adapter.rewrite_shell_command(
                real_rtk, "ls -la", shell_bin="pwsh.exe"
            )
            self.assertFalse(used_ls_ps)
            self.assertEqual(rw_ls_ps, "ls -la")

            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_RTK_COMPACT": "auto",
                },
            )
            try:
                async def _run_live() -> None:
                    # 1. Live `ls` in shell_exec succeeds (never crashes with `rtk: Failed to run ls` on Windows PowerShell!)
                    st_ls, d_ls = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "ls"},
                        token=tok,
                    )
                    self.assertEqual(st_ls, 200, d_ls)
                    self.assertTrue(d_ls.get("ok"), d_ls)
                    self.assertIn("demo.txt", d_ls.get("stdout", ""))
                    if os.name == "nt":
                        self.assertNotIn("rtk_compacted", d_ls)

                    # 2. Live `git status` via exec_tool delegates to real host `rtk`
                    st_gs, d_gs = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["status"]},
                        token=tok,
                    )
                    self.assertEqual(st_gs, 200, d_gs)
                    self.assertTrue(d_gs.get("ok"), d_gs)
                    self.assertTrue(d_gs.get("rtk_compacted"))
                    self.assertEqual(d_gs.get("framework"), "rtk")
                    self.assertIn("demo.txt", d_gs.get("stdout", ""))

                    # 3. Live `git status` via shell_exec also delegates to pinned real host `rtk`
                    st_sh_gs, d_sh_gs = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "git status"},
                        token=tok,
                    )
                    self.assertEqual(st_sh_gs, 200, d_sh_gs)
                    self.assertTrue(d_sh_gs.get("ok"), d_sh_gs)
                    self.assertTrue(d_sh_gs.get("rtk_compacted"))
                    self.assertIn("demo.txt", d_sh_gs.get("stdout", ""))

                    # 4. Live `git diff` stays 100% lossless
                    st_gd, d_gd = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["diff"]},
                        token=tok,
                    )
                    self.assertEqual(st_gd, 200, d_gd)
                    self.assertNotIn("rtk_compacted", d_gd)
                    self.assertIn("+beta_change", d_gd.get("stdout", ""))

                asyncio.run(_run_live())
            finally:
                _close_app_ctx(app)


if __name__ == "__main__":
    unittest.main()
