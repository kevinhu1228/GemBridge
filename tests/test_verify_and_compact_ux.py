#!/usr/bin/env python3
"""
Unit and out-of-the-box ASGI 3.0 UX tests for built-in output compaction v2 (`gateway/verify_and_compact.py`)
when `rtk` is NOT installed (`TASK_GATEWAY_RTK_COMPACT=off`).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from typing import Any
import unittest

from gateway import task_gateway, verify_and_compact
from gateway.verify_and_compact import compact_command_output


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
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
        "query_string": b"",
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


class TestVerifyAndCompactUxV2(unittest.TestCase):
    def test_01_git_log_semantic_compaction_preserves_every_commit_and_skips_patches(self) -> None:
        blocks: list[str] = []
        for i in range(1, 21):
            sha = f"{i:02d}" + ("a1b2c3d4e5f60718293a" * 2)[:38]
            ref = " (HEAD -> main, tag: v0.13.0)" if i == 1 else ""
            body_lines = "\n".join(
                f"    - Detailed release bullet #{b} for commit {i} explaining internal changes and notes."
                for b in range(1, 10)
            )
            blocks.append(
                f"commit {sha}{ref}\n"
                f"Author: Dev Author {i} <dev{i}@example.com>\n"
                f"Date:   Tue Dec {min(28, i):02d} 15:30:19 2026 +0800\n\n"
                f"    feat(core): milestone commit subject #{i:02d}\n\n"
                f"{body_lines}\n"
                f" 4 files changed, {i * 10} insertions(+), {i} deletions(-)\n"
            )
        raw_log = "\n".join(blocks)
        self.assertGreater(len(raw_log), 10000)

        res = compact_command_output(raw_log, "", tool="git", exit_code=0, max_chars=6000)
        self.assertEqual(res["framework"], "git_log")
        self.assertTrue(res["compacted"])
        self.assertGreater(res["saved_pct"], 70.0)
        # Every single commit #01 through #20 is preserved in order!
        for i in range(1, 21):
            self.assertIn(f"milestone commit subject #{i:02d}", res["summary"])
        self.assertIn("HEAD -> main", res["summary"])
        self.assertIn("2026-12-01", res["summary"])
        self.assertIn("4f +10/-1", res["summary"])
        self.assertNotIn("Detailed release bullet", res["summary"])

        # `git log -p` containing diff hunks is NEVER classified as `git_log`
        raw_log_patch = (
            blocks[0]
            + "\ndiff --git a/foo.py b/foo.py\nindex 111..222 100644\n--- a/foo.py\n+++ b/foo.py\n@@ -1,2 +1,3 @@\n x = 1\n+y = 2\n"
        )
        self.assertFalse(
            verify_and_compact.is_medium_noise_auto_compact_candidate("git", ["log", "-p", "-n", "1"], raw_log_patch, "")
        )
        res_patch = compact_command_output(raw_log_patch, "", tool="git", exit_code=0)
        self.assertNotEqual(res_patch["framework"], "git_log")

    def test_02_pkg_install_compaction_preserves_warnings_and_errors(self) -> None:
        # 1. Passing pip install with progress bars, cached wheels, and 1 deprecation warning
        pip_pass = "\n".join(
            [
                *[f"Requirement already satisfied: dep_{i} in /venv/lib/site-packages (1.{i}.0)" for i in range(35)],
                "Collecting httpx>=0.27.0",
                "  Downloading httpx-0.27.2-py3-none-any.whl.metadata (7.1 kB)",
                "  Downloading httpx-0.27.2-py3-none-any.whl (76 kB)",
                "     ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 76.4/76.4 kB 9.2 MB/s eta 0:00:00",
                "WARNING: pkg_legacy 0.1.0 does not provide [extra] metadata",
                "Installing collected packages: httpx",
                "Successfully installed httpx-0.27.2",
            ]
        )
        r_ok = compact_command_output(pip_pass, "", tool="shell", exit_code=0)
        self.assertEqual(r_ok["framework"], "pkg_install")
        self.assertTrue(r_ok["compacted"])
        self.assertGreater(r_ok["saved_pct"], 75.0)
        self.assertIn("WARNING: pkg_legacy 0.1.0", r_ok["summary"])
        self.assertIn("Successfully installed httpx-0.27.2", r_ok["summary"])
        self.assertNotIn("━━━━", r_ok["summary"])
        self.assertNotIn("Downloading httpx", r_ok["summary"])

        # 2. Failing pip/uv build preserves full error and traceback without losing a single error line
        pip_fail = "\n".join(
            [
                *[f"Requirement already satisfied: base_{i} in /venv/lib (2.0.{i})" for i in range(30)],
                "Collecting broken-native==0.9.1",
                "  Downloading broken_native-0.9.1.tar.gz (112 kB)",
                "     ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 112.0/112.0 kB 6.4 MB/s eta 0:00:00",
                "  error: subprocess-exited-with-error",
                "  Traceback (most recent call last):",
                '    File "setup.py", line 42, in <module>',
                "      raise RuntimeError('missing C header foo.h')",
                "  RuntimeError: missing C header foo.h",
                "ERROR: Failed building wheel for broken-native",
            ]
        )
        r_fail = compact_command_output(pip_fail, "", tool="shell", exit_code=1)
        self.assertEqual(r_fail["framework"], "pkg_install")
        self.assertIn("subprocess-exited-with-error", r_fail["summary"])
        self.assertIn("RuntimeError: missing C header foo.h", r_fail["summary"])
        self.assertIn("ERROR: Failed building wheel for broken-native", r_fail["summary"])
        self.assertNotIn("━━━━", r_fail["summary"])

    def test_03_ansi_progress_bars_spinners_and_repeated_lines_stripped_cleanly(self) -> None:
        # Short (<2.4 KB) output polluted with ANSI colors, Braille spinner frames, tqdm bars, and repeated lines
        noisy_short = "\n".join(
            [
                "\x1b[36m⠋ Resolving graph...\x1b[0m",
                "\x1b[36m⠙ Resolving graph...\x1b[0m",
                "\x1b[36m⠹ Resolving graph...\x1b[0m",
                "Downloading weights:  25%|██▌       | 25/100 [00:01<00:03, 21.0it/s]",
                "Downloading weights:  75%|███████▌  | 75/100 [00:03<00:01, 22.4it/s]",
                "Downloading weights: 100%|██████████| 100/100 [00:04<00:00, 23.1it/s]",
                "[=========>          ] 48%",
                "Waiting for worker lock...",
                "Waiting for worker lock...",
                "Waiting for worker lock...",
                "Waiting for worker lock...",
                "\x1b[32mBuild finished cleanly: artifact=dist/app.whl\x1b[0m",
            ]
        )
        self.assertLess(len(noisy_short), 2400)
        res = compact_command_output(noisy_short, "", tool="shell", exit_code=0)
        self.assertTrue(res["compacted"])
        self.assertNotIn("\x1b[", res["summary"])
        self.assertNotIn("25%|", res["summary"])
        self.assertNotIn("[=========>", res["summary"])
        self.assertNotIn("⠋", res["summary"])
        self.assertIn("Waiting for worker lock... [x4]", res["summary"])
        self.assertIn("Build finished cleanly: artifact=dist/app.whl", res["summary"])

    def test_04_out_of_the_box_no_rtk_asgi_medium_noise_ux(self) -> None:
        """Verify 95% out-of-the-box (`rtk` absent / `off`) auto-compacts <12 KB git log & noisy installs cleanly."""
        with tempfile.TemporaryDirectory(prefix="gb_nortk_ux_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()

            subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(ws), check=True)
            subprocess.run(["git", "config", "user.name", "GemBridge Dev"], cwd=str(ws), check=True)
            note_file = ws / "notes.txt"
            # Create 18 verbose commits (~7.5 KB total `git log -n 18`: between 2.5 KB and 12 KB!)
            for idx in range(1, 19):
                note_file.write_text(f"step={idx}\n", encoding="utf-8")
                subprocess.run(["git", "add", "notes.txt"], cwd=str(ws), check=True)
                msg = (
                    f"feat(mod-{idx:02d}): implement subsystem improvement #{idx:02d}\n\n"
                    + "\n".join(
                        f"- Detailed architectural note line {k} for commit {idx:02d} padding text."
                        for k in range(1, 7)
                    )
                )
                subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(ws), check=True)

            # Create a dirty change for `git diff` lossless check
            note_file.write_text("step=18\nuncommitted_diff_line=1\n", encoding="utf-8")

            # Script simulating a 5 KB noisy progress-bar build with a real failure traceback at the end
            (ws / "noisy_build_fail.py").write_text(
                "import sys\n"
                "for i in range(1, 65):\n"
                "    bar = '#' * (i // 2) + ' ' * (32 - i // 2)\n"
                "    print(f'[{bar}] {i}%')\n"
                "    print('⠋ Compiling bundle chunk...')\n"
                "print('Traceback (most recent call last):')\n"
                "print('  File \"bundler.py\", line 88, in build')\n"
                "print('ValueError: missing entry module main.ts')\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )

            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_AUTO_COMPACT": "1",
                    "TASK_GATEWAY_RTK_COMPACT": "off",
                },
            )
            try:
                py_cmd = (
                    f'& "{sys.executable}" noisy_build_fail.py'
                    if sys.platform == "win32"
                    else f'"{sys.executable}" noisy_build_fail.py'
                )

                async def _run() -> None:
                    # 1. <12 KB `git log -n 18` auto-compacts via `git_log` without RTK, keeping ALL 18 commits!
                    st_gl, d_gl = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["log", "-n", "18"]},
                        token=tok,
                    )
                    self.assertEqual(st_gl, 200, d_gl)
                    self.assertNotIn("rtk_compacted", d_gl)
                    self.assertTrue(d_gl.get("auto_compacted"), d_gl)
                    self.assertEqual(d_gl.get("framework"), "git_log")
                    self.assertLess(d_gl["original_chars"], 12000)
                    self.assertGreater(d_gl["saved_pct"], 60.0)
                    for idx in range(1, 19):
                        self.assertIn(f"subsystem improvement #{idx:02d}", d_gl["stdout"])

                    # 2. `git log -p -n 2` and `git diff` stay 100% lossless!
                    st_glp, d_glp = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["log", "-p", "-n", "2"]},
                        token=tok,
                    )
                    self.assertEqual(st_glp, 200, d_glp)
                    self.assertNotIn("auto_compacted", d_glp)
                    self.assertIn("diff --git", d_glp["stdout"])

                    st_gd, d_gd = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["diff"]},
                        token=tok,
                    )
                    self.assertEqual(st_gd, 200, d_gd)
                    self.assertNotIn("auto_compacted", d_gd)
                    self.assertIn("+uncommitted_diff_line=1", d_gd["stdout"])

                    # 3. `compact=False` on `git log -n 18` returns full uncompacted prose
                    st_raw, d_raw = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["log", "-n", "18"], "compact": False},
                        token=tok,
                    )
                    self.assertEqual(st_raw, 200, d_raw)
                    self.assertNotIn("compacted", d_raw)
                    self.assertIn("Detailed architectural note line 1", d_raw["stdout"])

                    # 4. <12 KB progress-bar + spinner build failure auto-compacts noise while preserving traceback!
                    st_nb, d_nb = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": py_cmd},
                        token=tok,
                    )
                    self.assertEqual(st_nb, 200, d_nb)
                    self.assertTrue(d_nb.get("auto_compacted"), d_nb)
                    self.assertIn("ValueError: missing entry module main.ts", d_nb["stdout"])
                    self.assertNotIn("⠋ Compiling bundle chunk", d_nb["stdout"])

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)


if __name__ == "__main__":
    unittest.main()
