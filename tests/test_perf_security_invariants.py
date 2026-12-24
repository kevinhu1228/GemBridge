"""Comprehensive tests for P0/P1 kernel performance optimizations and red-team security invariants.

Covers:
1. 32/32 secret patterns bit-identical redaction vs unoptimized baseline (+ extra_tokens, casefold).
2. PEM boundary truncation zero-leak & whole-line padded window redaction in `_format_proc_output`.
3. `_canonical_key`, `_canonical_same_or_inside`, `_paths_same_or_inside` (Windows \\\\?\\, UNC,
   sibling prefix, macOS APFS NFD+casefold) & `is_stat_link_or_junction` surrogate bit vs OneDrive.
4. `glob_workspace_files` os.scandir migration + Windows NTFS hardlink rejection (`st_nlink > 1`).
5. `find_executable_safe` 60s TTL cache (exclude_dirs keying + lstat TOCTOU) & `find_real_rg` 15s
   negative cache + `doctor --live` RTT reporting.
6. `SafeGZipMiddleware` BREACH denylist, SSE/streaming/HEAD/no-body bypass, RFC 9110 Accept-Encoding,
   atomic Content-Length / Vary append / ETag weakening, and `_check_auth_async` pre-auth fast-path.
7. `verify_and_compact` all 5 bug fixes (unittest source+diff, pytest summary reserve+captured tb,
   generic contiguous traceback, tightened cargo detection, bounded output).
8. `CollabStore.check_write_conflicts` cross-process-safe PRAGMA data_version cache & clean close().
9. `CheckpointStore.list_checkpoints()` scandir + stat cache invalidation on restore/external delete.
10. Zero-thread loop-aware `asyncio.Event` `_wait_for_job_done` & immediate disconnect wakeup.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import secrets
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse

from gateway import (
    code_tools,
    collab_store,
    config as cfg,
    context,
    doctor,
    exec_policy,
    jobs_store,
    runtime_extras,
    security,
    verify_and_compact,
)


def _baseline_redact_unoptimized(text: str, extra_tokens: tuple[str, ...] = ()) -> str:
    """Reference unoptimized redactor executing every regex unconditionally."""
    if not text:
        return ""
    out = text
    for tok in extra_tokens:
        if tok and len(tok) >= 12:
            out = out.replace(tok, "[REDACTED_GATEWAY_TOKEN]")
    out = cfg.URI_SECRET_RE.sub(r"\1[REDACTED_SECRET]\3", out)
    for pat in cfg.SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


def _build_all_32_synthetic_secret_samples() -> list[tuple[str, str]]:
    """Construct all 32 synthetic secret samples at runtime (no raw secret literals in source)."""
    pem_hdr = "-----" + "BEGIN RSA " + "PRIVATE KEY" + "-----"
    pem_ftr = "-----" + "END RSA " + "PRIVATE KEY" + "-----"
    pem_body = "MIIE" + "owIBAAKCAQEA" + ("A1B2C3D4" * 4)

    samples: list[tuple[str, str]] = [
        # U: URI_SECRET_RE
        ("URI_SECRET_RE", "db=" + "postgres" + "://admin:" + "s3cr3tP4ssW0rd" + "@db.internal:5432/app"),
        # [0]: PEM complete block
        ("SECRET[0]_pem_full", f"key=\n{pem_hdr}\n{pem_body}\n{pem_ftr}\ndone"),
        # [1]: PEM begin header only
        ("SECRET[1]_pem_begin", f"hdr={pem_hdr} truncated"),
        # [2]: Bearer token (mixed case)
        ("SECRET[2]_bearer", "Authorization: bEaReR " + "AbCdEf0123456789" + "_XyZ9876543210"),
        # [3]: JWT
        ("SECRET[3]_jwt", "jwt=" + "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"),
        # [4]: Google API key
        ("SECRET[4]_aiza", "gkey=" + "AI" + "za" + "SyD1234567890abcdefGHIJKL"),
        # [5]: GitHub classic token
        ("SECRET[5]_gh_classic", "tok=" + "gh" + "p_" + "1234567890abcdefGHIJKLMN"),
        # [6]: GitHub fine-grained PAT
        ("SECRET[6]_github_pat", "tok=" + "github_" + "pat_" + "11ABCDEF0123456789_xyz987654"),
        # [7]: sk- token
        ("SECRET[7]_sk", "key=" + "sk-" + "proj" + "AbCdEf0123456789GhIjKlMnOp"),
        # [8]: Stripe [sr]k_(live|test)_
        ("SECRET[8]_stripe", "stripe=" + "rk_" + "live_" + "1234567890abcdef1234"),
        # [9]: AWS AKIA/ASIA
        ("SECRET[9]_aws_id", "aws=" + "AK" + "IA" + "IOSFODNN7EXAMPLE"),
        # [10]: Slack xox-
        ("SECRET[10]_xox", "slack=" + "xo" + "xb-" + "1234567890-abcdef123456"),
        # [11]: GemBridge lagk_(at|rt)_
        ("SECRET[11]_lagk", "oauth=" + "lagk_" + "at_" + ("a1b2c3d4" * 5)),
        # [12]: LOCAL_SHELL_MCP_
        ("SECRET[12]_lsm", "LOCAL_SHELL_" + "MCP_SECRET=" + "super_secret_val_12345"),
        # [13]: TASK_GATEWAY_TOKEN=
        ("SECRET[13]_tg_tok", "TASK_GATEWAY_" + "TOKEN=" + "hex_value_998877665544332211"),
        # [14]: Set-Cookie / Cookie
        ("SECRET[14]_cookie", "Set-" + "Cookie: sessionid=abcdef1234567890; HttpOnly"),
        # [15]: __Secure-[13]PSID
        ("SECRET[15]_psid", "__Sec" + "ure-1PSID=" + "g.a000abcdefgh1234567890"),
        # [16]: Authorization: Basic
        ("SECRET[16]_basic", "Authorization: " + "Basic " + "dXNlcjpwYXNzd29yZDEyMw=="),
        # [17]: x-api-key header
        ("SECRET[17]_x_api_key", "X-API-" + "Key: my-header-key-9876543210"),
        # [18]: AWS_SECRET_ACCESS_KEY / CF_API_TOKEN
        ("SECRET[18]_cloud_env", "cf_api_" + "token=" + "cf_live_token_abcdef123456"),
        # [19]: Tailscale tskey-
        ("SECRET[19]_tskey", "ts=" + "tskey-" + "auth-" + "k123456CNTRL-abcdef123456"),
        # [20]: HuggingFace hf_
        ("SECRET[20]_hf", "model=" + "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ"),
        # [21]: GitLab glpat-
        ("SECRET[21]_glpat", "gl=" + "gl" + "pat-" + "1234567890abcdefgh"),
        # [22]: Groq gsk_
        ("SECRET[22]_gsk", "groq=" + "gs" + "k_" + "1234567890abcdefghijKL"),
        # [23]: Stripe webhook whsec_
        ("SECRET[23]_whsec", "wh=" + "wh" + "sec_" + "1234567890abcdefghijKL"),
        # [24]: PyPI token
        ("SECRET[24]_pypi", "twine=" + "pypi-" + "AgEI" + "cHlwaS5vcmcCJDEyMzQ1Njc4OTA"),
        # [25]: npm token
        ("SECRET[25]_npm", "reg=" + "np" + "m_" + "1234567890abcdefghijKL"),
        # [26]: Slack webhook URL
        ("SECRET[26]_slack_wh", "url=" + "https://hooks." + "slack.com/services/T00000001/B00000002/" + "AbCdEfGhIjKlMnOpQrSt"),
        # [27]: Discord webhook URL
        ("SECRET[27]_discord_wh", "url=" + "https://canary." + "discord.com/api/webhooks/123456789012345678/" + "AbCdEfGhIjKlMnOpQrStUvWx"),
        # [28]: Telegram bot URL
        ("SECRET[28]_telegram", "url=" + "https://api." + "telegram.org/bot1234567:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/getMe"),
        # [29]: Credential query param (?sig= / &access_token=)
        ("SECRET[29]_query_sig", "https://storage.example/obj?foo=1&" + "SIG=" + "AbCdEf1234567890"),
        # [30]: Generic env/JSON/YAML secret assignment
        ("SECRET[30]_generic_assign", 'MY_APP_PASS' + 'WORD: "superSecretValue123456"'),
    ]
    return samples


async def _run_asgi_request(
    app,
    *,
    method: str = "GET",
    path: str = "/mcp",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> tuple[int, dict[str, list[str]], bytes]:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": list(headers or ()),
        "client": ("127.0.0.1", 50001),
        "server": ("127.0.0.1", 8787),
    }

    sent_req = False
    resp_done = asyncio.Event()

    async def receive():
        nonlocal sent_req
        if not sent_req:
            sent_req = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 0
    resp_headers: dict[str, list[str]] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for k, v in msg.get("headers") or ():
                resp_headers.setdefault(k.decode("latin-1").lower(), []).append(v.decode("latin-1"))
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))
            if not msg.get("more_body", False):
                resp_done.set()

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


class TestPerfSecurityInvariants(unittest.TestCase):
    def test_01_redact_secrets_32_of_32_bit_identical_to_baseline(self) -> None:
        self.assertEqual(len(cfg.SECRET_PATTERNS), 31)
        samples = _build_all_32_synthetic_secret_samples()
        self.assertEqual(len(samples), 32)

        live_tok = "live_gw_" + secrets.token_hex(16)
        extra = (live_tok,)

        for label, sample in samples:
            expected = _baseline_redact_unoptimized(sample, extra)
            actual = cfg.redact_secrets(sample, extra)
            self.assertNotEqual(actual, sample, f"{label} was NOT redacted at all")
            self.assertEqual(actual, expected, f"{label} diverged from unoptimized baseline")
            self.assertTrue(cfg.has_raw_secret(sample, extra), f"{label} missed by has_raw_secret")
            self.assertFalse(cfg.has_raw_secret(actual, extra), f"{label} still flagged after redaction")

        # Live extra_token alone (no regex match) MUST still be redacted
        tok_line = f"raw header value={live_tok} end"
        self.assertEqual(
            cfg.redact_secrets(tok_line, extra),
            _baseline_redact_unoptimized(tok_line, extra),
        )
        self.assertIn("[REDACTED_GATEWAY_TOKEN]", cfg.redact_secrets(tok_line, extra))
        self.assertTrue(cfg.has_raw_secret(tok_line, extra))

        # Ordering invariance when an earlier pattern sits inside a generic secret assignment
        gh_val = "gh" + "p_" + "AbCdEf0123456789GhIjKlMn"
        combo = f"MY_API_KEY={gh_val}\nCLEAN_LINE=hello_world"
        self.assertEqual(cfg.redact_secrets(combo), _baseline_redact_unoptimized(combo))

        # Unicode long-s (\u017f) casefold invariance under (?i)
        unicode_secret = "MY_\u017fECRET=" + "verySensitiveVal998877"
        self.assertEqual(cfg.redact_secrets(unicode_secret), _baseline_redact_unoptimized(unicode_secret))

        # Clean non-secret text remains untouched
        benign = "def compute_sum(items):\n    return sum(x * 2 for x in items)\n"
        self.assertEqual(cfg.redact_secrets(benign, extra), benign)
        self.assertFalse(cfg.has_raw_secret(benign, extra))

    def test_02_format_proc_output_pem_and_token_boundary_zero_leak(self) -> None:
        live_tok = "gw_live_secret_" + secrets.token_hex(16)
        fake_ctx = SimpleNamespace(
            max_output_chars=1200,
            redact=lambda s: cfg.redact_secrets(s, (live_tok,)),
        )
        pem_hdr = "-----" + "BEGIN RSA " + "PRIVATE KEY" + "-----"
        pem_ftr = "-----" + "END RSA " + "PRIVATE KEY" + "-----"
        secret_b64_lines = [f"MIIEowIBAAKCAQEA{i:04d}" + ("Z9Y8X7W6" * 5) for i in range(12)]
        pem_block = "\n".join([pem_hdr, *secret_b64_lines, pem_ftr])

        # Case A: PEM block straddles the HEAD truncation boundary (limit=1200 -> head=400)
        head_straddle = ("A" * 350) + "\n" + pem_block + "\n" + ("B" * 3000)
        out_a, tr_a = exec_policy._format_proc_output(fake_ctx, head_straddle.encode("utf-8"), limit=1200)
        self.assertTrue(tr_a)
        for line in secret_b64_lines:
            self.assertNotIn(line, out_a, "Raw PEM base64 body leaked across HEAD boundary")
        self.assertNotIn(pem_hdr, out_a)
        self.assertNotIn(pem_ftr, out_a)

        # Case B: PEM block straddles the TAIL truncation boundary (tail=800)
        tail_straddle = ("A" * 3000) + "\n" + pem_block + "\n" + ("B" * 700)
        out_b, tr_b = exec_policy._format_proc_output(fake_ctx, tail_straddle.encode("utf-8"), limit=1200)
        self.assertTrue(tr_b)
        for line in secret_b64_lines:
            self.assertNotIn(line, out_b, "Raw PEM base64 body leaked across TAIL boundary")
        self.assertNotIn(pem_hdr, out_b)
        self.assertNotIn(pem_ftr, out_b)

        # Case C: Unclosed BEGIN without END (upstream buffer dropped END)
        unclosed_pem = ("X" * 360) + "\n" + pem_hdr + "\n" + "\n".join(secret_b64_lines) + "\n" + ("Y" * 2000)
        out_c, _ = exec_policy._format_proc_output(fake_ctx, unclosed_pem.encode("utf-8"), limit=1200)
        for line in secret_b64_lines:
            self.assertNotIn(line, out_c, "Unclosed PEM base64 leaked")

        # Case D: Orphaned END without BEGIN (upstream buffer dropped BEGIN)
        orphan_pem = ("X" * 2000) + "\n" + "\n".join(secret_b64_lines) + "\n" + pem_ftr + "\n" + ("Y" * 500)
        out_d, _ = exec_policy._format_proc_output(fake_ctx, orphan_pem.encode("utf-8"), limit=1200)
        for line in secret_b64_lines:
            self.assertNotIn(line, out_d, "Orphaned PEM base64 leaked before END")
        self.assertNotIn(pem_ftr, out_d)

        # Case E: Single-line secrets straddling BOTH head (400) and tail (len-800) cuts
        gh_tok = "gh" + "p_" + "BoundaryTestToken1234567890"
        bearer_tok = "Bearer " + "SplitBoundaryBearerToken9876543210"
        payload_e = (
            ("L" * 392)
            + f" tok={gh_tok} live={live_tok}\n"
            + ("M" * 2500)
            + f"\nAuthorization: {bearer_tok} end="
            + ("N" * 785)
        )
        out_e, tr_e = exec_policy._format_proc_output(fake_ctx, payload_e.encode("utf-8"), limit=1200)
        self.assertTrue(tr_e)
        self.assertNotIn(gh_tok, out_e)
        self.assertNotIn("BoundaryTestToken", out_e)
        self.assertNotIn(live_tok, out_e)
        self.assertNotIn("SplitBoundaryBearerToken", out_e)
        # Ensure [REDACTED_SECRET] markers are never sliced in half
        self.assertEqual(out_e.count("[REDACTED"), out_e.count("[REDACTED_SECRET]") + out_e.count("[REDACTED_GATEWAY_TOKEN]"))

    def test_03_canonical_key_paths_and_surrogate_reparse_tags(self) -> None:
        # Windows extended-length prefix \\?\ and \\?\UNC\ + sibling prefix collision
        if os.name == "nt":
            with tempfile.TemporaryDirectory() as td:
                d = Path(td).resolve()
                k_plain = cfg._canonical_key(d, already_resolved=True)
                k_ext = cfg._canonical_key(Path("\\\\?\\" + str(d)), already_resolved=True)
                self.assertEqual(k_plain, k_ext)
                self.assertTrue(cfg._paths_same_or_inside(Path("\\\\?\\" + str(d / "sub.env")), d))

            k_unc = cfg._canonical_key(Path(r"\\?\UNC\MyServer\Share\Folder\\"), already_resolved=True)
            self.assertEqual(k_unc, r"\\myserver\share\folder")
            k_unc_root = cfg._canonical_key(Path("\\\\?\\UNC\\MyServer\\Share\\"), already_resolved=True)
            self.assertEqual(k_unc_root, "\\\\myserver\\share\\")

            # Sibling prefix collision MUST NOT match
            home_k = cfg._canonical_key(Path(r"C:\Users\alice\.lsm-gateway"), already_resolved=True)
            evil_k = cfg._canonical_key(Path(r"C:\Users\alice\.lsm-gateway-evil\file.txt"), already_resolved=True)
            inside_k = cfg._canonical_key(Path(r"C:\Users\alice\.lsm-gateway\gateway.env"), already_resolved=True)
            self.assertFalse(cfg._canonical_same_or_inside(evil_k, home_k))
            self.assertTrue(cfg._canonical_same_or_inside(inside_k, home_k))
            self.assertTrue(cfg._canonical_same_or_inside(home_k, home_k))

            # Drive root boundary
            drv_k = cfg._canonical_key(Path("C:\\"), already_resolved=True)
            self.assertEqual(drv_k, "c:\\")
            self.assertTrue(cfg._canonical_same_or_inside("c:\\windows\\system32", drv_k))

        # Simulated macOS APFS NFD + case-insensitive canonicalization
        with (
            patch.object(cfg.os, "name", "posix"),
            patch.object(cfg.os, "path", posixpath),
            patch.object(cfg.os, "sep", "/"),
            patch.object(cfg.sys, "platform", "darwin"),
        ):
            nfc_home = cfg._canonical_key(PurePosixPath("/Users/Alice/Caf\u00e9/.LSM-GATEWAY"), already_resolved=True)
            nfd_child = cfg._canonical_key(PurePosixPath("/users/alice/cafe\u0301/.lsm-gateway/gateway.env"), already_resolved=True)
            sibling = cfg._canonical_key(PurePosixPath("/users/alice/cafe\u0301/.lsm-gateway-evil/a.txt"), already_resolved=True)
            self.assertEqual(
                nfc_home,
                cfg._canonical_key(PurePosixPath("/users/alice/cafe\u0301/.lsm-gateway"), already_resolved=True),
            )
            self.assertTrue(cfg._canonical_same_or_inside(nfd_child, nfc_home))
            self.assertFalse(cfg._canonical_same_or_inside(sibling, nfc_home))

        # is_stat_link_or_junction: Windows surrogate mask 0x20000000 vs OneDrive/CompactOS/AppExecLink
        with patch.object(cfg.os, "name", "nt"), patch.object(runtime_extras.os, "name", "nt"):
            for fn in (cfg.is_stat_link_or_junction, runtime_extras.is_stat_link_or_junction):
                self.assertTrue(fn(SimpleNamespace(st_mode=stat.S_IFDIR, st_reparse_tag=0xA0000003)))  # Junction
                self.assertTrue(fn(SimpleNamespace(st_mode=stat.S_IFDIR, st_reparse_tag=0xA000000C)))  # Symlink
                self.assertTrue(fn(SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0xA000001D)))  # WSL LX symlink
                self.assertTrue(fn(SimpleNamespace(st_mode=stat.S_IFLNK, st_reparse_tag=0)))           # S_ISLNK
                self.assertFalse(fn(SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0x9000101A))) # OneDrive Cloud
                self.assertFalse(fn(SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0x80000017))) # CompactOS WOF
                self.assertFalse(fn(SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0x8000001B))) # AppExecLink
                self.assertFalse(fn(SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0)))          # Normal file
                self.assertFalse(fn(SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=None)))       # Synthetic None tag
                self.assertFalse(fn(os.stat_result((stat.S_IFREG, 0, 0, 1, 0, 0, 0, 0, 0, 0))))        # 10-tuple stat_result

        with patch.object(cfg.os, "name", "posix"):
            self.assertTrue(cfg.is_stat_link_or_junction(SimpleNamespace(st_mode=stat.S_IFLNK)))
            self.assertFalse(cfg.is_stat_link_or_junction(SimpleNamespace(st_mode=stat.S_IFREG)))

    def test_04_glob_workspace_files_scandir_blocks_hardlinks_and_junctions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ws = root / "ws"
            outside = root / "outside"
            ws.mkdir()
            outside.mkdir()
            (ws / "normal.py").write_text("print(1)\n", encoding="utf-8")
            outside_secret = outside / "real_secret.py"
            outside_secret.write_text("SECRET = 1\n", encoding="utf-8")

            # Hardlink pointing outside workspace MUST be blocked (even on Windows where DirEntry.stat().st_nlink == 0!)
            hardlinked = ws / "hardlinked.py"
            try:
                os.link(outside_secret, hardlinked)
                has_hardlink = True
            except OSError:
                has_hardlink = False

            # Optional NTFS junction / POSIX symlink to outside directory MUST be skipped
            junc = ws / "ext_link"
            has_dir_link = False
            if os.name == "nt":
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                has_dir_link = proc.returncode == 0
            else:
                try:
                    os.symlink(outside, junc)
                    has_dir_link = True
                except OSError:
                    has_dir_link = False

            ctx = context.init_context(
                home_dir=root / "home",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                },
            )
            try:
                seen_resolved_flags: list[bool] = []

                def _sens(p: Path, rp: str, resolved_already: bool = False) -> bool:
                    seen_resolved_flags.append(resolved_already)
                    return security._is_sensitive_path(ctx, p, rp, base_root=ws, resolved_already=resolved_already)

                matches, truncated = code_tools.glob_workspace_files(
                    ws,
                    ws,
                    "**/*.py",
                    is_sensitive_fn=_sens,
                    is_link_fn=security._is_link_or_junction,
                    skip_dirs=frozenset({".git", "node_modules"}),
                )
                self.assertFalse(truncated)
                self.assertEqual(matches, ["normal.py"])
                self.assertTrue(seen_resolved_flags and all(seen_resolved_flags))
                if has_hardlink:
                    self.assertNotIn("hardlinked.py", matches)
                if has_dir_link:
                    self.assertFalse(any("ext_link" in m for m in matches))
            finally:
                ctx.flush_and_close_log_handles()

    def test_05_exec_cache_rg_negative_cache_and_doctor_rtt(self) -> None:
        cfg.clear_executable_cache()
        cfg.clear_rg_discovery_cache()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            bin1 = root / "bin1"
            bin2 = root / "bin2"
            bin1.mkdir()
            bin2.mkdir()
            exe_name = "mytool.exe" if os.name == "nt" else "mytool"
            t1 = bin1 / exe_name
            t2 = bin2 / exe_name
            t1.write_bytes(b"#!/bin/sh\n")
            t2.write_bytes(b"#!/bin/sh\n")
            if os.name != "nt":
                os.chmod(t1, 0o755)
                os.chmod(t2, 0o755)

            path_str = os.pathsep.join([str(bin1), str(bin2)])
            with patch.dict(os.environ, {"PATH": path_str}, clear=False):
                # Exclude nothing -> finds bin1/mytool
                found1 = cfg.find_executable_safe((exe_name,))
                self.assertEqual(found1, str(t1.resolve()))

                # Exclude bin1 -> MUST NOT hit cache for bin1; finds bin2/mytool!
                found2 = cfg.find_executable_safe((exe_name,), exclude_dirs=(bin1,))
                self.assertEqual(found2, str(t2.resolve()))

                # Delete bin1/mytool -> 1-syscall os.lstat check catches deletion immediately and falls back to bin2!
                t1.unlink()
                found3 = cfg.find_executable_safe((exe_name,))
                self.assertEqual(found3, str(t2.resolve()))

            # find_real_rg 15s negative cache + bypass_negative_cache + clear_rg_discovery_cache
            empty_dir = root / "empty_rg_path"
            empty_dir.mkdir()
            calls = 0
            orig_uncached = cfg._find_real_rg_uncached

            def _counting_uncached(shim_dir=None):
                nonlocal calls
                calls += 1
                return orig_uncached(shim_dir)

            with patch.dict(
                os.environ,
                {
                    "PATH": str(empty_dir),
                    "LAGK_REAL_RG_PATH": "",
                    "LOCALAPPDATA": str(root / "no_la"),
                    "ProgramFiles": str(root / "no_pf"),
                    "ProgramData": str(root / "no_pd"),
                },
                clear=False,
            ), patch.object(cfg, "_iter_common_rg_fallbacks", return_value=iter(())), patch.object(
                cfg, "_find_real_rg_uncached", side_effect=_counting_uncached
            ):
                cfg.clear_rg_discovery_cache()
                self.assertIsNone(cfg.find_real_rg())
                self.assertEqual(calls, 1)
                # Immediate repeat hits 15s negative cache (0 extra uncached scans!)
                self.assertIsNone(cfg.find_real_rg())
                self.assertEqual(calls, 1)
                # bypass_negative_cache=True forces fresh scan (used by doctor)
                self.assertIsNone(cfg.find_real_rg(bypass_negative_cache=True))
                self.assertEqual(calls, 2)
                # doctor._detect_rg_details passes bypass_negative_cache=True
                doctor._detect_rg_details(root / "home")
                self.assertEqual(calls, 3)
                # clear_rg_discovery_cache invalidates negative cache
                cfg.clear_rg_discovery_cache()
                self.assertIsNone(cfg.find_real_rg())
                self.assertEqual(calls, 4)

        # doctor --live /health RTT ms reporting
        def _fake_probe(url: str, *, timeout: float = 6.0, follow_redirects: bool = True):
            if url.endswith("/health"):
                return 200, {}, '{"ok":true}'
            if url.endswith("/mcp"):
                return 401, {"www-authenticate": 'Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource"'}, ""
            if url.endswith("/.well-known/oauth-protected-resource"):
                return 200, {}, json.dumps({"resource": "https://mcp.example.test/mcp"})
            if url.endswith("/.well-known/oauth-authorization-server"):
                return 200, {}, json.dumps({"issuer": "https://mcp.example.test"})
            return 404, {}, ""

        with patch.object(doctor, "_http_probe_once", side_effect=_fake_probe):
            checks = {c["id"]: c for c in doctor._probe_live_public_url("https://mcp.example.test")}
            lp = checks["tunnel.live_probe"]
            self.assertEqual(lp["status"], "pass")
            self.assertIn("ms)", lp["summary"])
            self.assertIsInstance(lp["meta"]["rtt_ms"], float)
            self.assertGreaterEqual(lp["meta"]["rtt_ms"], 0.0)

    def test_06_safe_gzip_middleware_and_preauth_fast_path(self) -> None:
        big_json_obj = {"ok": True, "items": [{"idx": i, "text": "payload-line-" * 4} for i in range(40)]}

        async def _dummy_app(scope, receive, send):
            path = scope["path"]
            if path == "/v1/items":
                resp = JSONResponse(
                    big_json_obj,
                    headers={"Vary": "Cookie", "ETag": '"strong123"'},
                )
            elif path == "/v1/items-weak-etag":
                resp = JSONResponse(
                    big_json_obj,
                    headers={"ETag": 'W/"alreadyweak"', "Vary": "Accept-Encoding"},
                )
            elif path == "/small":
                resp = JSONResponse({"ok": True})
            elif path == "/sse":
                async def _gen():
                    yield b": ping\n\n"
                    yield ("data: " + ("x" * 2048) + "\n\n").encode("utf-8")

                resp = StreamingResponse(_gen(), media_type="text/event-stream")
            elif path == "/chunked-json":
                async def _gen_json():
                    yield b'{"a":"' + (b"x" * 1500)
                    yield b'"}'

                resp = StreamingResponse(_gen_json(), media_type="application/json")
            elif path in ("/mcp", "/mcp/ro", "/oauth/authorize", "/oauth/token", "/_local/api/token", "/_local/api/auth/login"):
                resp = JSONResponse(big_json_obj)
            elif path == "/ui":
                resp = HTMLResponse("<html>" + ("A" * 2048) + "</html>", headers={"Vary": "Cookie"})
            elif path == "/status-202":
                resp = PlainTextResponse("A" * 2048, status_code=202)
            elif path == "/status-304":
                resp = Response(status_code=304)
            elif path == "/pre-encoded":
                resp = PlainTextResponse("A" * 2048, headers={"Content-Encoding": "br"})
            elif path == "/asset.js":
                resp = Response("console.log('" + ("z" * 2048) + "');", media_type="application/javascript")
            else:
                resp = PlainTextResponse("A" * 2048)
            await resp(scope, receive, send)

        wrapped = security.SafeGZipMiddleware(_dummy_app)

        async def _run():
            # 1. Compresses >=1024B allowlisted REST JSON, rewrites Content-Length, appends Vary, weakens strong ETag
            st, hdrs, body = await _run_asgi_request(
                wrapped, path="/v1/items", headers=[(b"accept-encoding", b"deflate, gzip;q=0.8")]
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("content-encoding"), ["gzip"])
            self.assertEqual(int(hdrs["content-length"][0]), len(body))
            self.assertEqual(hdrs["etag"], ['W/"strong123"'])
            vary_tokens = {t.strip().lower() for v in hdrs.get("vary", []) for t in v.split(",")}
            self.assertEqual(vary_tokens, {"cookie", "accept-encoding"})
            self.assertEqual(json.loads(gzip.decompress(body).decode("utf-8")), big_json_obj)

            # 2. Weak ETag stays weak (no W/W/) & existing Vary: Accept-Encoding not duplicated
            st, hdrs, body = await _run_asgi_request(
                wrapped, path="/v1/items-weak-etag", headers=[(b"accept-encoding", b"gzip")]
            )
            self.assertEqual(hdrs.get("content-encoding"), ["gzip"])
            self.assertEqual(hdrs["etag"], ['W/"alreadyweak"'])
            self.assertEqual(hdrs["vary"][0].lower().count("accept-encoding"), 1)

            # 3. Allowlisted JS asset compressed
            st, hdrs, body = await _run_asgi_request(
                wrapped, path="/asset.js", headers=[(b"accept-encoding", b"gzip")]
            )
            self.assertEqual(hdrs.get("content-encoding"), ["gzip"])
            self.assertIn("console.log", gzip.decompress(body).decode("utf-8"))

            # 4. BREACH & MCP Streamable HTTP denylist paths MUST NEVER be compressed
            for breach_path in (
                "/mcp",
                "/mcp/ro",
                "/oauth/authorize",
                "/oauth/token",
                "/_local/api/token",
                "/_local/api/auth/login",
                "/ui",
            ):
                st, hdrs, body = await _run_asgi_request(
                    wrapped, path=breach_path, headers=[(b"accept-encoding", b"gzip")]
                )
                self.assertEqual(st, 200)
                self.assertNotIn("content-encoding", hdrs, f"Excluded path {breach_path} MUST NOT be compressed!")

            # 5. SSE, chunked more_body=True, HEAD, 202, 304, <1024B, pre-encoded, and gzip;q=0 bypassed
            for case_name, kwargs in (
                ("sse", {"path": "/sse", "headers": [(b"accept-encoding", b"gzip")]}),
                ("chunked", {"path": "/chunked-json", "headers": [(b"accept-encoding", b"gzip")]}),
                ("head", {"method": "HEAD", "path": "/v1/items", "headers": [(b"accept-encoding", b"gzip")]}),
                ("202", {"path": "/status-202", "headers": [(b"accept-encoding", b"gzip")]}),
                ("304", {"path": "/status-304", "headers": [(b"accept-encoding", b"gzip")]}),
                ("small", {"path": "/small", "headers": [(b"accept-encoding", b"gzip")]}),
                ("q=0", {"path": "/v1/items", "headers": [(b"accept-encoding", b"gzip;q=0, *;q=1")]}),
                ("no-ae", {"path": "/v1/items", "headers": []}),
            ):
                _st, hdrs, _body = await _run_asgi_request(wrapped, **kwargs)
                self.assertNotIn("content-encoding", hdrs, f"Case {case_name} should bypass gzip")

            _st, hdrs, _body = await _run_asgi_request(
                wrapped, path="/pre-encoded", headers=[(b"accept-encoding", b"gzip")]
            )
            self.assertEqual(hdrs.get("content-encoding"), ["br"])

            # 6. _check_auth_async pre-authenticated fast-path
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                ws = root / "ws"
                ws.mkdir()
                ctx = context.init_context(
                    home_dir=root / "home",
                    env_overrides={
                        "TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24),
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    },
                )
                try:
                    req_pre = SimpleNamespace(
                        state=SimpleNamespace(
                            _gembridge_pre_authenticated=True,
                            caller_identity=security.CallerIdentity(
                                auth_kind="bearer", principal_id="bearer:test", author="test"
                            ),
                        ),
                        headers={},
                        client=SimpleNamespace(host="127.0.0.1"),
                        method="POST",
                        url=SimpleNamespace(path="/v1/files/read"),
                    )
                    with patch.object(security, "_authenticate_bearer_async", side_effect=AssertionError("should skip re-auth")):
                        ok, err = await security._check_auth_async(ctx, req_pre)
                    self.assertTrue(ok)
                    self.assertIsNone(err)

                    # Setup required STILL blocks even if pre-authenticated
                    with patch.object(ctx.runtime, "is_setup_required", return_value=True):
                        ok_setup, err_setup = await security._check_auth_async(ctx, req_pre)
                    self.assertFalse(ok_setup)
                    self.assertIsNotNone(err_setup)
                    self.assertEqual(err_setup.status_code, 503)

                    # Invalid caller_identity type MUST NOT bypass auth
                    req_bad = SimpleNamespace(
                        state=SimpleNamespace(_gembridge_pre_authenticated=True, caller_identity={"spoof": True}),
                        headers={},
                        client=SimpleNamespace(host="127.0.0.1"),
                        method="POST",
                        url=SimpleNamespace(path="/v1/files/read"),
                    )
                    ok_bad, err_bad = await security._check_auth_async(ctx, req_bad)
                    self.assertFalse(ok_bad)
                    self.assertEqual(err_bad.status_code, 401)
                finally:
                    ctx.flush_and_close_log_handles()

        asyncio.run(_run())

    def test_07_verify_and_compact_all_5_bug_fixes(self) -> None:
        # Bug 1: _compact_unittest keeps failing source line after File "..." AND - / + / ? diff lines
        ut_out = (
            "======================================================================\n"
            "FAIL: test_calc (tests.test_calc.CalcTest.test_calc)\n"
            "----------------------------------------------------------------------\n"
            "Traceback (most recent call last):\n"
            '  File "D:\\repo\\tests\\test_calc.py", line 42, in test_calc\n'
            "    self.assertEqual(actual, expected)\n"
            "    ~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^\n"
            "AssertionError: {'a': 1, 'b': 2} != {'a': 1, 'b': 3}\n"
            "- {'a': 1, 'b': 2}\n"
            "?               ^\n"
            "+ {'a': 1, 'b': 3}\n"
            "?               ^\n"
            "\n"
            "----------------------------------------------------------------------\n"
            "Ran 12 tests in 0.045s\n"
            "\n"
            "FAILED (failures=1)\n"
        )
        res_ut = verify_and_compact.compact_command_output("", ut_out, exit_code=1, max_chars=2000)
        self.assertEqual(res_ut["framework"], "unittest")
        self.assertIn("self.assertEqual(actual, expected)", res_ut["summary"])
        self.assertIn("- {'a': 1, 'b': 2}", res_ut["summary"])
        self.assertIn("+ {'a': 1, 'b': 3}", res_ut["summary"])
        self.assertIn("?               ^", res_ut["summary"])
        self.assertIn("FAILED (failures=1)", res_ut["summary"])
        self.assertLessEqual(len(res_ut["summary"]), 2000)

        # Bug 2: _compact_pytest reserves last 1,500 chars for short test summary info + preserves captured tracebacks
        many_failures = []
        for i in range(25):
            many_failures.append(f"_______________________________ test_case_{i} _______________________________")
            many_failures.append(f">       assert compute({i}) == {i + 1}")
            many_failures.append(f"E       AssertionError: assert {i} == {i + 1} " + ("x" * 160))
            many_failures.append(f"tests/test_big.py:{10 + i}: AssertionError")
        captured_tb = (
            "----------------------------- Captured stderr call -----------------------------\n"
            "Traceback (most recent call last):\n"
            '  File "gateway/worker.py", line 88, in run_step\n'
            "    return 1 / zero_denom\n"
            "ZeroDivisionError: division by zero\n"
        )
        short_summary = (
            "=========================== short test summary info ============================\n"
            "FAILED tests/test_big.py::test_case_0 - AssertionError\n"
            "FAILED tests/test_big.py::test_case_24 - AssertionError: FINAL_SENTINEL\n"
            "========================= 25 failed in 2.34s =========================\n"
        )
        pytest_raw = "=== test session starts ===\n" + captured_tb + "\n".join(many_failures) + "\n" + short_summary
        res_pt = verify_and_compact.compact_command_output(pytest_raw, "", tool="pytest", exit_code=1, max_chars=3000)
        self.assertEqual(res_pt["framework"], "pytest")
        self.assertIn("short test summary info", res_pt["summary"])
        self.assertIn("FINAL_SENTINEL", res_pt["summary"])
        self.assertIn("ZeroDivisionError: division by zero", res_pt["summary"])
        self.assertIn("return 1 / zero_denom", res_pt["summary"])
        self.assertLessEqual(len(res_pt["summary"]), 3000)

        # Bug 3: _compact_generic keeps contiguous Traceback ... -> *Error: middle frames intact
        generic_tb = (
            "Starting custom script...\n"
            "Loading config...\n"
            "Traceback (most recent call last):\n"
            '  File "src/main.py", line 10, in main\n'
            "    step_one()\n"
            '  File "src/middle.py", line 25, in step_one\n'
            "    middle_frame_call()\n"
            '  File "src/leaf.py", line 99, in middle_frame_call\n'
            '    raise KeyError("missing_widget")\n'
            "KeyError: 'missing_widget'\n"
            "Cleanup complete.\n"
        )
        res_gen = verify_and_compact.compact_command_output("", generic_tb, exit_code=1, max_chars=2000)
        self.assertEqual(res_gen["framework"], "generic")
        self.assertIn('File "src/middle.py", line 25, in step_one', res_gen["summary"])
        self.assertIn("middle_frame_call()", res_gen["summary"])
        self.assertIn("KeyError: 'missing_widget'", res_gen["summary"])

        # Bug 4: _detect_framework tightens "cargo" detection
        self.assertNotEqual(
            verify_and_compact._detect_framework("", "error: unknown flag --bogus\nTry --help for details."),
            "cargo",
        )
        self.assertEqual(
            verify_and_compact._detect_framework("", "error[E0308]: mismatched types\n  --> src/lib.rs:4:5"),
            "cargo",
        )
        self.assertEqual(
            verify_and_compact._detect_framework("", "   Compiling mycrate v0.1.0\n   Finished dev target"),
            "cargo",
        )

    def test_08_collab_pragma_data_version_cross_process_lease_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "collab.db"
            store = collab_store.CollabStore(db_path)
            try:
                # Prime empty cache on first check (read-only, 0 BEGIN IMMEDIATE)
                orig_connect = store._connect
                rw_connects = 0

                def _counting_connect():
                    nonlocal rw_connects
                    rw_connects += 1
                    return orig_connect()

                with patch.object(store, "_connect", side_effect=_counting_connect):
                    self.assertEqual(store.check_write_conflicts(["src/a.py"], "oauth:p1"), [])
                    self.assertEqual(rw_connects, 0)
                    # Second check hits PRAGMA data_version fast path (known_active_count == 0)
                    self.assertEqual(store.check_write_conflicts(["src/a.py"], "oauth:p1"), [])
                    self.assertEqual(rw_connects, 0)

                # Simulate ANOTHER process inserting a lease directly into SQLite WAL!
                now = time.time()
                ext_conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
                try:
                    ext_conn.execute("BEGIN IMMEDIATE;")
                    ext_conn.execute(
                        """
                        INSERT INTO file_leases (
                            lease_id, path_key, is_prefix, worktree_path,
                            owner_principal, owner_author, thread_id, note,
                            acquired_at, lease_until
                        ) VALUES (?, ?, 0, '', ?, ?, 't1', 'external proc', ?, ?)
                        """,
                        ("lse_ext_001", "src/a.py", "oauth:other", "agent-b", now, now + 600.0),
                    )
                    ext_conn.execute("COMMIT;")
                finally:
                    ext_conn.close()

                # Next check MUST detect the cross-process lease via PRAGMA data_version without RW lock!
                with patch.object(store, "_connect", side_effect=_counting_connect):
                    conflicts = store.check_write_conflicts(["src/a.py"], "oauth:p1")
                    self.assertEqual(len(conflicts), 1)
                    self.assertEqual(conflicts[0]["lease_id"], "lse_ext_001")
                    self.assertEqual(conflicts[0]["owner_principal"], "oauth:other")
                    self.assertEqual(rw_connects, 0)

                    # Repeated check while lease is active & not expiring still uses read-only SELECT!
                    conflicts2 = store.check_write_conflicts(["src/a.py"], "oauth:p1")
                    self.assertEqual(len(conflicts2), 1)
                    self.assertEqual(rw_connects, 0)

                # Insert an EXPIRED lease externally -> MUST escalate to BEGIN IMMEDIATE and prune it
                ext_conn2 = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
                try:
                    ext_conn2.execute("BEGIN IMMEDIATE;")
                    ext_conn2.execute(
                        """
                        INSERT INTO file_leases (
                            lease_id, path_key, is_prefix, worktree_path,
                            owner_principal, owner_author, thread_id, note,
                            acquired_at, lease_until
                        ) VALUES (?, ?, 0, '', ?, ?, 't1', 'expired', ?, ?)
                        """,
                        ("lse_exp_001", "src/b.py", "oauth:other2", "agent-c", now - 500.0, now - 10.0),
                    )
                    ext_conn2.execute("COMMIT;")
                finally:
                    ext_conn2.close()

                with patch.object(store, "_connect", side_effect=_counting_connect):
                    c_exp = store.check_write_conflicts(["src/b.py"], "oauth:p1")
                    self.assertEqual(c_exp, [])
                    self.assertEqual(rw_connects, 1)

                # Own short lease (< 300s remaining) escalates to BEGIN IMMEDIATE to auto-renew
                store.claim_lease(
                    paths=["src/mine.py"],
                    owner_principal="oauth:p1",
                    owner_author="agent-a",
                    ttl_sec=120,
                )
                rw_connects = 0
                with patch.object(store, "_connect", side_effect=_counting_connect):
                    c_own = store.check_write_conflicts(["src/mine.py"], "oauth:p1")
                    self.assertEqual(c_own, [])
                    self.assertEqual(rw_connects, 1)
                leases = {item["path_key"]: item for item in store.list_leases()["items"]}
                self.assertGreaterEqual(leases["src/mine.py"]["remaining_sec"], 290)
            finally:
                store.close()
                self.assertIsNone(store._ro_conn)

    def test_09_checkpoint_store_scandir_mtime_cache_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            ws = root / "ws"
            ws.mkdir()
            f1 = ws / "app.py"
            f1.write_text("v1\n", encoding="utf-8")

            cp_store = runtime_extras.CheckpointStore(root / "state")
            cp = cp_store.create_checkpoint("edit_v1", [(f1, "app.py")])
            self.assertIsNotNone(cp)
            assert cp is not None
            cp_id = cp["id"]

            # 1. Cached hit: list_checkpoints should NOT call _read_meta after create_checkpoint seeded cache
            read_calls = 0
            orig_read_meta = cp_store._read_meta

            def _counting_read_meta(cp_dir: Path):
                nonlocal read_calls
                read_calls += 1
                return orig_read_meta(cp_dir)

            with patch.object(cp_store, "_read_meta", side_effect=_counting_read_meta):
                items1 = cp_store.list_checkpoints()
                self.assertEqual(len(items1), 1)
                self.assertEqual(items1[0]["id"], cp_id)
                self.assertNotIn("restored_at", items1[0])
                self.assertEqual(read_calls, 0)

                # Mutating returned dict MUST NOT corrupt internal cache
                items1[0]["files"].append("mutated.py")
                items1_again = cp_store.list_checkpoints()
                self.assertEqual(items1_again[0]["files"], ["app.py"])
                self.assertEqual(read_calls, 0)

            # 2. restore_checkpoint immediately exposes restored_at in list_checkpoints
            f1.write_text("v2\n", encoding="utf-8")
            cp_store.restore_checkpoint(cp_id)
            items2 = cp_store.list_checkpoints()
            self.assertEqual(len(items2), 1)
            self.assertIn("restored_at", items2[0])

            # 3. External edit to meta.json invalidates cache via (mtime_ns, size, ino)
            meta_p = cp_store.root_dir / cp_id / "meta.json"
            meta_data = json.loads(meta_p.read_text(encoding="utf-8"))
            meta_data["action"] = "externally_updated_action_name"
            meta_p.write_text(json.dumps(meta_data), encoding="utf-8")
            items3 = cp_store.list_checkpoints()
            self.assertEqual(items3[0]["action"], "externally_updated_action_name")

            # 4. External folder deletion removes checkpoint cleanly (zero ghost entries!)
            shutil.rmtree(cp_store.root_dir / cp_id)
            items4 = cp_store.list_checkpoints()
            self.assertEqual(items4, [])
            self.assertNotIn(cp_id, cp_store._summary_cache)

    def test_10_zero_thread_asyncio_event_job_wait_and_disconnect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            ctx = context.init_context(
                home_dir=root / "home",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                },
            )
            try:
                async def _run():
                    # 1. Zero-thread wakeup from background thread via loop.call_soon_threadsafe
                    jid = "job_zero_thread_1"
                    jobs_store._get_or_create_job_event(ctx, jid)

                    class _ConnectedReq:
                        async def is_disconnected(self) -> bool:
                            return False

                    def _signal_soon():
                        time.sleep(0.03)
                        jobs_store._signal_job_event(ctx, jid)

                    t = threading.Thread(target=_signal_soon, daemon=True)
                    t.start()
                    t0 = time.monotonic()
                    with patch.object(
                        asyncio,
                        "to_thread",
                        side_effect=AssertionError("_wait_for_job_done MUST NOT use asyncio.to_thread!"),
                    ):
                        await jobs_store._wait_for_job_done(ctx, jid, 5.0, _ConnectedReq())
                    elapsed = time.monotonic() - t0
                    t.join(timeout=1.0)
                    self.assertLess(elapsed, 0.4, f"Expected immediate wakeup, took {elapsed:.3f}s")
                    self.assertNotIn(jid, getattr(ctx, "_job_async_waiters", {}))

                    # 2. Immediate wakeup on client disconnect without waiting or spawning threads
                    jid2 = "job_disconnect_2"
                    jobs_store._get_or_create_job_event(ctx, jid2)

                    class _DisconnectedReq:
                        async def is_disconnected(self) -> bool:
                            return True

                    t1 = time.monotonic()
                    with patch.object(
                        asyncio,
                        "to_thread",
                        side_effect=AssertionError("_wait_for_job_done MUST NOT use asyncio.to_thread!"),
                    ):
                        await jobs_store._wait_for_job_done(ctx, jid2, 5.0, _DisconnectedReq())
                    self.assertLess(time.monotonic() - t1, 0.15)
                    self.assertNotIn(jid2, getattr(ctx, "_job_async_waiters", {}))

                    # 3. Clean timeout cleanup (no lingering waiters)
                    jid3 = "job_timeout_3"
                    jobs_store._get_or_create_job_event(ctx, jid3)
                    with patch.object(
                        asyncio,
                        "to_thread",
                        side_effect=AssertionError("_wait_for_job_done MUST NOT use asyncio.to_thread!"),
                    ):
                        await jobs_store._wait_for_job_done(ctx, jid3, 0.05, _ConnectedReq())
                    self.assertNotIn(jid3, getattr(ctx, "_job_async_waiters", {}))

                asyncio.run(_run())
            finally:
                ctx.flush_and_close_log_handles()

    def test_11_p0_1_glued_and_escaped_json_redaction_boundaries(self) -> None:
        self.assertEqual(len(cfg.SECRET_PATTERNS), 31)

        # Runtime-concatenated synthetic tokens (GH013-safe: zero literal full tokens in source)
        tokens: list[tuple[str, str, str]] = [
            (
                "jwt",
                "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
            ),
            ("aiza_sy", "AI" + "za" + "SyD1234567890abcdefGHIJKL", "D1234567890abcdefGHIJKL"),
            ("gh_classic", "gh" + "p_" + "1234567890abcdefGHIJKLMN", "1234567890abcdefGHIJKLMN"),
            ("github_pat_upper", "github_" + "pat_" + "11ABCDEF0123456789_xyz987654", "11ABCDEF0123456789_xyz987654"),
            ("github_pat_lower_num", "github_" + "pat_" + "11abcdef0123456789xyz987654", "11abcdef0123456789xyz987654"),
            ("sk_proj_upper", "sk-" + "proj-" + "ZZZZ0123456789abcdefGHIJ", "ZZZZ0123456789abcdefGHIJ"),
            ("sk_proj_lower_num", "sk-" + "proj-" + "0123456789abcdefghijkl01", "0123456789abcdefghijkl01"),
            ("sk_ant_api03", "sk-" + "ant-" + "api03-AbCdEf0123456789xyz1234", "AbCdEf0123456789xyz1234"),
            ("sk_svcacct", "sk-" + "svcacct-" + "AbCdEf012345678901234567", "AbCdEf012345678901234567"),
            ("stripe_rk", "rk_" + "live_" + "1234567890abcdef1234", "1234567890abcdef1234"),
            ("aws_akia", "AK" + "IA" + "IOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
            ("aws_asia", "AS" + "IA" + "IOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
            ("slack_xox", "xo" + "xb-" + "1234567890-abcdef123456", "1234567890-abcdef123456"),
            ("lagk_at", "lagk_" + "at_" + ("a1b2c3d4" * 5), "a1b2c3d4" * 5),
            ("tskey", "tskey-" + "auth-" + "k123456CNTRL-abcdef123456", "k123456CNTRL-abcdef123456"),
            ("hf", "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ", "aBcDeFgHiJkLmNoPqRsTuVwXyZ"),
            ("glpat", "gl" + "pat-" + "1234567890abcdefgh", "1234567890abcdefgh"),
            ("gsk", "gs" + "k_" + "1234567890abcdefghijKL", "1234567890abcdefghijKL"),
            ("whsec", "wh" + "sec_" + "1234567890abcdefghijKL", "1234567890abcdefghijKL"),
            ("pypi", "pypi-" + "AgEI" + "cHlwaS5vcmcCJDEyMzQ1Njc4OTA", "cHlwaS5vcmcCJDEyMzQ1Njc4OTA"),
            ("npm", "np" + "m_" + "1234567890abcdefghijKL", "1234567890abcdefghijKL"),
        ]

        # 1. Glued prefixes: concatenated logs, underscore joins, URL %3D, literal \n
        for label, tok, body in tokens:
            for pfx_name, pfx in (
                ("concat", "AAAA"),
                ("underscore", "foo_"),
                ("urlencoded", "%3D"),
                ("escaped_nl", "\\n"),
            ):
                sample = f"prefix_{pfx}{tok}"
                red = cfg.redact_secrets(sample)
                self.assertEqual(red, _baseline_redact_unoptimized(sample), f"{label}/{pfx_name} baseline drift")
                self.assertNotIn(body, red, f"{label}/{pfx_name} leaked raw secret body: {red!r}")
                self.assertIn("[REDACTED_SECRET]", red, f"{label}/{pfx_name} missing redaction marker")
                self.assertTrue(cfg.has_raw_secret(sample), f"{label}/{pfx_name} missed by has_raw_secret")
                self.assertFalse(cfg.has_raw_secret(red), f"{label}/{pfx_name} failed redaction idempotency: {red!r}")

        # 2. Glued suffixes (and simultaneous prefix+suffix glue) on AKIA/ASIA and lagk_(at|rt)_
        for label, tok, body in (
            ("akia_suffix", "AK" + "IA" + "IOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
            ("asia_suffix", "AS" + "IA" + "IOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
            ("lagk_at_suffix", "lagk_" + "at_" + ("a1b2c3d4" * 5), "a1b2c3d4" * 5),
            ("lagk_rt_suffix", "lagk_" + "rt_" + ("deadbeef" * 5), "deadbeef" * 5),
        ):
            for sample in (f"{tok}ZZZZ", f"AAAA{tok}ZZZZ"):
                red = cfg.redact_secrets(sample)
                self.assertEqual(red, _baseline_redact_unoptimized(sample), f"{label} baseline drift")
                self.assertNotIn(body, red, f"{label} leaked body: {red!r}")
                self.assertTrue(red.endswith("ZZZZ"), f"{label} should preserve non-token suffix: {red!r}")
                self.assertTrue(cfg.has_raw_secret(sample))
                self.assertFalse(cfg.has_raw_secret(red), f"{label} not idempotent: {red!r}")

        # 3. Backward compatibility: bare sk- and sk-proj without second hyphen
        for sample in (
            "key=" + "sk-" + "AbCdEf0123456789GhIjKlMnOp",
            "key=" + "sk-" + "proj" + "AbCdEf0123456789GhIjKlMnOp",
        ):
            red = cfg.redact_secrets(sample)
            self.assertIn("[REDACTED_SECRET]", red)
            self.assertFalse(cfg.has_raw_secret(red))

        # 4. JSON escaped quotes \" across all 6 KV/header rules without swallowing sibling fields
        escaped_kv_cases: list[tuple[str, str, str, str]] = [
            (
                "generic_escaped",
                r'{\"MY_API_' + r'KEY\": \"superSecretValue123456\", \"ok\": 1}',
                "superSecretValue123456",
                r'\"ok\": 1',
            ),
            (
                "generic_mixed_quotes",
                '{"MY_API_' + 'KEY": \\"superSecretValue123456\\", "ok": 1}',
                "superSecretValue123456",
                '"ok": 1',
            ),
            (
                "generic_two_fields",
                r'{\"MY_API_' + r'KEY\": \"superSecretValue123456\", \"OTHER_' + r'SECRET\": \"anotherSecretVal9876\", \"ok\": 1}',
                "anotherSecretVal9876",
                r'\"ok\": 1',
            ),
            (
                "x_api_key_escaped",
                r'{\"x-api-' + r'key\": \"superSecretValue123456\", \"ok\": 1}',
                "superSecretValue123456",
                r'\", \"ok\": 1}',
            ),
            (
                "cookie_escaped",
                r'{\"Coo' + r'kie\": \"sessionid=abcdef1234567890\", \"ok\": 1}',
                "sessionid=abcdef1234567890",
                r'\", \"ok\": 1}',
            ),
            (
                "basic_auth_escaped",
                r'{\"Authori' + r'zation\": \"Basic ' + r'dXNlcjpwYXNzd29yZDEyMw==\", \"ok\": 1}',
                "dXNlcjpwYXNzd29yZDEyMw==",
                r'\", \"ok\": 1}',
            ),
            (
                "psid_escaped",
                r'{\"__Sec' + r'ure-1PSID\": \"g.a000abcdefgh1234567890\", \"ok\": 1}',
                "g.a000abcdefgh1234567890",
                r'\", \"ok\": 1}',
            ),
            (
                "cloud_env_escaped",
                r'{\"CF_API_' + r'TOKEN\": \"cf_live_token_abcdef123456\", \"ok\": 1}',
                "cf_live_token_abcdef123456",
                r'\", \"ok\": 1}',
            ),
        ]
        for label, sample, secret_val, sibling in escaped_kv_cases:
            red = cfg.redact_secrets(sample)
            self.assertEqual(red, _baseline_redact_unoptimized(sample), f"{label} baseline drift")
            self.assertNotIn(secret_val, red, f"{label} leaked secret: {red!r}")
            self.assertIn(sibling, red, f"{label} swallowed sibling JSON field: {red!r}")
            self.assertTrue(cfg.has_raw_secret(sample), f"{label} missed by has_raw_secret")
            self.assertFalse(cfg.has_raw_secret(red), f"{label} still flagged after redaction: {red!r}")

        # Already-redacted JSON-escaped values must remain untouched and clean
        already_redacted_escaped = [
            r'{\"MY_API_' + r'KEY\": \"[REDACTED_SECRET]\", \"ok\": 1}',
            r'{\"x-api-' + r'key\": \"[REDACTED_SECRET]\", \"ok\": 1}',
            r'{\"Coo' + r'kie\": \"[REDACTED_SECRET]\", \"ok\": 1}',
            r'{\"Authori' + r'zation\": \"Basic [REDACTED_SECRET]\", \"ok\": 1}',
            r'{\"__Sec' + r'ure-1PSID\": \"[REDACTED_SECRET]\", \"ok\": 1}',
            r'{\"CF_API_' + r'TOKEN\": \"[REDACTED_SECRET]\", \"ok\": 1}',
        ]
        for sample in already_redacted_escaped:
            self.assertFalse(cfg.has_raw_secret(sample), f"Already-redacted flagged: {sample!r}")
            self.assertEqual(cfg.redact_secrets(sample), sample)

        # Earlier token rule inside JSON-escaped KV stays cleanly idempotent
        gh_in_escaped = r'{\"MY_API_' + r'KEY\": \"' + "gh" + "p_" + "AbCdEf0123456789GhIjKlMn" + r'\", \"ok\": 1}'
        gh_red = cfg.redact_secrets(gh_in_escaped)
        self.assertNotIn("AbCdEf0123456789GhIjKlMn", gh_red)
        self.assertIn(r'\"ok\": 1', gh_red)
        self.assertFalse(cfg.has_raw_secret(gh_red))

        # 5. Negative false-positive slug corpus (0 FP on dated kebab/snake identifiers)
        benign_slugs = [
            "task-proj-management-system-1234567890",
            "flask-ant-design-components-1234567890",
            "disk-svcacct-backup-20261213-full",
            "kiosk-proj-demo-environment-1234567890",
            "risk-live-monitor-dashboard-1234567890",
            "desk-test-automation-runner-1234567890",
            "task-proj-release-20261213-prod",
            "flask-ant-design-v5-20261213",
            "foo_github_pat_validator_v2_20261213",
            "foo_github_pat_validator_module_123456",
            "handle_whsec_webhook_event_verification",
            "parse_ghp_export_handler_module_123456",
            "SOMEASIAABCDEFGHIJKLMNOPQ",
            "my_hf_tokenizer_config_loader_v2",
            "my_gsk_model_runner_wrapper_v2",
            "my_npm_package_registry_client_v2",
        ]
        for slug in benign_slugs:
            self.assertEqual(cfg.redact_secrets(slug), slug, f"False positive redaction on slug: {slug!r}")
            self.assertFalse(cfg.has_raw_secret(slug), f"False positive has_raw_secret on slug: {slug!r}")

    def test_12_p0_3_windows_core_env_and_service_ps_hardening(self) -> None:
        from gateway import service as svc
        from gateway.hub import stdio_transport

        required_windows_keys = {
            "SYSTEMROOT",
            "WINDIR",
            "SYSTEMDRIVE",
            "PROGRAMDATA",
            "ALLUSERSPROFILE",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "HOMEDRIVE",
            "HOMEPATH",
            "PUBLIC",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PROGRAMW6432",
            "COMMONPROGRAMFILES",
            "COMMONPROGRAMFILES(X86)",
            "COMSPEC",
            "PATH",
            "PATHEXT",
            "TEMP",
            "TMP",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "OS",
            "COMPUTERNAME",
            "USERNAME",
        }
        self.assertIsInstance(cfg.WINDOWS_CORE_ENV_KEYS, frozenset)
        self.assertTrue(
            required_windows_keys.issubset(cfg.WINDOWS_CORE_ENV_KEYS),
            f"Missing canonical Windows env keys: {required_windows_keys - cfg.WINDOWS_CORE_ENV_KEYS}",
        )
        self.assertTrue(
            cfg.WINDOWS_CORE_ENV_KEYS.issubset(stdio_transport._FALLBACK_SAFE_ENV_KEYS),
            f"stdio_transport missing Windows core env keys: "
            f"{cfg.WINDOWS_CORE_ENV_KEYS - stdio_transport._FALLBACK_SAFE_ENV_KEYS}",
        )

        # service._run_ps prepends $ProgressPreference = 'SilentlyContinue'; and cleans CLIXML stderr
        captured_cmds: list[list[str]] = []
        clixml_err = (
            "#< CLIXML\n"
            '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
            '<Obj S="progress" RefId="0"><MS><S N="Activity">Preparing modules</S></MS></Obj>'
            '<S S="Error">Access denied registering task._x000D__x000A_</S>'
            "</Objs>"
        )

        def _fake_subproc_run(cmd, **kwargs):
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=clixml_err)

        with tempfile.TemporaryDirectory() as td:
            with patch.object(svc.subprocess, "run", side_effect=_fake_subproc_run):
                ok_inst, msg_inst = svc.install_windows_task(Path(td), task_name="LAGK-Test-Task")
                ok_uninst, msg_uninst = svc.uninstall_windows_task(task_name="LAGK-Test-Task")

        self.assertFalse(ok_inst)
        self.assertFalse(ok_uninst)
        self.assertEqual(len(captured_cmds), 2)
        for cmd in captured_cmds:
            self.assertIn("-Command", cmd)
            script_arg = cmd[cmd.index("-Command") + 1]
            self.assertTrue(
                script_arg.startswith("$ProgressPreference = 'SilentlyContinue';"),
                f"Expected $ProgressPreference guard at start of PS script, got: {script_arg[:80]!r}",
            )
        for err_msg in (msg_inst, msg_uninst):
            self.assertNotIn("CLIXML", err_msg)
            self.assertNotIn("<Objs", err_msg)
            self.assertIn("Access denied registering task.", err_msg)


if __name__ == "__main__":
    unittest.main()
