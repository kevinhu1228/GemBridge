#!/usr/bin/env python3
"""
Smart test/build log compactor and atomic inline verification runner for GemBridge v0.8.0+.

Zero external dependencies (Python 3.11+ stdlib + internal gateway modules).
- `compact_command_output`: Framework-aware high-signal extraction for pytest, unittest,
  tsc/npm/bun (Vitest/Jest), go test, cargo check/test, and generic CLI output.
- `validate_verify_spec` / `run_inline_verify`: Pre-validates and executes an inline
  verification command inside `files_patch` / `files_patch_multi` using the gateway's
  existing PathJail and exec_policy guardrails (supporting both `power` and `standard` profiles).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
from typing import Any

from . import code_tools, exec_policy
from .context import GatewayContext
from .security import (
    GatewayPermissionError,
    _format_display_rel,
    _get_mount_mode,
    resolve_workspace_path_with_root,
)

MAX_VERIFY_CMD_CHARS = 2048
MAX_COMPACT_OUTPUT_CHARS = 4000
MEDIUM_NOISE_AUTO_COMPACT_MIN_CHARS = 2500
MEDIUM_NOISE_MIN_SAVED_PCT = 25.0
_SHELL_META_RE = re.compile(r"[;&|<>`$()\r\n\x00]")

_C1_CSI_RE = re.compile(r"\x9b[0-9;?]*[ -/]*[@-~]")
_BACKSPACE_OVERSTRIKE_RE = re.compile(r"[^\n\x08]\x08")
_CTRL_NOISE_RE = re.compile(r"[\x07\x08\x0c\x7f]")

# Standalone ASCII / Unicode progress bars emitted line-by-line when stdout/stderr is a pipe.
_PROGRESS_BAR_LINE_RE = re.compile(
    r"^\s*(?:"
    r"[━╸╺─█▉▊▋▌▍▎▏░▒▓]{6,}(?:\s+[\d./]+\s*(?:[kKmMgGtT]?i?B|%|it/s|B/s|s|eta\b).*)?"
    r"|(?:[^\n|]{1,80}:\s*)?\d{1,3}%\|[█▉▊▋▌▍▎▏░▒▓#=\- >]{4,}\|.*"
    r"|\[[#=\->.\s]{8,}\]\s*\d{1,3}(?:\.\d+)?%.*"
    r"|\d+[kKmMgG]?\s+(?:\.{5,}\s+)+\d{1,3}%\s+.*"
    r"|Progress:\s+resolved\s+\d+.*(?<!done)"
    r")\s*$"
)
_SPINNER_FRAME_LINE_RE = re.compile(
    r"^\s*(?:[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]|\[[|/\-\\]\])\s+(.+?)\s*$"
)
_CODE_OR_TRACE_PREFIX_RE = re.compile(
    r"^\s*(?:File \"|Traceback |at |\d+\s*\||[+\-?]\s|@@ |diff --git |E\s+|>\s+)"
)

_GIT_COMMIT_HDR_RE = re.compile(r"^commit ([0-9a-f]{7,40})(?:\s+\(([^)]*)\))?\s*$")
_GIT_DIFF_HUNK_RE = re.compile(r"(?m)^(?:diff --git |@@ -\d+)")
_GIT_STAT_SUMMARY_RE = re.compile(
    r"^\s*(\d+)\s+files?\s+changed(?:,\s*(\d+)\s+insertions?\(\+\))?(?:,\s*(\d+)\s+deletions?\(-\))?\s*$"
)
_MONTH_MAP: dict[str, str] = {
    "jan": "01",
    "feb": "02",
    "mar": "03",
    "apr": "04",
    "may": "05",
    "jun": "06",
    "jul": "07",
    "aug": "08",
    "sep": "09",
    "oct": "10",
    "nov": "11",
    "dec": "12",
}

_PKG_INSTALL_SIGNAL_RE = re.compile(
    r"(?m)^(?:"
    r"Collecting \S+"
    r"|Requirement already satisfied: \S+"
    r"|Installing collected packages:"
    r"|Successfully installed \S+"
    r"|(?:Resolved|Prepared|Installed|Audited) \d+ packages? in [0-9.]+m?s"
    r"|added \d+ packages?(?:, and audited \d+ packages?)? in [0-9.]+"
    r"|up to date, audited \d+ packages? in [0-9.]+"
    r"|Packages:\s+\+\d+"
    r")"
)
_MEDIUM_NOISE_SHELL_CMD_RE = re.compile(
    r"(?:^|[;&|\n])\s*(?:&\s*)?"
    r"(?:"
    r"git(?:\.exe)?\s+(?:(?:--no-pager|--no-optional-locks|-P|-C[^\s;&|]+|(?:-C|-c)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+))\s+)*log(?:\s|$)"
    r"|(?:(?:python|python3|py)(?:\.exe)?\s+-m\s+)?pip3?(?:\.exe)?\s+install\b"
    r"|uv(?:\.exe)?\s+(?:pip\s+install|sync|add)\b"
    r"|(?:npm|pnpm|yarn|bun)(?:\.(?:cmd|exe|bat))?\s+(?:install|i|ci|add)\b"
    r"|poetry(?:\.exe)?\s+(?:install|add|update)\b"
    r"|cargo(?:\.exe)?\s+(?:build|check|test|clippy)\b"
    r")",
    re.IGNORECASE,
)


def has_terminal_progress_noise(raw: str) -> bool:
    """Return True when `raw` carries ANSI/C1 escapes, CR overwrites, progress bars, or spinner spam."""
    if not raw:
        return False
    if "\x1b" in raw or "\x9b" in raw or "\x08" in raw:
        return True
    norm_cr = raw.replace("\r\n", "\n")
    if "\r" in norm_cr:
        return True
    spinner_hits = 0
    bar_hits = 0
    for ln in norm_cr.split("\n"):
        if _PROGRESS_BAR_LINE_RE.match(ln):
            bar_hits += 1
            if bar_hits >= 2:
                return True
        elif _SPINNER_FRAME_LINE_RE.match(ln):
            spinner_hits += 1
            if spinner_hits >= 3:
                return True
    return False


def _strip_extra_terminal_escapes(text: str) -> str:
    out = code_tools.clean_terminal_output(text)
    if "\x9b" in out:
        out = _C1_CSI_RE.sub("", out)
    if "\x08" in out:
        prev = None
        while out != prev and "\x08" in out:
            prev = out
            out = _BACKSPACE_OVERSTRIKE_RE.sub("", out)
    if any(c in out for c in ("\x07", "\x08", "\x0c", "\x7f")):
        out = _CTRL_NOISE_RE.sub("", out)
    return out


def _clean_lines(raw: str) -> list[str]:
    if not raw:
        return []
    cleaned = _strip_extra_terminal_escapes(raw)
    raw_lines = [ln.rstrip() for ln in cleaned.replace("\r\n", "\n").replace("\r", "\n").split("\n")]

    # Pass 1: Drop standalone ASCII/Unicode progress bars and collapse multi-line spinner frame runs.
    stage1: list[str] = []
    pending_spinner: str | None = None
    spinner_run_count = 0
    for ln in raw_lines:
        if _PROGRESS_BAR_LINE_RE.match(ln):
            continue
        m_sp = _SPINNER_FRAME_LINE_RE.match(ln)
        if m_sp is not None:
            pending_spinner = m_sp.group(1).strip()
            spinner_run_count += 1
            continue
        if pending_spinner is not None:
            # Emit collapsed final spinner message only if it was a single status line not echoed next
            if spinner_run_count == 1 and pending_spinner and pending_spinner not in ln:
                stage1.append(pending_spinner)
            pending_spinner = None
            spinner_run_count = 0
        stage1.append(ln)
    if pending_spinner is not None and spinner_run_count == 1:
        stage1.append(pending_spinner)

    # Pass 2: Collapse runs of >=3 identical consecutive non-empty non-code/non-trace noise lines.
    out_lines: list[str] = []
    i = 0
    n = len(stage1)
    while i < n:
        cur = stage1[i]
        s = cur.strip()
        if not s or _BANNER_LINE_RE.match(s) or _CODE_OR_TRACE_PREFIX_RE.match(cur):
            out_lines.append(cur)
            i += 1
            continue
        j = i + 1
        while j < n and stage1[j] == cur:
            j += 1
        run_len = j - i
        if run_len >= 3:
            out_lines.append(f"{cur} [x{run_len}]")
        else:
            out_lines.extend(stage1[i:j])
        i = j
    return out_lines


def _detect_framework(tool: str, combined: str) -> str:
    t = (tool or "").strip().lower()
    if (
        re.search(r"(?m)^commit [0-9a-f]{7,40}(?:\s+\([^)]*\))?\s*$", combined)
        and re.search(r"(?m)^(?:Author|Date|Merge):\s+", combined)
        and not _GIT_DIFF_HUNK_RE.search(combined)
    ):
        return "git_log"
    if (
        t == "pytest"
        or "=== test session starts ===" in combined
        or re.search(r"(?m)^=+ .*passed.* in [0-9.]+s =+$", combined)
        or re.search(r"(?m)^\d+\s+(?:passed|failed|error|errors|skipped)\b.*\bin\s+[0-9.]+s\b", combined)
    ):
        return "pytest"
    if t == "go_test" or re.search(r"(?m)^(ok|\?|FAIL)\s+\S+\s+([0-9.]+s|\(cached\))", combined) or "--- FAIL:" in combined:
        return "go_test"
    if (
        t == "cargo_check"
        or re.search(r"(?m)^\s*(Compiling|Checking|Finished)\s+\S+", combined)
        or re.search(r"(?m)^error\[E\d+\]:", combined)
    ):
        return "cargo"
    if re.search(r"(?m)^Ran \d+ tests? in [0-9.]+s$", combined):
        return "unittest"
    if re.search(r"(?m)error TS\d+:", combined):
        return "tsc"
    if t in ("npm_test", "bun_test") or re.search(r"(?m)^\s*(FAIL|PASS)\s+\S+", combined):
        return "npm"
    if _PKG_INSTALL_SIGNAL_RE.search(combined):
        return "pkg_install"
    return "generic"


def is_medium_noise_auto_compact_candidate(
    tool: str,
    command_or_args: str | list[str] | tuple[str, ...],
    stdout: str,
    stderr: str,
) -> bool:
    """
    Return True when a 2.5 KB..12 KB output on a host WITHOUT `rtk` comes from a known high-noise
    command (`git log`, package install, allowlisted test/build runner, or progress-bar spam).

    Preserves 100% lossless behavior on clean generic script outputs (<12 KB), short outputs (<2.5 KB),
    and lossless commands (`git diff/show/blame/grep/status/ls-files`, `git log -p`, `rg`).
    """
    out_s = stdout or ""
    err_s = stderr or ""
    total = len(out_s) + len(err_s)
    if total < MEDIUM_NOISE_AUTO_COMPACT_MIN_CHARS:
        return False
    combined = f"{out_s}\n{err_s}"
    if _GIT_DIFF_HUNK_RE.search(combined):
        return False

    t = (tool or "").strip().lower()
    if t in ("pytest", "go_test", "cargo_check", "npm_test", "bun_test"):
        return True
    if t == "git":
        args_list = list(command_or_args) if isinstance(command_or_args, (list, tuple)) else []
        for tok in args_list:
            s_tok = str(tok).strip().lower()
            if s_tok in ("-p", "--patch", "-u", "--raw") or str(tok).strip().startswith("-L"):
                return False
        fw_git = _detect_framework("git", combined)
        return fw_git == "git_log"

    if isinstance(command_or_args, str) and _MEDIUM_NOISE_SHELL_CMD_RE.search(command_or_args):
        low_cmd = command_or_args.lower()
        if "git" in low_cmd and "log" in low_cmd and re.search(r"(?:^|\s)(?:-p|--patch|-L|--raw)(?:\s|$)", command_or_args):
            return False
        return True

    return has_terminal_progress_noise(combined)


_REDACTED_MARKER_RE = exec_policy._REDACTED_MARKER_RE


def _safe_trim_head_strict(text: str, max_len: int) -> str:
    """Trim `text` from the start to <= `max_len` without ever slicing inside a `[REDACTED...]` marker."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    cut = max_len
    win_start = max(0, cut - 40)
    win_end = min(len(text), cut + 40)
    for m in _REDACTED_MARKER_RE.finditer(text, win_start, win_end):
        if m.start() < cut < m.end():
            cut = m.start()
            break
    return text[:cut]


def _safe_trim_tail_strict(text: str, max_len: int) -> str:
    """Trim `text` from the end to <= `max_len` without ever slicing inside a `[REDACTED...]` marker."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    start = len(text) - max_len
    win_start = max(0, start - 40)
    win_end = min(len(text), start + 40)
    for m in _REDACTED_MARKER_RE.finditer(text, win_start, win_end):
        if m.start() < start < m.end():
            start = m.end()
            break
    return text[start:]


def _cap_line(line: str, limit: int) -> str:
    """Cap a single line strictly to <= `limit` chars without slicing `[REDACTED...]` markers."""
    if limit <= 0:
        return ""
    if len(line) <= limit:
        return line
    suffix = "... [line compacted]"
    if limit <= len(suffix) + 8:
        short_suf = "..."
        if limit <= len(short_suf):
            return _safe_trim_head_strict(line, limit)
        head = _safe_trim_head_strict(line, limit - len(short_suf))
        return (head + short_suf) if head else _safe_trim_head_strict(line, limit)
    head = _safe_trim_head_strict(line, limit - len(suffix))
    return (head + suffix) if head else _safe_trim_head_strict(line, limit)


def _split_single_line_bounded(line: str, max_chars: int) -> str:
    """Split a single mega-line internally into redaction-safe head + marker + tail strictly <= `max_chars`."""
    if max_chars <= 0:
        return ""
    if len(line) <= max_chars:
        return line
    max_digits = len(str(len(line)))
    if max_chars >= 200:
        worst_marker = f" ... [{'9' * max_digits} chars omitted] ... "
        fmt: str | None = " ... [{} chars omitted] ... "
    elif max_chars >= 60:
        worst_marker = f" ... [{'9' * max_digits} omitted] ... "
        fmt = " ... [{} omitted] ... "
    else:
        worst_marker = " ... "
        fmt = None
    if len(worst_marker) >= max_chars - 8:
        return _safe_trim_tail_strict(line, max_chars)
    avail = max_chars - len(worst_marker)
    head_budget = max(1, int(avail * 0.45))
    tail_budget = avail - head_budget
    head_part = _safe_trim_head_strict(line, head_budget)
    tail_part = _safe_trim_tail_strict(line, tail_budget)
    omitted = max(0, len(line) - len(head_part) - len(tail_part))
    if omitted == 0:
        return _safe_trim_head_strict(line, max_chars)
    marker = fmt.format(omitted) if fmt is not None else worst_marker
    out = head_part + marker + tail_part
    if len(out) > max_chars:
        return _safe_trim_tail_strict(line, max_chars)
    return out


def _join_head_tail_bounded(
    lines: list[str],
    max_chars: int,
    *,
    head_ratio: float = 0.35,
    max_head_lines: int | None = None,
    max_tail_lines: int | None = None,
    marker_hint: str = "; pass compact=false for full output",
) -> str:
    """Join lines with guaranteed tail priority, per-line mega-line caps, and strict `len(out) <= max_chars`.

    Invariants:
    - `len(out) <= max_chars` unconditionally (worst-case marker length reserved upfront).
    - Tail fills first (`>=50%` on pass / `>=45%` on fail), spilling unused budget to head.
    - Single mega-line splits internally into head + marker + tail.
    - `[REDACTED...]` markers are never sliced mid-marker.
    """
    if not lines or max_chars <= 0:
        return ""
    if len(lines) == 1:
        return _split_single_line_bounded(lines[0], max_chars).strip()

    line_cap_triggered = (
        max_head_lines is not None
        and max_tail_lines is not None
        and len(lines) > (max_head_lines + max_tail_lines)
    )
    if not line_cap_triggered:
        full_text = "\n".join(lines).strip()
        if len(full_text) <= max_chars:
            return full_text

    n = len(lines)
    max_digits = len(str(n))

    def _make_marker(omitted_count: int) -> str:
        if max_chars >= 400 and marker_hint:
            return f"... [{omitted_count} middle lines omitted{marker_hint}] ..."
        if max_chars >= 120:
            return f"... [{omitted_count} lines omitted] ..."
        return "... [compacted]"

    worst_marker = _make_marker(int("9" * max_digits))
    marker_reserve = len(worst_marker) + 2
    avail = max_chars - marker_reserve
    if avail <= 20:
        return _cap_line(lines[-1], max_chars).strip()

    clamped_head_ratio = max(0.0, min(0.55, float(head_ratio)))
    head_budget = int(avail * clamped_head_ratio)
    tail_budget = avail - head_budget

    # Fill TAIL first backward from lines[-1], reserving line 0 for head when budget permits
    tail_rev: list[str] = []
    tail_used = 0
    tail_limit_n = max_tail_lines if max_tail_lines is not None else n
    min_tail_i = 1 if (n >= 2 and head_budget >= 20 and (max_head_lines is None or max_head_lines > 0)) else 0
    tail_start_idx = n
    per_line_tail_cap = min(600, max(40, tail_budget // 2))

    for i in range(n - 1, min_tail_i - 1, -1):
        if len(tail_rev) >= tail_limit_n:
            break
        raw_ln = lines[i]
        sep = 1 if tail_rev else 0
        rem_tail = tail_budget - tail_used - sep
        if rem_tail <= 0:
            break
        if not tail_rev:
            cap_last = min(tail_budget, per_line_tail_cap) if (n > 2 and tail_limit_n > 1 and tail_budget >= 200) else tail_budget
            ln = _cap_line(raw_ln, min(rem_tail, cap_last))
            if not ln:
                ln = _safe_trim_tail_strict(raw_ln, rem_tail)
            if ln:
                tail_rev.append(ln)
                tail_used += len(ln)
                tail_start_idx = i
            continue
        capped = _cap_line(raw_ln, per_line_tail_cap)
        if len(capped) <= rem_tail:
            tail_rev.append(capped)
            tail_used += sep + len(capped)
            tail_start_idx = i
        else:
            if rem_tail >= 24:
                part = _cap_line(raw_ln, rem_tail)
                if part:
                    tail_rev.append(part)
                    tail_used += sep + len(part)
                    tail_start_idx = i
            break

    tail_out = list(reversed(tail_rev))

    # Spill any unused tail budget into head
    tail_unused = max(0, tail_budget - tail_used)
    head_budget += tail_unused

    head_out: list[str] = []
    head_used = 0
    head_limit_n = max_head_lines if max_head_lines is not None else tail_start_idx
    per_line_head_cap = min(600, max(40, head_budget // 2))

    for i in range(0, tail_start_idx):
        if len(head_out) >= head_limit_n:
            break
        raw_ln = lines[i]
        sep = 1 if head_out else 0
        rem_head = head_budget - head_used - sep
        if rem_head <= 0:
            break
        capped = _cap_line(raw_ln, per_line_head_cap)
        if len(capped) <= rem_head:
            head_out.append(capped)
            head_used += sep + len(capped)
        else:
            if rem_head >= 24 or not head_out:
                part = _cap_line(raw_ln, rem_head)
                if part:
                    head_out.append(part)
                    head_used += sep + len(part)
            break

    omitted = tail_start_idx - len(head_out)
    if omitted <= 0:
        out = "\n".join([*head_out, *tail_out]).strip()
    else:
        marker = _make_marker(omitted)
        if head_out and tail_out:
            out = "\n".join([*head_out, marker, *tail_out]).strip()
        elif tail_out:
            cand = "\n".join([marker, *tail_out]).strip()
            out = cand if len(cand) <= max_chars else "\n".join(tail_out).strip()
        else:
            cand = "\n".join([*head_out, marker]).strip()
            out = cand if len(cand) <= max_chars else "\n".join(head_out).strip()

    if len(out) > max_chars:
        out = _safe_trim_tail_strict(out, max_chars).strip()
    return out


def _join_bounded(lines: list[str], max_chars: int) -> str:
    if not lines or max_chars <= 0:
        return ""
    if len(lines) == 1:
        return _split_single_line_bounded(lines[0], max_chars).strip()
    per_line_cap = min(600, max(80, max_chars // 2))
    out: list[str] = []
    total = 0
    for ln in lines:
        capped = _cap_line(ln, per_line_cap)
        sep = 1 if out else 0
        if total + sep + len(capped) > max_chars:
            rem = max_chars - total - sep
            if rem > 40:
                part = _cap_line(ln, rem)
                if part:
                    out.append(part)
            break
        out.append(capped)
        total += sep + len(capped)
    return "\n".join(out).strip()


_PY_EXC_LINE_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Exit|Interrupt|Warning)(?::|\s|$)"
)
_CARET_LINE_RE = re.compile(r"^[\s~^]+$")
_BANNER_LINE_RE = re.compile(r"^[-=_]{4,}$")


def _compact_pytest(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        # Keep summary footer lines (e.g. "39 passed in 7.12s") and any warning count.
        kept = [
            ln for ln in non_empty
            if re.search(r"\b(passed|skipped|xfailed|xpassed|warnings? summary|no tests ran)\b", ln, re.I)
            and not ln.startswith("collecting ")
        ]
        if not kept:
            kept = non_empty[-4:]
        return _join_head_tail_bounded(kept[-6:], max_chars, head_ratio=0.35, marker_hint="")

    # Failure: separate body (failure details + captured tracebacks) from short test summary info
    # so we can reserve up to 1,500 chars at the tail for the summary without truncating it off.
    body_kept: list[str] = []
    summary_kept: list[str] = []
    in_short_summary = False
    in_traceback = False
    tb_indent = 0
    tb_lines = 0
    expect_code_after_file = False
    pending_captured_hdr: str | None = None

    for ln in non_empty:
        s = ln.strip()
        if "short test summary info" in s.lower():
            in_short_summary = True
            in_traceback = False
            expect_code_after_file = False
            pending_captured_hdr = None
            summary_kept.append(ln)
            continue
        if in_short_summary:
            summary_kept.append(ln)
            continue

        if re.match(r"^-{3,}\s+Captured\s+.+\s+-{3,}$", s, re.I):
            in_traceback = False
            expect_code_after_file = False
            pending_captured_hdr = ln
            continue

        if s.startswith("Traceback (most recent call last):"):
            if pending_captured_hdr is not None:
                body_kept.append(pending_captured_hdr)
                pending_captured_hdr = None
            in_traceback = True
            tb_indent = len(ln) - len(ln.lstrip())
            tb_lines = 0
            expect_code_after_file = False
            body_kept.append(ln)
            continue

        if in_traceback:
            if re.match(r"^[-=_]{4,}.*[-=_]{4,}$", s) or _BANNER_LINE_RE.match(s):
                in_traceback = False
            else:
                body_kept.append(ln)
                tb_lines += 1
                cur_indent = len(ln) - len(ln.lstrip())
                if (
                    cur_indent <= tb_indent
                    and not s.startswith(("During handling of the above", "The above exception was the direct cause"))
                    and (_PY_EXC_LINE_RE.match(s) or tb_lines >= 60)
                ):
                    in_traceback = False
                elif tb_lines >= 80:
                    in_traceback = False
                continue

        if expect_code_after_file:
            expect_code_after_file = False
            if ln.startswith((" ", "\t")) and not s.startswith(('File "', "FAILED ", "ERROR ", "Traceback ")):
                body_kept.append(ln)
                continue

        if re.match(r"^=+ .*(failed|error|passed).* =+$", s, re.I):
            pending_captured_hdr = None
            # Final pytest status footer belongs with summary if not already in short summary
            summary_kept.append(ln)
            continue

        if (
            s.startswith(("FAILED ", "ERROR ", "E   ", "AssertionError", "> "))
            or re.match(r"^_{3,}\s+.+\s+_{3,}$", s)
            or (re.search(r"\.py:\d+:", s) and "site-packages" not in s and "_pytest" not in s)
        ):
            if pending_captured_hdr is not None and not re.match(r"^_{3,}\s+.+\s+_{3,}$", s):
                body_kept.append(pending_captured_hdr)
            pending_captured_hdr = None
            body_kept.append(ln)
            continue

        if s.startswith('File "') and "site-packages" not in s and "_pytest" not in s:
            if pending_captured_hdr is not None:
                body_kept.append(pending_captured_hdr)
                pending_captured_hdr = None
            body_kept.append(ln)
            expect_code_after_file = True
            continue

    if not body_kept and not summary_kept:
        return _join_head_tail_bounded(non_empty[-30:], max_chars, head_ratio=0.45, marker_hint="")

    if summary_kept:
        summary_reserve = min(max_chars, min(1500, max(120, max_chars // 2)))
        summary_text = _join_head_tail_bounded(summary_kept, summary_reserve, head_ratio=0.35, marker_hint="")
        if not body_kept:
            return _join_head_tail_bounded(summary_kept, max_chars, head_ratio=0.35, marker_hint="")
        body_budget = max_chars - len(summary_text) - 1
        if body_budget > 40:
            body_text = _join_head_tail_bounded(body_kept, body_budget, head_ratio=0.55, marker_hint="")
            if body_text:
                return f"{body_text}\n{summary_text}".strip()
        return summary_text

    return _join_head_tail_bounded(body_kept, max_chars, head_ratio=0.55, marker_hint="")


def _compact_unittest(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [ln for ln in non_empty if re.match(r"^(Ran \d+ tests?|OK\b)", ln.strip())]
        return _join_head_tail_bounded(kept or non_empty[-4:], max_chars, head_ratio=0.35, marker_hint="")

    body_kept: list[str] = []
    footer_kept: list[str] = []
    expect_code_after_file = False
    expect_caret_after_code = False
    in_diff_block = False

    for ln in non_empty:
        s = ln.strip()

        if _BANNER_LINE_RE.match(s):
            expect_code_after_file = False
            expect_caret_after_code = False
            in_diff_block = False
            continue

        if s.startswith(("Ran ", "FAILED (")) or s == "FAILED":
            expect_code_after_file = False
            expect_caret_after_code = False
            in_diff_block = False
            footer_kept.append(ln)
            continue

        if expect_code_after_file:
            expect_code_after_file = False
            if (
                ln.startswith((" ", "\t"))
                and not s.startswith(('File "', "FAIL:", "ERROR:", "FAILED ", "Traceback "))
            ):
                body_kept.append(ln)
                expect_caret_after_code = True
                continue

        if expect_caret_after_code:
            expect_caret_after_code = False
            if _CARET_LINE_RE.match(ln):
                body_kept.append(ln)
                continue

        if in_diff_block:
            if (
                ln.startswith(("- ", "+ ", "? "))
                or ln in ("-", "+", "?")
                or s.startswith(("First differing", "Diff ", "Extra ", "Missing ", "Lists differ", "Dicts differ", "Tuples differ"))
                or (ln.startswith("  ") and not s.startswith(('File "', "Traceback ")))
            ):
                body_kept.append(ln)
                continue
            in_diff_block = False

        if s.startswith(('File "')) and "unittest" not in s and "site-packages" not in s:
            body_kept.append(ln)
            expect_code_after_file = True
            continue

        if (
            s.startswith(("FAIL:", "ERROR:", "FAILED ", "Traceback (most recent call last):"))
            or s.startswith(("AssertionError", "ValueError", "TypeError", "RuntimeError"))
            or _PY_EXC_LINE_RE.match(s)
        ):
            body_kept.append(ln)
            if s.startswith("AssertionError") or _PY_EXC_LINE_RE.match(s):
                in_diff_block = True
            continue

        if ln.startswith(("- ", "+ ", "? ")) and not _BANNER_LINE_RE.match(s):
            body_kept.append(ln)
            in_diff_block = True

    if not body_kept and not footer_kept:
        return _join_head_tail_bounded(non_empty[-30:], max_chars, head_ratio=0.45, marker_hint="")

    if footer_kept:
        footer_reserve = min(max_chars, min(240, max(80, max_chars // 4)))
        footer_text = _join_head_tail_bounded(footer_kept, footer_reserve, head_ratio=0.35, marker_hint="")
        if not body_kept:
            return _join_head_tail_bounded(footer_kept, max_chars, head_ratio=0.35, marker_hint="")
        body_budget = max_chars - len(footer_text) - 1
        if body_budget > 40:
            body_text = _join_head_tail_bounded(body_kept, body_budget, head_ratio=0.55, marker_hint="")
            if body_text:
                return f"{body_text}\n{footer_text}".strip()
        return footer_text

    return _join_head_tail_bounded(body_kept, max_chars, head_ratio=0.55, marker_hint="")


def _compact_go_test(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [ln for ln in non_empty if ln.startswith(("ok", "PASS", "?"))]
        return _join_head_tail_bounded(kept or non_empty[-6:], max_chars, head_ratio=0.35, marker_hint="")

    kept = [
        ln for ln in non_empty
        if ln.lstrip().startswith(("--- FAIL:", "FAIL", "panic:", "Error:"))
        or re.search(r"\.go:\d+:", ln)
    ]
    return _join_head_tail_bounded(kept or non_empty[-30:], max_chars, head_ratio=0.55, marker_hint="")


def _compact_cargo(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [
            ln for ln in non_empty
            if ln.lstrip().startswith(("Finished", "test result:", "warning:"))
        ]
        return _join_head_tail_bounded(kept[-8:] or non_empty[-5:], max_chars, head_ratio=0.35, marker_hint="")

    kept: list[str] = []
    for ln in non_empty:
        s = ln.lstrip()
        if s.startswith(("Compiling ", "Checking ", "Downloading ", "Downloaded ", "Updating ", "Fresh ")):
            continue
        if s.startswith(("error", "-->", "|", "=", "test ", "failures:", "thread ")) or re.match(r"^\d+\s*\|", s):
            kept.append(ln)
    return _join_head_tail_bounded(kept or non_empty[-35:], max_chars, head_ratio=0.55, marker_hint="")


def _compact_tsc_or_npm(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [
            ln for ln in non_empty
            if not ln.lstrip().startswith(("> ", "npm warn", "npm notice"))
        ]
        return _join_head_tail_bounded(kept[-8:] or non_empty[-4:], max_chars, head_ratio=0.35, marker_hint="")

    kept: list[str] = []
    for ln in non_empty:
        s = ln.strip()
        if s.startswith(("> ", "npm warn", "npm notice")):
            continue
        if (
            "error TS" in s
            or s.startswith(("FAIL ", "✕", "×", "AssertionError", "Expected", "Received", "Error:", "TypeError:", "ReferenceError:", "Test Files", "Tests "))
            or re.search(r"\.(ts|tsx|js|jsx|mjs|cjs)[:(]\d+", s)
        ):
            kept.append(ln)
    return _join_head_tail_bounded(kept or non_empty[-35:], max_chars, head_ratio=0.55, marker_hint="")


def _format_git_date_short(raw_date: str) -> str:
    s = raw_date.strip()
    m_iso = re.match(r"^(\d{4}-\d{2}-\d{2})\b", s)
    if m_iso:
        return m_iso.group(1)
    # Standard Git format: `Tue Dec 22 23:30:19 2026 +0800`
    m_git = re.match(r"^[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+[\d:]+\s+(\d{4})\b", s)
    if m_git:
        mm = _MONTH_MAP.get(m_git.group(1).lower(), "")
        if mm:
            return f"{m_git.group(3)}-{mm}-{int(m_git.group(2)):02d}"
    # RFC2822 format: `Tue, 22 Dec 2026 23:30:19 +0800`
    m_rfc = re.match(r"^(?:[A-Za-z]{3},\s+)?(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\b", s)
    if m_rfc:
        mm = _MONTH_MAP.get(m_rfc.group(2).lower(), "")
        if mm:
            return f"{m_rfc.group(3)}-{mm}-{int(m_rfc.group(1)):02d}"
    return s[:10]


def _compact_git_log(lines: list[str], exit_code: int, max_chars: int) -> str:
    """Distill verbose multi-commit `git log` into 1 crisp summary line per commit without dropping commits."""
    if exit_code != 0:
        return _compact_generic(lines, exit_code, max_chars)

    entries: list[str] = []
    cur_sha = ""
    cur_refs = ""
    cur_author = ""
    cur_date = ""
    cur_subject = ""
    cur_stat = ""
    in_headers = False

    def _flush_commit() -> None:
        if not cur_sha:
            return
        sha_short = cur_sha[:10]
        ref_part = f" ({cur_refs})" if cur_refs else ""
        meta_parts = [p for p in (cur_date, cur_author) if p]
        meta_str = f" [{' '.join(meta_parts)}]" if meta_parts else ""
        subj = cur_subject or "(no message)"
        stat_str = f" ({cur_stat})" if cur_stat else ""
        entries.append(f"{sha_short}{ref_part}{meta_str}: {subj}{stat_str}")

    for ln in lines:
        m_hdr = _GIT_COMMIT_HDR_RE.match(ln.strip())
        if m_hdr is not None:
            _flush_commit()
            cur_sha = m_hdr.group(1)
            cur_refs = (m_hdr.group(2) or "").strip()
            cur_author = ""
            cur_date = ""
            cur_subject = ""
            cur_stat = ""
            in_headers = True
            continue
        if not cur_sha:
            continue
        if in_headers:
            if not ln.strip():
                in_headers = False
                continue
            if ln.startswith("Author:"):
                raw_a = ln[len("Author:") :].strip()
                cur_author = raw_a.split("<", 1)[0].strip() or raw_a
                continue
            if ln.startswith("Date:"):
                cur_date = _format_git_date_short(ln[len("Date:") :])
                continue
            if ln.startswith("Merge:"):
                continue
            in_headers = False

        s = ln.strip()
        if not s:
            continue
        m_stat = _GIT_STAT_SUMMARY_RE.match(s)
        if m_stat is not None:
            files_n = m_stat.group(1)
            ins_n = m_stat.group(2) or "0"
            del_n = m_stat.group(3) or "0"
            cur_stat = f"{files_n}f +{ins_n}/-{del_n}"
            continue
        if not cur_subject and (ln.startswith("    ") or ln.startswith("\t")):
            cur_subject = s

    _flush_commit()
    if not entries:
        return _compact_generic(lines, exit_code, max_chars)
    return _join_head_tail_bounded(entries, max_chars, head_ratio=0.6, marker_hint="; pass compact=false for full git log")


def _compact_pkg_install(lines: list[str], exit_code: int, max_chars: int) -> str:
    """Compact noisy pip/uv/npm/pnpm/yarn install output while keeping 100% of warnings, errors, and summaries."""
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""

    noise_prefixes = (
        "Downloading ",
        "Using cached ",
        "Getting requirements to build ",
        "Preparing metadata ",
        "Preparing wheel metadata",
        "Building wheel for ",
        "Created wheel for ",
        "Stored in directory:",
        "Installing build dependencies",
    )

    if exit_code != 0:
        kept_fail: list[str] = []
        for ln in non_empty:
            s = ln.strip()
            if s.startswith(noise_prefixes) or s.startswith("Requirement already satisfied:"):
                continue
            kept_fail.append(ln)
        return _join_head_tail_bounded(kept_fail or non_empty[-35:], max_chars, head_ratio=0.45)

    kept_ok: list[str] = []
    satisfied_count = 0
    collecting_count = 0
    uv_pkg_lines: list[str] = []

    for ln in non_empty:
        s = ln.strip()
        if s.startswith("Requirement already satisfied:"):
            satisfied_count += 1
            continue
        if s.startswith("Collecting "):
            collecting_count += 1
            continue
        if s.startswith(noise_prefixes):
            continue
        if "packages are looking for funding" in s or "package is looking for funding" in s or "run `npm fund`" in s:
            continue
        if s.startswith(("npm notice", "pnpm notice")):
            continue
        if re.match(r"^[+~-]\s+[A-Za-z0-9_.-]+==\S+$", s):
            uv_pkg_lines.append(ln)
            continue
        kept_ok.append(ln)

    summary_lines: list[str] = []
    if collecting_count:
        summary_lines.append(f"[collected {collecting_count} packages]")
    if satisfied_count:
        summary_lines.append(f"[{satisfied_count} requirements already satisfied]")
    summary_lines.extend(kept_ok)
    if uv_pkg_lines:
        if len(uv_pkg_lines) <= 10:
            summary_lines.extend(uv_pkg_lines)
        else:
            summary_lines.extend(uv_pkg_lines[:6])
            summary_lines.append(f"  ... [{len(uv_pkg_lines) - 8} more installed package entries] ...")
            summary_lines.extend(uv_pkg_lines[-2:])

    return _join_head_tail_bounded(summary_lines or non_empty[-8:], max_chars, head_ratio=0.4, marker_hint="")


def _compact_generic(lines: list[str], exit_code: int, max_chars: int, raw_combined: str = "") -> str:
    stripped = (raw_combined or "").strip()
    cleaned_joined = "\n".join(lines).strip()
    json_probe = cleaned_joined or stripped
    # Preserve structured JSON payloads (never slice off the top of valid JSON!)
    if json_probe and json_probe[0] in ("{", "["):
        try:
            parsed = json.loads(json_probe)
            minified = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
            if len(minified) <= max_chars:
                return minified
            notice = f"\n... [json truncated: {len(minified)} chars > max_chars={max_chars}; rerun with compact=false]"
            if len(notice) >= max_chars - 20:
                notice = "\n... [json truncated]"
            head_budget = max(0, max_chars - len(notice))
            if head_budget >= 20:
                return _safe_trim_head_strict(minified, head_budget) + notice
            return _safe_trim_head_strict(minified, max_chars)
        except Exception:
            pass

    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        # If ANSI escapes, CR spinners, or progress bars were stripped, prefer cleaned output over raw spam.
        had_noise = has_terminal_progress_noise(raw_combined) or (
            len(cleaned_joined) + 4 < len(stripped) and len(non_empty) < len(stripped.splitlines())
        )
        short_candidate = cleaned_joined if had_noise else stripped
        # Never chop short healthy outputs that already fit comfortably within the budget.
        if short_candidate and len(short_candidate) <= min(max_chars, 2400):
            return short_candidate
        return _join_head_tail_bounded(
            non_empty,
            max_chars,
            head_ratio=0.35,
            max_head_lines=15,
            max_tail_lines=25,
        )

    signal_re = re.compile(r"(error|exception|failed|traceback|assertion|fatal|denied|refused|cannot|invalid)", re.I)
    selected_idx: set[int] = set()
    in_tb = False
    tb_indent = 0
    tb_lines = 0
    for idx, ln in enumerate(non_empty):
        s = ln.strip()
        if s.startswith("Traceback (most recent call last):"):
            in_tb = True
            tb_indent = len(ln) - len(ln.lstrip())
            tb_lines = 0
            selected_idx.add(idx)
            continue
        if in_tb:
            selected_idx.add(idx)
            tb_lines += 1
            cur_indent = len(ln) - len(ln.lstrip())
            if (
                cur_indent <= tb_indent
                and not s.startswith(("During handling of the above", "The above exception was the direct cause"))
                and (_PY_EXC_LINE_RE.match(s) or tb_lines >= 60)
            ):
                in_tb = False
            elif tb_lines >= 80:
                in_tb = False
            continue
        if signal_re.search(ln):
            for k in range(max(0, idx - 1), min(len(non_empty), idx + 2)):
                selected_idx.add(k)
    for idx in range(max(0, len(non_empty) - 10), len(non_empty)):
        selected_idx.add(idx)
    kept = [non_empty[i] for i in sorted(selected_idx)]
    return _join_head_tail_bounded(kept, max_chars, head_ratio=0.55)


def compact_command_output(
    stdout: str,
    stderr: str,
    *,
    tool: str = "",
    exit_code: int = 0,
    max_chars: int = MAX_COMPACT_OUTPUT_CHARS,
) -> dict[str, Any]:
    """
    Distill verbose test/build output into high-signal summary text.
    Pure Python, zero external dependencies, deterministic.
    """
    out_s = stdout or ""
    err_s = stderr or ""
    combined_parts = [p for p in (out_s.strip(), err_s.strip()) if p]
    combined = "\n".join(combined_parts)
    orig_len = len(combined)
    cap = max(300, min(16000, int(max_chars or MAX_COMPACT_OUTPUT_CHARS)))
    fw = _detect_framework(tool, combined)

    if orig_len == 0:
        return {
            "compacted": False,
            "summary": "",
            "original_chars": 0,
            "compacted_chars": 0,
            "saved_pct": 0.0,
            "framework": fw,
        }

    lines = _clean_lines(combined)
    if fw == "git_log":
        summary = _compact_git_log(lines, exit_code, cap)
    elif fw == "pytest":
        summary = _compact_pytest(lines, exit_code, cap)
    elif fw == "unittest":
        summary = _compact_unittest(lines, exit_code, cap)
    elif fw == "go_test":
        summary = _compact_go_test(lines, exit_code, cap)
    elif fw == "cargo":
        summary = _compact_cargo(lines, exit_code, cap)
    elif fw in ("tsc", "npm"):
        summary = _compact_tsc_or_npm(lines, exit_code, cap)
    elif fw == "pkg_install":
        summary = _compact_pkg_install(lines, exit_code, cap)
    else:
        summary = _compact_generic(lines, exit_code, cap, raw_combined=combined)

    if not summary and combined:
        summary = _safe_trim_tail_strict(combined, cap)
    elif len(summary) > cap:
        summary = _safe_trim_tail_strict(summary, cap)
    comp_len = len(summary)
    saved_pct = round(max(0.0, (1.0 - comp_len / orig_len) * 100.0), 1) if orig_len > 0 else 0.0
    compacted = comp_len < orig_len
    return {
        "compacted": compacted,
        "summary": summary,
        "original_chars": orig_len,
        "compacted_chars": comp_len,
        "saved_pct": saved_pct,
        "framework": fw,
    }


# ---------------------------------------------------------------------------
# Inline Verification Spec Validation & Execution (for files_patch / patch_multi)
# ---------------------------------------------------------------------------


def _split_verify_tokens(cmd: str) -> list[str]:
    """Split a verify command string while preserving Windows backslash paths like tests\\test_foo.py."""
    use_non_posix = (os.name == "nt") or ("\\" in cmd)
    raw_tokens = shlex.split(cmd, posix=(not use_non_posix))
    if not use_non_posix:
        return raw_tokens
    cleaned: list[str] = []
    for tok in raw_tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
            cleaned.append(tok[1:-1])
        else:
            cleaned.append(tok)
    return cleaned


def _try_parse_standard_verify_string(cmd: str) -> tuple[str, list[str]] | None:
    """
    In Standard (non-shell) mode, safely map common single-command verification strings
    (without shell metacharacters) onto allowlisted exec_policy tool builders.
    """
    if _SHELL_META_RE.search(cmd):
        return None
    try:
        tokens = _split_verify_tokens(cmd)
    except ValueError:
        return None
    if not tokens:
        return None

    head = Path(tokens[0]).name.lower()
    rest = tokens[1:]
    if head in ("python_check", "go_test", "cargo_check", "npm_test", "bun_test"):
        return head, rest
    if head in ("pytest", "pytest.exe"):
        return "pytest", rest
    if head in ("ruff", "ruff.exe"):
        return "python_check", ["ruff", *rest]
    if head in ("mypy", "mypy.exe"):
        return "python_check", ["mypy", *rest]
    if head in ("python", "python3", "python.exe", "py", "py.exe") and len(rest) >= 2 and rest[0] == "-m":
        mod = rest[1]
        if mod == "pytest":
            return "pytest", rest[2:]
        if mod in ("py_compile", "unittest", "ruff", "mypy"):
            return "python_check", [mod, *rest[2:]]
        return None
    if head in ("go", "go.exe") and rest and rest[0] in ("test", "vet", "build"):
        return "go_test", rest
    if head in ("cargo", "cargo.exe") and rest and rest[0] in ("check", "test", "clippy", "build"):
        return "cargo_check", rest
    if head in ("npm", "npm.cmd", "npm.exe") and rest:
        if rest[0] == "test":
            return "npm_test", ["test", *rest[1:]]
        if rest[0] == "run" and len(rest) >= 2:
            return "npm_test", rest[1:]
    if head in ("bun", "bun.exe") and rest:
        if rest[0] == "test":
            return "bun_test", ["test", *rest[1:]]
        if rest[0] == "run" and len(rest) >= 2:
            return "bun_test", rest[1:]
    if head in ("git", "git.exe"):
        return "git", rest
    return None


_MISSING_PYTEST_RE = re.compile(
    r"(?i)(?:\bno module named ['\"]?pytest['\"]?\b|"
    r"the term ['\"]?pytest(?:\.exe)?['\"]? is not recognized|"
    r"['\"]?pytest(?:\.exe)?['\"]? is not recognized as an internal or external command|"
    r"\bpytest(?:\.exe)?:\s*(?:command )?not found\b)"
)
_MISSING_LINT_TYPE_RE = re.compile(
    r"(?i)(?:\bno module named ['\"]?(ruff|mypy)['\"]?\b|"
    r"the term ['\"]?(ruff|mypy)(?:\.exe)?['\"]? is not recognized|"
    r"['\"]?(ruff|mypy)(?:\.exe)?['\"]? is not recognized as an internal or external command|"
    r"\b(ruff|mypy)(?:\.exe)?:\s*(?:command )?not found\b)"
)


def infer_exec_failure_hint(tool: str, exit_code: int, stdout: str, stderr: str) -> str:
    """Return a concise JIT recovery hint when an execution failed due to a missing runner.

    Pure function: returns "" on exit_code == 0 or non-matching errors, never mutating stdout/stderr.
    """
    if exit_code == 0:
        return ""
    err_s = stderr or ""
    out_s = stdout or ""
    # Prefer stderr; inspect stdout only if it is not a started pytest test session
    # (prevents false positives when a failing test prints/asserts about runner error strings).
    candidates: list[str] = []
    if err_s.strip():
        candidates.append(err_s)
    if out_s.strip() and "=== test session starts ===" not in out_s:
        candidates.append(out_s)
    if not candidates:
        return ""

    for hay in candidates:
        if _MISSING_PYTEST_RE.search(hay):
            return (
                "pytest is not installed in this Python environment. "
                "Use stdlib unittest via python_check(args=['unittest', 'discover', '-s', '<dir>', '-p', 'test_*.py']) "
                "or 'python -m unittest ...', or install pytest in a project .venv."
            )
        m_lt = _MISSING_LINT_TYPE_RE.search(hay)
        if m_lt:
            runner = (m_lt.group(1) or m_lt.group(2) or m_lt.group(3) or m_lt.group(4) or "").lower()
            if runner in ("ruff", "mypy"):
                return (
                    f"{runner} is not installed in this Python environment. "
                    f"Use stdlib py_compile via python_check(args=['py_compile', '<file.py>']), "
                    f"or install {runner} in a project .venv."
                )
    return ""


def validate_verify_spec(
    ctx: GatewayContext,
    verify: Any,
    *,
    verify_cwd: str = ".",
    verify_timeout_sec: int = 20,
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """
    Validate and pre-resolve an inline `verify` specification BEFORE mutating workspace files.
    Accepts either:
      - str: e.g. `"pytest tests/test_foo.py -q"` (shell in Power mode; allowlisted map in Standard mode)
      - dict: `{"tool": "pytest", "args": ["tests/test_foo.py", "-q"], "cwd": "."}` (works in Power & Standard)
    When `planned_files`/`planned_dirs` are supplied (canonical keys from `cfg._canonical_key`),
    state-independent policies (read-only, :ro mount, symlink/junction confinement, allowlists,
    flags, pure-sleep, length) are validated fail-closed BEFORE marking `_deferred_verify=True`.
    """
    if effective_profile is not None:
        eff_prof = effective_profile.strip().lower()
        eff_ro = eff_prof not in ("standard", "power")
        eff_shell = (eff_prof == "power") and ctx.runtime.is_allow_shell()
    else:
        eff_ro = ctx.runtime.is_read_only()
        eff_shell = ctx.runtime.is_allow_shell() and not eff_ro

    if eff_ro:
        raise GatewayPermissionError(
            "Inline verify is blocked in read-only mode",
            hint="Switch to Standard or Power mode to run inline verification commands.",
        )

    timeout_s = max(1, min(ctx.max_sync_timeout, int(verify_timeout_sec or 20)))
    raw_cwd = str(verify_cwd or ".").strip() or "."
    if isinstance(verify, dict) and verify.get("cwd"):
        raw_cwd = str(verify.get("cwd") or ".").strip() or "."

    has_overlay = bool(planned_files or planned_dirs)
    cwd_resolved, _rel, base_root, root_prefix = resolve_workspace_path_with_root(
        ctx,
        raw_cwd,
        must_exist=(not has_overlay),
        reject_links=True,
        effective_profile=effective_profile,
    )
    if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
        raise GatewayPermissionError(
            f"Mount {root_prefix} is read-only (:ro); inline verify execution is blocked there",
            hint=f"Run verify from a writable workspace directory or switch {root_prefix} to :rw in /ui.",
        )
    deferred_flags: list[bool] = []
    exec_policy._check_exists_or_planned(
        cwd_resolved,
        raw_cwd,
        require_dir=True,
        planned_files=planned_files,
        planned_dirs=planned_dirs,
        deferred_out=deferred_flags,
        not_dir_msg="verify_cwd is not a directory",
    )

    spec: dict[str, Any]
    if isinstance(verify, dict):
        tool = str(verify.get("tool", "")).strip()
        args = verify.get("args") or []
        if not tool:
            raise ValueError("verify object requires non-empty 'tool'")
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ValueError("verify.args must be a list of strings")
        if tool == "shell" and args and exec_policy._is_pure_sleep_command(args[0]):
            raise ValueError("verify command cannot be a pure sleep")
        argv, eff_cwd, eff_root = exec_policy._build_allowlisted_argv(
            ctx,
            tool,
            args,
            cwd_resolved,
            base_root=base_root,
            root_prefix=root_prefix,
            effective_profile=effective_profile,
            planned_files=planned_files,
            planned_dirs=planned_dirs,
            deferred_out=deferred_flags,
        )
        spec = {
            "tool": tool,
            "display": f"{tool} {' '.join(args)}".strip(),
            "argv": argv,
            "cwd": eff_cwd,
            "cwd_rel": _format_display_rel(ctx, eff_cwd),
            "base_root": eff_root,
            "for_internal_tool": tool in ("session_sync", "wt"),
            "timeout_sec": timeout_s,
        }
    elif isinstance(verify, str):
        cmd = verify.strip()
        if not cmd:
            raise ValueError("verify command string cannot be empty")
        if len(cmd) > MAX_VERIFY_CMD_CHARS or "\x00" in cmd:
            raise ValueError(f"invalid verify command (max {MAX_VERIFY_CMD_CHARS} chars, no NUL bytes)")
        if exec_policy._is_pure_sleep_command(cmd):
            raise ValueError("verify command cannot be a pure sleep")

        # Try structured allowlist mapping first in Standard mode (safe without raw shell!)
        if not eff_shell:
            mapped = _try_parse_standard_verify_string(cmd)
            if mapped is None:
                raise GatewayPermissionError(
                    "String verify command requires Power mode or a structured allowlisted command "
                    "(e.g. 'pytest ...', 'go test ...', 'cargo check', 'npm test', or {tool, args})",
                    hint="Use structured verify={'tool':'pytest','args':['-q']} in Standard mode, or switch to Power mode.",
                )
            tool, args = mapped
            argv, eff_cwd, eff_root = exec_policy._build_allowlisted_argv(
                ctx,
                tool,
                args,
                cwd_resolved,
                base_root=base_root,
                root_prefix=root_prefix,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_flags,
            )
            spec = {
                "tool": tool,
                "display": cmd,
                "argv": argv,
                "cwd": eff_cwd,
                "cwd_rel": _format_display_rel(ctx, eff_cwd),
                "base_root": eff_root,
                "for_internal_tool": False,
                "timeout_sec": timeout_s,
            }
        else:
            # Power mode: if caller used a GemBridge allowlist alias (e.g. 'python_check py_compile foo.py'),
            # resolve via allowlisted argv builder so Power and Standard modes behave consistently.
            mapped_hint = _try_parse_standard_verify_string(cmd)
            first_tok = cmd.split(None, 1)[0].lower() if cmd else ""
            if mapped_hint is not None and first_tok in ("python_check", "go_test", "cargo_check", "npm_test", "bun_test"):
                tool, args = mapped_hint
                argv, eff_cwd, eff_root = exec_policy._build_allowlisted_argv(
                    ctx,
                    tool,
                    args,
                    cwd_resolved,
                    base_root=base_root,
                    root_prefix=root_prefix,
                    effective_profile=effective_profile,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_flags,
                )
                spec = {
                    "tool": tool,
                    "display": cmd,
                    "argv": argv,
                    "cwd": eff_cwd,
                    "cwd_rel": _format_display_rel(ctx, eff_cwd),
                    "base_root": eff_root,
                    "for_internal_tool": False,
                    "timeout_sec": timeout_s,
                }
            else:
                # Power mode: execute via hardened shell argv builder
                argv = exec_policy._build_shell_argv(ctx, cmd)
                inferred_tool = mapped_hint[0] if mapped_hint is not None else ""
                spec = {
                    "tool": inferred_tool or "shell",
                    "display": cmd,
                    "argv": argv,
                    "cwd": cwd_resolved,
                    "cwd_rel": _format_display_rel(ctx, cwd_resolved),
                    "base_root": base_root,
                    "for_internal_tool": False,
                    "timeout_sec": timeout_s,
                }
    else:
        raise ValueError("verify must be a command string or {'tool': ..., 'args': [...]}")

    if deferred_flags:
        spec["_deferred_verify"] = True
        spec["raw"] = verify
        spec["verify"] = verify
        spec["verify_cwd"] = verify_cwd
        spec["verify_timeout_sec"] = timeout_s
        spec["effective_profile"] = effective_profile
    return spec


async def run_inline_verify(
    ctx: GatewayContext,
    spec: dict[str, Any],
    *,
    compact: bool = True,
    max_verify_chars: int = MAX_COMPACT_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Execute a pre-validated inline verification command under the sync semaphore."""
    t0 = time.monotonic()
    env = exec_policy._safe_subprocess_env(
        ctx,
        for_internal_tool=bool(spec.get("for_internal_tool", False)),
        base_root=spec["base_root"],
    )
    timed_out = False
    try:
        async with ctx.get_sync_semaphore():
            rc, out_b, err_b = await asyncio.to_thread(
                exec_policy._run_sync_proc,
                spec["argv"],
                spec["cwd"],
                env,
                spec["timeout_sec"],
                max_buf_bytes=ctx.max_sync_proc_buf_bytes,
            )
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = -1
        out_b = exc.stdout if isinstance(exc.stdout, (bytes, bytearray)) else (str(exc.stdout or "").encode("utf-8"))
        err_b = exc.stderr if isinstance(exc.stderr, (bytes, bytearray)) else (str(exc.stderr or "").encode("utf-8"))

    elapsed = round(time.monotonic() - t0, 2)
    out_s, tr1 = exec_policy._format_proc_output(ctx, bytes(out_b))
    err_s, tr2 = exec_policy._format_proc_output(ctx, bytes(err_b))

    res: dict[str, Any] = {
        "ok": (rc == 0) and not timed_out,
        "command": ctx.redact(str(spec["display"])),
        "tool": spec["tool"],
        "cwd": spec["cwd_rel"],
        "exit_code": rc,
        "elapsed_sec": elapsed,
        "timed_out": timed_out,
    }
    if compact:
        comp = compact_command_output(
            out_s,
            err_s,
            tool=spec["tool"],
            exit_code=rc,
            max_chars=max_verify_chars,
        )
        res["framework"] = comp["framework"]
        res["compacted"] = comp["compacted"]
        res["saved_pct"] = comp["saved_pct"]
        res["output"] = comp["summary"]
        res["truncated"] = bool(tr1 or tr2 or comp["compacted"])
    else:
        res["compacted"] = False
        res["stdout"] = out_s
        res["stderr"] = err_s
        res["truncated"] = bool(tr1 or tr2)

    if timed_out:
        res["error"] = f"Inline verify timed out after {spec['timeout_sec']}s"
    elif rc != 0:
        hint = infer_exec_failure_hint(str(spec.get("tool", "")), rc, out_s, err_s)
        if hint:
            res["hint"] = hint
    return res
