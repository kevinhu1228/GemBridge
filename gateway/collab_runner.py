#!/usr/bin/env python3
"""
Multi-Engine Background Auto-Runner (`gateway/collab_runner.py`) for GemBridge v0.13.0.

Executes DAG tasks asynchronously inside isolated Git worktrees (`cwd = worktree_path`) via:
1. Local headless Coding Agent CLIs (`codex`, `claude`, `gemini`, `agy`, `opencode`):
   - Passes structured multi-line task prompts via UTF-8 `stdin` (or temp brief file for `opencode`)
     to prevent Windows `.CMD` argument quoting/newline corruption.
   - Resolves Windows `.CMD` shims via `gateway.mcp_discovery.resolve_launch_argv` and checks
     standard user-local binary install directories for scheduled-task resilience.
2. Provider-neutral Custom Stdio MCP Code-Patch Workers (`<home_dir>/collab_workers.json`):
   - Packs relevant isolated-worktree file context locally, calls any user-configured stdio MCP
     text/codegen tool over JSON-RPC 2.0, applies deterministic `<<<FILE>>>` / `<<<WRITE>>>` edits
     strictly inside `worktree_path`, and runs a 1-turn local `verify_cmd` self-healing loop.
- Strips gateway/nested-session secrets (`TASK_GATEWAY_TOKEN`, `CLAUDECODE`, etc.).
- Streams redacted live output to `/ui` via SSE and automatically transitions tasks to `review`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from . import mcp_discovery
from . import worktree_ops

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

MAX_LIVE_RUNNER_CHARS = 48_000
MAX_PATCH_CONTEXT_CHARS = 44_000
DEFAULT_RUNNER_TIMEOUT_SEC = 900.0  # 15 min per node cap

HEADLESS_ENGINE_ORDER: tuple[str, ...] = (
    "codex",
    "claude-code",
    "gemini-cli",
    "antigravity",
    "opencode",
)

_ENGINE_BINARIES: dict[str, tuple[str, ...]] = {
    "codex": ("codex",),
    "claude-code": ("claude",),
    "gemini-cli": ("gemini",),
    "antigravity": ("agy", "antigravity"),
    "opencode": ("opencode",),
}

_ENGINE_LABELS: dict[str, str] = {
    "codex": "OpenAI Codex CLI",
    "claude-code": "Claude Code CLI",
    "gemini-cli": "Gemini CLI",
    "antigravity": "Antigravity CLI (agy)",
    "opencode": "OpenCode CLI",
}

_ENGINE_QUOTA_TAGS: dict[str, str] = {
    "codex": "Codex CLI",
    "claude-code": "Claude CLI",
    "gemini-cli": "Gemini CLI",
    "antigravity": "agy CLI",
    "opencode": "OpenCode",
}

_STRIP_ENV_EXACT = frozenset(
    {
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "CLAUDE_CODE_SSE_PORT",
    }
)

_SAFE_WORKER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,47}$")
_CUSTOM_WORKERS_CACHE: dict[str, tuple[int, list[dict[str, Any]]]] = {}


def _kill_process_tree(pid: int) -> None:
    if pid <= 0:
        return
    if IS_WIN:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                check=False,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _build_runner_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if mcp_discovery.is_forbidden_env_key(ku) or ku in _STRIP_ENV_EXACT:
            continue
        env[k] = v
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["CI"] = "1"
    env["FORCE_COLOR"] = "0"
    env["NO_COLOR"] = "1"
    return env


def _extra_user_bin_candidates(engine: str) -> list[Path]:
    home = Path.home()
    local_app = os.environ.get("LOCALAPPDATA", "")
    roaming_app = os.environ.get("APPDATA", "")
    cands: list[Path] = []
    if engine == "antigravity":
        if local_app:
            cands.extend(
                [
                    Path(local_app) / "agy" / "bin" / ("agy.exe" if IS_WIN else "agy"),
                    Path(local_app) / "Programs" / "Antigravity" / "bin" / ("agy.cmd" if IS_WIN else "agy"),
                ]
            )
        cands.append(home / ".local" / "bin" / ("agy.exe" if IS_WIN else "agy"))
    elif engine == "claude-code":
        cands.append(home / ".local" / "bin" / ("claude.exe" if IS_WIN else "claude"))
        if roaming_app:
            cands.append(Path(roaming_app) / "npm" / ("claude.cmd" if IS_WIN else "claude"))
    elif engine == "codex":
        cands.append(home / ".codex" / "bin" / ("codex.cmd" if IS_WIN else "codex"))
        if roaming_app:
            cands.append(Path(roaming_app) / "npm" / ("codex.cmd" if IS_WIN else "codex"))
    elif engine == "gemini-cli":
        if roaming_app:
            cands.append(Path(roaming_app) / "npm" / ("gemini.cmd" if IS_WIN else "gemini"))
    elif engine == "opencode":
        if roaming_app:
            cands.append(Path(roaming_app) / "npm" / ("opencode.cmd" if IS_WIN else "opencode"))
        cands.append(home / ".opencode" / "bin" / ("opencode.exe" if IS_WIN else "opencode"))
    return cands


def _find_cli_binary(engine: str) -> str:
    for b in _ENGINE_BINARIES.get(engine, ()):
        found = shutil.which(b)
        if found:
            return found
    for ep in _extra_user_bin_candidates(engine):
        try:
            if ep.is_file():
                return str(ep)
        except OSError:
            continue
    return ""


def load_custom_mcp_workers(home_dir: Path | None) -> list[dict[str, Any]]:
    """Load optional provider-neutral custom stdio MCP patch workers from `<home_dir>/collab_workers.json`."""
    if home_dir is None:
        return []
    manifest = Path(home_dir).expanduser().resolve() / "collab_workers.json"
    try:
        if not manifest.is_file() or manifest.is_symlink():
            return []
        st_mtime = manifest.stat().st_mtime_ns
    except OSError:
        return []

    key = str(manifest)
    cached = _CUSTOM_WORKERS_CACHE.get(key)
    if cached is not None and cached[0] == st_mtime:
        return list(cached[1])

    try:
        raw = json.loads(manifest.read_text(encoding="utf-8"))
    except Exception:
        return []

    items = raw.get("workers") if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
    parsed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("enabled", True) is False:
            continue
        wid = str(item.get("id") or "").strip().lower()
        cmd = str(item.get("command") or "").strip()
        tool = str(item.get("tool") or "").strip()
        if not _SAFE_WORKER_ID_RE.fullmatch(wid) or wid in seen or not cmd or not tool:
            continue
        cmd_bin = shutil.which(cmd) or (cmd if Path(cmd).is_file() else "")
        args_raw = item.get("args")
        args_list = [str(a) for a in args_raw] if isinstance(args_raw, list) else []
        script_ok = True
        if args_list and args_list[0].endswith(".py"):
            script_ok = Path(args_list[0]).expanduser().is_file()
        installed = bool(cmd_bin) and script_ok
        seen.add(wid)
        parsed.append(
            {
                "engine": wid,
                "label": str(item.get("label") or wid).strip()[:80],
                "quota_tag": str(item.get("quota_tag") or "MCP Worker").strip()[:40],
                "kind": "mcp_patch",
                "installed": installed,
                "binary_path": cmd_bin or cmd,
                "command": cmd_bin or cmd,
                "args": args_list,
                "cwd": str(item.get("cwd") or "").strip(),
                "init_tool": str(item.get("init_tool") or "").strip(),
                "init_args": dict(item["init_args"]) if isinstance(item.get("init_args"), dict) else {},
                "tool": tool,
                "prompt_arg": str(item.get("prompt_arg") or "prompt").strip(),
                "fixed_args": dict(item["fixed_args"]) if isinstance(item.get("fixed_args"), dict) else {},
                "followup_args": dict(item["followup_args"]) if isinstance(item.get("followup_args"), dict) else {},
                "reply_field": str(item.get("reply_field") or "reply").strip(),
            }
        )
    if len(_CUSTOM_WORKERS_CACHE) > 8:
        _CUSTOM_WORKERS_CACHE.clear()
    _CUSTOM_WORKERS_CACHE[key] = (st_mtime, list(parsed))
    return parsed


def discover_headless_runners(home_dir: Path | None = None) -> list[dict[str, Any]]:
    """Return installed/missing status for custom MCP patch workers + local headless CLI runners."""
    out: list[dict[str, Any]] = []
    for cw in load_custom_mcp_workers(home_dir):
        out.append(
            {
                "engine": cw["engine"],
                "label": cw["label"],
                "quota_tag": cw["quota_tag"],
                "kind": "mcp_patch",
                "installed": cw["installed"],
                "binary_path": cw["binary_path"],
            }
        )
    for eng in HEADLESS_ENGINE_ORDER:
        exe_path = _find_cli_binary(eng)
        out.append(
            {
                "engine": eng,
                "label": _ENGINE_LABELS[eng],
                "quota_tag": _ENGINE_QUOTA_TAGS.get(eng, "Local CLI"),
                "kind": "cli",
                "installed": bool(exe_path),
                "binary_path": exe_path,
            }
        )
    return out


def select_best_headless_engine(
    preferred_agent: str = "",
    *,
    home_dir: Path | None = None,
) -> tuple[str, str, dict[str, Any] | None]:
    """Pick `(engine_id, binary_path, custom_worker_spec_or_none)` matching `preferred_agent` or an installed fallback."""
    pref = str(preferred_agent or "").strip().lower()
    alias_map = {
        "agy": "antigravity",
        "antigravity": "antigravity",
        "claude": "claude-code",
        "claude-code": "claude-code",
        "codex": "codex",
        "openai-codex": "codex",
        "gemini": "gemini-cli",
        "gemini-cli": "gemini-cli",
        "gemini-sentinel": "gemini-cli",
        "opencode": "opencode",
    }
    mapped = alias_map.get(pref, pref)
    custom_map = {w["engine"]: w for w in load_custom_mcp_workers(home_dir) if w["installed"]}
    if mapped and mapped in custom_map:
        w = custom_map[mapped]
        return w["engine"], w["binary_path"], w

    cli_installed = {
        eng: _find_cli_binary(eng)
        for eng in HEADLESS_ENGINE_ORDER
    }
    cli_installed = {k: v for k, v in cli_installed.items() if v}

    if mapped and mapped in cli_installed:
        return mapped, cli_installed[mapped], None
    if custom_map and pref in ("", "any"):
        first_cw = next(iter(custom_map.values()))
        return first_cw["engine"], first_cw["binary_path"], first_cw
    for eng in HEADLESS_ENGINE_ORDER:
        if eng in cli_installed:
            return eng, cli_installed[eng], None
    if custom_map:
        first_cw = next(iter(custom_map.values()))
        return first_cw["engine"], first_cw["binary_path"], first_cw
    raise ValueError(
        "No background coding worker detected (supported CLIs: codex, claude, gemini, agy, opencode; or collab_workers.json)."
    )


def build_task_prompt(task: dict[str, Any], *, handoff_dir: Path) -> str:
    """Construct a self-contained, deterministic engineering brief for a headless CLI worker."""
    lines: list[str] = [
        f"# Engineering Task: {task.get('title', '').strip()}",
        "",
        "You are executing inside an **isolated Git worktree** managed by GemBridge.",
        "- Modify files ONLY inside the current working directory.",
        "- Do NOT run `git push`, switch branches, or touch parent directories outside this worktree.",
        "- Implement complete, runnable changes (no placeholders or TODO stubs).",
        "",
        "## Goal",
        str(task.get("goal") or task.get("title") or "").strip(),
    ]
    criteria = task.get("criteria") or []
    if isinstance(criteria, list) and criteria:
        lines.append("")
        lines.append("## Acceptance Criteria")
        for c in criteria:
            txt = str(c.get("text") if isinstance(c, dict) else c or "").strip()
            if txt:
                lines.append(f"- {txt}")

    review_note = str(task.get("review_note") or "").strip()
    if review_note:
        lines.extend(
            [
                "",
                f"## Revision / Steering Instructions (Round R{task.get('round_cur', 1)}/{task.get('round_max', 3)})",
                "Apply the following human reviewer instructions on top of the current worktree state:",
                review_note,
            ]
        )

    answer = str(task.get("answer") or "").strip()
    if answer:
        lines.extend(
            [
                "",
                "## Human Decision / Clarification",
                answer,
            ]
        )

    v_cmd = str(task.get("verify_cmd") or "").strip()
    if v_cmd:
        lines.extend(
            [
                "",
                "## Verification",
                f"After making your edits, verify locally with: `{v_cmd}`",
            ]
        )

    lines.extend(
        [
            "",
            "## Deliverable Summary",
            "End your response with a concise 2-5 bullet summary of files changed and verification results.",
            f"(Optional handoff artifacts folder: `{handoff_dir}`)",
        ]
    )
    return "\n".join(lines) + "\n"


def build_engine_launch_spec(
    *,
    engine: str,
    binary_path: str,
    worktree_dir: Path,
    handoff_dir: Path,
    prompt_text: str,
) -> tuple[list[str], str | None, dict[str, str]]:
    """Return `(resolved_argv, stdin_payload_or_none, extra_env)` for CLI `engine`."""
    summary_file = handoff_dir / "agent-summary.md"
    if engine == "codex":
        raw_args = [
            "exec",
            "-C",
            str(worktree_dir),
            "-s",
            "workspace-write",
            "--approve-for-me",
            "--ephemeral",
            "--color",
            "never",
            "-o",
            str(summary_file),
            "-",
        ]
        argv = mcp_discovery.resolve_launch_argv(binary_path, raw_args)
        return argv, prompt_text, {}

    if engine == "claude-code":
        raw_args = [
            "-p",
            "--permission-mode",
            "acceptEdits",
        ]
        argv = mcp_discovery.resolve_launch_argv(binary_path, raw_args)
        return argv, prompt_text, {}

    if engine == "gemini-cli":
        raw_args = [
            "--approval-mode",
            "auto_edit",
            "-p",
            "Execute the engineering task provided on stdin inside this isolated Git worktree.",
        ]
        argv = mcp_discovery.resolve_launch_argv(binary_path, raw_args)
        return argv, prompt_text, {}

    if engine == "antigravity":
        raw_args = [
            "-p",
            "--mode",
            "accept-edits",
            "--dangerously-skip-permissions",
            "--disable-slash-commands",
        ]
        argv = mcp_discovery.resolve_launch_argv(binary_path, raw_args)
        return argv, prompt_text, {}

    if engine == "opencode":
        brief_path = handoff_dir / "_task_brief.md"
        brief_path.write_text(prompt_text, encoding="utf-8")
        raw_args = [
            "run",
            "--auto",
            "--archived",
            "--file",
            str(brief_path),
            "Complete the engineering task in the attached _task_brief.md inside this isolated Git worktree.",
        ]
        argv = mcp_discovery.resolve_launch_argv(binary_path, raw_args)
        return argv, None, {}

    raise ValueError(f"Unsupported headless engine: {engine!r}")


# ---------------------------------------------------------------------------
# Provider-Neutral Structured Context Packing & Patch Parser for MCP Workers
# ---------------------------------------------------------------------------

_TOKEN_WORD_RE = re.compile(r"[A-Za-z0-9_./\\-]{3,}")
_BINARY_EXTS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
        ".tar", ".7z", ".exe", ".dll", ".so", ".dylib", ".woff", ".woff2", ".ttf",
        ".mp4", ".mp3", ".wav", ".db", ".sqlite", ".sqlite3", ".pyc", ".pyd",
    }
)


def _collect_worktree_context(
    wt_dir: Path,
    task: dict[str, Any],
    *,
    redact_fn: Callable[[str], str] | None = None,
    max_chars: int = MAX_PATCH_CONTEXT_CHARS,
) -> str:
    """Pack repository file tree + highest-relevance source files from `wt_dir` for stateless patch generation."""
    ls_res = worktree_ops._run_git(
        ["ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=wt_dir,
        timeout_sec=8.0,
    )
    all_files = [
        ln.strip().replace("\\", "/")
        for ln in (ls_res.stdout or "").splitlines()
        if ln.strip()
        and not ln.strip().startswith(".git/")
        and "__pycache__" not in ln
        and Path(ln.strip()).suffix.lower() not in _BINARY_EXTS
    ]

    # Identify already-modified files in this worktree (critical for R2/R3 conversational steering!)
    changed_set: set[str] = set()
    base_sha = str(task.get("base_commit") or "").strip()
    if base_sha:
        df_res = worktree_ops._run_git(["diff", "--name-only", base_sha], cwd=wt_dir, timeout_sec=5.0)
        for ln in (df_res.stdout or "").splitlines():
            if ln.strip():
                changed_set.add(ln.strip().replace("\\", "/"))
    st_res = worktree_ops._run_git(["status", "--porcelain"], cwd=wt_dir, timeout_sec=5.0)
    for ln in (st_res.stdout or "").splitlines():
        if len(ln) > 3:
            changed_set.add(ln[3:].strip().replace("\\", "/"))

    query_blob = " ".join(
        [
            str(task.get("title") or ""),
            str(task.get("goal") or ""),
            str(task.get("review_note") or ""),
            " ".join(
                str(c.get("text") if isinstance(c, dict) else c or "")
                for c in (task.get("criteria") or [])
            ),
        ]
    )
    q_low = query_blob.lower()
    raw_tokens = [
        tok.lower().strip("./\\")
        for tok in _TOKEN_WORD_RE.findall(query_blob)
        if len(tok) >= 3 and not tok.isdigit()
    ]
    keywords = list(dict.fromkeys(raw_tokens))[:18]

    grep_hits: set[str] = set()
    for kw in keywords[:6]:
        if "/" in kw or "." in kw or len(kw) < 4:
            continue
        gr = worktree_ops._run_git(["grep", "-I", "-l", "--fixed-strings", kw], cwd=wt_dir, timeout_sec=3.0)
        if gr.returncode == 0:
            for ln in (gr.stdout or "").splitlines()[:20]:
                if ln.strip():
                    grep_hits.add(ln.strip().replace("\\", "/"))

    scored: list[tuple[int, str]] = []
    for rel in all_files:
        rel_low = rel.lower()
        base_low = Path(rel).name.lower()
        score = 0
        if rel in changed_set:
            score += 120
        if rel_low in q_low or (len(base_low) >= 4 and base_low in q_low):
            score += 100
        for kw in keywords:
            if kw in rel_low:
                score += 25
        if rel in grep_hits:
            score += 35
        if len(all_files) <= 12:
            score += 10
        elif base_low in ("readme.md", "pyproject.toml", "package.json", "app.py", "main.py", "index.ts", "index.js"):
            score += 5
        if score > 0:
            scored.append((score, rel))

    scored.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    tree_preview = "\n".join(f"  {p}" for p in all_files[:200])
    if len(all_files) > 200:
        tree_preview += f"\n  ... (+{len(all_files) - 200} more files)"

    chunks: list[str] = [
        "## Worktree File Tree",
        tree_preview or "  (empty repository)",
        "",
        "## Selected File Contents",
    ]
    used_chars = sum(len(c) for c in chunks)
    included = 0
    for _sc, rel in scored[:16]:
        fpath = (wt_dir / rel).resolve()
        try:
            worktree_ops._ensure_inside(fpath, wt_dir)
            if not fpath.is_file() or fpath.is_symlink():
                continue
            raw_bytes = fpath.read_bytes()
            if b"\x00" in raw_bytes[:4096] or len(raw_bytes) > 128 * 1024:
                continue
            txt = raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            continue
        if callable(redact_fn):
            txt = redact_fn(txt)
        budget = max_chars - used_chars
        if budget < 600:
            break
        if len(txt) > min(16_000, budget - 120):
            txt = txt[: min(16_000, budget - 120)] + "\n... [truncated]"
        block = f"\n=== FILE: {rel} ===\n{txt}\n=== END FILE: {rel} ===\n"
        chunks.append(block)
        used_chars += len(block)
        included += 1

    if included == 0:
        chunks.append("(No matching existing text files preloaded; create or overwrite target files via <<<WRITE: path>>>.)")
    return "\n".join(chunks)


def build_mcp_patch_prompt(task: dict[str, Any], *, context_text: str) -> str:
    """Build deterministic code-patch prompt requiring zero remote tool calls (zero browser popups)."""
    parts: list[str] = [
        f"# Isolated Worktree Coding Task: {task.get('title', '').strip()}",
        "",
        "You are an autonomous background coding worker for GemBridge.",
        "IMPORTANT: Do NOT call external MCP/shell tools. Everything you need is provided below, and GemBridge will apply your patch blocks directly inside the isolated Git worktree and run local verification.",
        "",
        "## Task Goal",
        str(task.get("goal") or task.get("title") or "").strip(),
    ]
    criteria = task.get("criteria") or []
    if isinstance(criteria, list) and criteria:
        parts.append("")
        parts.append("## Acceptance Criteria")
        for c in criteria:
            txt = str(c.get("text") if isinstance(c, dict) else c or "").strip()
            if txt:
                parts.append(f"- {txt}")

    review_note = str(task.get("review_note") or "").strip()
    if review_note:
        parts.extend(
            [
                "",
                f"## Human Steering / Revision Feedback (Round R{task.get('round_cur', 1)}/{task.get('round_max', 3)})",
                review_note,
            ]
        )

    v_cmd = str(task.get("verify_cmd") or "").strip()
    if v_cmd:
        parts.extend(
            [
                "",
                "## Local Verification Command (GemBridge runs this automatically after applying your edits)",
                f"`{v_cmd}`",
            ]
        )

    parts.extend(
        [
            "",
            "## Required Output Format (CRITICAL: Wrap your ENTIRE response inside ONE 4-backtick ````text code block so rich-text/HTML renderers preserve exact indentation and angle brackets)",
            "Output NOTHING outside the single ````text ... ```` block, and do NOT place inner ``` fences inside file contents:",
            "````text",
            "<<<FILE: relative/path/to/file.ext>>>",
            "<<<SEARCH>>>",
            "exact existing lines from the file (preserve exact leading spaces)",
            "<<<REPLACE>>>",
            "new replacement lines (preserve exact leading spaces)",
            "<<<END>>>",
            "",
            "<<<WRITE: relative/path/to/new_or_replaced_file.ext>>>",
            "complete file contents (preserve exact 4/8-space indentation; NO inner ``` fences)",
            "<<<END>>>",
            "",
            "<<<DELETE: relative/path/to/obsolete_file.ext>>>",
            "",
            "<<<SUMMARY>>>",
            "- 1-3 bullets describing what changed.",
            "<<<END>>>",
            "````",
            "",
            context_text,
        ]
    )
    return "\n".join(parts) + "\n"


_MARKER_FILE_RE = re.compile(
    r"^\s*(?:`{0,4}\w*\s*)?(?:<<<\s*(?:FILE|EDIT)\s*:\s*(.+?)\s*>>>|===+\s*(?:FILE|EDIT)\s*:\s*(.+?)\s*===+)\s*$"
)
_MARKER_WRITE_RE = re.compile(
    r"^\s*(?:`{0,4}\w*\s*)?(?:<<<\s*WRITE\s*:\s*(.+?)\s*>>>|===+\s*WRITE\s*:\s*(.+?)\s*===+)\s*$"
)
_MARKER_DELETE_RE = re.compile(
    r"^\s*(?:`{0,4}\w*\s*)?(?:<<<\s*DELETE\s*:\s*(.+?)\s*>>>|===+\s*DELETE\s*:\s*(.+?)\s*===+)\s*$"
)
_MARKER_SEARCH_RE = re.compile(r"^\s*(?:<<<\s*SEARCH\s*>>>|===+\s*SEARCH\s*===+)\s*$")
_MARKER_REPLACE_RE = re.compile(r"^\s*(?:<<<\s*REPLACE\s*>>>|===+\s*REPLACE\s*===+)\s*$")
_MARKER_SUMMARY_RE = re.compile(r"^\s*(?:<<<\s*SUMMARY\s*>>>|===+\s*SUMMARY\s*===+)\s*$")
_MARKER_END_RE = re.compile(
    r"^\s*(?:<<<\s*END(?:\s+FILE)?\s*>>>|===+\s*END(?:\s+FILE)?\s*===+|<<>>)\s*(?:`{0,4}\s*)?$",
    re.IGNORECASE,
)
_STANDALONE_FENCE_RE = re.compile(r"^\s*`{3,}[\w.-]*\s*$")


def _unwrap_outer_patch_fence(raw_text: str) -> str:
    """Strip an outer 3-or-4+ backtick wrapper fence around the structured patch payload if present."""
    lines = str(raw_text or "").replace("\r\n", "\n").split("\n")
    first_fence = -1
    for i, ln in enumerate(lines):
        s = ln.strip()
        if not s:
            continue
        if re.match(r"^`{4,}[\w.-]*$", s) or (
            re.match(r"^`{3,}[\w.-]*$", s)
            and any(_MARKER_FILE_RE.match(x) or _MARKER_WRITE_RE.match(x) for x in lines[i + 1 : i + 8])
        ):
            first_fence = i
            break
        # Allow up to 3 lines of polite intro prose before the outer ````text fence
        if i >= 3 or _MARKER_FILE_RE.match(ln) or _MARKER_WRITE_RE.match(ln):
            break
    if first_fence == -1:
        return "\n".join(lines)
    open_ticks = len(lines[first_fence].strip()) - len(lines[first_fence].strip().lstrip("`"))
    close_fence = -1
    for j in range(len(lines) - 1, first_fence, -1):
        sj = lines[j].strip()
        if not sj:
            continue
        if re.match(rf"^`{{{open_ticks},}}$", sj):
            close_fence = j
            break
        if len(lines) - 1 - j >= 3:
            break
    if close_fence > first_fence:
        return "\n".join(lines[first_fence + 1 : close_fence])
    return "\n".join(lines[first_fence + 1 :])


def _is_markdown_doc_path(rel_path: str) -> bool:
    return rel_path.strip().lower().endswith((".md", ".mdx", ".markdown", ".rst"))


def _strip_accidental_outer_fence(lines: list[str], *, is_markdown: bool) -> list[str]:
    if is_markdown:
        return lines
    cleaned = [ln for ln in lines if not _STANDALONE_FENCE_RE.match(ln)]
    return cleaned


def _apply_search_replace_hunk(content: str, search_lines: list[str], replace_lines: list[str]) -> tuple[str, bool]:
    nl = "\r\n" if "\r\n" in content else "\n"
    norm_content = content.replace("\r\n", "\n")
    s_block = "\n".join(search_lines)
    r_block = "\n".join(replace_lines)

    if s_block and s_block in norm_content:
        updated = norm_content.replace(s_block, r_block, 1)
        return (updated.replace("\n", "\r\n") if nl == "\r\n" else updated), True

    # Fallback: line-by-line trimmed comparison (handles minor trailing-space/indent drift)
    c_lines = norm_content.split("\n")
    s_stripped = [ln.strip() for ln in search_lines]
    if not s_stripped or not any(s_stripped):
        return content, False

    win_len = len(s_stripped)
    matches: list[int] = []
    for idx in range(0, len(c_lines) - win_len + 1):
        if [c_lines[idx + j].strip() for j in range(win_len)] == s_stripped:
            matches.append(idx)
    if len(matches) == 1:
        m0 = matches[0]
        new_lines = c_lines[:m0] + replace_lines + c_lines[m0 + win_len :]
        updated = "\n".join(new_lines)
        return (updated.replace("\n", "\r\n") if nl == "\r\n" else updated), True

    return content, False


def apply_structured_patch_reply(wt_dir: Path, reply_text: str) -> dict[str, Any]:
    """Parse `<<<FILE>>>` / `<<<WRITE>>>` / `<<<DELETE>>>` / `<<<SUMMARY>>>` markers and apply inside `wt_dir`."""
    wt_root = wt_dir.resolve()
    applied_files: list[str] = []
    errors: list[str] = []
    summary_lines: list[str] = []

    mode = "IDLE"  # IDLE | FILE_PRE | FILE_SEARCH | FILE_REPLACE | WRITE | SUMMARY
    cur_rel = ""
    buf_a: list[str] = []
    buf_b: list[str] = []
    saw_search = False

    def _safe_target(rel_raw: str) -> tuple[Path | None, str]:
        cleaned = rel_raw.strip().strip("`\"'").replace("\\", "/").lstrip("/")
        if not cleaned or cleaned.startswith(".git/") or cleaned == ".git" or ".." in Path(cleaned).parts:
            errors.append(f"Rejected unsafe relative path: {rel_raw!r}")
            return None, cleaned
        try:
            tp = worktree_ops._ensure_inside((wt_root / cleaned).resolve(), wt_root)
            if tp.exists() and tp.is_symlink():
                errors.append(f"Rejected symlink target: {cleaned}")
                return None, cleaned
            return tp, cleaned
        except Exception as exc:
            errors.append(f"Path escape blocked ({rel_raw!r}): {exc}")
            return None, cleaned

    def _flush_current() -> None:
        nonlocal mode, cur_rel, buf_a, buf_b, saw_search
        if mode == "WRITE" and cur_rel:
            tp, cleaned = _safe_target(cur_rel)
            if tp is not None:
                body_lines = _strip_accidental_outer_fence(buf_a, is_markdown=_is_markdown_doc_path(cleaned))
                tp.parent.mkdir(parents=True, exist_ok=True)
                tp.write_text("\n".join(body_lines) + ("\n" if body_lines else ""), encoding="utf-8")
                if cleaned not in applied_files:
                    applied_files.append(cleaned)
        elif mode == "FILE_REPLACE" and cur_rel:
            tp, cleaned = _safe_target(cur_rel)
            if tp is not None:
                is_md = _is_markdown_doc_path(cleaned)
                s_clean = _strip_accidental_outer_fence(buf_a, is_markdown=is_md)
                r_clean = _strip_accidental_outer_fence(buf_b, is_markdown=is_md)
                if not tp.is_file():
                    if not any(ln.strip() for ln in s_clean):
                        tp.parent.mkdir(parents=True, exist_ok=True)
                        tp.write_text("\n".join(r_clean) + "\n", encoding="utf-8")
                        if cleaned not in applied_files:
                            applied_files.append(cleaned)
                    else:
                        errors.append(f"Target file does not exist for SEARCH/REPLACE: {cleaned}")
                else:
                    orig = tp.read_text(encoding="utf-8", errors="replace")
                    updated, ok = _apply_search_replace_hunk(orig, s_clean, r_clean)
                    if ok:
                        tp.write_text(updated, encoding="utf-8")
                        if cleaned not in applied_files:
                            applied_files.append(cleaned)
                    else:
                        preview = "\n".join(s_clean[:4])
                        errors.append(f"SEARCH block did not match existing lines in {cleaned}:\n{preview}")
        elif mode == "FILE_PRE" and cur_rel and not saw_search and any(ln.strip() for ln in buf_a):
            # Model emitted full file contents inside <<<FILE: path>>> ... <<<END>>> without <<<SEARCH>>>
            tp, cleaned = _safe_target(cur_rel)
            if tp is not None:
                body_lines = _strip_accidental_outer_fence(buf_a, is_markdown=_is_markdown_doc_path(cleaned))
                tp.parent.mkdir(parents=True, exist_ok=True)
                tp.write_text("\n".join(body_lines) + "\n", encoding="utf-8")
                if cleaned not in applied_files:
                    applied_files.append(cleaned)
        mode = "IDLE"
        cur_rel = ""
        buf_a = []
        buf_b = []
        saw_search = False

    unwrapped_text = _unwrap_outer_patch_fence(str(reply_text or ""))
    for raw_ln in unwrapped_text.split("\n"):
        m_file = _MARKER_FILE_RE.match(raw_ln)
        if m_file:
            _flush_current()
            cur_rel = m_file.group(1) or m_file.group(2) or ""
            mode = "FILE_PRE"
            continue

        m_write = _MARKER_WRITE_RE.match(raw_ln)
        if m_write:
            _flush_current()
            cur_rel = m_write.group(1) or m_write.group(2) or ""
            mode = "WRITE"
            continue

        m_del = _MARKER_DELETE_RE.match(raw_ln)
        if m_del:
            _flush_current()
            tp, cleaned = _safe_target(m_del.group(1) or m_del.group(2) or "")
            if tp is not None and tp.is_file():
                tp.unlink()
                if cleaned not in applied_files:
                    applied_files.append(cleaned)
            continue

        if _MARKER_SUMMARY_RE.match(raw_ln):
            _flush_current()
            mode = "SUMMARY"
            continue

        if _MARKER_SEARCH_RE.match(raw_ln) and mode in ("FILE_PRE", "FILE_REPLACE"):
            if mode == "FILE_REPLACE":
                saved_rel = cur_rel
                _flush_current()
                cur_rel = saved_rel
            saw_search = True
            buf_a = []
            buf_b = []
            mode = "FILE_SEARCH"
            continue

        if _MARKER_REPLACE_RE.match(raw_ln) and mode == "FILE_SEARCH":
            mode = "FILE_REPLACE"
            continue

        if _MARKER_END_RE.match(raw_ln):
            _flush_current()
            continue

        if mode in ("IDLE", "SUMMARY") and _STANDALONE_FENCE_RE.match(raw_ln):
            continue

        if mode == "FILE_PRE":
            buf_a.append(raw_ln)
        elif mode == "FILE_SEARCH":
            buf_a.append(raw_ln)
        elif mode == "FILE_REPLACE":
            buf_b.append(raw_ln)
        elif mode == "WRITE":
            buf_a.append(raw_ln)
        elif mode == "SUMMARY":
            summary_lines.append(raw_ln)

    _flush_current()
    summary_out = "\n".join(ln.strip() for ln in summary_lines if ln.strip()).strip()
    if not summary_out and applied_files:
        summary_out = "Updated " + ", ".join(applied_files[:6])
    return {
        "applied_files": applied_files,
        "errors": errors,
        "summary": summary_out[:1200],
    }


def _extract_mcp_tool_reply(rpc_msg: dict[str, Any], *, reply_field: str = "reply") -> tuple[str, dict[str, Any]]:
    if "error" in rpc_msg and rpc_msg["error"]:
        err_obj = rpc_msg["error"]
        msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
        raise RuntimeError(f"MCP worker RPC error: {msg}")
    res = rpc_msg.get("result")
    if not isinstance(res, dict):
        raise RuntimeError("MCP worker returned empty result")
    sc = res.get("structuredContent")
    if isinstance(sc, dict):
        if sc.get("ok") is False:
            raise RuntimeError(str(sc.get("error") or "MCP worker tool returned ok=false"))
        if reply_field in sc:
            return str(sc.get(reply_field) or ""), sc

    texts: list[str] = []
    for blk in res.get("content") or []:
        if isinstance(blk, dict) and blk.get("type") == "text":
            texts.append(str(blk.get("text") or ""))
    joined = "\n".join(texts).strip()
    if joined.startswith("{"):
        try:
            parsed = json.loads(joined)
            if isinstance(parsed, dict):
                if parsed.get("ok") is False:
                    raise RuntimeError(str(parsed.get("error") or "MCP worker tool failed"))
                if reply_field in parsed:
                    return str(parsed.get(reply_field) or ""), parsed
                return joined, parsed
        except json.JSONDecodeError:
            pass
    if res.get("isError"):
        raise RuntimeError(joined or "MCP worker returned isError=true")
    return joined, {}


# ---------------------------------------------------------------------------
# Independent AI Cross-Review Judge (Zero-Code-Reading Human Verdict)
# ---------------------------------------------------------------------------


def select_independent_reviewer(
    worker_engine: str = "",
    preferred_reviewer: str = "",
    *,
    home_dir: Path | None = None,
    worker_account: str = "",
) -> tuple[str, str, dict[str, Any] | None, bool]:
    """
    Pick `(judge_engine, binary_path, custom_spec_or_none, cross_checked)` prioritizing an AI engine
    DIFFERENT from `worker_engine` (and `worker_account`) so coding and reviewing never share the same lane.
    """
    w_low = str(worker_engine or "").strip().lower()
    acc_low = str(worker_account or "").strip().lower()
    used_ids = {x for x in (w_low, acc_low) if x}
    pref_low = str(preferred_reviewer or "").strip().lower()
    custom_workers = [w for w in load_custom_mcp_workers(home_dir) if w["installed"]]
    custom_map = {w["engine"]: w for w in custom_workers}
    cli_map = {eng: _find_cli_binary(eng) for eng in HEADLESS_ENGINE_ORDER}
    cli_map = {k: v for k, v in cli_map.items() if v}

    def _is_distinct_custom(cw: dict[str, Any]) -> bool:
        if cw["engine"] in used_ids:
            return False
        cw_acc = str((cw.get("fixed_args") or {}).get("account") or "").strip().lower()
        if cw_acc and cw_acc != "auto" and cw_acc in used_ids:
            return False
        return True

    if pref_low and pref_low != "auto":
        if pref_low in custom_map:
            cw = custom_map[pref_low]
            return cw["engine"], cw["binary_path"], cw, _is_distinct_custom(cw)
        if pref_low in cli_map:
            return pref_low, cli_map[pref_low], None, (pref_low not in used_ids)

    # Prefer concrete distinct custom MCP workers first (e.g. web-gemini-2 judging web-gemini-3)
    concrete_custom = [w for w in custom_workers if not w["engine"].endswith("-auto")]
    for cw in concrete_custom:
        if _is_distinct_custom(cw):
            return cw["engine"], cw["binary_path"], cw, True
    for eng in HEADLESS_ENGINE_ORDER:
        if eng in cli_map and eng not in used_ids:
            return eng, cli_map[eng], None, True
    for cw in custom_workers:
        if _is_distinct_custom(cw):
            return cw["engine"], cw["binary_path"], cw, True

    # Fallback if only 1 engine is installed on the machine: run clean-room fresh judge session
    if custom_workers:
        cw0 = custom_workers[0]
        return cw0["engine"], cw0["binary_path"], cw0, False
    if cli_map:
        eng0 = next(iter(cli_map))
        return eng0, cli_map[eng0], None, False
    raise ValueError("No local or bridged AI engine available to run independent review.")


def build_cross_review_prompt(task: dict[str, Any], *, diff_text: str, lang: str = "zh") -> str:
    """Prompt an independent AI judge to audit a Git diff and produce a plain-language verdict for a non-coder."""
    is_zh = str(lang or "zh").lower().startswith("zh")
    lang_rule = (
        "请全程使用通俗易懂的简体中文大白话回答，严禁在结论中粘贴代码片段或难懂的 Git 术语，就像给产品经理/老板汇报能不能放心上线一样直白。"
        if is_zh
        else "Write every field in plain, everyday English for a non-programmer. Do NOT paste raw code snippets or Git jargon."
    )
    v_rc = task.get("verify_exit_code")
    v_info = (
        f"Command `{task.get('verify_cmd')}` -> exit {v_rc}\n{str(task.get('verify_output') or '')[:1500]}"
        if task.get("verify_cmd") and v_rc is not None
        else "Not configured / not run"
    )
    clipped_diff = str(diff_text or "").strip()[:32_000]
    return (
        "# Independent Code & Safety Audit (AI Judge)\n\n"
        "Another AI worker just edited files inside an isolated Git copy. The human user does NOT want to read raw code.\n"
        "Your job as an independent judge is to inspect the actual Git diff below against the user's request and check:\n"
        "1. Did it genuinely fulfill the user's request?\n"
        "2. Are there hidden bugs, missing edge cases, accidental deletions of working features, or security risks?\n"
        f"3. {lang_rule}\n\n"
        f"## User's Original Request\nTitle: {task.get('title', '')}\nGoal: {task.get('goal', '')}\n"
        + (f"Latest Revision Note: {task.get('review_note')}\n" if task.get("review_note") else "")
        + f"\n## Automated Test Result\n{v_info}\n\n"
        "## Required Output Format (Wrap ONLY this JSON object inside a ```json fenced code block)\n"
        "```json\n"
        "{\n"
        '  "verdict": "safe",\n'
        '  "headline": "One plain sentence telling the user whether it is safe to merge and why.",\n'
        '  "what_changed": ["1-2 plain everyday bullets of what functional effect changed"],\n'
        '  "risks": ["1-2 plain bullets on safety check or minor caveats"],\n'
        '  "fix_prompt": "If verdict is caution or reject, write 1 clear sentence we can send back to the worker to fix it; leave empty string if safe."\n'
        "}\n"
        "```\n"
        '(Allowed values for "verdict": "safe" = ready to merge confidently, "caution" = mostly works but has a minor flaw worth tweaking, "reject" = broken, wrong, or unsafe.)\n\n'
        f"## Actual Git Diff to Audit\n```diff\n{clipped_diff}\n```\n"
    )


_REVIEW_JSON_RE = re.compile(
    r"(?:<<<\s*REVIEW_JSON\s*>>>|===+\s*REVIEW_JSON\s*===+)([\s\S]*?)(?:<<<\s*END\s*>>>|===+\s*END\s*===+|<<>>)",
    re.IGNORECASE,
)


def parse_cross_review_reply(reply_text: str) -> dict[str, Any]:
    """Extract structured verdict JSON reliably from an AI judge reply."""
    raw = str(reply_text or "").strip()
    candidates: list[str] = []
    m = _REVIEW_JSON_RE.search(raw)
    if m:
        candidates.append(m.group(1).strip())
    brace_start = raw.find("{")
    brace_end = raw.rfind("}")
    if brace_start != -1 and brace_end > brace_start:
        candidates.append(raw[brace_start : brace_end + 1])

    for cand in candidates:
        cleaned = cand.strip()
        if cleaned.startswith("```"):
            lines = [ln for ln in cleaned.splitlines() if not ln.strip().startswith("```")]
            cleaned = "\n".join(lines).strip()
        try:
            obj = json.loads(cleaned)
            if isinstance(obj, dict) and ("verdict" in obj or "headline" in obj):
                v = str(obj.get("verdict") or "caution").strip().lower()
                if v not in ("safe", "caution", "reject"):
                    v = "caution"
                wc = obj.get("what_changed")
                rk = obj.get("risks")
                return {
                    "verdict": v,
                    "headline": str(obj.get("headline") or "").strip()[:400],
                    "what_changed": [str(x).strip() for x in wc if str(x).strip()][:4] if isinstance(wc, list) else [],
                    "risks": [str(x).strip() for x in rk if str(x).strip()][:4] if isinstance(rk, list) else [],
                    "fix_prompt": str(obj.get("fix_prompt") or "").strip()[:400],
                }
        except json.JSONDecodeError:
            continue

    # Graceful fallback if judge replied in plain prose
    clean_lines = [ln.strip("-* \t") for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("```")]
    first_line = clean_lines[0][:300] if clean_lines else "Review completed."
    return {
        "verdict": "caution",
        "headline": first_line,
        "what_changed": clean_lines[1:3],
        "risks": [],
        "fix_prompt": "",
    }


@dataclass
class _RunnerRunState:
    task_id: str
    batch_id: str
    engine: str
    engine_label: str
    requested_agent: str
    fallback_used: bool
    pid: int = 0
    status: str = "starting"  # starting | running | verifying | reviewing | succeeded | failed | stopped
    phase: str = "worktree_prep"  # worktree_prep | worker_running | verifying | self_healing | judging | completed | failed | stopped
    phase_started_at: float = field(default_factory=time.time)
    phase_detail: str = ""
    exit_code: int | None = None
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    output_chunks: list[str] = field(default_factory=list)
    output_chars: int = 0
    stop_requested: bool = False
    error: str = ""
    actual_account: str = ""


class CollabAutoRunner:
    """Thread-safe background multi-engine runner attached to a gateway instance."""

    def __init__(
        self,
        *,
        redact_fn: Callable[[str], str] | None = None,
        notify_fn: Callable[[str], Any] | None = None,
        max_concurrent: int = 4,
        command_override: Callable[[str, Path, Path, str], tuple[list[str], str | None, dict[str, str]]] | None = None,
        review_override: Callable[[dict[str, Any], str, str], dict[str, Any]] | None = None,
    ) -> None:
        self._redact_fn = redact_fn
        self._notify_fn = notify_fn
        self._max_concurrent = max(1, int(max_concurrent))
        self._command_override = command_override
        self._review_override = review_override
        self._lock = threading.Lock()
        self._runs: dict[str, _RunnerRunState] = {}
        self._judging_ids: set[str] = set()
        self._judging_meta: dict[str, dict[str, Any]] = {}

    def _redact(self, text: str) -> str:
        if callable(self._redact_fn) and text:
            return self._redact_fn(text)
        return text

    def _notify(self) -> None:
        if callable(self._notify_fn):
            try:
                self._notify_fn("collab")
            except Exception:
                pass

    def _set_phase(
        self,
        st: _RunnerRunState,
        phase: str,
        detail: str = "",
        *,
        status: str | None = None,
    ) -> None:
        now = time.time()
        with self._lock:
            st.phase = phase
            st.phase_started_at = now
            st.phase_detail = self._redact(detail)[:160] if detail else ""
            if status is not None:
                st.status = status
        self._notify()

    def get_run_snapshot(self, task_id: str, *, include_output: bool = True) -> dict[str, Any] | None:
        now_t = time.time()
        with self._lock:
            st = self._runs.get(task_id)
            jm = dict(self._judging_meta[task_id]) if task_id in self._judging_meta else None
            if st is None and jm is None:
                return None
            if st is None and jm is not None:
                p_start = float(jm.get("phase_started_at") or now_t)
                rev_id = str(jm.get("reviewer") or "ai-judge")
                rev_lbl = str(jm.get("reviewer_label") or "Independent AI Judge")
                return {
                    "task_id": task_id,
                    "engine": rev_id,
                    "engine_label": rev_lbl,
                    "requested_agent": rev_id,
                    "fallback_used": False,
                    "pid": 0,
                    "status": "reviewing",
                    "phase": "judging",
                    "phase_started_at": round(p_start, 3),
                    "phase_elapsed_sec": round(max(0.0, now_t - p_start), 1),
                    "phase_detail": str(jm.get("phase_detail") or rev_lbl),
                    "started_at": round(p_start, 3),
                    "exit_code": None,
                    "elapsed_sec": round(max(0.0, now_t - p_start), 1),
                    "error": "",
                    "output": "",
                }
            assert st is not None
            out_txt = "".join(st.output_chunks) if include_output else ""
            if jm is not None and st.status not in ("starting", "running", "verifying"):
                eff_status = "reviewing"
                eff_phase = "judging"
                eff_p_start = float(jm.get("phase_started_at") or st.phase_started_at)
                eff_p_detail = str(jm.get("phase_detail") or st.phase_detail)
                end_t = now_t
            else:
                eff_status = st.status
                eff_phase = st.phase
                eff_p_start = st.phase_started_at
                eff_p_detail = st.phase_detail
                end_t = st.finished_at if st.finished_at is not None else now_t
            return {
                "task_id": st.task_id,
                "engine": st.engine,
                "engine_label": st.engine_label or _ENGINE_LABELS.get(st.engine, st.engine),
                "requested_agent": st.requested_agent,
                "fallback_used": st.fallback_used,
                "pid": st.pid,
                "status": eff_status,
                "phase": eff_phase,
                "phase_started_at": round(eff_p_start, 3),
                "phase_elapsed_sec": round(max(0.0, end_t - eff_p_start), 1),
                "phase_detail": eff_p_detail,
                "started_at": round(st.started_at, 3),
                "exit_code": st.exit_code,
                "elapsed_sec": round(max(0.0, end_t - st.started_at), 1),
                "error": st.error,
                "output": out_txt,
            }

    def list_active_map(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            tids = sorted(set(self._runs.keys()) | set(self._judging_meta.keys()))
        out: dict[str, dict[str, Any]] = {}
        for tid in tids:
            snap = self.get_run_snapshot(tid, include_output=False)
            if snap is not None:
                out[tid] = snap
        return out

    def list_judging_ids(self) -> list[str]:
        with self._lock:
            return sorted(self._judging_ids)

    def list_judging_map(self) -> dict[str, dict[str, Any]]:
        now_t = time.time()
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for tid, jm in self._judging_meta.items():
                p_start = float(jm.get("phase_started_at") or now_t)
                out[tid] = {
                    **jm,
                    "phase_elapsed_sec": round(max(0.0, now_t - p_start), 1),
                }
            return out

    def schedule_ai_review_async(
        self,
        *,
        dag_mgr: Any,
        home_dir: Path,
        task_id: str,
        preferred_reviewer: str = "",
        lang: str = "zh",
    ) -> bool:
        """Spawn a non-blocking background AI Judge review for externally submitted or inline-patched tasks."""
        tid = worktree_ops.validate_task_id(task_id)
        now_j = time.time()
        with self._lock:
            if tid in self._judging_ids:
                return False
            self._judging_ids.add(tid)
            self._judging_meta[tid] = {
                "task_id": tid,
                "phase": "judging",
                "phase_started_at": now_j,
                "reviewer": preferred_reviewer or "auto",
                "reviewer_label": "Independent AI Judge",
                "cross_checked": True,
                "phase_detail": "Independent AI cross-review",
            }
        self._notify()

        def _bg_judge() -> None:
            try:
                self.run_ai_review(
                    dag_mgr=dag_mgr,
                    home_dir=home_dir,
                    task_id=tid,
                    preferred_reviewer=preferred_reviewer,
                    lang=lang,
                )
            except Exception:
                pass
            finally:
                with self._lock:
                    self._judging_ids.discard(tid)
                    self._judging_meta.pop(tid, None)
                self._notify()

        threading.Thread(target=_bg_judge, name=f"gb-aijudge-{tid}", daemon=True).start()
        return True

    def stop_task(self, task_id: str) -> dict[str, Any]:
        tid = worktree_ops.validate_task_id(task_id)
        with self._lock:
            st = self._runs.get(tid)
            if st is None or st.status not in ("starting", "running"):
                return {"ok": True, "stopped": False, "status": st.status if st else "idle"}
            st.stop_requested = True
            pid = st.pid
        if pid > 0:
            _kill_process_tree(pid)
        self._notify()
        return {"ok": True, "stopped": True, "pid": pid}

    def stop_all(self) -> None:
        with self._lock:
            active_pids = [st.pid for st in self._runs.values() if st.status in ("starting", "running") and st.pid > 0]
            for st in self._runs.values():
                if st.status in ("starting", "running"):
                    st.stop_requested = True
        for pid in active_pids:
            _kill_process_tree(pid)

    def start_task_run(
        self,
        *,
        dag_mgr: Any,
        home_dir: Path,
        task_id: str,
        preferred_engine: str = "",
        timeout_sec: float = DEFAULT_RUNNER_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Provision isolated Git worktree if needed and spawn the selected worker asynchronously."""
        tid = worktree_ops.validate_task_id(task_id)
        with self._lock:
            existing = self._runs.get(tid)
            if existing is not None and existing.status in ("starting", "running"):
                raise ValueError(f"Task {tid} is already actively running (PID {existing.pid})")
            running_cnt = sum(1 for r in self._runs.values() if r.status in ("starting", "running"))
            if running_cnt >= self._max_concurrent:
                raise ValueError(
                    f"Maximum concurrent workers ({self._max_concurrent}) reached; wait for an active task to finish."
                )

        detail = dag_mgr.get_task_detail(tid, home_dir=home_dir)["task"]
        if detail["status"] == "blocked_dep":
            raise ValueError("Cannot run task before upstream dependencies are accepted")
        if detail["status"] == "accepted":
            raise ValueError("Task is already accepted and merged")
        if detail["status"] == "pending_approval":
            dag_mgr.approve_dispatch(task_id=tid)
            detail = dag_mgr.get_task_detail(tid, home_dir=home_dir)["task"]

        prefs = dag_mgr.get_cockpit_prefs() if hasattr(dag_mgr, "get_cockpit_prefs") else {}
        req_agent = (
            preferred_engine.strip()
            or str(detail.get("assigned_agent") or "").strip()
            or str(prefs.get("default_engine") or "codex").strip()
        )
        custom_spec: dict[str, Any] | None = None
        if self._command_override is not None:
            engine = req_agent if req_agent in _ENGINE_LABELS else "codex"
            eng_label = _ENGINE_LABELS.get(engine, engine)
            bin_path = "override"
            fallback_used = False
        else:
            engine, bin_path, custom_spec = select_best_headless_engine(req_agent, home_dir=home_dir)
            eng_label = custom_spec["label"] if custom_spec is not None else _ENGINE_LABELS.get(engine, engine)
            fallback_used = engine != req_agent and req_agent not in ("any", "")

        run_state = _RunnerRunState(
            task_id=tid,
            batch_id=str(detail.get("batch_id") or ""),
            engine=engine,
            engine_label=eng_label,
            requested_agent=req_agent,
            fallback_used=fallback_used,
            status="starting",
            phase="worktree_prep",
            phase_detail="Preparing isolated Git worktree",
        )
        with self._lock:
            if len(self._runs) >= 64:
                finished_keys = [k for k, v in self._runs.items() if v.status not in ("starting", "running", "verifying", "reviewing")]
                for fk in finished_keys[:32]:
                    self._runs.pop(fk, None)
            self._runs[tid] = run_state
        self._notify()

        try:
            claim_res = dag_mgr.claim_task(
                home_dir=home_dir,
                task_id=tid,
                worker_agent=engine,
            )
        except Exception:
            with self._lock:
                self._runs.pop(tid, None)
            self._notify()
            raise
        task_live = claim_res["task"]
        with self._lock:
            run_state.batch_id = str(task_live["batch_id"])
        wt_dir = Path(str(task_live["worktree_path"])).resolve()
        ho_dir = worktree_ops.ensure_task_handoff_dir(home_dir, tid)

        clamped_to = max(10.0, min(3600.0, float(timeout_sec)))
        if custom_spec is not None and self._command_override is None:
            worker_thread = threading.Thread(
                target=self._execute_mcp_patch_thread,
                kwargs={
                    "run_state": run_state,
                    "custom_spec": custom_spec,
                    "dag_mgr": dag_mgr,
                    "home_dir": home_dir,
                    "wt_dir": wt_dir,
                    "ho_dir": ho_dir,
                    "task_live": task_live,
                    "timeout_sec": clamped_to,
                },
                name=f"gb-mcpworker-{tid}",
                daemon=True,
            )
        else:
            prompt_text = build_task_prompt(task_live, handoff_dir=ho_dir)
            if self._command_override is not None:
                argv, stdin_payload, shim_env = self._command_override(engine, wt_dir, ho_dir, prompt_text)
            else:
                argv, stdin_payload, shim_env = build_engine_launch_spec(
                    engine=engine,
                    binary_path=bin_path,
                    worktree_dir=wt_dir,
                    handoff_dir=ho_dir,
                    prompt_text=prompt_text,
                )
            worker_thread = threading.Thread(
                target=self._execute_cli_thread,
                kwargs={
                    "run_state": run_state,
                    "dag_mgr": dag_mgr,
                    "home_dir": home_dir,
                    "wt_dir": wt_dir,
                    "ho_dir": ho_dir,
                    "argv": argv,
                    "stdin_payload": stdin_payload,
                    "shim_env": shim_env,
                    "timeout_sec": clamped_to,
                },
                name=f"gb-autorun-{tid}",
                daemon=True,
            )

        worker_thread.start()
        self._notify()
        return {
            "ok": True,
            "started": True,
            "runner": self.get_run_snapshot(tid, include_output=False),
            "task": task_live,
        }

    def _append_output(self, st: _RunnerRunState, chunk: str) -> None:
        if not chunk:
            return
        safe_chunk = self._redact(chunk)
        with self._lock:
            rem = MAX_LIVE_RUNNER_CHARS - st.output_chars
            if rem <= 0:
                return
            clipped = safe_chunk[:rem]
            st.output_chunks.append(clipped)
            st.output_chars += len(clipped)

    def _execute_mcp_patch_thread(
        self,
        *,
        run_state: _RunnerRunState,
        custom_spec: dict[str, Any],
        dag_mgr: Any,
        home_dir: Path,
        wt_dir: Path,
        ho_dir: Path,
        task_live: dict[str, Any],
        timeout_sec: float,
    ) -> None:
        env = _build_runner_env()
        argv = mcp_discovery.resolve_launch_argv(custom_spec["command"], list(custom_spec.get("args") or []), env=env)

        srv_cwd = custom_spec.get("cwd") or str(wt_dir)
        popen_kwargs: dict[str, Any] = {
            "cwd": srv_cwd,
            "env": env,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
        }
        if IS_WIN:
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        self._append_output(
            run_state,
            f"[GemBridge Worker] Dispatching isolated worktree patch session to {run_state.engine_label}\n  worktree: {wt_dir}\n",
        )
        proc: subprocess.Popen[str] | None = None
        rc = 0
        summary_txt = ""
        timed_out = False
        deadline = time.monotonic() + timeout_sec
        rpc_queue: queue.Queue[dict[str, Any] | None] = queue.Queue()

        try:
            context_text = _collect_worktree_context(wt_dir, task_live, redact_fn=self._redact_fn)
            prompt_text = build_mcp_patch_prompt(task_live, context_text=context_text)
            self._append_output(run_state, f"[Context] Packed {len(context_text):,} chars of relevant worktree source files.\n")

            proc = subprocess.Popen(argv, **popen_kwargs)
            with self._lock:
                run_state.pid = int(proc.pid)
            self._set_phase(run_state, "worker_running", run_state.engine_label, status="running")

            def _stdout_reader() -> None:
                assert proc is not None and proc.stdout is not None
                try:
                    for raw_ln in proc.stdout:
                        s = raw_ln.strip()
                        if not s or not s.startswith("{"):
                            continue
                        try:
                            rpc_queue.put(json.loads(s))
                        except json.JSONDecodeError:
                            continue
                except Exception:
                    pass
                finally:
                    rpc_queue.put(None)

            def _stderr_drainer() -> None:
                assert proc is not None and proc.stderr is not None
                try:
                    for err_ln in proc.stderr:
                        if err_ln.strip():
                            self._append_output(run_state, f"[worker] {err_ln}")
                except Exception:
                    pass

            threading.Thread(target=_stdout_reader, daemon=True).start()
            threading.Thread(target=_stderr_drainer, daemon=True).start()

            req_seq = 0

            def _rpc_call(method: str, params: dict[str, Any]) -> dict[str, Any]:
                nonlocal req_seq, timed_out
                assert proc is not None and proc.stdin is not None
                req_seq += 1
                rid = req_seq
                payload = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, ensure_ascii=False)
                proc.stdin.write(payload + "\n")
                proc.stdin.flush()
                while True:
                    if run_state.stop_requested:
                        raise RuntimeError("Worker stopped by operator")
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        timed_out = True
                        raise TimeoutError(f"Timed out after {timeout_sec:.0f}s")
                    try:
                        msg = rpc_queue.get(timeout=min(1.0, rem))
                    except queue.Empty:
                        if proc.poll() is not None:
                            raise RuntimeError(f"Worker process exited prematurely (code {proc.returncode})")
                        continue
                    if msg is None:
                        raise RuntimeError("Worker stdio stream closed unexpectedly")
                    if msg.get("id") == rid:
                        return msg

            _rpc_call(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "gembridge-collab-runner", "version": "0.13.1"},
                },
            )
            if proc.stdin is not None:
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
                proc.stdin.flush()

            if custom_spec.get("init_tool"):
                self._append_output(run_state, f"[Init] Ensuring background worker session ({custom_spec['init_tool']}) is ready...\n")
                self._notify()
                _rpc_call(
                    "tools/call",
                    {"name": custom_spec["init_tool"], "arguments": dict(custom_spec.get("init_args") or {})},
                )

            call_args = dict(custom_spec.get("fixed_args") or {})
            call_args[custom_spec["prompt_arg"]] = prompt_text
            self._append_output(run_state, f"[Generating] Waiting for {run_state.engine_label} code patch...\n")
            self._notify()

            rpc_res = _rpc_call("tools/call", {"name": custom_spec["tool"], "arguments": call_args})
            reply_md, meta_info = _extract_mcp_tool_reply(rpc_res, reply_field=custom_spec["reply_field"])
            raw_acc = str(meta_info.get("account") or "").strip()
            if raw_acc:
                with self._lock:
                    run_state.actual_account = raw_acc
            acc_used = raw_acc or run_state.engine
            self._append_output(
                run_state,
                f"[Reply] Received {len(reply_md):,} chars from {acc_used}.\n",
            )
            patch_res = apply_structured_patch_reply(wt_dir, reply_md)
            summary_txt = patch_res["summary"]
            if patch_res["applied_files"]:
                self._append_output(
                    run_state,
                    "[Patched] Applied edits to: " + ", ".join(patch_res["applied_files"]) + "\n",
                )
            if patch_res["errors"]:
                self._append_output(
                    run_state,
                    "[Patch Warnings]\n" + "\n".join(f"  - {e}" for e in patch_res["errors"]) + "\n",
                )
            self._notify()

            # Optional 1-turn automatic self-healing if patch errors occurred or verify_cmd failed!
            v_cmd = str(task_live.get("verify_cmd") or "").strip()
            heal_reason = ""
            if not patch_res["applied_files"] or patch_res["errors"]:
                heal_reason = (
                    "Your previous response could not be cleanly applied:\n"
                    + ("\n".join(patch_res["errors"]) if patch_res["errors"] else "No <<<FILE: ...>>> or <<<WRITE: ...>>> blocks were detected.")
                )
            elif v_cmd and not run_state.stop_requested:
                self._set_phase(run_state, "verifying", v_cmd, status="verifying")
                vres = worktree_ops.run_worktree_verify_command(
                    home_dir=home_dir,
                    worktree_path=str(wt_dir),
                    verify_cmd=v_cmd,
                    redact_fn=self._redact_fn,
                )
                self._append_output(run_state, f"[Verify] `{v_cmd}` -> exit {vres['exit_code']}\n")
                if vres["exit_code"] != 0:
                    heal_reason = f"Verification command `{v_cmd}` failed with exit code {vres['exit_code']}:\n{vres['output'][:3000]}"

            if heal_reason and not run_state.stop_requested and (deadline - time.monotonic()) > 20.0:
                self._set_phase(run_state, "self_healing", f"1-turn auto-repair ({acc_used})", status="running")
                self._append_output(
                    run_state,
                    f"[Self-Heal] Requesting 1 automatic repair pass in existing session ({acc_used})...\n",
                )
                self._notify()
                fresh_ctx = _collect_worktree_context(wt_dir, task_live, redact_fn=self._redact_fn)
                heal_prompt = (
                    f"{heal_reason}\n\n"
                    "CRITICAL: Wrap your ENTIRE corrected patch inside ONE 4-backtick ````text ... ```` block "
                    "(preserve exact 4/8-space indentation; NO inner ``` fences inside file contents) using "
                    "`<<<FILE: path>>>` (`<<<SEARCH>>>` / `<<<REPLACE>>>` / `<<<END>>>`) or `<<<WRITE: path>>>` ... `<<<END>>>` "
                    "against the current worktree state below:\n\n"
                    f"{fresh_ctx}"
                )
                follow_args = dict(custom_spec.get("fixed_args") or {})
                follow_args.update(dict(custom_spec.get("followup_args") or {}))
                # Pin follow-up to the exact lane/account that answered Turn 1 so auto-pool schedulers never jump tabs!
                if raw_acc and "account" in follow_args:
                    follow_args["account"] = raw_acc
                follow_args[custom_spec["prompt_arg"]] = heal_prompt
                rpc_res2 = _rpc_call("tools/call", {"name": custom_spec["tool"], "arguments": follow_args})
                reply_md2, _ = _extract_mcp_tool_reply(rpc_res2, reply_field=custom_spec["reply_field"])
                patch_res2 = apply_structured_patch_reply(wt_dir, reply_md2)
                if patch_res2["applied_files"]:
                    self._append_output(
                        run_state,
                        "[Self-Heal Patched] Updated: " + ", ".join(patch_res2["applied_files"]) + "\n",
                    )
                if patch_res2["summary"]:
                    summary_txt = patch_res2["summary"]

            if summary_txt:
                (ho_dir / "agent-summary.md").write_text(summary_txt + "\n", encoding="utf-8")
        except Exception as exc:
            rc = -1
            run_state.error = self._redact(str(exc))
            self._append_output(run_state, f"\n[Worker Error] {run_state.error}\n")
        finally:
            if proc is not None:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                if proc.poll() is None:
                    _kill_process_tree(proc.pid)
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass

        self._finalize_task_after_worker(
            run_state=run_state,
            dag_mgr=dag_mgr,
            home_dir=home_dir,
            wt_dir=wt_dir,
            ho_dir=ho_dir,
            rc=rc,
            timed_out=timed_out,
            timeout_sec=timeout_sec,
            explicit_summary=summary_txt,
        )

    def _execute_cli_thread(
        self,
        *,
        run_state: _RunnerRunState,
        dag_mgr: Any,
        home_dir: Path,
        wt_dir: Path,
        ho_dir: Path,
        argv: list[str],
        stdin_payload: str | None,
        shim_env: dict[str, str],
        timeout_sec: float,
    ) -> None:
        env = _build_runner_env()
        for ek, ev in (shim_env or {}).items():
            if not mcp_discovery.is_forbidden_env_key(ek.upper()):
                env[ek] = ev

        popen_kwargs: dict[str, Any] = {
            "cwd": str(wt_dir),
            "env": env,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
        }
        if IS_WIN:
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        header_msg = f"[GemBridge Auto-Runner] Launching {run_state.engine_label} in isolated worktree:\n  cwd: {wt_dir}\n\n"
        self._append_output(run_state, header_msg)

        proc: subprocess.Popen[str] | None = None
        last_notify = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.Popen(argv, **popen_kwargs)
            with self._lock:
                run_state.pid = int(proc.pid)
            self._set_phase(run_state, "worker_running", run_state.engine_label, status="running")

            if proc.stdin is not None:
                try:
                    if stdin_payload:
                        proc.stdin.write(stdin_payload)
                        proc.stdin.flush()
                except OSError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            def _watchdog() -> None:
                nonlocal timed_out
                assert proc is not None
                deadline = time.monotonic() + timeout_sec
                while proc.poll() is None:
                    if run_state.stop_requested:
                        _kill_process_tree(proc.pid)
                        return
                    if time.monotonic() >= deadline:
                        timed_out = True
                        _kill_process_tree(proc.pid)
                        return
                    time.sleep(0.4)

            wd = threading.Thread(target=_watchdog, daemon=True)
            wd.start()

            if proc.stdout is not None:
                for line in proc.stdout:
                    self._append_output(run_state, line)
                    now_m = time.monotonic()
                    if (now_m - last_notify) >= 1.2:
                        last_notify = now_m
                        self._notify()

            rc = proc.wait(timeout=10)
        except Exception as exc:
            rc = -1
            run_state.error = self._redact(str(exc))
            self._append_output(run_state, f"\n[Auto-Runner Error] {run_state.error}\n")
        finally:
            if proc is not None:
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                if proc.poll() is None:
                    _kill_process_tree(proc.pid)
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass

        self._finalize_task_after_worker(
            run_state=run_state,
            dag_mgr=dag_mgr,
            home_dir=home_dir,
            wt_dir=wt_dir,
            ho_dir=ho_dir,
            rc=rc,
            timed_out=timed_out,
            timeout_sec=timeout_sec,
            explicit_summary="",
        )

    def _finalize_task_after_worker(
        self,
        *,
        run_state: _RunnerRunState,
        dag_mgr: Any,
        home_dir: Path,
        wt_dir: Path,
        ho_dir: Path,
        rc: int,
        timed_out: bool,
        timeout_sec: float,
        explicit_summary: str = "",
    ) -> None:
        with self._lock:
            run_state.exit_code = int(rc)
            if not run_state.stop_requested:
                run_state.status = "verifying"
            transcript = "".join(run_state.output_chunks)

        if run_state.engine == "antigravity" and rc != 0 and "please sign in" in transcript.lower():
            signin_hint = "Antigravity CLI requires one-time login: run 'agy' in a terminal once to sign in."
            run_state.error = signin_hint

        try:
            worktree_ops.save_handoff_file(
                home_dir=home_dir,
                task_id=run_state.task_id,
                filename="auto-runner.log",
                content_bytes=transcript.encode("utf-8", errors="replace")[: 512 * 1024],
            )
        except Exception:
            pass

        summary_txt = explicit_summary.strip()
        if not summary_txt:
            summary_md = ho_dir / "agent-summary.md"
            if summary_md.is_file() and not summary_md.is_symlink():
                try:
                    summary_txt = summary_md.read_text(encoding="utf-8", errors="replace").strip()[:1200]
                except OSError:
                    summary_txt = ""
        if not summary_txt:
            tail_lines = [
                ln.strip()
                for ln in transcript.splitlines()
                if ln.strip() and not ln.startswith(("[GemBridge", "[Context]", "[Init]", "[Generating]"))
            ]
            summary_txt = "\n".join(tail_lines[-8:])[:1200]

        try:
            cur_detail = dag_mgr.get_task_detail(run_state.task_id, home_dir=home_dir)["task"]
            if cur_detail.get("verify_cmd") and not run_state.stop_requested:
                self._set_phase(run_state, "verifying", str(cur_detail.get("verify_cmd") or ""), status="verifying")
                try:
                    dag_mgr.run_task_verification(home_dir=home_dir, task_id=run_state.task_id)
                except Exception:
                    pass

            ev = worktree_ops.capture_objective_evidence(
                home_dir=home_dir,
                task_id=run_state.task_id,
                worktree_path=str(wt_dir),
                base_commit=str(cur_detail.get("base_commit") or ""),
                redact_fn=self._redact_fn,
            )
            has_changes = bool(ev.get("changed_files"))
            if run_state.stop_requested:
                pass
            elif rc == 0 or has_changes:
                effective_actor = run_state.engine
                if run_state.actual_account:
                    acc_l = run_state.actual_account.lower()
                    for cw_cand in load_custom_mcp_workers(home_dir):
                        cw_a = str((cw_cand.get("fixed_args") or {}).get("account") or "").strip().lower()
                        if cw_a and cw_a != "auto" and cw_a == acc_l:
                            effective_actor = cw_cand["engine"]
                            break
                dag_mgr.submit_for_review(
                    home_dir=home_dir,
                    task_id=run_state.task_id,
                    summary=summary_txt or f"Worker ({run_state.engine_label}) completed in isolated worktree.",
                    actor=effective_actor,
                )
                prefs_fin = dag_mgr.get_cockpit_prefs() if hasattr(dag_mgr, "get_cockpit_prefs") else {}
                should_judge = has_changes and not run_state.stop_requested and (
                    self._review_override is not None
                    or (self._command_override is None and bool(prefs_fin.get("auto_ai_review", False)))
                )
                if should_judge:
                    try:
                        self._set_phase(run_state, "judging", "Independent AI cross-review", status="reviewing")
                        self._append_output(run_state, "\n[AI Judge] Running independent cross-review on code changes...\n")
                        self._notify()
                        rev_res = self.run_ai_review(
                            dag_mgr=dag_mgr,
                            home_dir=home_dir,
                            task_id=run_state.task_id,
                            preferred_reviewer=str(prefs_fin.get("default_reviewer") or ""),
                        )
                        rev_obj = ((rev_res.get("task") or {}).get("evidence") or {}).get("ai_review") or {}
                        self._append_output(
                            run_state,
                            f"[AI Judge -> {rev_obj.get('reviewer_label', 'Judge')}] Verdict: {rev_obj.get('verdict')} | {rev_obj.get('headline', '')}\n",
                        )
                    except Exception as j_exc:
                        self._append_output(run_state, f"[AI Judge skipped] {self._redact(str(j_exc))}\n")
            else:
                fail_note = run_state.error or f"Worker ({run_state.engine_label}) exited with code {rc} and 0 file changes."
                dag_mgr.request_rework(
                    task_id=run_state.task_id,
                    review_note=fail_note,
                )
        except Exception:
            pass

        finished_ts = time.time()
        with self._lock:
            run_state.finished_at = finished_ts
            run_state.phase_detail = ""
            if run_state.stop_requested:
                run_state.status = "stopped"
                run_state.phase = "stopped"
            elif timed_out:
                run_state.status = "failed"
                run_state.phase = "failed"
                run_state.error = f"Timed out after {timeout_sec:.0f}s"
            elif rc == 0:
                run_state.status = "succeeded"
                run_state.phase = "completed"
            else:
                run_state.status = "failed"
                run_state.phase = "failed"
                if not run_state.error:
                    run_state.error = f"Worker exited with code {rc}"

        self._notify()

    def run_ai_review(
        self,
        *,
        dag_mgr: Any,
        home_dir: Path,
        task_id: str,
        preferred_reviewer: str = "",
        lang: str = "zh",
        timeout_sec: float = 180.0,
    ) -> dict[str, Any]:
        """Run an independent AI Judge (distinct from the coding worker) on `task_id`'s Git diff in read-only mode."""
        tid = worktree_ops.validate_task_id(task_id)
        detail = dag_mgr.get_task_detail(tid, home_dir=home_dir, refresh_evidence=True)["task"]
        ev = detail.get("evidence") or {}
        diff_text = str(ev.get("diff_text") or "").strip()
        if not diff_text:
            raise ValueError("No code changes detected in isolated copy yet; nothing for AI judge to review.")

        coder_engine = str(detail.get("claimed_by") or detail.get("assigned_agent") or "").strip().lower()
        with self._lock:
            prev_st = self._runs.get(tid)
            coder_account = prev_st.actual_account if prev_st is not None else ""
        if self._review_override is not None:
            parsed = self._review_override(detail, diff_text, preferred_reviewer)
            rev_payload = {
                "verdict": parsed.get("verdict", "safe"),
                "reviewer": parsed.get("reviewer", "mock-judge"),
                "reviewer_label": parsed.get("reviewer_label", "Independent AI Judge"),
                "coder_engine": coder_engine,
                "cross_checked": bool(parsed.get("cross_checked", True)),
                "headline": parsed.get("headline", ""),
                "what_changed": parsed.get("what_changed", []),
                "risks": parsed.get("risks", []),
                "fix_prompt": parsed.get("fix_prompt", ""),
            }
            res_out = dag_mgr.save_ai_review(task_id=tid, review=rev_payload)
            self._notify()
            return res_out

        judge_eng, bin_path, custom_spec, cross_ok = select_independent_reviewer(
            coder_engine,
            preferred_reviewer=preferred_reviewer,
            home_dir=home_dir,
            worker_account=coder_account,
        )
        judge_label = custom_spec["label"] if custom_spec is not None else _ENGINE_LABELS.get(judge_eng, judge_eng)
        owns_judging_slot = False
        now_jr = time.time()
        with self._lock:
            if tid not in self._judging_ids:
                self._judging_ids.add(tid)
                owns_judging_slot = True
            existing_jm = self._judging_meta.get(tid) or {}
            self._judging_meta[tid] = {
                "task_id": tid,
                "phase": "judging",
                "phase_started_at": float(existing_jm.get("phase_started_at") or now_jr),
                "reviewer": judge_eng,
                "reviewer_label": judge_label,
                "cross_checked": cross_ok,
                "phase_detail": judge_label,
            }
        self._notify()

        try:
            prompt_text = build_cross_review_prompt(detail, diff_text=diff_text, lang=lang)
            env = _build_runner_env()

            if custom_spec is not None:
                argv = mcp_discovery.resolve_launch_argv(custom_spec["command"], list(custom_spec.get("args") or []), env=env)
                popen_kw: dict[str, Any] = {
                    "cwd": custom_spec.get("cwd") or str(home_dir),
                    "env": env,
                    "stdin": subprocess.PIPE,
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.PIPE,
                    "text": True,
                    "encoding": "utf-8",
                    "errors": "replace",
                    "bufsize": 1,
                }
                if IS_WIN:
                    popen_kw["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
                else:
                    popen_kw["start_new_session"] = True
                proc = subprocess.Popen(argv, **popen_kw)
                rpc_q: queue.Queue[dict[str, Any] | None] = queue.Queue()

                def _read_out() -> None:
                    assert proc.stdout is not None
                    try:
                        for ln in proc.stdout:
                            s = ln.strip()
                            if s.startswith("{"):
                                try:
                                    rpc_q.put(json.loads(s))
                                except json.JSONDecodeError:
                                    pass
                    finally:
                        rpc_q.put(None)

                def _drain_err() -> None:
                    assert proc.stderr is not None
                    try:
                        for _ in proc.stderr:
                            pass
                    except Exception:
                        pass

                threading.Thread(target=_read_out, daemon=True).start()
                threading.Thread(target=_drain_err, daemon=True).start()
                deadline = time.monotonic() + timeout_sec
                seq = 0

                def _call(method: str, params: dict[str, Any]) -> dict[str, Any]:
                    nonlocal seq
                    assert proc.stdin is not None
                    seq += 1
                    rid = seq
                    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, ensure_ascii=False) + "\n")
                    proc.stdin.flush()
                    while True:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError("AI Judge timed out")
                        try:
                            msg = rpc_q.get(timeout=min(1.0, rem))
                        except queue.Empty:
                            if proc.poll() is not None:
                                raise RuntimeError(f"AI Judge process exited (code {proc.returncode})")
                            continue
                        if msg is None:
                            raise RuntimeError("AI Judge stream closed unexpectedly")
                        if msg.get("id") == rid:
                            return msg

                try:
                    _call(
                        "initialize",
                        {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "gembridge-ai-judge", "version": "0.13.1"},
                        },
                    )
                    if proc.stdin is not None:
                        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
                        proc.stdin.flush()
                    if custom_spec.get("init_tool"):
                        _call("tools/call", {"name": custom_spec["init_tool"], "arguments": dict(custom_spec.get("init_args") or {})})
                    c_args = dict(custom_spec.get("fixed_args") or {})
                    c_args["new_chat"] = True
                    c_args[custom_spec["prompt_arg"]] = prompt_text
                    res_rpc = _call("tools/call", {"name": custom_spec["tool"], "arguments": c_args})
                    reply_raw, _ = _extract_mcp_tool_reply(res_rpc, reply_field=custom_spec["reply_field"])
                finally:
                    for st_io in (proc.stdin, proc.stdout, proc.stderr):
                        if st_io is not None:
                            try:
                                st_io.close()
                            except OSError:
                                pass
                    if proc.poll() is None:
                        _kill_process_tree(proc.pid)
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        pass
            else:
                # Read-only CLI Judge inside an empty isolated judge directory (cannot touch worktree!)
                judge_cwd = worktree_ops.ensure_task_handoff_dir(home_dir, tid) / "_judge_ro"
                judge_cwd.mkdir(parents=True, exist_ok=True)
                if judge_eng == "codex":
                    raw_args = ["exec", "-C", str(judge_cwd), "-s", "read-only", "--ephemeral", "--color", "never", "-"]
                    stdin_txt: str | None = prompt_text
                elif judge_eng == "claude-code":
                    raw_args = ["-p"]
                    stdin_txt = prompt_text
                elif judge_eng == "gemini-cli":
                    raw_args = ["-p", "Review the Git diff provided on stdin and output ONLY the <<<REVIEW_JSON>>> block."]
                    stdin_txt = prompt_text
                elif judge_eng == "antigravity":
                    raw_args = ["-p", "--mode", "plan", "--disable-slash-commands"]
                    stdin_txt = prompt_text
                else:
                    jb = judge_cwd / "_review_brief.md"
                    jb.write_text(prompt_text, encoding="utf-8")
                    raw_args = ["run", "--archived", "--file", str(jb), "Output ONLY the <<<REVIEW_JSON>>> block."]
                    stdin_txt = None
                argv = mcp_discovery.resolve_launch_argv(bin_path, raw_args, env=env)
                cp = subprocess.run(
                    argv,
                    input=stdin_txt,
                    cwd=str(judge_cwd),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                    creationflags=CREATE_NO_WINDOW if IS_WIN else 0,
                )
                reply_raw = (cp.stdout or "") + "\n" + (cp.stderr or "")
                if cp.returncode != 0 and not _REVIEW_JSON_RE.search(reply_raw):
                    raise RuntimeError(f"Judge CLI ({judge_label}) exited with code {cp.returncode}: {self._redact(reply_raw[:300])}")

            parsed_rev = parse_cross_review_reply(self._redact(reply_raw))
            rev_record = {
                **parsed_rev,
                "reviewer": judge_eng,
                "reviewer_label": judge_label,
                "coder_engine": coder_engine,
                "cross_checked": cross_ok,
            }
            saved = dag_mgr.save_ai_review(task_id=tid, review=rev_record)
            self._notify()
            return saved
        finally:
            if owns_judging_slot:
                with self._lock:
                    self._judging_ids.discard(tid)
                    self._judging_meta.pop(tid, None)
                self._notify()


def get_or_create_collab_runner(ctx: Any) -> CollabAutoRunner:
    """Return the singleton `CollabAutoRunner` attached to `ctx`, creating it atomically if absent."""
    existing = getattr(ctx, "collab_runner", None)
    if isinstance(existing, CollabAutoRunner):
        return existing
    notify_cb = getattr(ctx, "notify_ui_changed", None)
    runner = CollabAutoRunner(
        redact_fn=getattr(ctx, "redact", None),
        notify_fn=notify_cb if callable(notify_cb) else None,
    )
    setattr(ctx, "collab_runner", runner)
    return runner
