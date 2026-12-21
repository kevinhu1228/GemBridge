#!/usr/bin/env python3
"""
Execution policy, subprocess environment allowlist, safe binary resolution,
allowlisted command builders, process-tree cleanup, and output formatting.
"""

from __future__ import annotations

import base64
import collections
from dataclasses import dataclass
import difflib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
from typing import Any
import weakref

from starlette.responses import JSONResponse

from . import code_tools
from . import config as cfg
from .context import (
    MAX_OUTPUT_CHARS,
    MAX_SYNC_PROC_BUF_BYTES,
    GatewayContext,
    validate_extra_path_entries,
)
from .runtime_extras import (
    _PARTIAL_SECRET_TAIL_RE,
    _is_partial_secret_tail,
    decode_mixed_utf8_gb18030 as _decode_mixed_utf8_gb18030,
    trim_bounded_utf8 as _trim_bounded_utf8,
)
from .security import (
    ALWAYS_WRITE_PROTECTED_ROOT_FILES,
    DENIED_DIR_NAMES,
    DENIED_NAME_GLOBS,
    SECRET_CONFIG_GLOBS,
    WRITE_PROTECTED_ROOT_FILES,
    GatewayPermissionError,
    _active_write_protected_root_files,
    _get_mount_mode,
    _is_link_or_junction,
    _is_sensitive_path,
    _resolve_relative_to_cwd,
    _resolve_relative_to_cwd_with_root,
    classify_governance_write_policy,
    is_protected_rule_dir_path,
    validate_mutable_subtree,
)

_FALLBACK_WINDOWS_CORE_ENV_KEYS: frozenset[str] = frozenset(
    {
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
)
_WINDOWS_CORE_ENV_KEYS: frozenset[str] = getattr(
    cfg, "WINDOWS_CORE_ENV_KEYS", _FALLBACK_WINDOWS_CORE_ENV_KEYS
)

ALLOWED_ENV_KEYS = _WINDOWS_CORE_ENV_KEYS | frozenset(
    {
        # Extra POSIX / cross-platform OS core
        "TMPDIR",
        "HOME",
        "USERDOMAIN",
        "PSMODULEPATH",
        "SESSIONNAME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "COLORTERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        # Toolchains & runtime hygiene
        "GOPATH",
        "GOROOT",
        "GOMODCACHE",
        "GOCACHE",
        "GOPROXY",
        "GOSUMDB",
        "CGO_ENABLED",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUST_BACKTRACE",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYENV_ROOT",
        "NVM_DIR",
        "VOLTA_HOME",
        "BUN_INSTALL",
        "FNM_DIR",
        "NODE_PATH",
        "NO_COLOR",
        "FORCE_COLOR",
        "CI",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NO_PROXY",
    }
)
PROXY_ENV_KEYS = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})
SECRET_ENV_SUBSTRINGS = ("TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH_SOCK")
NEVER_PASSTHROUGH_PREFIXES = ("TASK_GATEWAY_TOKEN", "LOCAL_SHELL_MCP_", "LAGK_ENV_FILE")


def parse_env_passthrough_raw(raw: str) -> set[str]:
    if not raw:
        return set()
    keys: set[str] = set()
    for item in re.split(r"[;,\s]+", raw):
        k = item.strip().upper()
        if not k or any(k.startswith(p) for p in NEVER_PASSTHROUGH_PREFIXES):
            continue
        keys.add(k)
    return keys


def _parse_env_passthrough(home_dir: Path | None = None) -> set[str]:
    raw = cfg.get_setting("TASK_GATEWAY_ENV_PASSTHROUGH", "", home=home_dir)
    return parse_env_passthrough_raw(raw)


def _find_safe_exec(ctx: GatewayContext, names: tuple[str, ...], tool_label: str) -> str:
    ws = ctx.get_workspace_root()
    found = cfg.find_executable_safe(names, exclude_dirs=(ws,))
    if found:
        return found
    raise RuntimeError(f"Executable for '{tool_label}' ({', '.join(names)}) not found on safe PATH")


def _safe_subprocess_env(
    ctx: GatewayContext,
    *,
    for_internal_tool: bool = False,
    base_root: Path | None = None,
    caller_author: str = "",
) -> dict[str, str]:
    ws = ctx.get_workspace_root()
    eff_root = base_root if base_root is not None else ws
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(ku.startswith(p) for p in NEVER_PASSTHROUGH_PREFIXES):
            continue
        if ku in PROXY_ENV_KEYS:
            if "@" in v:
                continue
            env[k] = v
            continue
        if ku in ctx.env_passthrough_keys:
            env[k] = v
            continue
        if ku in ALLOWED_ENV_KEYS:
            if any(sub in ku for sub in SECRET_ENV_SUBSTRINGS):
                continue
            env[k] = v

    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws)
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    if os.name == "nt":
        env["POWERSHELL_UPDATECHECK"] = "Off"
        env["POWERSHELL_TELEMETRY_OPTOUT"] = "1"
    if eff_root.parent != eff_root:
        env["GIT_CEILING_DIRECTORIES"] = str(eff_root.parent.resolve())

    if for_internal_tool:
        env["LAGK_HOME"] = str(ctx.home_dir)
        env["LAGK_GATEWAY_MODE"] = "1"
        env["LAGK_WT_BASE_ROOT"] = str(eff_root.resolve())
        git_bin = cfg.find_executable_safe(("git.exe", "git") if os.name == "nt" else ("git",), exclude_dirs=(ws,))
        if git_bin:
            env["LAGK_GIT_BIN"] = git_bin
            env["LAGK_GIT_EXE"] = git_bin

    clean_author = str(caller_author or "").strip()
    if clean_author and not any(ch in clean_author for ch in ("\x00", "\r", "\n")):
        env["LAGK_CALLER_AUTHOR"] = clean_author[:64]

    real_rg = cfg.find_real_rg(ctx.bin_dir)
    if real_rg:
        env["LAGK_REAL_RG_PATH"] = real_rg
    shim_rg = ctx.bin_dir / ("rg.exe" if os.name == "nt" else "rg")
    if shim_rg.is_file():
        env["PATH"] = f"{ctx.bin_dir}{os.pathsep}{env.get('PATH', '')}"
    if ctx.extra_path_dirs:
        live_valid, _ = validate_extra_path_entries(
            ctx.extra_path_dirs,
            workspace_root=ws,
            extra_mounts=ctx.runtime.get_extra_mounts(),
            home_dir=ctx.home_dir,
        )
        if live_valid:
            cur_path_raw = env.get("PATH", "")
            parts = [p for p in cur_path_raw.split(os.pathsep) if p] if cur_path_raw else []
            seen_norm: set[str] = set()
            for existing in parts:
                cleaned = existing.strip().strip('"').rstrip("\\/")
                if cleaned:
                    seen_norm.add(os.path.normcase(cleaned) if os.name == "nt" else cleaned)
            for extra_dir in live_valid:
                norm_extra = extra_dir.rstrip("\\/")
                key = os.path.normcase(norm_extra) if os.name == "nt" else norm_extra
                if key not in seen_norm:
                    parts.append(extra_dir)
                    seen_norm.add(key)
            env["PATH"] = os.pathsep.join(parts)
    rg_cfg = ctx.home_dir / ".ripgreprc"
    if rg_cfg.is_file():
        env["RIPGREP_CONFIG_PATH"] = str(rg_cfg)
    return env


MAX_REPO_MERGE_LOCKS = 256
_REPO_MERGE_LOCKS_GUARD = threading.Lock()
_REPO_MERGE_LOCKS: collections.OrderedDict[tuple[int, str], threading.Lock] = collections.OrderedDict()
_REPO_MERGE_LOCK_FINALIZERS: dict[int, weakref.finalize] = {}


def _cleanup_ctx_merge_locks(ctx_id: int) -> None:
    with _REPO_MERGE_LOCKS_GUARD:
        _REPO_MERGE_LOCK_FINALIZERS.pop(ctx_id, None)
        stale = [k for k in _REPO_MERGE_LOCKS if k[0] == ctx_id]
        for k in stale:
            _REPO_MERGE_LOCKS.pop(k, None)


def get_repo_merge_lock(ctx: GatewayContext | None, repo_path: Path | str) -> threading.Lock:
    """Return a bounded per-(ctx, repo) Lock to serialize concurrent `wt merge` operations."""
    p = repo_path if isinstance(repo_path, Path) else Path(str(repo_path))
    norm_repo = os.path.normcase(str(p.resolve(strict=False)))
    ctx_id = id(ctx) if ctx is not None else 0
    key = (ctx_id, norm_repo)
    with _REPO_MERGE_LOCKS_GUARD:
        if ctx is not None and ctx_id not in _REPO_MERGE_LOCK_FINALIZERS:
            try:
                _REPO_MERGE_LOCK_FINALIZERS[ctx_id] = weakref.finalize(ctx, _cleanup_ctx_merge_locks, ctx_id)
            except TypeError:
                pass
        lock = _REPO_MERGE_LOCKS.get(key)
        if lock is not None:
            _REPO_MERGE_LOCKS.move_to_end(key)
            return lock
        lock = threading.Lock()
        _REPO_MERGE_LOCKS[key] = lock
        if len(_REPO_MERGE_LOCKS) > MAX_REPO_MERGE_LOCKS:
            for old_key in list(_REPO_MERGE_LOCKS.keys()):
                if len(_REPO_MERGE_LOCKS) <= MAX_REPO_MERGE_LOCKS:
                    break
                if old_key == key:
                    continue
                old_lock = _REPO_MERGE_LOCKS.get(old_key)
                if old_lock is not None and not old_lock.locked():
                    _REPO_MERGE_LOCKS.pop(old_key, None)
        return lock


def extract_wt_merge_repo_from_argv(argv: list[str]) -> Path | None:
    """Extract the resolved repository Path from a built `wt merge` argv (or None if not `wt merge`)."""
    if len(argv) < 4:
        return None
    if Path(argv[1]).name.lower() != "wt.py" or argv[2] != "merge":
        return None
    i = 3
    after_dd = False
    while i < len(argv):
        tok = argv[i]
        if after_dd:
            return Path(tok)
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "--session":
            i += 2
            continue
        if tok.startswith("--session=") or tok in ("--abort-on-conflict", "--force"):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return Path(tok)
    return None


def _is_git_status_verbose_flag(tok: str) -> bool:
    """Return True for `-v`/`-vv`/`--verbose` (and unambiguous Git prefixes like `--ver`) on `git status`."""
    low = tok.lower()
    if low.startswith("--"):
        opt = low.split("=", 1)[0]
        return len(opt) >= 3 and "--verbose".startswith(opt)
    return tok.startswith("-") and "v" in tok[1:]


_GIT_BRANCH_RO_BOOL_LONG: frozenset[str] = frozenset(
    {
        "--no-pager",
        "--list",
        "--all",
        "--remotes",
        "--show-current",
        "--verbose",
        "--no-verbose",
        "--no-abbrev",
        "--no-color",
        "--no-column",
        "--ignore-case",
        "--no-ignore-case",
        "--omit-empty",
        "--no-omit-empty",
    }
)
_GIT_BRANCH_RO_OPT_VAL_LONG: frozenset[str] = frozenset({"--color", "--abbrev", "--column"})
_GIT_BRANCH_RO_COMMIT_FILTER_LONG: frozenset[str] = frozenset({"--merged", "--no-merged"})
_GIT_BRANCH_RO_REQ_VAL_LONG: frozenset[str] = frozenset(
    {"--contains", "--no-contains", "--points-at", "--sort", "--format"}
)
_GIT_BRANCH_RO_BOOL_SHORT: frozenset[str] = frozenset("arviql")


def _is_git_branch_readonly(branch_args: list[str]) -> bool:
    """Return True strictly when `git branch` uses exact allowlisted read-only display flags."""
    has_explicit_list = False
    allow_one_commit_arg = False
    after_dd = False
    i = 0
    while i < len(branch_args):
        tok = branch_args[i]
        if after_dd:
            if not has_explicit_list:
                return False
            i += 1
            continue
        if tok == "--":
            after_dd = True
            allow_one_commit_arg = False
            i += 1
            continue
        if tok.startswith("--"):
            allow_one_commit_arg = False
            opt, has_eq, _val = tok.partition("=")
            if opt in _GIT_BRANCH_RO_BOOL_LONG:
                if has_eq:
                    return False
                if opt == "--list":
                    has_explicit_list = True
                i += 1
                continue
            if opt in _GIT_BRANCH_RO_OPT_VAL_LONG:
                i += 1
                continue
            if opt in _GIT_BRANCH_RO_COMMIT_FILTER_LONG:
                if not has_eq:
                    allow_one_commit_arg = True
                i += 1
                continue
            if opt in _GIT_BRANCH_RO_REQ_VAL_LONG:
                if has_eq:
                    i += 1
                else:
                    if i + 1 >= len(branch_args):
                        return False
                    i += 2
                continue
            return False
        if tok.startswith("-") and len(tok) > 1:
            allow_one_commit_arg = False
            chars = tok[1:]
            if not all(ch in _GIT_BRANCH_RO_BOOL_SHORT for ch in chars):
                return False
            i += 1
            continue
        # Positional argument: only allowed after explicit `--list` (pattern) or single commit after `--[no-]merged`
        if allow_one_commit_arg:
            allow_one_commit_arg = False
            i += 1
            continue
        if has_explicit_list:
            i += 1
            continue
        return False
    return True


def _is_tool_call_readonly(tool: str, args: list[str]) -> bool:
    if not isinstance(tool, str) or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return False
    if tool == "rg":
        return True
    if tool == "session_sync":
        return bool(args) and args[0] in ("list", "resume")
    if tool == "wt":
        return bool(args) and args[0] in ("list", "diff")
    if tool == "git":
        idx = 0
        while idx < len(args) and args[idx].startswith("-"):
            tok = args[idx]
            if tok == "--no-pager":
                idx += 1
            elif tok == "-C":
                if idx + 1 >= len(args):
                    return False
                idx += 2
            elif tok.startswith("-C") and len(tok) > 2:
                idx += 1
            else:
                return False
        if idx >= len(args):
            return False
        sub = args[idx]
        if sub not in GIT_READONLY_SUBCOMMANDS:
            return False
        if sub == "status":
            for tok in args[idx + 1 :]:
                if tok == "--":
                    break
                if _is_git_status_verbose_flag(tok):
                    return False
        if sub == "reflog":
            for tok in args[idx + 1 :]:
                if tok == "--":
                    break
                if tok.startswith("-"):
                    continue
                if tok.lower() in ("expire", "delete", "drop", "write"):
                    return False
                break
        if sub == "branch":
            return _is_git_branch_readonly(args[idx + 1 :])
        return True
    return False


_PURE_SLEEP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:start-sleep|sleep)\s+(?:-(?:seconds|s|milliseconds|m)\s+)?\d+(?:\.\d+)?(?:\s*[smhd])?\s*$", re.IGNORECASE),
    re.compile(r"^timeout(?:\.exe)?\s+(?:/t\s+\d+|\d+)(?:\s+/nobreak)?(?:\s*(?:>\s*(?:nul|/dev/null)|2>&1))*\s*$", re.IGNORECASE),
    re.compile(
        r"^ping(?:\.exe)?\s+(?:(?:-n|-c)\s+\d+\s+(?:127\.0\.0\.1|localhost|::1)|(?:127\.0\.0\.1|localhost|::1)\s+(?:-n|-c)\s+\d+)\s*(?:>\s*(?:nul|/dev/null)(?:\s*2>&1)?|2>&1\s*>\s*(?:nul|/dev/null))\s*$",
        re.IGNORECASE,
    ),
)
_PURE_PY_SLEEP_RE = re.compile(
    r"^(?:&\s*)?[\"']?(?:python|python3|py)(?:\.exe)?[\"']?\s+-c\s+[\"']\s*import\s+time\s*;\s*time\.sleep\(\s*\d+(?:\.\d+)?\s*\)\s*[\"']\s*$",
    re.IGNORECASE,
)


def _is_pure_sleep_command(command: str) -> bool:
    """Return True ONLY for pure no-op sleep commands (compound commands with chained work stay allowed)."""
    s = (command or "").strip()
    if not s:
        return False
    if "\n" in s or "\r" in s or "|" in s or "&&" in s or "`" in s or "$(" in s:
        return False
    if _PURE_PY_SLEEP_RE.fullmatch(s):
        return True
    if ";" in s:
        return False
    return any(pat.fullmatch(s) for pat in _PURE_SLEEP_PATTERNS)


GIT_READONLY_SUBCOMMANDS = frozenset({
    "status", "diff", "log", "show", "rev-parse", "ls-files",
    "branch", "blame", "grep", "reflog",
})
GIT_ALLOWED_SUBCOMMANDS = {
    "status", "diff", "log", "show", "branch", "rev-parse", "ls-files",
    "blame", "grep", "reflog",
    "add", "commit", "checkout", "switch", "restore", "stash", "merge", "worktree",
    "fetch", "pull", "mv", "rm", "cherry-pick", "tag",
}
GIT_PROTECTED_PUSH_BRANCHES = frozenset({"main", "master"})
GIT_FORBIDDEN_LONG_FLAGS = (
    "--force",
    "--exec-path",
    "--exec",
    "--git-dir",
    "--work-tree",
    "--config-env",
    "--upload-pack",
    "--receive-pack",
    "--output",
    "--no-index",
    "--ext-diff",
    "--textconv",
    "--global",
    "--system",
    "--file",
    "--template",
    "--separate-git-dir",
    "--open-files-in-pager",
    "--contents",
    "--ignore-revs-file",
    "--exclude-from",
    "--exclude-per-directory",
    "--pathspec-from-file",
    "--mirror",
    "--strategy",
    "--ext-grep",
    "--gpg-sign",
)
GIT_VALUE_SKIP_BY_SUBCMD: dict[str, set[str]] = {
    "commit": {"-m", "--message"},
    "merge": {"-m", "--message"},
    "stash": {"-m", "--message"},
    "tag": {"-m", "--message"},
    "grep": {"-e"},
    "log": {"--grep", "-S", "-G"},
    "show": {"--grep", "-S", "-G"},
    "diff": {"--grep", "-S", "-G"},
}


@dataclass(frozen=True)
class _GitSubcmdSpec:
    bool_long: frozenset[str] = frozenset()
    opt_val_long: frozenset[str] = frozenset()
    req_val_long: frozenset[str] = frozenset()
    bool_short: frozenset[str] = frozenset()
    opt_arg_short: frozenset[str] = frozenset()
    req_val_short: frozenset[str] = frozenset()
    allow_numeric_short: bool = False


_GIT_DIFF_BOOL_LONG: frozenset[str] = frozenset(
    {
        "--no-pager",
        "--patch",
        "--no-patch",
        "--numstat",
        "--shortstat",
        "--raw",
        "--patch-with-raw",
        "--patch-with-stat",
        "--summary",
        "--compact-summary",
        "--no-compact-summary",
        "--name-only",
        "--name-status",
        "--check",
        "--binary",
        "--full-index",
        "--no-full-index",
        "--no-color",
        "--no-abbrev",
        "--no-prefix",
        "--default-prefix",
        "--find-copies-harder",
        "--no-find-copies-harder",
        "--no-renames",
        "--renames",
        "--rename-empty",
        "--no-rename-empty",
        "--minimal",
        "--patience",
        "--histogram",
        "--indent-heuristic",
        "--no-indent-heuristic",
        "--ignore-all-space",
        "--ignore-space-change",
        "--ignore-space-at-eol",
        "--ignore-cr-at-eol",
        "--ignore-blank-lines",
        "--text",
        "--no-text",
        "--exit-code",
        "--no-exit-code",
        "--quiet",
        "--no-quiet",
        "--no-ext-diff",
        "--no-textconv",
        "--pickaxe-all",
        "--pickaxe-regex",
        "--cumulative",
        "--function-context",
        "--no-function-context",
        "--irreversible-delete",
    }
)
_GIT_DIFF_OPT_VAL_LONG: frozenset[str] = frozenset(
    {
        "--stat",
        "--color",
        "--abbrev",
        "--unified",
        "--dirstat",
        "--dirstat-by-file",
        "--find-renames",
        "--find-copies",
        "--break-rewrites",
        "--word-diff",
        "--color-words",
        "--color-moved",
        "--ignore-submodules",
        "--submodule",
        "--relative",
    }
)
_GIT_DIFF_REQ_VAL_LONG: frozenset[str] = frozenset(
    {
        "--stat-width",
        "--stat-name-width",
        "--stat-graph-width",
        "--stat-count",
        "--ws-error-highlight",
        "--src-prefix",
        "--dst-prefix",
        "--line-prefix",
        "--inter-hunk-context",
        "--diff-algorithm",
        "--anchored",
        "--word-diff-regex",
        "--color-moved-ws",
        "--ignore-matching-lines",
        "--diff-filter",
        "--max-depth",
        "--find-object",
    }
)

_GIT_LOG_SPEC = _GitSubcmdSpec(
    bool_long=_GIT_DIFF_BOOL_LONG
    | frozenset(
        {
            "--oneline",
            "--graph",
            "--no-decorate",
            "--abbrev-commit",
            "--no-abbrev-commit",
            "--full-history",
            "--dense",
            "--sparse",
            "--simplify-merges",
            "--ancestry-path",
            "--first-parent",
            "--merges",
            "--no-merges",
            "--no-min-parents",
            "--no-max-parents",
            "--follow",
            "--no-follow",
            "--all",
            "--boundary",
            "--left-right",
            "--cherry",
            "--cherry-mark",
            "--cherry-pick",
            "--walk-reflogs",
            "--reverse",
            "--topo-order",
            "--author-date-order",
            "--date-order",
            "--all-match",
            "--invert-grep",
            "--regexp-ignore-case",
            "--basic-regexp",
            "--extended-regexp",
            "--fixed-strings",
            "--perl-regexp",
            "--mailmap",
            "--use-mailmap",
            "--no-use-mailmap",
            "--source",
            "--notes",
            "--no-notes",
            "--show-signature",
            "--do-walk",
            "--no-expand-tabs",
        }
    ),
    opt_val_long=_GIT_DIFF_OPT_VAL_LONG
    | frozenset(
        {
            "--decorate",
            "--expand-tabs",
            "--branches",
            "--tags",
            "--remotes",
            "--no-walk",
        }
    ),
    req_val_long=_GIT_DIFF_REQ_VAL_LONG
    | frozenset(
        {
            "--pretty",
            "--format",
            "--tformat",
            "--date",
            "--since",
            "--after",
            "--until",
            "--before",
            "--author",
            "--committer",
            "--grep",
            "--max-count",
            "--skip",
            "--min-parents",
            "--max-parents",
            "--encoding",
            "--decorate-refs",
            "--decorate-refs-exclude",
            "--glob",
            "--exclude",
        }
    ),
    bool_short=frozenset("psuWzaRwbgimcvEFP"),
    opt_arg_short=frozenset("UMBCDX"),
    req_val_short=frozenset("nSGIL"),
    allow_numeric_short=True,
)

_GIT_SUBCMD_SPECS: dict[str, _GitSubcmdSpec] = {
    "status": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--short",
                "--no-short",
                "--branch",
                "--no-branch",
                "--show-stash",
                "--no-show-stash",
                "--ahead-behind",
                "--no-ahead-behind",
                "--long",
                "--no-long",
                "--null",
                "--no-null",
                "--no-renames",
                "--renames",
                "--no-verbose",
                "--no-column",
            }
        ),
        opt_val_long=frozenset(
            {
                "--porcelain",
                "--untracked-files",
                "--ignored",
                "--ignore-submodules",
                "--column",
                "--find-renames",
            }
        ),
        bool_short=frozenset("sbz"),
        opt_arg_short=frozenset("uM"),
    ),
    "diff": _GitSubcmdSpec(
        bool_long=_GIT_DIFF_BOOL_LONG
        | frozenset({"--cached", "--staged", "--merge-base", "--base", "--ours", "--theirs"}),
        opt_val_long=_GIT_DIFF_OPT_VAL_LONG,
        req_val_long=_GIT_DIFF_REQ_VAL_LONG,
        bool_short=frozenset("psuWzaRwb123"),
        opt_arg_short=frozenset("UMBCDX"),
        req_val_short=frozenset("SGI"),
    ),
    "log": _GIT_LOG_SPEC,
    "show": _GIT_LOG_SPEC,
    "reflog": _GIT_LOG_SPEC,
    "rev-parse": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--verify",
                "--quiet",
                "--symbolic",
                "--symbolic-full-name",
                "--show-toplevel",
                "--show-prefix",
                "--show-cdup",
                "--show-superproject-working-tree",
                "--is-inside-git-dir",
                "--is-inside-work-tree",
                "--is-bare-repository",
                "--is-shallow-repository",
                "--all",
                "--no-flags",
                "--end-of-options",
            }
        ),
        opt_val_long=frozenset(
            {
                "--abbrev-ref",
                "--short",
                "--branches",
                "--tags",
                "--remotes",
                "--show-object-format",
            }
        ),
        req_val_long=frozenset({"--default"}),
        bool_short=frozenset("q"),
    ),
    "ls-files": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--cached",
                "--no-cached",
                "--deleted",
                "--no-deleted",
                "--modified",
                "--no-modified",
                "--others",
                "--no-others",
                "--ignored",
                "--no-ignored",
                "--stage",
                "--no-stage",
                "--killed",
                "--no-killed",
                "--directory",
                "--no-directory",
                "--eol",
                "--no-eol",
                "--empty-directory",
                "--no-empty-directory",
                "--unmerged",
                "--no-unmerged",
                "--resolve-undo",
                "--no-resolve-undo",
                "--exclude-standard",
                "--full-name",
                "--recurse-submodules",
                "--no-recurse-submodules",
                "--error-unmatch",
                "--no-error-unmatch",
                "--no-abbrev",
                "--deduplicate",
                "--no-deduplicate",
                "--sparse",
                "--no-sparse",
            }
        ),
        opt_val_long=frozenset({"--abbrev"}),
        req_val_long=frozenset({"--exclude", "--format", "--with-tree"}),
        bool_short=frozenset("ztvcdmosiku"),
        req_val_short=frozenset("x"),
    ),
    "blame": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--incremental",
                "--no-incremental",
                "--root",
                "--no-root",
                "--show-stats",
                "--no-show-stats",
                "--progress",
                "--no-progress",
                "--score-debug",
                "--no-score-debug",
                "--show-name",
                "--no-show-name",
                "--show-number",
                "--no-show-number",
                "--porcelain",
                "--no-porcelain",
                "--line-porcelain",
                "--no-line-porcelain",
                "--show-email",
                "--no-show-email",
                "--color-lines",
                "--no-color-lines",
                "--color-by-age",
                "--no-color-by-age",
                "--no-abbrev",
                "--no-textconv",
            }
        ),
        opt_val_long=frozenset({"--abbrev"}),
        req_val_long=frozenset({"--diff-algorithm", "--ignore-rev", "--date"}),
        bool_short=frozenset("bnpctlsew"),
        opt_arg_short=frozenset("MC"),
        req_val_short=frozenset("L"),
    ),
    "grep": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--cached",
                "--no-cached",
                "--index",
                "--untracked",
                "--no-untracked",
                "--exclude-standard",
                "--no-exclude-standard",
                "--recurse-submodules",
                "--no-recurse-submodules",
                "--invert-match",
                "--no-invert-match",
                "--ignore-case",
                "--no-ignore-case",
                "--word-regexp",
                "--no-word-regexp",
                "--text",
                "--no-text",
                "--no-textconv",
                "--recursive",
                "--no-recursive",
                "--extended-regexp",
                "--no-extended-regexp",
                "--basic-regexp",
                "--no-basic-regexp",
                "--fixed-strings",
                "--no-fixed-strings",
                "--perl-regexp",
                "--no-perl-regexp",
                "--line-number",
                "--no-line-number",
                "--column",
                "--no-column",
                "--full-name",
                "--no-full-name",
                "--files-with-matches",
                "--no-files-with-matches",
                "--name-only",
                "--no-name-only",
                "--files-without-match",
                "--no-files-without-match",
                "--null",
                "--no-null",
                "--only-matching",
                "--no-only-matching",
                "--count",
                "--no-count",
                "--no-color",
                "--break",
                "--no-break",
                "--heading",
                "--no-heading",
                "--show-function",
                "--no-show-function",
                "--function-context",
                "--no-function-context",
                "--and",
                "--or",
                "--not",
                "--quiet",
                "--no-quiet",
                "--all-match",
                "--no-all-match",
            }
        ),
        opt_val_long=frozenset({"--color"}),
        req_val_long=frozenset(
            {
                "--max-depth",
                "--context",
                "--before-context",
                "--after-context",
                "--threads",
                "--max-count",
            }
        ),
        bool_short=frozenset("viwaIrEFGPnhHlLzocpWq"),
        req_val_short=frozenset("eCBA m".replace(" ", "")),
        allow_numeric_short=True,
    ),
    "branch": _GitSubcmdSpec(
        bool_long=_GIT_BRANCH_RO_BOOL_LONG
        | frozenset({"--delete", "--move", "--copy", "--unset-upstream", "--no-track"}),
        opt_val_long=_GIT_BRANCH_RO_OPT_VAL_LONG
        | _GIT_BRANCH_RO_COMMIT_FILTER_LONG
        | frozenset({"--track"}),
        req_val_long=_GIT_BRANCH_RO_REQ_VAL_LONG | frozenset({"--set-upstream-to"}),
        bool_short=_GIT_BRANCH_RO_BOOL_SHORT | frozenset("dDmMct"),
        req_val_short=frozenset("u"),
    ),
    "add": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--dry-run",
                "--no-dry-run",
                "--verbose",
                "--no-verbose",
                "--update",
                "--no-update",
                "--all",
                "--no-all",
                "--ignore-removal",
                "--no-ignore-removal",
                "--intent-to-add",
                "--no-intent-to-add",
                "--refresh",
                "--ignore-errors",
                "--ignore-missing",
                "--renormalize",
                "--sparse",
                "--no-sparse",
            }
        ),
        req_val_long=frozenset({"--chmod"}),
        bool_short=frozenset("nvuAN"),
    ),
    "commit": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--all",
                "--no-all",
                "--amend",
                "--no-edit",
                "--dry-run",
                "--short",
                "--branch",
                "--porcelain",
                "--long",
                "--null",
                "--signoff",
                "--no-signoff",
                "--reset-author",
                "--allow-empty",
                "--allow-empty-message",
                "--no-verify",
                "--verify",
                "--quiet",
                "--verbose",
                "--no-verbose",
                "--status",
                "--no-status",
                "--include",
                "--only",
            }
        ),
        opt_val_long=frozenset({"--untracked-files"}),
        req_val_long=frozenset(
            {
                "--message",
                "--author",
                "--date",
                "--cleanup",
                "--reuse-message",
                "--fixup",
                "--squash",
                "--trailer",
            }
        ),
        bool_short=frozenset("aqvsnio"),
        opt_arg_short=frozenset("u"),
        req_val_short=frozenset("mC"),
    ),
    "checkout": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--quiet",
                "--no-quiet",
                "--progress",
                "--no-progress",
                "--merge",
                "--no-merge",
                "--detach",
                "--no-detach",
                "--no-track",
                "--ours",
                "--theirs",
                "--guess",
                "--no-guess",
                "--overlay",
                "--no-overlay",
                "--overwrite-ignore",
                "--no-overwrite-ignore",
                "--ignore-other-worktrees",
                "--no-ignore-other-worktrees",
            }
        ),
        opt_val_long=frozenset({"--track", "--recurse-submodules"}),
        req_val_long=frozenset({"--conflict", "--orphan"}),
        bool_short=frozenset("qmdt23"),
        req_val_short=frozenset("b"),
    ),
    "switch": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--quiet",
                "--no-quiet",
                "--progress",
                "--no-progress",
                "--merge",
                "--no-merge",
                "--detach",
                "--no-detach",
                "--no-track",
                "--guess",
                "--no-guess",
                "--ignore-other-worktrees",
                "--no-ignore-other-worktrees",
            }
        ),
        opt_val_long=frozenset({"--track", "--recurse-submodules"}),
        req_val_long=frozenset({"--create", "--conflict", "--orphan"}),
        bool_short=frozenset("qmdt"),
        req_val_short=frozenset("c"),
    ),
    "restore": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--staged",
                "--no-staged",
                "--worktree",
                "--no-worktree",
                "--quiet",
                "--no-quiet",
                "--progress",
                "--no-progress",
                "--merge",
                "--no-merge",
                "--ours",
                "--theirs",
                "--ignore-unmerged",
                "--no-ignore-unmerged",
                "--overlay",
                "--no-overlay",
            }
        ),
        opt_val_long=frozenset({"--recurse-submodules"}),
        req_val_long=frozenset({"--source", "--conflict"}),
        bool_short=frozenset("SWqm23"),
        req_val_short=frozenset("s"),
    ),
    "stash": _GitSubcmdSpec(
        bool_long=_GIT_DIFF_BOOL_LONG
        | frozenset(
            {
                "--oneline",
                "--index",
                "--keep-index",
                "--no-keep-index",
                "--include-untracked",
                "--no-include-untracked",
                "--only-untracked",
                "--all",
                "--staged",
            }
        ),
        opt_val_long=_GIT_DIFF_OPT_VAL_LONG,
        req_val_long=_GIT_DIFF_REQ_VAL_LONG | frozenset({"--message"}),
        bool_short=frozenset("ukqaSp"),
        opt_arg_short=frozenset("U"),
        req_val_short=frozenset("mn"),
        allow_numeric_short=True,
    ),
    "merge": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--stat",
                "--no-stat",
                "--summary",
                "--no-summary",
                "--compact-summary",
                "--no-compact-summary",
                "--squash",
                "--no-squash",
                "--commit",
                "--no-commit",
                "--no-edit",
                "--ff",
                "--no-ff",
                "--ff-only",
                "--rerere-autoupdate",
                "--no-rerere-autoupdate",
                "--verify-signatures",
                "--no-verify-signatures",
                "--verbose",
                "--no-verbose",
                "--quiet",
                "--no-quiet",
                "--abort",
                "--quit",
                "--continue",
                "--allow-unrelated-histories",
                "--no-allow-unrelated-histories",
                "--progress",
                "--no-progress",
                "--autostash",
                "--no-autostash",
                "--overwrite-ignore",
                "--no-overwrite-ignore",
                "--signoff",
                "--no-signoff",
                "--no-verify",
                "--verify",
            }
        ),
        opt_val_long=frozenset({"--log"}),
        req_val_long=frozenset({"--message", "--cleanup", "--into-name"}),
        bool_short=frozenset("nvq"),
        req_val_short=frozenset("m"),
    ),
    "fetch": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--verbose",
                "--no-verbose",
                "--quiet",
                "--no-quiet",
                "--all",
                "--no-all",
                "--set-upstream",
                "--append",
                "--no-append",
                "--atomic",
                "--no-atomic",
                "--multiple",
                "--tags",
                "--no-tags",
                "--prefetch",
                "--prune",
                "--no-prune",
                "--prune-tags",
                "--no-prune-tags",
                "--dry-run",
                "--porcelain",
                "--keep",
                "--no-keep",
                "--update-head-ok",
                "--progress",
                "--no-progress",
                "--unshallow",
                "--refetch",
                "--update-shallow",
                "--ipv4",
                "--ipv6",
                "--show-forced-updates",
                "--no-show-forced-updates",
                "--no-auto-maintenance",
                "--no-auto-gc",
                "--no-write-fetch-head",
            }
        ),
        opt_val_long=frozenset({"--recurse-submodules"}),
        req_val_long=frozenset({"--depth", "--deepen", "--shallow-since", "--shallow-exclude", "--jobs", "--filter"}),
        bool_short=frozenset("vqatnpPku46"),
        req_val_short=frozenset("j"),
    ),
    "pull": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--verbose",
                "--no-verbose",
                "--quiet",
                "--no-quiet",
                "--progress",
                "--no-progress",
                "--stat",
                "--no-stat",
                "--compact-summary",
                "--no-compact-summary",
                "--squash",
                "--no-squash",
                "--commit",
                "--no-commit",
                "--no-edit",
                "--ff",
                "--no-ff",
                "--ff-only",
                "--verify",
                "--no-verify",
                "--verify-signatures",
                "--no-verify-signatures",
                "--autostash",
                "--no-autostash",
                "--allow-unrelated-histories",
                "--no-allow-unrelated-histories",
                "--all",
                "--no-all",
                "--append",
                "--no-append",
                "--tags",
                "--no-tags",
                "--prune",
                "--no-prune",
                "--dry-run",
                "--keep",
                "--unshallow",
                "--update-shallow",
                "--ipv4",
                "--ipv6",
                "--show-forced-updates",
                "--no-show-forced-updates",
                "--set-upstream",
                "--signoff",
                "--no-signoff",
                "--no-rebase",
            }
        ),
        opt_val_long=frozenset({"--rebase", "--recurse-submodules", "--log", "--jobs"}),
        req_val_long=frozenset({"--cleanup", "--depth", "--deepen", "--shallow-since", "--shallow-exclude"}),
        bool_short=frozenset("vqrnatpk46"),
        opt_arg_short=frozenset("j"),
    ),
    "mv": _GitSubcmdSpec(
        bool_long=frozenset(
            {"--no-pager", "--verbose", "--no-verbose", "--dry-run", "--no-dry-run", "--sparse", "--no-sparse"}
        ),
        bool_short=frozenset("vnk"),
    ),
    "rm": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--dry-run",
                "--no-dry-run",
                "--quiet",
                "--no-quiet",
                "--cached",
                "--no-cached",
                "--ignore-unmatch",
                "--no-ignore-unmatch",
                "--sparse",
                "--no-sparse",
            }
        ),
        bool_short=frozenset("nqr"),
    ),
    "cherry-pick": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--quit",
                "--continue",
                "--abort",
                "--skip",
                "--no-commit",
                "--commit",
                "--no-edit",
                "--signoff",
                "--no-signoff",
                "--rerere-autoupdate",
                "--no-rerere-autoupdate",
                "--ff",
                "--no-ff",
                "--allow-empty",
                "--allow-empty-message",
                "--keep-redundant-commits",
            }
        ),
        req_val_long=frozenset({"--cleanup", "--mainline", "--empty"}),
        bool_short=frozenset("nsx"),
        req_val_short=frozenset("m"),
    ),
    "tag": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--list",
                "--delete",
                "--verify",
                "--annotate",
                "--no-annotate",
                "--no-edit",
                "--no-column",
                "--no-color",
                "--ignore-case",
                "--no-ignore-case",
                "--omit-empty",
                "--no-omit-empty",
            }
        ),
        opt_val_long=frozenset({"--column", "--color", "--merged", "--no-merged"}),
        req_val_long=frozenset(
            {
                "--message",
                "--cleanup",
                "--trailer",
                "--contains",
                "--no-contains",
                "--points-at",
                "--sort",
                "--format",
            }
        ),
        bool_short=frozenset("ldvai"),
        opt_arg_short=frozenset("n"),
        req_val_short=frozenset("m"),
    ),
    "push": _GitSubcmdSpec(
        bool_long=frozenset(
            {
                "--no-pager",
                "--delete",
                "--tags",
                "--no-tags",
                "--follow-tags",
                "--no-follow-tags",
                "--dry-run",
                "--no-dry-run",
                "--porcelain",
                "--no-porcelain",
                "--set-upstream",
                "--no-set-upstream",
                "--verbose",
                "--no-verbose",
                "--quiet",
                "--no-quiet",
                "--progress",
                "--no-progress",
                "--atomic",
                "--no-atomic",
                "--no-verify",
                "--verify",
                "--ipv4",
                "--ipv6",
                "--thin",
                "--no-thin",
            }
        ),
        opt_val_long=frozenset({"--force-with-lease", "--recurse-submodules"}),
        req_val_long=frozenset({"--push-option"}),
        bool_short=frozenset("duvq46n"),
        req_val_short=frozenset("o"),
    ),
}


def _raise_disallowed_git_long_flag(subcmd: str, raw_arg: str, spec: _GitSubcmdSpec) -> None:
    opt_name = raw_arg.split("=", 1)[0]
    opt_low = opt_name.lower()
    if (
        (subcmd == "push" and (opt_low == "--mirror" or "--mirror".startswith(opt_low)))
        or (opt_low.startswith("--force") and not (subcmd == "push" and opt_low == "--force-with-lease"))
        or any(fl == opt_low or fl.startswith(opt_low) for fl in GIT_FORBIDDEN_LONG_FLAGS)
    ):
        raise GatewayPermissionError(
            f"git flag not allowed: {raw_arg}",
            hint=(
                "Dangerous git flags (--force, --open-files-in-pager, --upload-pack, --receive-pack, "
                "--output, --contents, --ignore-revs-file, --exclude-from, --mirror, --strategy, "
                "--no-index, --ext-diff, --textconv, --git-dir, --file, etc.) and their abbreviations are blocked."
            ),
        )
    all_valid = sorted(spec.bool_long | spec.opt_val_long | spec.req_val_long)
    suggestions = [fl for fl in all_valid if fl.startswith(opt_low)]
    if not suggestions:
        suggestions = difflib.get_close_matches(opt_low, all_valid, n=3, cutoff=0.6)
    if suggestions:
        sugg_str = ", ".join(suggestions[:4])
        hint = (
            f"Abbreviated or disallowed git flag '{opt_name}' for 'git {subcmd}'. "
            f"Did you mean: {sugg_str}? Pass exact full flag spellings (Git option abbreviations are blocked)."
        )
    else:
        sample = ", ".join(all_valid[:8])
        hint = (
            f"Flag '{opt_name}' is not in the 'git {subcmd}' allowlist. "
            f"Pass exact full flag spellings (e.g. {sample})."
        )
    raise GatewayPermissionError(f"git flag not allowed for '{subcmd}': {raw_arg}", hint=hint)
GIT_SENSITIVE_ADD_EXCLUDES = (
    ":(exclude).env",
    ":(exclude).env.*",
    ":(exclude)*.env",
    ":(exclude).envrc",
    ":(exclude)*.pem",
    ":(exclude)*.key",
    ":(exclude)*.ppk",
    ":(exclude)*.p12",
    ":(exclude)*.pfx",
    *(f":(exclude){pat}" for pat in SECRET_CONFIG_GLOBS),
    ":(exclude)id_rsa*",
    ":(exclude)id_ed25519*",
    ":(exclude)id_ecdsa*",
    ":(exclude).npmrc",
    ":(exclude).pypirc",
    ":(exclude).netrc",
    ":(exclude)_netrc",
    ":(exclude)mcp_config.json",
)
NPM_BUN_ALLOWED_SCRIPTS = {"test", "build", "typecheck", "lint", "check", "verify", "verify:js", "verify:all"}
_SAFE_PKG_SCRIPT_RE = re.compile(r"^[A-Za-z0-9:._-]{1,64}$")


def _build_rg_deny_iglobs() -> list[str]:
    flags: list[str] = []
    for d in sorted(DENIED_DIR_NAMES | {"node_modules"}):
        flags.extend(["--iglob", f"!**/{d}/**", "--iglob", f"!{d}/**", "--iglob", f"!**/{d}"])
    extra_secret_globs = (
        "*.properties",
        "*.jks",
        "*.keystore",
        "*.kdbx",
        "*.cred",
        "*.secret",
        "*.secrets",
        "*secret*.txt",
        "*secret*.bak",
        "*secret*.csv",
        "*credential*.txt",
        "*credential*.bak",
        "*credential*.csv",
        "*password*.txt",
        "*password*.bak",
        "*password*.csv",
        "passwords.*",
        "tokens.txt",
        "api_keys.txt",
    )
    for pat in (*DENIED_NAME_GLOBS, *SECRET_CONFIG_GLOBS, *extra_secret_globs, "mcp_config.json", ".git-credentials"):
        if pat == ".git":
            continue
        flags.extend(["--iglob", f"!{pat}"])
    return flags


_RG_DENY_IGLOBS = _build_rg_deny_iglobs()

_RG_BOOL_SHORT = frozenset("incvlsSwFoHUPaqxbN")
_RG_VAL_SHORT = frozenset("CABgtTemM")
_RG_BOOL_LONG = frozenset(
    {
        "--ignore-case",
        "--smart-case",
        "--case-sensitive",
        "--line-number",
        "--no-line-number",
        "--count",
        "--count-matches",
        "--files",
        "--files-with-matches",
        "--files-without-match",
        "--fixed-strings",
        "--word-regexp",
        "--line-regexp",
        "--invert-match",
        "--only-matching",
        "--hidden",
        "--no-ignore",
        "--no-ignore-vcs",
        "--multiline",
        "--multiline-dotall",
        "--pcre2",
        "--vimgrep",
        "--stats",
        "--quiet",
        "--with-filename",
        "--no-heading",
        "--text",
        "--trim",
        "--passthru",
        "--sort-files",
        "--no-messages",
    }
)
_RG_VAL_LONG = frozenset(
    {
        "--glob",
        "--iglob",
        "--glob-not",
        "--type",
        "--type-not",
        "--regexp",
        "--context",
        "--after-context",
        "--before-context",
        "--max-count",
        "--max-depth",
        "--max-columns",
        "--max-filesize",
        "--sort",
        "--sortr",
        "--encoding",
        "--color",
        "--context-separator",
    }
)


def _find_rg_exec(ctx: GatewayContext) -> str | None:
    shim = ctx.bin_dir / ("rg.exe" if os.name == "nt" else "rg")
    if shim.is_file():
        return str(shim)
    return cfg.find_real_rg(ctx.bin_dir)


def _resolve_rg_exec(ctx: GatewayContext) -> str:
    found = _find_rg_exec(ctx)
    if found:
        return found
    raise RuntimeError(
        "ripgrep (rg) not found on PATH; use POST /v1/files/search which includes a built-in Python fallback."
    )


def build_readonly_git_prefix(git_bin: str) -> list[str]:
    """Hardened non-interactive read-only Git invocation prefix (disables fsmonitor, hooks, optional locks, ext remotes)."""
    return [
        git_bin,
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.quotepath=false",
        "-c",
        "core.pager=cat",
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "protocol.ext.allow=never",
    ]


def _read_regular_git_pointer_line(file_path: Path, *, label: str) -> tuple[str | None, str]:
    """Safely read the first line of a non-symlink, non-hardlinked Git pointer file (`.git` or `commondir`)."""
    if _is_link_or_junction(file_path):
        return None, f"Refusing symlinked or junction {label}"
    try:
        st = os.stat(file_path, follow_symlinks=False)
    except OSError:
        return None, f"Cannot stat {label}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"Refusing non-regular {label}"
    if st.st_nlink > 1:
        return None, f"Refusing hardlinked {label}"
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(str(file_path), flags)
    except OSError:
        return None, f"Cannot open {label}"
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with fh:
            fst = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1 or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                return None, f"Refusing modified or hardlinked {label}"
            raw = fh.read(4096)
    except OSError:
        return None, f"Cannot read {label}"
    if b"\x00" in raw:
        return None, f"Invalid binary {label}"
    if len(raw) == 4096 and b"\n" not in raw:
        return None, f"Oversized {label}"
    first_line = raw.decode("utf-8", errors="replace").splitlines()[0].strip() if raw.strip() else ""
    return first_line, ""


def _validate_gitdir_target_path(
    ctx: GatewayContext,
    raw_target: str,
    *,
    base_dir: Path,
    cur_dir: Path,
    active_root: Path,
    label: str,
) -> tuple[Path | None, str]:
    if not raw_target or any(ord(ch) < 32 for ch in raw_target):
        return None, f"Invalid {label} target"
    t_path = Path(raw_target)
    if not t_path.is_absolute():
        t_path = base_dir / t_path
    if _is_link_or_junction(t_path):
        return None, f"Refusing symlinked or junction {label} target"
    target_res = t_path.resolve(strict=False)
    if cfg._paths_same_or_inside(target_res, ctx.home_dir):
        return None, f"Refusing {label} pointing into control-plane home directory"
    if cfg.is_os_protected_system_path(target_res):
        return None, f"Refusing {label} pointing into OS-protected system directory"
    if cfg.is_broad_root_dir(target_res):
        return None, f"Refusing {label} pointing to a filesystem/home root"
    # For nested subdirectories inside a workspace/mount, require target to stay inside active_root
    # (allows legitimate submodules at ../.git/modules/* and standalone worktrees mounted as WORKSPACE_ROOT or @mount).
    is_mounted_root = cfg._is_same_file(cur_dir, active_root) and (
        cfg._is_same_file(active_root, ctx.get_workspace_root())
        or any(cfg._is_same_file(active_root, er) for er in ctx.runtime.get_extra_roots().values())
    )
    if not is_mounted_root and not cfg._paths_same_or_inside(target_res, active_root):
        return None, f"Refusing nested {label} pointing outside WORKSPACE_ROOT"
    return target_res, ""


def _validate_git_entry_target(
    ctx: GatewayContext,
    git_entry: Path,
    *,
    cur_dir: Path,
    active_root: Path,
) -> tuple[bool, str]:
    """Validate a `.git` directory or worktree gitfile against symlink, hardlink, and external gitdir escapes."""
    if _is_link_or_junction(git_entry):
        return False, "Refusing symlinked or junction .git entry"
    try:
        st = os.stat(git_entry, follow_symlinks=False)
    except OSError:
        return False, "Cannot stat .git entry"
    if stat.S_ISDIR(st.st_mode):
        gitdir_res = git_entry.resolve(strict=False)
    elif stat.S_ISREG(st.st_mode):
        if st.st_nlink > 1:
            return False, "Refusing hardlinked .git file"
        first_line, read_err = _read_regular_git_pointer_line(git_entry, label=".git file")
        if first_line is None:
            return False, read_err
        if not first_line.lower().startswith("gitdir:"):
            return False, "Invalid .git file (missing gitdir: pointer)"
        raw_target = first_line[len("gitdir:") :].strip()
        gitdir_res, target_err = _validate_gitdir_target_path(
            ctx,
            raw_target,
            base_dir=git_entry.parent,
            cur_dir=cur_dir,
            active_root=active_root,
            label=".git gitdir",
        )
        if gitdir_res is None:
            return False, target_err
    else:
        return False, "Refusing non-regular .git entry"

    # Also validate worktree/custom `commondir` pointers inside the resolved gitdir against escapes.
    commondir_file = gitdir_res / "commondir"
    if os.path.lexists(commondir_file):
        c_line, c_err = _read_regular_git_pointer_line(commondir_file, label=".git commondir file")
        if c_line is None:
            return False, c_err
        c_res, ct_err = _validate_gitdir_target_path(
            ctx,
            c_line,
            base_dir=gitdir_res,
            cur_dir=cur_dir,
            active_root=active_root,
            label=".git commondir",
        )
        if c_res is None:
            return False, ct_err
    return True, ""


def _is_inside_workspace_git_repo(
    ctx: GatewayContext,
    start_dir: Path,
    *,
    base_root: Path | None = None,
) -> bool:
    cur = start_dir.resolve()
    ws = (base_root if base_root is not None else ctx.get_workspace_root()).resolve()
    if not cfg._paths_same_or_inside(cur, ws):
        return False
    ws_is_broad = cfg.is_broad_root_dir(ws)
    while True:
        if ws_is_broad and cur == ws:
            return False
        git_entry = cur / ".git"
        if os.path.lexists(git_entry):
            # Stop at the FIRST enclosing .git entry so a symlink/junction/crafted nested .git
            # never climbs past itself into an outer valid repo.
            ok_git, _reason = _validate_git_entry_target(ctx, git_entry, cur_dir=cur, active_root=ws)
            return ok_git
        if cur == ws or cur.parent == cur:
            return False
        cur = cur.parent


def _effective_write_protected_root_files(
    ctx: GatewayContext,
    *,
    effective_profile: str | None = None,
) -> set[str]:
    if effective_profile is None:
        return _active_write_protected_root_files(ctx)
    if effective_profile.strip().lower() == "power":
        return set(ALWAYS_WRITE_PROTECTED_ROOT_FILES)
    return set(WRITE_PROTECTED_ROOT_FILES)


def _validate_git_path_arg(
    ctx: GatewayContext,
    arg: str,
    effective_cwd: Path,
    *,
    for_write: bool = False,
    allow_rev_colon: bool = True,
    base_root: Path | None = None,
    effective_profile: str | None = None,
) -> None:
    s = arg.strip()
    if not s:
        return
    if s.lower() in ("nul", "/dev/null"):
        raise GatewayPermissionError(
            f"git external null-device argument blocked: {arg}",
            hint="External paths and NUL//dev/null are blocked in git diff to prevent implicit --no-index reads.",
        )
    if s.startswith(("/", "\\")):
        raise GatewayPermissionError(
            f"git absolute path not allowed: {arg}",
            hint="Use relative paths inside WORKSPACE_ROOT.",
        )
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        raise GatewayPermissionError(
            f"git drive-qualified path not allowed: {arg}",
            hint="Use relative paths inside WORKSPACE_ROOT.",
        )
    if ".." in s.replace("\\", "/").split("/"):
        raise GatewayPermissionError(
            f"git path traversal not allowed: {arg}",
            hint="Keep git path arguments within WORKSPACE_ROOT without '..' traversal.",
        )
    protected_root = (
        _effective_write_protected_root_files(ctx, effective_profile=effective_profile)
        if for_write and effective_profile is not None
        else None
    )
    if allow_rev_colon and ":" in s:
        if s.startswith(":("):
            inner = s.split(")", 1)[1] if ")" in s else ""
            if inner:
                _validate_git_path_arg(
                    ctx,
                    inner,
                    effective_cwd,
                    for_write=for_write,
                    allow_rev_colon=False,
                    base_root=base_root,
                    effective_profile=effective_profile,
                )
            return
        _, path_part = s.split(":", 1)
        if path_part:
            if path_part.startswith(("/", "\\")) or ".." in path_part.replace("\\", "/").split("/"):
                raise GatewayPermissionError(
                    f"git revision pathspec not allowed: {arg}",
                    hint="Keep git revision pathspecs relative and inside WORKSPACE_ROOT.",
                )
            _, disp_rel = _resolve_relative_to_cwd(
                ctx, path_part, effective_cwd, for_write=for_write, must_exist=False, effective_profile=effective_profile
            )
            if protected_root is not None and not disp_rel.startswith("@") and disp_rel.lower() in protected_root:
                raise GatewayPermissionError(
                    f"Write protected governance file: {arg}",
                    hint="Root AGENTS.md, CLAUDE.md, and GEMINI.md are write-protected in Standard/Read-Only mode; switch to Power mode in /ui to edit them.",
                )
        return
    if allow_rev_colon and "/" not in s and "\\" not in s and ":" not in s and (s.endswith("...") or s.endswith("..")):
        ref_base = s.rstrip(".")
        if ref_base and not _is_sensitive_path(ctx, effective_cwd / ref_base, ref_base, base_root=base_root):
            return
    _, disp_rel = _resolve_relative_to_cwd(
        ctx, s, effective_cwd, for_write=for_write, must_exist=False, effective_profile=effective_profile
    )
    if protected_root is not None and not disp_rel.startswith("@") and disp_rel.lower() in protected_root:
        raise GatewayPermissionError(
            f"Write protected governance file: {arg}",
            hint="Root AGENTS.md, CLAUDE.md, and GEMINI.md are write-protected in Standard/Read-Only mode; switch to Power mode in /ui to edit them.",
        )


def _active_git_allowed_subcommands(
    ctx: GatewayContext,
    *,
    effective_profile: str | None = None,
) -> set[str]:
    prof = (
        effective_profile
        if effective_profile is not None
        else ctx.runtime.get_security_profile()
    ).strip().lower()
    if prof == "readonly":
        return set(GIT_READONLY_SUBCOMMANDS)
    if prof == "power":
        allowed = set(GIT_ALLOWED_SUBCOMMANDS)
        allowed.add("push")
        return allowed
    if prof == "standard":
        return set(GIT_ALLOWED_SUBCOMMANDS)
    # Fail closed on unknown/corrupt profile values
    return set(GIT_READONLY_SUBCOMMANDS)


def _is_git_ref_protected_branch(ref: str) -> bool:
    s = ref.strip().lstrip("+")
    if ":" in s:
        _, s = s.rsplit(":", 1)
    if s.startswith("refs/heads/"):
        s = s[len("refs/heads/") :]
    return s.lower() in GIT_PROTECTED_PUSH_BRANCHES


def _check_exists_or_planned(
    resolved: Path,
    raw: str,
    *,
    require_dir: bool = False,
    require_file: bool = False,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
    not_dir_msg: str = "",
    not_file_msg: str = "",
) -> bool:
    """Validate physical existence on disk or virtual post-write overlay (S1 = S0 U Delta).

    Returns True when satisfied via `planned_files`/`planned_dirs` (signaling post-write
    re-validation is required), False when the path already exists on disk.
    """
    if os.path.lexists(resolved) or resolved.exists():
        if _is_link_or_junction(resolved):
            raise GatewayPermissionError(
                f"Refusing symlink/junction path: {raw}",
                hint="Target the canonical path inside the allowed workspace root without symlinks or junctions.",
            )
        if require_dir and not resolved.is_dir():
            raise ValueError(not_dir_msg or f"Path is not a directory: {raw}")
        if require_file and not resolved.is_file():
            raise ValueError(not_file_msg or f"Path is not a regular file: {raw}")
        return False

    key = cfg._canonical_key(resolved, already_resolved=True)
    if require_dir:
        if key in planned_dirs:
            if deferred_out is not None:
                deferred_out.append(True)
            return True
        if key in planned_files:
            raise ValueError(not_dir_msg or f"Path is not a directory: {raw}")
        raise FileNotFoundError(f"Path not found: {raw}")
    if require_file:
        if key in planned_files:
            if deferred_out is not None:
                deferred_out.append(True)
            return True
        if key in planned_dirs:
            raise ValueError(not_file_msg or f"Path is not a regular file: {raw}")
        raise FileNotFoundError(f"Path not found: {raw}")
    if key in planned_files or key in planned_dirs:
        if deferred_out is not None:
            deferred_out.append(True)
        return True
    raise FileNotFoundError(f"Path not found: {raw}")


def _resolve_arg_with_overlay(
    ctx: GatewayContext,
    raw_arg: str,
    cwd_resolved: Path,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    require_dir: bool = False,
    require_file: bool = False,
    reject_links: bool = True,
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
    not_dir_msg: str = "",
    not_file_msg: str = "",
) -> tuple[Path, str, Path, str, bool]:
    has_overlay = bool(planned_files or planned_dirs)
    resolved, rel, base_root, root_prefix = _resolve_relative_to_cwd_with_root(
        ctx,
        raw_arg,
        cwd_resolved,
        for_write=for_write,
        must_exist=(must_exist and not has_overlay),
        reject_links=(reject_links or for_write or has_overlay),
        effective_profile=effective_profile,
    )
    used_planned = False
    if must_exist:
        used_planned = _check_exists_or_planned(
            resolved,
            raw_arg,
            require_dir=require_dir,
            require_file=require_file,
            planned_files=planned_files,
            planned_dirs=planned_dirs,
            deferred_out=deferred_out,
            not_dir_msg=not_dir_msg,
            not_file_msg=not_file_msg,
        )
    return resolved, rel, base_root, root_prefix, used_planned


def _build_git_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> tuple[list[str], Path, Path]:
    effective_cwd = cwd_resolved
    active_root = base_root if base_root is not None else ctx.get_workspace_root()
    active_prefix = root_prefix
    idx = 0
    c_count = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok == "--no-pager":
            idx += 1
            continue
        if tok == "-C" or (tok.startswith("-C") and len(tok) > 2):
            c_count += 1
            if c_count > 2:
                raise GatewayPermissionError(
                    "Too many leading git -C flags (max 2)",
                    hint="Pass cwd in the JSON payload or use at most 2 leading -C <subdir> flags inside WORKSPACE_ROOT.",
                )
            if tok == "-C":
                if idx + 1 >= len(args):
                    raise ValueError("git -C requires a directory argument")
                target_dir = args[idx + 1]
                idx += 2
            else:
                target_dir = tok[2:]
                idx += 1
            dir_res, _, dir_root, dir_prefix, _ = _resolve_arg_with_overlay(
                ctx,
                target_dir,
                effective_cwd,
                for_write=False,
                must_exist=True,
                require_dir=True,
                reject_links=True,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
                not_dir_msg=f"git -C target is not a directory: {target_dir}",
            )
            effective_cwd = dir_res
            active_root = dir_root
            active_prefix = dir_prefix
            continue
        raise GatewayPermissionError(
            f"git leading option not allowed: {tok}",
            hint="Only leading -C <in-workspace-dir> and --no-pager are allowed before the git subcommand.",
        )

    rest = args[idx:]
    allowed_subs = _active_git_allowed_subcommands(ctx, effective_profile=effective_profile)
    if not rest or rest[0] not in allowed_subs:
        raise GatewayPermissionError(
            f"git subcommand not allowed: {rest[0] if rest else '(missing)'}",
            hint=f"Allowed git subcommands: {', '.join(sorted(allowed_subs))}.",
        )

    subcmd = rest[0]
    sub_args = rest[1:]

    # Block symlink/junction/hardlink/external-gitdir .git entries and broad-root .git across ALL git subcommands
    _cur_git = effective_cwd.resolve()
    _ws_git = active_root.resolve()
    _ws_is_broad = cfg.is_broad_root_dir(_ws_git)
    while True:
        _git_ent = _cur_git / ".git"
        if os.path.lexists(_git_ent):
            if _ws_is_broad and _cur_git == _ws_git:
                raise GatewayPermissionError(
                    "Refusing git execution against a broad drive/home root .git repository",
                    hint="Pass cwd='<project-subdir>' to run git inside a specific project repository.",
                )
            ok_git, git_err = _validate_git_entry_target(ctx, _git_ent, cur_dir=_cur_git, active_root=_ws_git)
            if not ok_git:
                raise GatewayPermissionError(
                    git_err,
                    hint="Point git at a real repository directory inside WORKSPACE_ROOT without symlinked, hardlinked, or external-gitdir .git.",
                )
            break
        if _cur_git == _ws_git or _cur_git.parent == _cur_git:
            break
        _cur_git = _cur_git.parent

    if subcmd == "status":
        for tok in sub_args:
            if tok == "--":
                break
            if _is_git_status_verbose_flag(tok):
                raise GatewayPermissionError(
                    f"Blocked git status flag '{tok}' (runs internal diff without --no-textconv)",
                    hint="Use 'git status' without -v/--verbose, and run 'git diff' (hardened with --no-textconv) for diffs.",
                )

    eff_prof_norm = (
        effective_profile
        if effective_profile is not None
        else ctx.runtime.get_security_profile()
    ).strip().lower()
    if eff_prof_norm not in ("standard", "power") and not _is_tool_call_readonly("git", rest):
        raise GatewayPermissionError(
            f"Mutating git '{subcmd}' is blocked in read-only mode",
            hint="Only strictly read-only git inspection commands are allowed in Read-Only mode.",
        )

    # Enforce :ro mount on mutating git subcommands (including after -C navigation)
    if active_prefix and _get_mount_mode(ctx, active_prefix) == "ro" and not _is_tool_call_readonly("git", rest):
        raise GatewayPermissionError(
            f"Mount {active_prefix} is read-only (:ro); mutating git '{subcmd}' is blocked",
            hint=f"Switch {active_prefix} to Read-Write (:rw) in /ui -> Workspace to run mutating git commands there.",
        )

    if subcmd == "worktree":
        if not sub_args or sub_args[0] != "list":
            raise GatewayPermissionError(
                f"git worktree action not allowed: {' '.join(sub_args[:2]) or '(missing)'}",
                hint="Only 'git worktree list' is allowed via tool='git'; use tool='wt' for create/diff/merge/clean.",
            )
        for a in sub_args[1:]:
            if a not in ("--porcelain", "-v", "--verbose", "-z"):
                raise GatewayPermissionError(
                    f"git worktree list flag not allowed: {a}",
                    hint="Use tool='wt' with args ['list', '<repo>'] for full worktree details.",
                )
        git_bin = _find_safe_exec(ctx, ("git.exe", "git") if os.name == "nt" else ("git",), "git")
        return [*build_readonly_git_prefix(git_bin), *rest], effective_cwd, active_root

    spec = _GIT_SUBCMD_SPECS.get(subcmd)
    if spec is None:
        raise GatewayPermissionError(
            f"git subcommand not allowed: {subcmd}",
            hint=f"Allowed git subcommands: {', '.join(sorted(allowed_subs))}.",
        )

    after_dashdash = False
    non_flag_args: list[str] = []
    post_dashdash_args: list[str] = []
    has_broad_add = False
    push_has_force_with_lease = False
    push_has_delete = False
    last_flag_end_idx = 0

    arg_i = 0
    while arg_i < len(sub_args):
        a = sub_args[arg_i]
        if after_dashdash:
            post_dashdash_args.append(a)
            arg_i += 1
            continue
        if a == "--":
            after_dashdash = True
            arg_i += 1
            continue
        if a.startswith("--"):
            opt_name, has_eq, _opt_val = a.partition("=")
            opt_low = opt_name.lower()
            # Defense-in-depth: always check exact forbidden list first
            if (
                (subcmd == "push" and opt_low == "--mirror")
                or (opt_low.startswith("--force") and not (subcmd == "push" and opt_name == "--force-with-lease"))
                or opt_low in GIT_FORBIDDEN_LONG_FLAGS
            ):
                _raise_disallowed_git_long_flag(subcmd, a, spec)

            if opt_name in spec.bool_long:
                if has_eq:
                    raise GatewayPermissionError(
                        f"git flag '{opt_name}' does not take an '=value' argument: {a}",
                        hint=f"Pass '{opt_name}' without '=value'.",
                    )
                if subcmd == "push" and opt_name == "--delete":
                    push_has_delete = True
                if subcmd == "add" and opt_name in ("--all", "--update"):
                    has_broad_add = True
                arg_i += 1
                last_flag_end_idx = arg_i
                continue

            if opt_name in spec.opt_val_long:
                if subcmd == "push" and opt_name == "--force-with-lease":
                    push_has_force_with_lease = True
                arg_i += 1
                last_flag_end_idx = arg_i
                continue

            if opt_name in spec.req_val_long:
                if has_eq:
                    arg_i += 1
                else:
                    if arg_i + 1 >= len(sub_args):
                        raise ValueError(f"git {subcmd} flag {opt_name} requires a value")
                    arg_i += 2
                last_flag_end_idx = arg_i
                continue

            _raise_disallowed_git_long_flag(subcmd, a, spec)

        if a.startswith("-") and len(a) > 1:
            chars = a[1:]
            if subcmd == "grep" and "O" in chars:
                raise GatewayPermissionError(
                    f"git grep pager execution flag not allowed: {a}",
                    hint="Flags -O and --open-files-in-pager can launch external programs and are blocked.",
                )
            if spec.allow_numeric_short and chars.isdigit():
                arg_i += 1
                last_flag_end_idx = arg_i
                continue

            step = 1
            ci = 0
            while ci < len(chars):
                ch = chars[ci]
                if ch in spec.bool_short:
                    if subcmd == "push" and ch == "d":
                        push_has_delete = True
                    if subcmd == "add" and ch in ("A", "u"):
                        has_broad_add = True
                    ci += 1
                    continue

                if ch in spec.opt_arg_short:
                    rem_opt = chars[ci + 1 :]
                    if rem_opt:
                        if ch == "u" and subcmd in ("status", "commit"):
                            if rem_opt in ("no", "normal", "all"):
                                break
                            if all(rc in spec.bool_short for rc in rem_opt):
                                ci += 1
                                continue
                            raise GatewayPermissionError(
                                f"git {subcmd} -u mode not allowed: {a}",
                                hint="Allowed -u modes are -u, -uno, -unormal, -uall.",
                            )
                        if ch in ("U", "n", "j"):
                            if rem_opt.isdigit():
                                break
                            if all(rc in spec.bool_short for rc in rem_opt):
                                ci += 1
                                continue
                            raise GatewayPermissionError(
                                f"git {subcmd} -{ch} requires an integer parameter: {a}",
                                hint=f"Use -{ch}<digits> (e.g. -{ch}3).",
                            )
                        if not re.fullmatch(r"[A-Za-z0-9%.,/_-]{1,32}", rem_opt) or ".." in rem_opt:
                            raise GatewayPermissionError(
                                f"git {subcmd} -{ch} parameter not allowed: {a}",
                                hint=f"Pass a simple similarity/dirstat parameter for -{ch}.",
                            )
                    break

                if ch in spec.req_val_short:
                    rem_val = chars[ci + 1 :]
                    if rem_val:
                        val = rem_val
                        step = 1
                    else:
                        if arg_i + 1 >= len(sub_args):
                            raise ValueError(f"git {subcmd} flag -{ch} requires a value")
                        val = sub_args[arg_i + 1]
                        step = 2
                    if subcmd == "grep" and ch in ("A", "B", "C", "m") and not val.isdigit():
                        raise GatewayPermissionError(
                            f"git grep -{ch} requires a numeric count: {a}",
                            hint="Pass a non-negative integer count (or put 'git -C <dir>' before the subcommand).",
                        )
                    if subcmd in ("log", "show", "reflog", "stash") and ch == "n" and not val.isdigit():
                        raise GatewayPermissionError(
                            f"git {subcmd} -n requires a numeric count: {val}",
                            hint="Pass an integer count, e.g. ['-n', '5'].",
                        )
                    break

                if ch == "C":
                    raise GatewayPermissionError(
                        f"git -C must precede the subcommand: {a}",
                        hint="Put -C <dir> before the git subcommand or use the 'cwd' field.",
                    )
                if ch == "c":
                    raise GatewayPermissionError(
                        f"git flag not allowed: {a}",
                        hint="Config injection (-c) is blocked.",
                    )
                valid_shorts = "".join(sorted(spec.bool_short | spec.opt_arg_short | spec.req_val_short))
                hint_sh = (
                    f"Allowed short flags for 'git {subcmd}': -{valid_shorts} (or use exact full long flags)."
                    if valid_shorts
                    else f"Short flags are not allowed for 'git {subcmd}'; use exact full long flags."
                )
                raise GatewayPermissionError(
                    f"git short flag '-{ch}' not allowed for '{subcmd}': {a}",
                    hint=hint_sh,
                )

            arg_i += step
            last_flag_end_idx = arg_i
            continue

        non_flag_args.append(a)
        arg_i += 1

    if subcmd == "push":
        # Block forced refspec '+' on main/master, --force-with-lease on main/master,
        # refspec deletion ':main', and -d/--delete targeting protected branches.
        refspecs = non_flag_args[1:] if len(non_flag_args) >= 2 else []
        for ref in refspecs:
            if ref.startswith(":") and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Deleting protected remote branch via refspec is blocked: {ref}",
                    hint="Deleting main/master on a remote is not allowed.",
                )
            if push_has_delete and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Deleting protected remote branch is blocked: {ref}",
                    hint="Use git push -d/--delete only on feature branches, never main/master.",
                )
            if ref.startswith("+") and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Force-pushing protected branch is blocked: {ref}",
                    hint="Force-pushing main/master is not allowed.",
                )
            if push_has_force_with_lease and _is_git_ref_protected_branch(ref):
                raise GatewayPermissionError(
                    f"Force-pushing protected branch is blocked: {ref}",
                    hint="Use --force-with-lease only on feature branches, never main/master.",
                )
        if push_has_force_with_lease and not refspecs:
            raise GatewayPermissionError(
                "git push --force-with-lease requires an explicit non-main/master branch refspec",
                hint="Specify remote and feature branch explicitly, e.g. ['push', '--force-with-lease', 'origin', 'feat/branch'].",
            )
        if push_has_delete and not refspecs:
            raise GatewayPermissionError(
                "git push --delete requires an explicit non-main/master branch name",
                hint="Specify remote and feature branch explicitly, e.g. ['push', '--delete', 'origin', 'feat/branch'].",
            )

    if subcmd == "diff":
        if not _is_inside_workspace_git_repo(ctx, effective_cwd, base_root=active_root):
            raise GatewayPermissionError(
                "git diff requires cwd inside a git repository under WORKSPACE_ROOT",
                hint="Pass a repository subdirectory in 'cwd' or leading '-C <repo>'; non-repo diffs are blocked.",
            )
        for p_arg in (*non_flag_args, *post_dashdash_args):
            _validate_git_path_arg(ctx, p_arg, effective_cwd, for_write=False, allow_rev_colon=True, base_root=active_root)

    elif subcmd in ("show", "log"):
        for p_arg in post_dashdash_args:
            _validate_git_path_arg(ctx, p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)
        for p_arg in non_flag_args:
            if ":" in p_arg or p_arg.startswith(("/", "\\")) or ".." in p_arg.replace("\\", "/").split("/"):
                _validate_git_path_arg(ctx, p_arg, effective_cwd, for_write=False, allow_rev_colon=True, base_root=active_root)

    elif subcmd in ("blame", "grep"):
        for p_arg in post_dashdash_args:
            _validate_git_path_arg(ctx, p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)
        if subcmd == "blame":
            for p_arg in non_flag_args:
                if (
                    "/" in p_arg
                    or "\\" in p_arg
                    or ".." in p_arg.replace("\\", "/").split("/")
                    or (effective_cwd / p_arg).exists()
                ):
                    _validate_git_path_arg(
                        ctx, p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root
                    )

    elif subcmd in ("mv", "rm"):
        all_args = [*non_flag_args, *post_dashdash_args]
        _git_skip_dirs = (".git", "node_modules", ".venv", "venv", "__pycache__")
        for p_arg in all_args:
            _validate_git_path_arg(
                ctx,
                p_arg,
                effective_cwd,
                for_write=True,
                allow_rev_colon=False,
                base_root=active_root,
                effective_profile=eff_prof_norm,
            )
            if eff_prof_norm != "power":
                src_cand = (effective_cwd / p_arg).resolve(strict=False)
                if src_cand.is_dir():
                    validate_mutable_subtree(
                        ctx,
                        src_cand,
                        active_root,
                        src_root_prefix=active_prefix,
                        effective_profile=eff_prof_norm,
                        check_links=False,
                        check_sensitive=False,
                        check_hardlinks=False,
                        skip_dirs=_git_skip_dirs,
                        action=f"git {subcmd}",
                    )
        if subcmd == "mv" and eff_prof_norm != "power" and len(all_args) >= 2:
            dst_cand = (effective_cwd / all_args[-1]).resolve(strict=False)
            dst_is_existing_dir = dst_cand.is_dir()
            for src_arg in all_args[:-1]:
                src_cand = (effective_cwd / src_arg).resolve(strict=False)
                mapped_target = (dst_cand / src_cand.name) if dst_is_existing_dir else dst_cand
                if src_cand.is_dir():
                    validate_mutable_subtree(
                        ctx,
                        src_cand,
                        active_root,
                        dst_dir=mapped_target,
                        dst_base_root=active_root,
                        src_root_prefix=active_prefix,
                        dst_root_prefix=active_prefix,
                        effective_profile=eff_prof_norm,
                        check_links=False,
                        check_sensitive=False,
                        check_hardlinks=False,
                        skip_dirs=_git_skip_dirs,
                        action="git mv",
                    )
                else:
                    try:
                        mapped_rel = mapped_target.relative_to(active_root.resolve(strict=False)).as_posix()
                    except ValueError:
                        mapped_rel = ""
                    if mapped_rel:
                        dst_gov = classify_governance_write_policy(
                            ctx,
                            mapped_rel,
                            root_prefix=active_prefix,
                            effective_profile=eff_prof_norm,
                        )
                        if dst_gov is not None:
                            raise GatewayPermissionError(
                                f"git mv into protected path '{mapped_rel}': {dst_gov[0]}",
                                hint=dst_gov[1],
                            )

    elif subcmd in ("checkout", "restore"):
        protected_names = _effective_write_protected_root_files(ctx, effective_profile=eff_prof_norm)
        _git_skip_dirs = (".git", "node_modules", ".venv", "venv", "__pycache__")
        root_protected_present = (
            not active_prefix
            and effective_cwd == active_root
            and any(
                (active_root / nm).exists()
                for nm in ("AGENTS.md", "ACTIVE_SESSIONS.md", "CLAUDE.md", "GEMINI.md")
                if nm.lower() in protected_names
            )
        )

        def _check_git_restore_dir_subtree(p_arg_val: str) -> None:
            if eff_prof_norm == "power":
                return
            tgt_cand = (effective_cwd / p_arg_val).resolve(strict=False)
            if tgt_cand.is_dir():
                validate_mutable_subtree(
                    ctx,
                    tgt_cand,
                    active_root,
                    src_root_prefix=active_prefix,
                    effective_profile=eff_prof_norm,
                    check_links=False,
                    check_sensitive=False,
                    check_hardlinks=False,
                    skip_dirs=_git_skip_dirs,
                    action=f"git {subcmd}",
                )

        def _rel_from_active_root(p_arg_val: str) -> str:
            try:
                return (effective_cwd / p_arg_val).resolve(strict=False).relative_to(active_root.resolve(strict=False)).as_posix()
            except ValueError:
                return p_arg_val

        for p_arg in post_dashdash_args:
            if p_arg in (".", "./") and root_protected_present:
                raise GatewayPermissionError(
                    f"git {subcmd} '.' at workspace root could overwrite write-protected governance files",
                    hint="Specify explicit file/directory paths or run inside a project subdirectory.",
                )
            _validate_git_path_arg(
                ctx,
                p_arg,
                effective_cwd,
                for_write=True,
                allow_rev_colon=False,
                base_root=active_root,
                effective_profile=eff_prof_norm,
            )
            _check_git_restore_dir_subtree(p_arg)
        for p_arg in non_flag_args:
            if p_arg in (".", "./") and root_protected_present:
                raise GatewayPermissionError(
                    f"git {subcmd} '.' at workspace root could overwrite write-protected governance files",
                    hint="Specify explicit file/directory paths or run inside a project subdirectory.",
                )
            rel_probe = _rel_from_active_root(p_arg)
            is_path_like = (
                p_arg.lower() in protected_names
                or p_arg.startswith(("/", "\\"))
                or ".." in p_arg.replace("\\", "/").split("/")
                or is_protected_rule_dir_path(p_arg)
                or is_protected_rule_dir_path(rel_probe)
                or (effective_cwd / p_arg).exists()
            )
            if is_path_like:
                _validate_git_path_arg(
                    ctx,
                    p_arg,
                    effective_cwd,
                    for_write=True,
                    allow_rev_colon=False,
                    base_root=active_root,
                    effective_profile=eff_prof_norm,
                )
                _check_git_restore_dir_subtree(p_arg)

    elif subcmd == "add":
        for p_arg in (*non_flag_args, *post_dashdash_args):
            if p_arg in (".", "./"):
                has_broad_add = True
                continue
            _validate_git_path_arg(ctx, p_arg, effective_cwd, for_write=False, allow_rev_colon=False, base_root=active_root)
        if has_broad_add:
            has_pos = bool(non_flag_args or post_dashdash_args)
            if not has_pos:
                rest = [*rest, "--", ".", *GIT_SENSITIVE_ADD_EXCLUDES]
            else:
                rest = [*rest, *GIT_SENSITIVE_ADD_EXCLUDES]

    is_ro_git = _is_tool_call_readonly("git", rest)
    if subcmd in ("diff", "show", "log"):
        tail_args = rest[1:]
        rest = [subcmd, *tail_args[:last_flag_end_idx], "--no-ext-diff", "--no-textconv", *tail_args[last_flag_end_idx:]]
    elif subcmd == "blame":
        tail_args = rest[1:]
        rest = [subcmd, *tail_args[:last_flag_end_idx], "--no-textconv", *tail_args[last_flag_end_idx:]]
    elif subcmd == "reflog":
        r_tail = rest[1:]
        first_reflog_op = ""
        for tok in r_tail:
            if tok == "--":
                break
            if tok.startswith("-"):
                continue
            first_reflog_op = tok.lower()
            break
        if first_reflog_op in ("expire", "delete", "drop", "write"):
            raise GatewayPermissionError(
                f"Mutating git reflog action '{first_reflog_op}' is not allowed",
                hint="Only read-only 'git reflog [show|exists|list]' inspection is allowed.",
            )
        if is_ro_git:
            if r_tail and r_tail[0] == "show":
                show_tail = r_tail[1:]
                adj_idx = max(0, last_flag_end_idx - 1)
                rest = [
                    "reflog",
                    "show",
                    *show_tail[:adj_idx],
                    "--no-ext-diff",
                    "--no-textconv",
                    *show_tail[adj_idx:],
                ]
            elif not r_tail or r_tail[0].lower() not in ("exists", "list", "expire", "delete", "drop", "write"):
                rest = [
                    "reflog",
                    "show",
                    *r_tail[:last_flag_end_idx],
                    "--no-ext-diff",
                    "--no-textconv",
                    *r_tail[last_flag_end_idx:],
                ]

    git_bin = _find_safe_exec(ctx, ("git.exe", "git") if os.name == "nt" else ("git",), "git")
    if is_ro_git:
        return [*build_readonly_git_prefix(git_bin), *rest], effective_cwd, active_root
    return [
        git_bin,
        "--no-pager",
        "-c",
        "core.quotepath=false",
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.ext.allow=never",
        *rest,
    ], effective_cwd, active_root


def _build_rg_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    *,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> list[str]:
    validated_flags: list[str] = []
    positionals: list[str] = []
    has_explicit_pattern = False
    files_mode = False
    idx = 0
    after_dashdash = False

    while idx < len(args):
        a = args[idx]
        if after_dashdash:
            positionals.append(a)
            idx += 1
            continue
        if a == "--":
            after_dashdash = True
            idx += 1
            continue
        if a.startswith("--"):
            if "=" in a:
                flag_name, _flag_val = a.split("=", 1)
                if flag_name not in _RG_VAL_LONG:
                    raise GatewayPermissionError(
                        f"rg flag not allowed: {a}",
                        hint="Flags like --pre, --file, --ignore-file, --follow, and --search-zip are blocked for safety.",
                    )
                if flag_name == "--regexp":
                    has_explicit_pattern = True
                validated_flags.append(a)
                idx += 1
            elif a in _RG_BOOL_LONG:
                if a == "--files":
                    files_mode = True
                validated_flags.append(a)
                idx += 1
            elif a in _RG_VAL_LONG:
                if idx + 1 >= len(args):
                    raise ValueError(f"rg flag {a} requires a value")
                if a == "--regexp":
                    has_explicit_pattern = True
                validated_flags.extend([a, args[idx + 1]])
                idx += 2
            else:
                raise GatewayPermissionError(
                    f"rg flag not allowed: {a}",
                    hint="Use standard search flags (--ignore-case, --glob, --type, --hidden, --no-ignore, -n, -C, -e); -u/--unrestricted/--pre/-I/--json are blocked.",
                )
        elif a.startswith("-") and len(a) > 1:
            chars = a[1:]
            consumed_next = False
            for ci, ch in enumerate(chars):
                if ch in _RG_VAL_SHORT:
                    if ch == "e":
                        has_explicit_pattern = True
                    if ci == len(chars) - 1:
                        if idx + 1 >= len(args):
                            raise ValueError(f"rg flag -{ch} requires a value")
                        validated_flags.extend([a, args[idx + 1]])
                        consumed_next = True
                    else:
                        validated_flags.append(a)
                    break
                if ch in _RG_BOOL_SHORT:
                    continue
                raise GatewayPermissionError(
                    f"rg short flag not allowed: {a} (disallowed option '-{ch}')",
                    hint="Disallowed options include -f (--file), -L (--follow), and -z (--search-zip).",
                )
            else:
                validated_flags.append(a)
            idx += 2 if consumed_next else 1
        else:
            positionals.append(a)
            idx += 1

    pattern_arg: str | None = None
    path_args: list[str]
    if not has_explicit_pattern and not files_mode:
        if not positionals:
            raise ValueError("rg requires a search pattern (or --files / -e)")
        pattern_arg = positionals[0]
        path_args = positionals[1:]
    else:
        path_args = positionals

    validated_paths: list[str] = []
    for p in path_args:
        resolved_p, _, _, _, _ = _resolve_arg_with_overlay(
            ctx,
            p,
            cwd_resolved,
            for_write=False,
            must_exist=True,
            reject_links=True,
            planned_files=planned_files,
            planned_dirs=planned_dirs,
            deferred_out=deferred_out,
        )
        validated_paths.append(str(resolved_p))

    dynamic_deny: list[str] = []
    home_res = ctx.home_dir.resolve(strict=False)
    for anc in (cwd_resolved.resolve(strict=False), ctx.get_workspace_root().resolve(strict=False)):
        try:
            rel_home = home_res.relative_to(anc)
            rel_home_p = rel_home.as_posix().strip("/")
            if rel_home_p and rel_home_p != ".":
                dynamic_deny.extend(["--iglob", f"!{rel_home_p}/**", "--iglob", f"!{rel_home_p}", "--iglob", f"!**/{rel_home_p}/**"])
        except ValueError:
            pass
    if home_res.name and home_res.name not in (".", ".."):
        dynamic_deny.extend(
            [
                "--iglob",
                f"!**/{home_res.name}/gateway.env",
                "--iglob",
                f"!**/{home_res.name}/task_gateway.env",
            ]
        )
    if cfg.is_broad_root_dir(cwd_resolved) or cwd_resolved == cwd_resolved.parent:
        sys_dirs = cfg._OS_TOP_SYSTEM_DIRS_WIN if os.name == "nt" else cfg._OS_TOP_SYSTEM_DIRS_POSIX
        for sd in sorted(sys_dirs):
            dynamic_deny.extend(["--iglob", f"!{sd}/**", "--iglob", f"!{sd}"])

    # Place mandatory format flags AFTER user validated_flags so output structure can never be overridden.
    cmd = [
        _resolve_rg_exec(ctx),
        "--max-columns=2048",
        "--max-columns-preview",
        *validated_flags,
        "--with-filename",
        "--no-heading",
        "--line-number",
        "--color=never",
        *_RG_DENY_IGLOBS,
        *dynamic_deny,
        "--",
    ]
    if pattern_arg is not None:
        cmd.append(pattern_arg)
    cmd.extend(validated_paths)
    return cmd


_RG_MATCH_OR_CTX_RE = re.compile(r"^((?:[A-Za-z]:)?[^\r\n]+?)([:\-])(\d+)\2")
_RG_COUNT_LINE_RE = re.compile(r"^((?:[A-Za-z]:)?[^:\r\n]+):(\d+)$")
_RG_COLON_PATH_RE = re.compile(r"^((?:[A-Za-z]:)?[^:\r\n]+):")


def filter_rg_sensitive_output(ctx: GatewayContext, cwd_resolved: Path, stdout_text: str) -> str:
    """Fail-closed post-filter for exec_tool/job_submit rg output (handles match, -C context, count, and --files lines)."""
    if not stdout_text:
        return stdout_text
    kept: list[str] = []
    base_ws = ctx.get_workspace_root()
    for line in stdout_text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        if not stripped or stripped == "--":
            kept.append(line)
            continue
        if "\x00" in stripped:
            # Fail-closed on NUL-delimited lines.
            continue
        raw_path = ""
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                raw_path = str(((obj.get("data") or {}).get("path") or {}).get("text") or "")
            except Exception:
                continue
            if not raw_path:
                continue
        else:
            m_mc = _RG_MATCH_OR_CTX_RE.match(stripped)
            if m_mc:
                raw_path = m_mc.group(1)
            else:
                m_cnt = _RG_COUNT_LINE_RE.match(stripped)
                if m_cnt:
                    raw_path = m_cnt.group(1)
                else:
                    m_col = _RG_COLON_PATH_RE.match(stripped)
                    if m_col:
                        raw_path = m_col.group(1)
                    else:
                        raw_path = stripped
        if not raw_path or any(ch in raw_path for ch in ("\x00", '"', "{", "}")):
            continue
        try:
            cand = Path(raw_path)
            if not cand.is_absolute():
                cand = cwd_resolved / cand
            resolved = cand.resolve(strict=False)
            try:
                rel_p = resolved.relative_to(base_ws).as_posix()
            except ValueError:
                rel_p = raw_path.replace("\\", "/")
            if _is_sensitive_path(ctx, resolved, rel_p):
                continue
        except Exception:
            # Fail-closed: never leak lines whose path cannot be safely parsed/verified.
            continue
        kept.append(line)
    return "".join(kept)


def _check_long_flag_prefix(
    tool_label: str,
    raw_arg: str,
    opt_low: str,
    forbidden_set: collections.abc.Iterable[str],
    jailed_set: collections.abc.Iterable[str],
    val_set: collections.abc.Iterable[str],
    *,
    forbidden_hint: str,
) -> None:
    """
    Block forbidden long flags and their prefixes, and require exact full spelling for
    PathJailed / value-controlled long flags (defeats `argparse(allow_abbrev=True)`).
    """
    forbidden_long = tuple(fl for fl in forbidden_set if fl.startswith("--"))
    controlled_long = {fl for fl in (*jailed_set, *val_set) if fl.startswith("--")}
    if opt_low in forbidden_long:
        raise GatewayPermissionError(f"{tool_label} flag not allowed: {raw_arg}", hint=forbidden_hint)
    if opt_low not in controlled_long and any(fl.startswith(opt_low) for fl in forbidden_long):
        raise GatewayPermissionError(f"{tool_label} flag not allowed: {raw_arg}", hint=forbidden_hint)
    if opt_low not in controlled_long:
        pref_matches = sorted(fl for fl in controlled_long if fl.startswith(opt_low))
        if pref_matches:
            sugg = ", ".join(pref_matches[:3])
            raise GatewayPermissionError(
                f"{tool_label} abbreviated flag not allowed: {raw_arg}",
                hint=f"Use exact full flag spelling ({sugg}); abbreviated option prefixes are blocked.",
            )


def _scan_short_cluster(
    ctx: GatewayContext,
    *,
    tool_label: str,
    args: list[str],
    idx: int,
    cwd_resolved: Path,
    forbidden_short: set[str] | frozenset[str] = frozenset(),
    jailed_short: dict[str, tuple[bool, bool, bool]] | None = None,
    val_short: set[str] | frozenset[str] = frozenset(),
    custom_val_short: dict[str, Any] | None = None,
    allowed_bool_short: set[str] | frozenset[str] | None = None,
    strip_leading_eq_on_jailed: bool = False,
    forbidden_hint: str = "",
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> int:
    """
    Left-to-right short-option cluster scanner (`-qp<mod>`, `-qo`, `-qc/out`, `-o/out`, `-ur`, `-qZ`).
    Returns the `idx` step (`1` when value was attached or boolean-only, `2` when next arg consumed).
    """
    a = args[idx]
    chars = a[1:]
    jailed_map = jailed_short or {}
    custom_map = custom_val_short or {}

    for ci, ch in enumerate(chars):
        if ch in forbidden_short:
            raise GatewayPermissionError(
                f"{tool_label} flag not allowed: {a}",
                hint=forbidden_hint or f"Disallowed short option '-{ch}' in '{a}'.",
            )
        if ch in custom_map:
            rem = chars[ci + 1 :]
            if rem:
                val = rem
                step = 1
            else:
                if idx + 1 >= len(args):
                    raise ValueError(f"{tool_label} flag -{ch} requires a value")
                val = args[idx + 1]
                step = 2
            custom_map[ch](a, val, step)
            return step
        if ch in jailed_map:
            for_w, must_ex, req_dir = jailed_map[ch]
            rem = chars[ci + 1 :]
            if rem:
                val = rem[1:] if (strip_leading_eq_on_jailed and rem.startswith("=")) else rem
                step = 1
            else:
                if idx + 1 >= len(args):
                    raise ValueError(f"{tool_label} flag -{ch} requires a path")
                val = args[idx + 1]
                step = 2
            _resolve_arg_with_overlay(
                ctx,
                val,
                cwd_resolved,
                for_write=for_w,
                must_exist=must_ex,
                require_dir=req_dir,
                reject_links=True,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            )
            return step
        if ch in val_short:
            rem = chars[ci + 1 :]
            if rem:
                return 1
            if idx + 1 >= len(args):
                raise ValueError(f"{tool_label} flag -{ch} requires a value")
            return 2
        if allowed_bool_short is not None and ch not in allowed_bool_short:
            valid_s = "".join(
                sorted(set(allowed_bool_short) | set(jailed_map.keys()) | set(val_short) | set(custom_map.keys()))
            )
            raise GatewayPermissionError(
                f"{tool_label} flag not allowed: {a} (unknown/disallowed '-{ch}')",
                hint=f"Allowed short flags for {tool_label}: -{valid_s}.",
            )
    return 1


def _build_pytest_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    py_exe: str,
    *,
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> list[str]:
    forbidden_long = (
        "--override-ini",
        "--basetemp",
        "--log-file",
        "--result-log",
        "--resultlog",
        "--confcutdir",
        "--cov-config",
        "--html",
        "--self-contained-html",
        "--debug",
    )
    jailed_read_long = ("--config-file", "--rootdir")
    jailed_write_long = ("--junitxml", "--junit-xml")
    val_long = {
        "--maxfail",
        "--tb",
        "--capture",
        "--show-capture",
        "--durations",
        "--durations-min",
        "--dist",
        "--cov",
        "--timeout",
        "--color",
        "--verbosity",
        "--import-mode",
        "--rootdir",
    }
    controlled_val_long = val_long | {"--plugins", "--cov-report"}
    pt_forbidden_hint = (
        "Config/plugin/output-path override flags (-o/--override-ini/--basetemp/--log-file/--html/--debug) "
        "and their abbreviations are blocked."
    )

    for raw_a in args:
        if raw_a.startswith("@"):
            raise GatewayPermissionError(
                f"pytest @response_file argument not allowed: {raw_a}",
                hint="Arguments starting with '@' are parsed by argparse as external response files and are blocked (use cwd='@mount' for mounted folders).",
            )

    def _validate_pytest_plugin(raw_tok: str, val: str, step: int) -> None:
        if not val.startswith("no:"):
            disp = f"{raw_tok} {val}" if step == 2 else raw_tok
            raise GatewayPermissionError(
                f"pytest plugin loading not allowed: {disp}",
                hint="Only disabling plugins via '-p no:<plugin>' is permitted.",
            )

    idx = 0
    after_dd = False
    while idx < len(args):
        a = args[idx]
        if after_dd:
            file_part = a.split("::", 1)[0]
            if file_part:
                _resolve_relative_to_cwd(
                    ctx,
                    file_part,
                    cwd_resolved,
                    for_write=False,
                    must_exist=False,
                    reject_links=bool(planned_files or planned_dirs),
                    effective_profile=effective_profile,
                )
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue

        if a.startswith("--"):
            opt_name, has_eq, opt_val = a.partition("=")
            opt_low = opt_name.lower()
            _check_long_flag_prefix(
                "pytest",
                a,
                opt_low,
                forbidden_long,
                (*jailed_read_long, *jailed_write_long),
                controlled_val_long,
                forbidden_hint=pt_forbidden_hint,
            )
            if opt_low == "--plugins":
                if has_eq:
                    _validate_pytest_plugin(a, opt_val, 1)
                    idx += 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"pytest flag {a} requires a value")
                    _validate_pytest_plugin(a, args[idx + 1], 2)
                    idx += 2
                continue

            if opt_low in (*jailed_read_long, *jailed_write_long):
                for_w = opt_low in jailed_write_long
                req_dir = opt_low == "--rootdir"
                if has_eq:
                    p_val = opt_val
                    step_j = 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"pytest flag {a} requires a path")
                    p_val = args[idx + 1]
                    step_j = 2
                _resolve_arg_with_overlay(
                    ctx,
                    p_val,
                    cwd_resolved,
                    for_write=for_w,
                    must_exist=not for_w,
                    require_dir=req_dir,
                    reject_links=True,
                    effective_profile=effective_profile,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_out,
                )
                idx += step_j
                continue

            if opt_low == "--cov-report":
                if has_eq:
                    cov_val = opt_val
                    step_cov = 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError("pytest flag --cov-report requires a value")
                    cov_val = args[idx + 1]
                    step_cov = 2
                if ":" in cov_val:
                    cov_target = cov_val.split(":", 1)[1].strip()
                    if cov_target:
                        _resolve_relative_to_cwd(
                            ctx, cov_target, cwd_resolved, for_write=True, must_exist=False, effective_profile=effective_profile
                        )
                idx += step_cov
                continue

            if opt_low in val_long:
                if has_eq:
                    idx += 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"pytest flag {a} requires a value")
                    idx += 2
                continue

            idx += 1
            continue

        if a.startswith("-") and len(a) > 1:
            step_sh = _scan_short_cluster(
                ctx,
                tool_label="pytest",
                args=args,
                idx=idx,
                cwd_resolved=cwd_resolved,
                forbidden_short={"o"},
                jailed_short={"c": (False, True, False)},
                val_short={"k", "m", "n", "W", "r"},
                custom_val_short={"p": _validate_pytest_plugin},
                forbidden_hint=pt_forbidden_hint,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            )
            idx += step_sh
            continue

        file_part = a.split("::", 1)[0]
        if file_part:
            _resolve_relative_to_cwd(
                ctx,
                file_part,
                cwd_resolved,
                for_write=False,
                must_exist=False,
                reject_links=bool(planned_files or planned_dirs),
                effective_profile=effective_profile,
            )
        idx += 1

    return [py_exe, "-m", "pytest", *args]


def _build_python_check_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    py_exe: str,
    *,
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> list[str]:
    if not args or args[0] not in ("py_compile", "unittest", "ruff", "mypy"):
        raise GatewayPermissionError(
            "python_check requires args[0] in {'py_compile', 'unittest', 'ruff', 'mypy'}",
            hint="Use args: ['py_compile', '<file.py>'], ['unittest', 'discover', '-s', 'tests'], ['ruff', 'check', '.'], or ['mypy', '.'].",
        )
    sub = args[0]
    ws = ctx.get_workspace_root()
    has_overlay = bool(planned_files or planned_dirs)
    if sub == "py_compile":
        if len(args) < 2:
            raise ValueError("py_compile requires at least one file path")
        for a in args[1:]:
            if a in ("-q", "--quiet"):
                continue
            if a == "-" or a.startswith("-"):
                raise GatewayPermissionError(
                    f"py_compile flag not allowed: {a}",
                    hint="Only -q/--quiet and workspace file paths are allowed for py_compile.",
                )
            _resolve_arg_with_overlay(
                ctx,
                a,
                cwd_resolved,
                for_write=False,
                must_exist=True,
                reject_links=True,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            )
        return [py_exe, "-I", "-m", "py_compile", *args[1:]]

    if sub == "ruff":
        ruff_forbidden_long = ("--watch",)
        jailed_read = ("--config",)
        jailed_write = ("--output-file", "--cache-dir")
        val_skip = {
            "--select",
            "--ignore",
            "--extend-select",
            "--target-version",
            "--line-length",
            "--output-format",
            "--exclude",
            "--stdin-filename",
        }
        ruff_sub = args[1] if (len(args) > 1 and not args[1].startswith("-")) else ""
        ruff_flags_low = {tok.lower().split("=", 1)[0] for tok in args[1:] if tok.startswith("-")}
        ruff_mutating = (
            (ruff_sub == "format" and "--check" not in ruff_flags_low and "--diff" not in ruff_flags_low)
            or bool(ruff_flags_low & {"--fix", "--fix-only", "--unsafe-fixes", "--add-noqa"})
        )
        saw_ruff_target = False
        idx = 1
        after_dd = False
        while idx < len(args):
            a = args[idx]
            if after_dd:
                saw_ruff_target = True
                _resolve_relative_to_cwd(
                    ctx,
                    a,
                    cwd_resolved,
                    for_write=ruff_mutating,
                    must_exist=False,
                    reject_links=(ruff_mutating or has_overlay),
                    effective_profile=effective_profile,
                )
                idx += 1
                continue
            if a == "--":
                after_dd = True
                idx += 1
                continue
            if a.startswith("--"):
                opt_name, has_eq, opt_val = a.partition("=")
                opt_low = opt_name.lower()
                _check_long_flag_prefix(
                    "ruff",
                    a,
                    opt_low,
                    ruff_forbidden_long,
                    (*jailed_read, *jailed_write),
                    val_skip,
                    forbidden_hint="Flags like --watch and unjailed output/config abbreviations are blocked.",
                )
                if opt_low in (*jailed_read, *jailed_write):
                    for_w = opt_low in jailed_write
                    if has_eq:
                        p_val = opt_val
                        step_j = 1
                    else:
                        if idx + 1 >= len(args):
                            raise ValueError(f"ruff flag {a} requires a path")
                        p_val = args[idx + 1]
                        step_j = 2
                    _resolve_arg_with_overlay(
                        ctx,
                        p_val,
                        cwd_resolved,
                        for_write=for_w,
                        must_exist=not for_w,
                        reject_links=True,
                        effective_profile=effective_profile,
                        planned_files=planned_files,
                        planned_dirs=planned_dirs,
                        deferred_out=deferred_out,
                    )
                    idx += step_j
                    continue
                if opt_low in val_skip:
                    if has_eq:
                        idx += 1
                    else:
                        if idx + 1 >= len(args):
                            raise ValueError(f"ruff flag {a} requires a value")
                        idx += 2
                    continue
                idx += 1
                continue

            if a.startswith("-") and len(a) > 1:
                step_sh = _scan_short_cluster(
                    ctx,
                    tool_label="ruff",
                    args=args,
                    idx=idx,
                    cwd_resolved=cwd_resolved,
                    forbidden_short={"w"},
                    jailed_short={"o": (True, False, False)},
                    strip_leading_eq_on_jailed=True,
                    forbidden_hint="ruff --watch (-w) and outside -o/--output-file paths are blocked.",
                    effective_profile=effective_profile,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_out,
                )
                idx += step_sh
                continue

            if idx == 1 and a in ("check", "format", "rule", "linter", "version"):
                idx += 1
                continue
            saw_ruff_target = True
            _resolve_relative_to_cwd(
                ctx,
                a,
                cwd_resolved,
                for_write=ruff_mutating,
                must_exist=False,
                reject_links=(ruff_mutating or has_overlay),
                effective_profile=effective_profile,
            )
            idx += 1
        if ruff_mutating and not saw_ruff_target:
            _resolve_relative_to_cwd(
                ctx,
                ".",
                cwd_resolved,
                for_write=True,
                must_exist=False,
                reject_links=True,
                effective_profile=effective_profile,
            )
        ruff_bin = cfg.find_executable_safe(("ruff.exe", "ruff") if os.name == "nt" else ("ruff",), exclude_dirs=(ws,))
        return [ruff_bin, *args[1:]] if ruff_bin else [py_exe, "-m", "ruff", *args[1:]]

    if sub == "mypy":
        mypy_forbidden_long = ("--python-executable", "--shadow-file", "--install-types")
        jailed_read = ("--config-file", "--custom-typeshed-dir")
        jailed_write = (
            "--cache-dir",
            "--html-report",
            "--xml-report",
            "--junit-xml",
            "--txt-report",
            "--cobertura-xml-report",
            "--linecount-report",
            "--export-types",
            "--any-exprs-report",
            "--linecoverage-report",
            "--lineprecision-report",
            "--old-html-report",
            "--xslt-html-report",
            "--xslt-txt-report",
        )
        val_skip_long = {
            "--python-version",
            "--platform",
            "--exclude",
            "--package",
            "--module",
            "--follow-imports",
        }
        mypy_forbidden_hint = "Flags --python-executable, --shadow-file, --install-types, and their abbreviations are blocked."

        for raw_a in args[1:]:
            if raw_a.startswith("@"):
                raise GatewayPermissionError(
                    f"mypy @response_file argument not allowed: {raw_a}",
                    hint="Arguments starting with '@' are parsed by mypy as external response files and are blocked (use cwd='@mount' for mounted folders).",
                )

        idx = 1
        after_dd = False
        while idx < len(args):
            a = args[idx]
            if after_dd:
                _resolve_relative_to_cwd(
                    ctx, a, cwd_resolved, for_write=False, must_exist=False, reject_links=has_overlay, effective_profile=effective_profile
                )
                idx += 1
                continue
            if a == "--":
                after_dd = True
                idx += 1
                continue
            if a.startswith("--"):
                opt_name, has_eq, opt_val = a.partition("=")
                opt_low = opt_name.lower()
                _check_long_flag_prefix(
                    "mypy",
                    a,
                    opt_low,
                    mypy_forbidden_long,
                    (*jailed_read, *jailed_write),
                    val_skip_long,
                    forbidden_hint=mypy_forbidden_hint,
                )
                if opt_low in (*jailed_read, *jailed_write):
                    for_w = opt_low in jailed_write
                    req_dir = opt_low == "--custom-typeshed-dir"
                    if has_eq:
                        p_val = opt_val
                        step_j = 1
                    else:
                        if idx + 1 >= len(args):
                            raise ValueError(f"mypy flag {a} requires a path")
                        p_val = args[idx + 1]
                        step_j = 2
                    _resolve_arg_with_overlay(
                        ctx,
                        p_val,
                        cwd_resolved,
                        for_write=for_w,
                        must_exist=not for_w,
                        require_dir=req_dir,
                        reject_links=True,
                        effective_profile=effective_profile,
                        planned_files=planned_files,
                        planned_dirs=planned_dirs,
                        deferred_out=deferred_out,
                    )
                    idx += step_j
                    continue
                if opt_low in val_skip_long:
                    if has_eq:
                        idx += 1
                    else:
                        if idx + 1 >= len(args):
                            raise ValueError(f"mypy flag {a} requires a value")
                        idx += 2
                    continue
                idx += 1
                continue

            if a.startswith("-") and len(a) > 1:
                step_sh = _scan_short_cluster(
                    ctx,
                    tool_label="mypy",
                    args=args,
                    idx=idx,
                    cwd_resolved=cwd_resolved,
                    val_short={"p", "m", "c"},
                    effective_profile=effective_profile,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_out,
                )
                idx += step_sh
                continue

            _resolve_relative_to_cwd(
                ctx, a, cwd_resolved, for_write=False, must_exist=False, reject_links=has_overlay, effective_profile=effective_profile
            )
            idx += 1
        mypy_bin = cfg.find_executable_safe(("mypy.exe", "mypy") if os.name == "nt" else ("mypy",), exclude_dirs=(ws,))
        return [mypy_bin, *args[1:]] if mypy_bin else [py_exe, "-m", "mypy", *args[1:]]

    # unittest: exact positive flag allowlist + short-flag cluster scanner
    ut_bool_long = frozenset({"--verbose", "--quiet", "--locals", "--failfast", "--catch", "--buffer"})
    ut_dir_long = frozenset({"--start-directory", "--top-level-directory"})
    ut_val_long = frozenset({"--pattern", "--durations"})
    ut_all_long = sorted(ut_bool_long | ut_dir_long | ut_val_long)

    idx = 1
    after_dd = False
    while idx < len(args):
        a = args[idx]
        if after_dd:
            if "/" in a or "\\" in a or ".." in a.replace("\\", "/").split("/") or ":" in a or a.endswith(".py"):
                _resolve_relative_to_cwd(
                    ctx, a, cwd_resolved, for_write=False, must_exist=False, reject_links=has_overlay, effective_profile=effective_profile
                )
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        if a.startswith("--"):
            opt_name, has_eq, opt_val = a.partition("=")
            if opt_name in ut_bool_long:
                if has_eq:
                    raise GatewayPermissionError(
                        f"unittest flag '{opt_name}' does not take '=value': {a}",
                        hint=f"Pass '{opt_name}' without '=value'.",
                    )
                idx += 1
                continue
            if opt_name in ut_dir_long:
                if has_eq:
                    d_val = opt_val
                    step_d = 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"unittest flag {a} requires a directory")
                    d_val = args[idx + 1]
                    step_d = 2
                _resolve_arg_with_overlay(
                    ctx,
                    d_val,
                    cwd_resolved,
                    for_write=False,
                    must_exist=True,
                    require_dir=True,
                    reject_links=True,
                    effective_profile=effective_profile,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_out,
                )
                idx += step_d
                continue
            if opt_name in ut_val_long:
                if has_eq:
                    idx += 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"unittest flag {a} requires a value")
                    idx += 2
                continue
            sugg = [fl for fl in ut_all_long if fl.startswith(opt_name.lower())]
            sugg_hint = f" Did you mean: {', '.join(sugg)}?" if sugg else ""
            raise GatewayPermissionError(
                f"unittest flag not allowed: {a}",
                hint=f"Allowed unittest long flags (exact full spelling required): {', '.join(ut_all_long)}.{sugg_hint}",
            )

        if a.startswith("-") and len(a) > 1:
            step_sh = _scan_short_cluster(
                ctx,
                tool_label="unittest",
                args=args,
                idx=idx,
                cwd_resolved=cwd_resolved,
                jailed_short={"s": (False, True, True), "t": (False, True, True)},
                val_short={"p", "k"},
                allowed_bool_short=frozenset("vqfcb"),
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            )
            idx += step_sh
            continue

        if a == "-":
            raise GatewayPermissionError(
                "unittest '-' argument not allowed",
                hint="Pass a test module/path or 'discover' subcommand.",
            )
        if a != "discover" and (
            "/" in a or "\\" in a or ".." in a.replace("\\", "/").split("/") or ":" in a or a.endswith(".py")
        ):
            _resolve_relative_to_cwd(
                ctx, a, cwd_resolved, for_write=False, must_exist=False, reject_links=has_overlay, effective_profile=effective_profile
            )
        idx += 1
    return [py_exe, "-m", *args]


def _read_package_json_scripts(cwd_resolved: Path) -> set[str]:
    pkg_path = cwd_resolved / "package.json"
    if not pkg_path.is_file() or _is_link_or_junction(pkg_path):
        return set()
    try:
        if pkg_path.stat().st_size > 512 * 1024:
            return set()
        data = json.loads(pkg_path.read_text(encoding="utf-8-sig", errors="replace"))
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return set()
        return {str(k).strip() for k in scripts.keys() if isinstance(k, str) and _SAFE_PKG_SCRIPT_RE.fullmatch(k.strip())}
    except Exception:
        return set()


def _build_npm_bun_argv(
    ctx: GatewayContext,
    tool: str,
    args: list[str],
    cwd_resolved: Path,
    *,
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> list[str]:
    ws = ctx.get_workspace_root()
    script = args[0] if args else "test"
    extra = args[1:] if args else []
    pkg_scripts = _read_package_json_scripts(cwd_resolved)
    allowed_scripts = NPM_BUN_ALLOWED_SCRIPTS | pkg_scripts
    if not _SAFE_PKG_SCRIPT_RE.fullmatch(script):
        raise GatewayPermissionError(
            f"script not allowed: {script}",
            hint=f"Allowed scripts in this folder: {', '.join(sorted(allowed_scripts))}.",
        )
    if script not in allowed_scripts:
        pkg_key = cfg._canonical_key(cwd_resolved / "package.json", already_resolved=False)
        if pkg_key in planned_files:
            if deferred_out is not None:
                deferred_out.append(True)
        else:
            raise GatewayPermissionError(
                f"script not allowed: {script}",
                hint=f"Allowed scripts in this folder: {', '.join(sorted(allowed_scripts))}.",
            )

    if tool == "npm_test":
        safe_pre_flags = {"--silent", "-s", "--if-present", "--no-color"}
        after_dd = False
        for a in extra:
            if after_dd:
                continue
            if a == "--":
                after_dd = True
                continue
            if a not in safe_pre_flags:
                raise GatewayPermissionError(
                    f"npm flag not allowed before '--': {a}",
                    hint="Pass script-specific arguments after '--' (e.g. ['test', '--', '--watch=false']); npm config flags like --prefix/--script-shell/--userconfig are blocked.",
                )

        npm_bin = _find_safe_exec(ctx, ("npm.exe", "npm.cmd", "npm") if os.name == "nt" else ("npm",), "npm")
        sub_argv = ["run", script, *extra] if script != "test" else ["test", *extra]

        if os.name == "nt" and npm_bin.lower().endswith((".cmd", ".bat")):
            npm_dir = Path(npm_bin).resolve().parent
            npm_cli_js = npm_dir / "node_modules" / "npm" / "bin" / "npm-cli.js"
            node_sib = npm_dir / "node.exe"
            node_exe = str(node_sib) if node_sib.is_file() else cfg.find_executable_safe(("node.exe", "node"), exclude_dirs=(ws,))
            if npm_cli_js.is_file() and node_exe:
                return [node_exe, str(npm_cli_js), *sub_argv]
            bad_cmd_chars = set('&|<>^%!"\'\r\n')
            for a in sub_argv:
                if any(ch in bad_cmd_chars for ch in a):
                    raise GatewayPermissionError(
                        f"Unsafe batch metacharacter in npm.cmd argument: {a}",
                        hint="Install Node alongside npm-cli.js or remove shell metacharacters (&|<>^%!\"') from arguments.",
                    )
        return [npm_bin, *sub_argv]

    # bun_test
    bun_forbidden_long = (
        "--cwd",
        "--preload",
        "--config",
        "--env-file",
        "--inspect",
        "--inspect-brk",
        "--inspect-wait",
        "--watch",
        "--hot",
        "--eval",
        "--print",
    )
    bun_jailed_write = ("--junit-outfile", "--coverage-dir")
    bun_val_long = {"--test-name-pattern", "--timeout", "--rerun-each", "--concurrency", "--bail", "--reporter"}
    bun_forbidden_hint = "Flags like --cwd, --preload (-r), --config (-c), --env-file, --inspect, --watch, --hot, and --eval (-e) are blocked."

    idx = 0
    after_dd = False
    while idx < len(extra):
        a = extra[idx]
        if after_dd:
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        if a.startswith("--"):
            opt_name, has_eq, opt_val = a.partition("=")
            opt_low = opt_name.lower()
            _check_long_flag_prefix(
                "bun",
                a,
                opt_low,
                bun_forbidden_long,
                bun_jailed_write,
                bun_val_long,
                forbidden_hint=bun_forbidden_hint,
            )
            if opt_low in bun_jailed_write:
                if has_eq:
                    p_val = opt_val
                    step_w = 1
                else:
                    if idx + 1 >= len(extra):
                        raise ValueError(f"bun flag {a} requires a path")
                    p_val = extra[idx + 1]
                    step_w = 2
                _resolve_relative_to_cwd(
                    ctx, p_val, cwd_resolved, for_write=True, must_exist=False, effective_profile=effective_profile
                )
                idx += step_w
                continue
            if opt_low in bun_val_long:
                if has_eq:
                    idx += 1
                else:
                    if idx + 1 >= len(extra):
                        raise ValueError(f"bun flag {a} requires a value")
                    idx += 2
                continue
            idx += 1
            continue

        if a.startswith("-") and len(a) > 1:
            step_sh = _scan_short_cluster(
                ctx,
                tool_label="bun",
                args=extra,
                idx=idx,
                cwd_resolved=cwd_resolved,
                forbidden_short={"r", "c", "e"},
                val_short={"t"},
                forbidden_hint=bun_forbidden_hint,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            )
            idx += step_sh
            continue

        if not a.startswith("-") and (
            "/" in a or "\\" in a or ".." in a.replace("\\", "/").split("/") or ":" in a or a.startswith(("/", "\\"))
        ):
            _resolve_relative_to_cwd(ctx, a, cwd_resolved, for_write=False, must_exist=False, effective_profile=effective_profile)
        idx += 1

    bun_bin = cfg.find_executable_safe(("bun.exe", "bun") if os.name == "nt" else ("bun",), exclude_dirs=(ws,))
    if not bun_bin:
        fallback_bun = Path.home() / ".bun" / "bin" / ("bun.exe" if os.name == "nt" else "bun")
        if fallback_bun.is_file():
            bun_bin = str(fallback_bun.resolve())
        else:
            raise RuntimeError("Executable for 'bun' not found on safe PATH")
    return [bun_bin, "run", script, *extra] if script != "test" else [bun_bin, "test", *extra]


def _build_go_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    *,
    effective_profile: str | None = None,
) -> list[str]:
    if not args or args[0] not in ("test", "vet", "build"):
        raise GatewayPermissionError(
            "go_test requires args[0] in {'test', 'vet', 'build'}",
            hint="Use args[0] in {'test', 'vet', 'build'} (e.g. ['test', './...']).",
        )
    forbidden = {
        "-exec",
        "-toolexec",
        "-vettool",
        "-ldflags",
        "-gccgoflags",
        "-compiler",
        "-C",
        "-modfile",
        "-overlay",
        "-pkgdir",
        "-outputdir",
        "-cpuprofile",
        "-memprofile",
        "-blockprofile",
        "-mutexprofile",
        "-trace",
    }
    jailed_write = {"-o", "-coverprofile"}
    val_skip = {
        "-run",
        "-skip",
        "-bench",
        "-benchtime",
        "-count",
        "-timeout",
        "-parallel",
        "-p",
        "-tags",
        "-covermode",
        "-coverpkg",
        "-fuzz",
        "-fuzztime",
        "-mod",
        "-vet",
        "-shuffle",
        "-list",
    }

    idx = 1
    after_dd = False
    while idx < len(args):
        a = args[idx]
        if after_dd:
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        if a.startswith("-"):
            norm = "-" + a.lstrip("-")
            name = norm.split("=", 1)[0]
            has_eq = "=" in norm
            if name in forbidden or (name.endswith("profile") and name != "-coverprofile"):
                raise GatewayPermissionError(
                    f"go flag not allowed: {a}",
                    hint="Toolchain/exec/escape flags (-exec, -toolexec, -vettool, -ldflags, -C, -modfile, -overlay) are blocked.",
                )
            if name in jailed_write:
                if has_eq:
                    _resolve_relative_to_cwd(
                        ctx, norm.split("=", 1)[1], cwd_resolved, for_write=True, must_exist=False, effective_profile=effective_profile
                    )
                    idx += 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"go flag {a} requires a path")
                    _resolve_relative_to_cwd(
                        ctx, args[idx + 1], cwd_resolved, for_write=True, must_exist=False, effective_profile=effective_profile
                    )
                    idx += 2
                continue
            if name in val_skip and not has_eq:
                idx += 2
                continue
            idx += 1
            continue

        pkg = a
        if pkg in (".", "./...", ".\\..."):
            idx += 1
            continue
        base_pkg = pkg[:-4] if pkg.endswith(("/...", "\\...")) else pkg
        if (
            base_pkg.startswith((".", "/", "\\"))
            or ".." in base_pkg.replace("\\", "/").split("/")
            or ":" in base_pkg
            or (cwd_resolved / base_pkg).exists()
        ):
            _resolve_relative_to_cwd(ctx, base_pkg or ".", cwd_resolved, for_write=False, must_exist=False)
        idx += 1

    go_bin = _find_safe_exec(ctx, ("go.exe", "go") if os.name == "nt" else ("go",), "go")
    return [go_bin, *args]


def _build_cargo_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    *,
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> list[str]:
    if not args or args[0] not in ("check", "test", "clippy", "build"):
        raise GatewayPermissionError(
            "cargo_check requires args[0] in {'check', 'test', 'clippy', 'build'}",
            hint="Use args[0] in {'check', 'test', 'clippy', 'build'}.",
        )
    forbidden_long = ("--config", "--artifact-dir", "--out-dir")
    jailed = ("--manifest-path", "--target-dir")
    cargo_val_long = {
        "--package",
        "--bin",
        "--example",
        "--test",
        "--bench",
        "--features",
        "--profile",
        "--target",
        "--jobs",
        "--color",
        "--message-format",
    }
    cargo_forbidden_hint = "Flags --config, -Z, -C, --artifact-dir, --out-dir, and their abbreviations are blocked."
    idx = 1
    after_dd = False
    while idx < len(args):
        a = args[idx]
        if after_dd:
            idx += 1
            continue
        if a == "--":
            after_dd = True
            idx += 1
            continue
        if a.startswith("--"):
            opt_name, has_eq, opt_val = a.partition("=")
            opt_low = opt_name.lower()
            _check_long_flag_prefix(
                "cargo",
                a,
                opt_low,
                forbidden_long,
                jailed,
                cargo_val_long,
                forbidden_hint=cargo_forbidden_hint,
            )
            if opt_low in jailed:
                for_w = opt_low == "--target-dir"
                must_ex = opt_low == "--manifest-path"
                if has_eq:
                    p_val = opt_val
                    step_j = 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"cargo flag {a} requires a path")
                    p_val = args[idx + 1]
                    step_j = 2
                _resolve_arg_with_overlay(
                    ctx,
                    p_val,
                    cwd_resolved,
                    for_write=for_w,
                    must_exist=must_ex,
                    reject_links=True,
                    effective_profile=effective_profile,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_out,
                )
                idx += step_j
                continue
            if opt_low in cargo_val_long:
                if has_eq:
                    idx += 1
                else:
                    if idx + 1 >= len(args):
                        raise ValueError(f"cargo flag {a} requires a value")
                    idx += 2
                continue
            idx += 1
            continue

        if a.startswith("-") and len(a) > 1:
            step_sh = _scan_short_cluster(
                ctx,
                tool_label="cargo",
                args=args,
                idx=idx,
                cwd_resolved=cwd_resolved,
                forbidden_short={"Z", "C"},
                val_short={"p", "j", "F"},
                forbidden_hint=cargo_forbidden_hint,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            )
            idx += step_sh
            continue

        idx += 1

    cargo_bin = _find_safe_exec(ctx, ("cargo.exe", "cargo") if os.name == "nt" else ("cargo",), "cargo")
    return [cargo_bin, *args]


def _build_session_sync_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    py_exe: str,
    *,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> list[str]:
    if not args or args[0] not in ("list", "resume", "report", "start", "finish", "render"):
        raise GatewayPermissionError(
            "session_sync subcommand not allowed",
            hint="Allowed session_sync subcommands: list, resume, report, start, finish, render.",
        )
    subcmd = args[0]
    _ss_bool_flags: dict[str, set[str]] = {
        "start": set(),
        "resume": {"--latest", "--brief", "--json"},
        "report": {"--stdin"},
        "finish": {"--stdin"},
        "list": {"--json"},
        "render": set(),
    }
    _ss_val_flags: dict[str, set[str]] = {
        "start": {"--project", "--branch", "--worktree", "--actor"},
        "resume": {"--actor"},
        "report": {"--file", "--next", "--blockers", "--findings", "--project", "--branch", "--worktree", "--actor"},
        "finish": {"--file", "--actor"},
        "list": {"--status"},
        "render": set(),
    }
    allowed_bool = _ss_bool_flags[subcmd]
    allowed_val = _ss_val_flags[subcmd]

    idx = 1
    after_dashdash = False
    while idx < len(args):
        a = args[idx]
        if after_dashdash:
            idx += 1
            continue
        if a == "--":
            after_dashdash = True
            idx += 1
            continue
        if a.startswith("-"):
            if "=" in a:
                fl, val = a.split("=", 1)
                if fl not in allowed_val:
                    raise GatewayPermissionError(
                        f"session_sync flag not allowed for '{subcmd}': {fl}",
                        hint="Use exact full flag names (abbreviated flags like --fi/--proj are blocked).",
                    )
                step = 1
            elif a in allowed_bool:
                idx += 1
                continue
            elif a in allowed_val:
                fl = a
                if idx + 1 >= len(args):
                    raise ValueError(f"session_sync flag {fl} requires a value")
                val = args[idx + 1]
                step = 2
            else:
                raise GatewayPermissionError(
                    f"session_sync flag not allowed for '{subcmd}': {a}",
                    hint="Use exact full flag names (abbreviated flags like --fi/--proj are blocked).",
                )
            if fl == "--file":
                p_res, _, _, _, used_planned = _resolve_arg_with_overlay(
                    ctx,
                    val,
                    cwd_resolved,
                    for_write=False,
                    must_exist=True,
                    require_file=True,
                    reject_links=True,
                    planned_files=planned_files,
                    planned_dirs=planned_dirs,
                    deferred_out=deferred_out,
                    not_file_msg=f"session_sync --file is not a regular file: {val}",
                )
                if not used_planned and p_res.stat().st_size > ctx.max_session_file_bytes:
                    raise GatewayPermissionError(
                        f"session_sync --file exceeds 32 KiB limit: {val}",
                        hint="Pass summaries directly in args (up to 8192 chars) or use a file <= 32 KiB inside WORKSPACE_ROOT.",
                    )
            elif fl in ("--project", "--worktree") and val.strip():
                _resolve_relative_to_cwd(ctx, val, cwd_resolved, for_write=False, must_exist=False)
            idx += step
        else:
            idx += 1
    return [py_exe, str(ctx.script_dir / "session_sync.py"), *args]


def _build_wt_argv(
    ctx: GatewayContext,
    args: list[str],
    cwd_resolved: Path,
    py_exe: str,
    *,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> tuple[list[str], Path, Path]:
    if not args or args[0] not in ("list", "create", "diff", "merge", "clean"):
        raise GatewayPermissionError(
            "wt subcommand not allowed",
            hint="Allowed wt subcommands: list, create, diff, merge, clean.",
        )
    sub = args[0]
    pos: list[str] = []
    pos_indices: list[int] = []
    i = 1
    after_dd = False
    while i < len(args):
        tok = args[i]
        if after_dd:
            pos.append(tok)
            pos_indices.append(i)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "--session":
            if i + 1 >= len(args):
                raise ValueError("wt --session requires a session_id")
            i += 2
            continue
        if tok.startswith("--session="):
            i += 1
            continue
        if tok in ("--abort-on-conflict", "--force"):
            i += 1
            continue
        if tok.startswith("-"):
            raise GatewayPermissionError(
                f"wt flag not allowed: {tok}",
                hint="Allowed wt flags: --session, --abort-on-conflict (merge), --force (clean).",
            )
        pos.append(tok)
        pos_indices.append(i)
        i += 1

    if not pos:
        if sub == "list":
            pos = ["."]
            pos_indices = []
        else:
            raise ValueError(
                "wt requires a repository path inside WORKSPACE_ROOT (e.g. args=['list', '.'] or args=['create', '.', 'task-name'])"
            )
    repo_res, _, repo_root, repo_prefix, _ = _resolve_arg_with_overlay(
        ctx,
        pos[0],
        cwd_resolved,
        for_write=False,
        must_exist=True,
        require_dir=True,
        reject_links=True,
        planned_files=planned_files,
        planned_dirs=planned_dirs,
        deferred_out=deferred_out,
        not_dir_msg=f"wt repo path is not a directory: {pos[0]}",
    )
    if repo_prefix and _get_mount_mode(ctx, repo_prefix) == "ro" and not _is_tool_call_readonly("wt", args):
        raise GatewayPermissionError(
            f"Mount {repo_prefix} is read-only (:ro); mutating wt '{sub}' is blocked",
            hint=f"Switch {repo_prefix} to Read-Write (:rw) in /ui -> Workspace to run 'wt {sub}' there.",
        )
    if sub == "create" and len(pos) >= 3 and pos[2].startswith("-"):
        raise GatewayPermissionError(
            f"wt create base branch cannot start with '-': {pos[2]}",
            hint="Pass a valid branch or commit ref without a leading '-'.",
        )
    rewritten = list(args)
    if pos_indices:
        rewritten[pos_indices[0]] = str(repo_res)
    else:
        rewritten.append(str(repo_res))
    return [py_exe, str(ctx.script_dir / "wt.py"), *rewritten], cwd_resolved, repo_root


def _build_shell_argv(ctx: GatewayContext, command: str, *, interactive_stdin: bool = False) -> list[str]:
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    if "\x00" in command or len(command) > ctx.max_shell_command_chars:
        raise ValueError(f"invalid shell command (max {ctx.max_shell_command_chars} chars, no NUL bytes)")
    if os.name == "nt":
        ws = ctx.get_workspace_root()
        ps_bin = (
            cfg.find_executable_safe(("pwsh.exe",), exclude_dirs=(ws,))
            or _find_safe_exec(ctx, ("pwsh.exe", "powershell.exe"), "powershell")
        )
        in_enc = (
            "try { [Console]::InputEncoding = $OutputEncoding } catch { $Error.Clear() }; "
            if interactive_stdin
            else ""
        )
        script = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
            f"{in_enc}"
            "try { [Console]::OutputEncoding = $OutputEncoding } catch { $Error.Clear() }\n"
            + command
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        if interactive_stdin:
            return [
                ps_bin,
                "-NoLogo",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ]
        return [
            ps_bin,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ]
    sh_bin = _find_safe_exec(ctx, ("bash", "sh"), "shell")
    return [sh_bin, "-c", command]


def _venv_has_module(venv_dir: Path, required_module: str) -> bool:
    """Zero-subprocess check whether a candidate .venv installs `required_module` (e.g. pytest/ruff/mypy)."""
    mod = (required_module or "").strip().lower()
    if not mod:
        return True
    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    exe_names = (f"{mod}.exe", mod) if os.name == "nt" else (mod,)
    for en in exe_names:
        try:
            if (bin_dir / en).is_file():
                return True
        except OSError:
            pass
    site_dirs: list[Path] = []
    if os.name == "nt":
        sp = venv_dir / "Lib" / "site-packages"
        if sp.is_dir():
            site_dirs.append(sp)
    else:
        lib_dir = venv_dir / "lib"
        if lib_dir.is_dir():
            try:
                for sub in lib_dir.iterdir():
                    if sub.is_dir() and sub.name.startswith("python"):
                        sp = sub / "site-packages"
                        if sp.is_dir():
                            site_dirs.append(sp)
            except OSError:
                pass
    for sp in site_dirs:
        try:
            if (sp / mod).is_dir() or (sp / f"{mod}.py").is_file():
                return True
            if any(sp.glob(f"{mod}-*.dist-info")):
                return True
        except OSError:
            continue
    return False


def _resolve_project_python(cwd_resolved: Path, base_root: Path, *, required_module: str = "") -> str:
    """Walk upward from cwd_resolved to base_root looking for a local .venv/venv Python interpreter."""
    try:
        root_res = base_root.resolve(strict=False)
        cur = cwd_resolved.resolve(strict=False)
    except OSError:
        return sys.executable
    rel_candidates = (
        (Path("Scripts") / "python.exe",)
        if os.name == "nt"
        else (Path("bin") / "python3", Path("bin") / "python")
    )
    visited = 0
    while visited < 16:
        visited += 1
        if not cfg._paths_same_or_inside(cur, root_res):
            break
        for venv_name in (".venv", "venv"):
            venv_dir = cur / venv_name
            try:
                if not venv_dir.is_dir() or _is_link_or_junction(venv_dir):
                    continue
            except OSError:
                continue
            for rel_py in rel_candidates:
                cand = venv_dir / rel_py
                try:
                    if cand.is_file() and cand.stat().st_size > 0 and (os.name == "nt" or os.access(cand, os.X_OK)):
                        if required_module and not _venv_has_module(venv_dir, required_module):
                            continue
                        return str(cand)
                except OSError:
                    continue
        if cur == root_res or cur.parent == cur:
            break
        cur = cur.parent
    return sys.executable


def _build_allowlisted_argv(
    ctx: GatewayContext,
    tool: str,
    args: list[str],
    cwd_resolved: Path,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
    effective_profile: str | None = None,
    planned_files: frozenset[str] = frozenset(),
    planned_dirs: frozenset[str] = frozenset(),
    deferred_out: list[bool] | None = None,
) -> tuple[list[str], Path, Path]:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("args must be a list of strings")
    if len(args) > 40:
        raise ValueError("too many arguments (max 40)")
    max_arg_len = ctx.max_shell_command_chars if tool in ("session_sync", "shell") else 1000
    for a in args:
        if "\x00" in a or len(a) > max_arg_len:
            raise ValueError(f"invalid argument content or length (max {max_arg_len} chars for {tool})")

    if effective_profile is not None:
        eff_prof = effective_profile.strip().lower()
        eff_ro = eff_prof not in ("standard", "power")
        eff_shell = (eff_prof == "power") and ctx.runtime.is_allow_shell()
    else:
        eff_ro = ctx.runtime.is_read_only()
        eff_shell = ctx.runtime.is_allow_shell() and not eff_ro

    if eff_ro and not _is_tool_call_readonly(tool, args):
        raise GatewayPermissionError(
            f"Tool '{tool}' with given arguments is blocked in read-only mode",
            hint="Only strictly read-only commands (rg, read-only git, session_sync list/resume, wt list/diff) are allowed in Read-Only mode.",
        )

    eff_root = base_root if base_root is not None else ctx.get_workspace_root()
    py_exe = sys.executable

    if tool == "shell":
        if not eff_shell:
            raise GatewayPermissionError(
                "Shell execution is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
                hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
            )
        if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); shell execution is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run shell commands inside it.",
            )
        if len(args) != 1 or not args[0].strip():
            raise ValueError("tool='shell' requires args=['<command>'] (a single non-empty command string)")
        return _build_shell_argv(ctx, args[0]), cwd_resolved, eff_root
    if tool == "git":
        return _build_git_argv(
            ctx,
            args,
            cwd_resolved,
            base_root=eff_root,
            root_prefix=root_prefix,
            effective_profile=effective_profile,
            planned_files=planned_files,
            planned_dirs=planned_dirs,
            deferred_out=deferred_out,
        )
    if tool == "rg":
        return (
            _build_rg_argv(
                ctx,
                args,
                cwd_resolved,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            ),
            cwd_resolved,
            eff_root,
        )
    if tool == "pytest":
        proj_py = _resolve_project_python(cwd_resolved, eff_root, required_module="pytest")
        argv_pt = _build_pytest_argv(
            ctx,
            args,
            cwd_resolved,
            proj_py,
            effective_profile=effective_profile,
            planned_files=planned_files,
            planned_dirs=planned_dirs,
            deferred_out=deferred_out,
        )
        if proj_py == sys.executable:
            import importlib.util
            if importlib.util.find_spec("pytest") is None:
                pt_bin = cfg.find_executable_safe(("pytest.exe", "pytest") if os.name == "nt" else ("pytest",), exclude_dirs=(eff_root,))
                if pt_bin:
                    argv_pt = [pt_bin, *argv_pt[3:]]
        return argv_pt, cwd_resolved, eff_root
    if tool == "python_check":
        req_mod = args[0] if (args and args[0] in ("ruff", "mypy")) else ""
        proj_py = _resolve_project_python(cwd_resolved, eff_root, required_module=req_mod)
        return (
            _build_python_check_argv(
                ctx,
                args,
                cwd_resolved,
                proj_py,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            ),
            cwd_resolved,
            eff_root,
        )
    if tool in ("npm_test", "bun_test"):
        return (
            _build_npm_bun_argv(
                ctx,
                tool,
                args,
                cwd_resolved,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            ),
            cwd_resolved,
            eff_root,
        )
    if tool == "go_test":
        return _build_go_argv(ctx, args, cwd_resolved, effective_profile=effective_profile), cwd_resolved, eff_root
    if tool == "cargo_check":
        return (
            _build_cargo_argv(
                ctx,
                args,
                cwd_resolved,
                effective_profile=effective_profile,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            ),
            cwd_resolved,
            eff_root,
        )
    if tool == "session_sync":
        return (
            _build_session_sync_argv(
                ctx,
                args,
                cwd_resolved,
                py_exe,
                planned_files=planned_files,
                planned_dirs=planned_dirs,
                deferred_out=deferred_out,
            ),
            cwd_resolved,
            eff_root,
        )
    if tool == "wt":
        return _build_wt_argv(
            ctx,
            args,
            cwd_resolved,
            py_exe,
            planned_files=planned_files,
            planned_dirs=planned_dirs,
            deferred_out=deferred_out,
        )

    allowed_list = "git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt"
    if eff_shell:
        allowed_list += ", shell"
    raise GatewayPermissionError(
        f"Unsupported tool '{tool}'. Allowed: {allowed_list}",
        hint="Check GET /v1/spec for the list of allowlisted tools and parameters.",
    )


def _kill_proc_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return
        except (subprocess.TimeoutExpired, OSError):
            pass
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _append_bounded_bytes(buf: bytearray, chunk: bytes, max_bytes: int) -> bool:
    buf.extend(chunk)
    if len(buf) > max_bytes:
        _trim_bounded_utf8(buf, max_bytes, b"\n... [output buffer truncated] ...\n")
        return True
    return False


def _run_sync_proc(
    argv: list[str],
    cwd_resolved: Path,
    env: dict[str, str],
    timeout_sec: int,
    *,
    max_buf_bytes: int = MAX_SYNC_PROC_BUF_BYTES,
) -> tuple[int, bytes, bytes]:
    kwargs: dict[str, Any] = {
        "cwd": str(cwd_resolved),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "bufsize": 0,
        "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    buf_lock = threading.Lock()
    out_buf = bytearray()
    err_buf = bytearray()

    def _drain(stream: Any, target: bytearray) -> None:
        if stream is None:
            return
        read_fn = getattr(stream, "read1", None) or stream.read
        try:
            while True:
                chunk = read_fn(4096)
                if not chunk:
                    break
                with buf_lock:
                    _append_bounded_bytes(target, chunk, max_buf_bytes)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_buf), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_buf), daemon=True)
    t_out.start()
    t_err.start()

    try:
        proc.wait(timeout=timeout_sec)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        with buf_lock:
            return int(proc.returncode or 0), bytes(out_buf), bytes(err_buf)
    except subprocess.TimeoutExpired:
        _kill_proc_tree(proc.pid)
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
        t_out.join(timeout=1.5)
        t_err.join(timeout=1.5)
        with buf_lock:
            partial_out = bytes(out_buf)
            partial_err = bytes(err_buf)
        raise subprocess.TimeoutExpired(argv, timeout_sec, output=partial_out, stderr=partial_err)


def _decode_bytes(b: bytes) -> str:
    return _decode_mixed_utf8_gb18030(b)


_PEM_ORPHAN_BODY_RE = re.compile(r"^(?:[A-Za-z0-9+/=]{4,}|(?:Proc-Type|DEK-Info):\s*\S.*)$")
_REDACTED_MARKER_RE = re.compile(r"\[REDACTED(?:_[A-Z0-9_]+)?\]")


def _scrub_pem_blocks_linewise(text: str) -> str:
    """Linear-time line-based PEM private-key scrubber safe across arbitrary head/tail cuts."""
    if "-----BEGIN " not in text and "-----END " not in text:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_pem = False
    for ln in lines:
        m_begin = cfg.PEM_BEGIN_RE.search(ln)
        m_end = cfg.PEM_END_RE.search(ln)
        if m_begin is not None and m_end is not None:
            scrubbed = cfg.SECRET_PATTERNS[0].sub("[REDACTED_SECRET]", ln)
            scrubbed = cfg.PEM_BEGIN_RE.sub("[REDACTED_SECRET]", scrubbed)
            scrubbed = cfg.PEM_END_RE.sub("[REDACTED_SECRET]", scrubbed)
            out.append(scrubbed)
            in_pem = False
            continue
        if m_begin is not None:
            out.append(ln[: m_begin.start()] + "[REDACTED_SECRET]")
            in_pem = True
            continue
        if m_end is not None:
            if in_pem:
                out.append(ln[m_end.end() :])
                in_pem = False
            else:
                # Orphaned END without preceding BEGIN: scrub preceding base64/PEM-header lines too.
                idx = len(out) - 1
                scrubbed_prev = False
                while idx >= 0:
                    prev_s = out[idx].strip()
                    if prev_s and _PEM_ORPHAN_BODY_RE.match(prev_s):
                        out.pop(idx)
                        scrubbed_prev = True
                        idx -= 1
                    elif not prev_s and scrubbed_prev:
                        # Skip single blank separator line between PEM headers and base64 body
                        if idx > 0 and _PEM_ORPHAN_BODY_RE.match(out[idx - 1].strip()):
                            out.pop(idx)
                            idx -= 1
                        else:
                            break
                    else:
                        break
                out.append("[REDACTED_SECRET]" + ln[m_end.end() :])
            continue
        if in_pem:
            continue
        out.append(ln)
    if in_pem and text.endswith("\n"):
        out.append("\n")
    return "".join(out)


def _safe_trim_head(text: str, max_len: int) -> str:
    """Trim `text` from the start to ~`max_len` without slicing inside a `[REDACTED...]` marker."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    cut = max_len
    win_start = max(0, cut - 40)
    win_end = min(len(text), cut + 40)
    for m in _REDACTED_MARKER_RE.finditer(text, win_start, win_end):
        if m.start() < cut < m.end():
            cut = m.end()
            break
    return text[:cut]


def _safe_trim_tail(text: str, max_len: int) -> str:
    """Trim `text` from the end to ~`max_len` without slicing inside a `[REDACTED...]` marker."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    start = len(text) - max_len
    win_start = max(0, start - 40)
    win_end = min(len(text), start + 40)
    for m in _REDACTED_MARKER_RE.finditer(text, win_start, win_end):
        if m.start() < start < m.end():
            start = m.start()
            break
    return text[start:]


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    head = limit // 3
    tail = limit - head
    head_part = _safe_trim_head(text, head)
    tail_part = _safe_trim_tail(text, tail)
    omitted = max(0, len(text) - len(head_part) - len(tail_part))
    return head_part + f"\n... [truncated {omitted} chars] ...\n" + tail_part, True


_TRUNC_DELIM_RE = re.compile(r"[\s,;{}\[\]()\"'<>?&]")
_TRUNC_RECORD_DELIM_RE = re.compile(r"[\r\n,;{}\[\]()<>?&]")
_REDACTED_SPLIT_RE = re.compile(r"(\[REDACTED(?:_[A-Z0-9_]+)?\])")


def _slice_redacted_to_raw_head(raw: str, redacted: str, raw_limit: int) -> str:
    """Return the prefix of `redacted` whose original raw offsets lie in `[0, raw_limit)`.

    Prevents earlier secret shrinkage (e.g. a 700-char Bearer -> 17-char marker) from pulling
    unredacted pad-zone fragments past `raw_limit` into `head_part`.
    """
    if raw_limit <= 0:
        return ""
    if len(raw) <= raw_limit:
        return redacted
    tokens = _REDACTED_SPLIT_RE.split(redacted)
    if len(tokens) == 1:
        return redacted[:raw_limit]
    if not raw.startswith(tokens[0]) or not raw.endswith(tokens[-1]):
        return _safe_trim_head(redacted, raw_limit)

    n = len(tokens)
    spans: list[tuple[int, int]] = [(0, 0)] * n
    raw_end = len(raw)
    if tokens[-1]:
        spans[-1] = (raw_end - len(tokens[-1]), raw_end)
        raw_end -= len(tokens[-1])
    else:
        spans[-1] = (raw_end, raw_end)

    min_floor = len(tokens[0])
    spans[0] = (0, min_floor)
    for i in range(n - 2, 0, -1):
        if i % 2 == 1:
            raw_end = max(min_floor, raw_end - 1)
        else:
            lit = tokens[i]
            if not lit:
                spans[i] = (raw_end, raw_end)
            else:
                pos = raw.rfind(lit, min_floor, raw_end)
                if pos != -1:
                    spans[i] = (pos, pos + len(lit))
                    raw_end = pos
                else:
                    spans[i] = (min_floor, min_floor)

    out_parts: list[str] = []
    for i in range(n):
        if i % 2 == 0:
            s, e = spans[i]
            if s >= raw_limit:
                break
            if e <= raw_limit:
                out_parts.append(tokens[i])
            else:
                out_parts.append(tokens[i][: raw_limit - s])
                break
        else:
            ms = spans[i - 1][1]
            me = spans[i + 1][0]
            if ms >= raw_limit:
                break
            out_parts.append(tokens[i])
            if me >= raw_limit:
                break
    return "".join(out_parts)


def _slice_redacted_to_raw_tail(raw: str, redacted: str, raw_start_limit: int) -> str:
    """Return the suffix of `redacted` whose original raw offsets intersect `[raw_start_limit, len(raw))`.

    Mirror-image protection preventing later secret shrinkage from pulling cut fragments near
    `tail_start` into `tail_part`.
    """
    if raw_start_limit <= 0:
        return redacted
    if raw_start_limit >= len(raw):
        return ""
    tokens = _REDACTED_SPLIT_RE.split(redacted)
    if len(tokens) == 1:
        return redacted[raw_start_limit:]
    if not raw.startswith(tokens[0]) or not raw.endswith(tokens[-1]):
        return _safe_trim_tail(redacted, len(raw) - raw_start_limit)

    n = len(tokens)
    spans: list[tuple[int, int]] = [(0, 0)] * n
    raw_pos = len(tokens[0])
    spans[0] = (0, raw_pos)
    max_ceil = len(raw) - len(tokens[-1])
    spans[-1] = (max_ceil, len(raw))

    for i in range(1, n - 1):
        if i % 2 == 1:
            raw_pos = min(max_ceil, raw_pos + 1)
        else:
            lit = tokens[i]
            if not lit:
                spans[i] = (raw_pos, raw_pos)
            else:
                pos = raw.find(lit, raw_pos, max_ceil)
                if pos != -1:
                    spans[i] = (pos, pos + len(lit))
                    raw_pos = pos + len(lit)
                else:
                    spans[i] = (max_ceil, max_ceil)

    out_parts: list[str] = []
    for i in range(n):
        if i % 2 == 0:
            s, e = spans[i]
            if e <= raw_start_limit:
                continue
            if s >= raw_start_limit:
                out_parts.append(tokens[i])
            else:
                out_parts.append(tokens[i][raw_start_limit - s :])
        else:
            me = spans[i + 1][0]
            if me <= raw_start_limit:
                continue
            out_parts.append(tokens[i])
    return "".join(out_parts)


def _format_proc_output(ctx: GatewayContext, raw_bytes: bytes, limit: int | None = None) -> tuple[str, bool]:
    eff_limit = ctx.max_output_chars if limit is None else limit
    cleaned = code_tools.clean_terminal_output(_decode_bytes(raw_bytes))
    if len(cleaned) <= eff_limit:
        if "-----BEGIN " in cleaned or "-----END " in cleaned:
            cleaned = _scrub_pem_blocks_linewise(cleaned)
        return _truncate(ctx.redact(cleaned), limit=eff_limit)

    # Full-buffer linear PEM state scrubbing BEFORE window slicing prevents split private-key leaks.
    if "-----BEGIN " in cleaned or "-----END " in cleaned:
        cleaned = _scrub_pem_blocks_linewise(cleaned)
        if len(cleaned) <= eff_limit:
            return _truncate(ctx.redact(cleaned), limit=eff_limit)

    head_target = eff_limit // 3
    tail_target = eff_limit - head_target
    pad = 2048

    head_end = min(len(cleaned), head_target + pad)
    head_cut_mid_token = False
    if head_end < len(cleaned):
        nl_after = cleaned.find("\n", head_end, min(len(cleaned), head_end + 4096))
        if nl_after != -1:
            head_end = nl_after + 1
        else:
            m_del = _TRUNC_DELIM_RE.search(cleaned, head_end, min(len(cleaned), head_end + 4096))
            if m_del is not None:
                head_end = m_del.end()
            else:
                head_cut_mid_token = True

    tail_start = max(0, len(cleaned) - tail_target - pad)
    tail_cut_mid_token = False
    if tail_start > 0:
        nl_before = cleaned.rfind("\n", max(0, tail_start - 4096), tail_start)
        if nl_before != -1:
            tail_start = nl_before + 1
        else:
            win_lo = max(0, tail_start - 4096)
            last_rec_end = -1
            for m_rec in _TRUNC_RECORD_DELIM_RE.finditer(cleaned, win_lo, tail_start):
                last_rec_end = m_rec.end()
            if last_rec_end != -1:
                tail_start = last_rec_end
            else:
                ws_pos = max(
                    cleaned.rfind(" ", win_lo, tail_start),
                    cleaned.rfind("\t", win_lo, tail_start),
                )
                if ws_pos != -1:
                    # Step back past an immediately preceding keyword/header prefix (e.g. `Bearer `, `Basic `, `KEY= `)
                    prefix_lo = max(0, ws_pos - 64)
                    prev_rec = -1
                    for m_pre in _TRUNC_RECORD_DELIM_RE.finditer(cleaned, prefix_lo, ws_pos):
                        prev_rec = m_pre.end()
                    if prev_rec != -1:
                        tail_start = prev_rec
                    else:
                        prev_ws = max(
                            cleaned.rfind(" ", prefix_lo, ws_pos),
                            cleaned.rfind("\t", prefix_lo, ws_pos),
                        )
                        tail_start = (prev_ws + 1) if prev_ws != -1 else prefix_lo
                else:
                    tail_cut_mid_token = True

        if tail_cut_mid_token:
            # Check if a secret prefix started within 4096 chars before tail_start
            prefix_lo = max(0, tail_start - 4096)
            first_sec = _PARTIAL_SECRET_TAIL_RE.search(cleaned, prefix_lo, tail_start)
            if first_sec is not None:
                tail_start = first_sec.start()
                tail_cut_mid_token = False

    if head_end >= tail_start:
        return _truncate(ctx.redact(cleaned), limit=eff_limit)

    raw_head = cleaned[:head_end]
    raw_tail = cleaned[tail_start:]

    if tail_cut_mid_token:
        # Unbroken >4096-char token spans tail_start; inspect its origin so huge single-line secrets
        # (e.g. `"Bearer " + "A"*10000`) never leak raw suffix bytes at tail_part.
        tok_ws = max(
            cleaned.rfind("\n", 0, tail_start),
            cleaned.rfind(" ", 0, tail_start),
            cleaned.rfind("\t", 0, tail_start),
        )
        tok_probe_lo = max(0, (tok_ws if tok_ws != -1 else 0) - 64)
        tok_probe_hi = min(len(cleaned), (tok_ws if tok_ws != -1 else 0) + 192)
        tok_probe = cleaned[tok_probe_lo:tok_probe_hi]
        if _is_partial_secret_tail(tok_probe) or ctx.redact(tok_probe) != tok_probe:
            m_first_del = _TRUNC_DELIM_RE.search(raw_tail)
            if m_first_del is not None:
                raw_tail = "[REDACTED_SECRET]" + raw_tail[m_first_del.start() :]
            else:
                raw_tail = "[REDACTED_SECRET]"

    red_head = ctx.redact(raw_head)
    if head_cut_mid_token and red_head:
        # Unbroken >4096-char token spans head_end (e.g. giant multi-KB JWT missing its 3rd segment
        # before head_end, or glued secret prefix right at head_end): scrub if token looks secret-like.
        last_h_del = -1
        for m_hd in _TRUNC_DELIM_RE.finditer(red_head):
            last_h_del = m_hd.end()
        tok_start = last_h_del if last_h_del >= 0 else 0
        tail_seg = red_head[tok_start:]
        if _is_partial_secret_tail(tail_seg[:128]) or _is_partial_secret_tail(tail_seg[-256:]):
            red_head = red_head[:tok_start] + "[REDACTED_SECRET]"

    red_tail = ctx.redact(raw_tail)

    head_bounded = _slice_redacted_to_raw_head(raw_head, red_head, head_target)
    tail_bounded = _slice_redacted_to_raw_tail(raw_tail, red_tail, max(0, len(raw_tail) - tail_target))

    head_part = _safe_trim_head(head_bounded, head_target)
    tail_part = _safe_trim_tail(tail_bounded, tail_target)
    omitted = max(0, len(cleaned) - len(head_part) - len(tail_part))
    return head_part + f"\n... [truncated {omitted} chars] ...\n" + tail_part, True


def _timeout_partial_json(
    ctx: GatewayContext,
    message: str,
    hint: str,
    exc: subprocess.TimeoutExpired,
) -> JSONResponse:
    p_out = exc.output if isinstance(exc.output, bytes) else b""
    p_err = exc.stderr if isinstance(exc.stderr, bytes) else b""
    out_tail = _safe_trim_tail(ctx.redact(_scrub_pem_blocks_linewise(code_tools.clean_terminal_output(_decode_bytes(p_out)))), 4000) if p_out else ""
    err_tail = _safe_trim_tail(ctx.redact(_scrub_pem_blocks_linewise(code_tools.clean_terminal_output(_decode_bytes(p_err)))), 4000) if p_err else ""
    return JSONResponse(
        {
            "ok": False,
            "error": ctx.redact(message),
            "hint": hint,
            "timed_out": True,
            "stdout": out_tail,
            "stderr": err_tail,
        },
        status_code=504,
    )
