#!/usr/bin/env python3
"""
Optional host RTK (https://github.com/rtk-ai/rtk) takeover adapter for GemBridge.

When the official `rtk` binary is installed on the host and RTK takeover is enabled
(`TASK_GATEWAY_RTK_COMPACT=auto`, default `auto`), GemBridge delegates supported CLI
commands across `shell_exec`, `exec_tool`, and `job_submit` to `rtk` and skips the
built-in compactor for RTK-handled invocations to avoid double compaction.

Security and reliability invariants:
- Never executes a workspace-local `rtk` binary or symlink (enforced on both `PATH`
  discovery and startup-only `TASK_GATEWAY_RTK_BIN`, across primary and extra roots).
- `TASK_GATEWAY_RTK_BIN` is host-startup-only (excluded from `ENV_UPSERT_ALLOWED_KEYS`
  and runtime Web API config mutation).
- Runs strictly *after* GemBridge PathJail, mount-mode (`:ro`), and `exec_policy` checks.
- O(1) 0ms in-memory token pre-filter avoids spawning `rtk rewrite` on non-RTK commands
  (such as `python`, `node`, `echo`) and blocks PowerShell built-in aliases / Windows
  incompatible coreutils (`ls`, `cat`, `find`, `tree`, `curl`, `wc`, `grep`, `cp`, `mv`,
  `rm`, `ps`, `pwd`) so `rtk.exe` never crashes on missing POSIX binaries.
- Quotes and pins bare `rtk` tokens for the exact active shell dialect (`powershell`,
  `cmd`, or `posix`); fails open if any bare `rtk` token remains unpinned.
- Exempts lossless and structured-output commands (`rg`, `wt`, `session_sync`,
  `python_check`, `git diff/show/blame/grep/ls-files/rev-parse/...`, `git log -p`,
  `git status --porcelain`, `gh pr diff`, `gh api`, `gh ... --comments/--json/--jq`,
  `diff`, `cat`, `head`, `tail`).
- Provides runtime fail-open recovery (`is_rtk_exec_failure`) so if `rtk` fails to
  resolve or spawn a subcommand at runtime, GemBridge transparently re-runs the raw
  un-rewritten command.
- Disables RTK local tee/recall/telemetry writes (`RTK_TEE=0`, `RTK_RECALL=disabled`,
  `RTK_TELEMETRY_DISABLED=1`, `RTK_SUPPRESS_HOOK_WARNING=1`, `RTK_REWRITE_HOST=openclaw`)
  so unredacted output is never persisted outside the workspace.
"""

from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import threading
import time

_RTK_CACHE_LOCK = threading.Lock()
_RTK_CACHE_TTL_SEC = 30.0
_RTK_CACHE: dict[tuple[str, str, str, str], tuple[float, str | None]] = {}

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]*)\s+")
_WRAPPER_PREFIX_RE = re.compile(r"^(?:command|env)\s+(?:-[A-Za-z]+\s+)*", re.IGNORECASE)

# Cross-platform developer / cloud / build / test CLIs supported by RTK across Windows, macOS, and Linux.
_RTK_CROSS_PLATFORM_CLIS: frozenset[str] = frozenset(
    {
        "git",
        "gh",
        "glab",
        "gt",
        "cargo",
        "pytest",
        "ruff",
        "mypy",
        "pip",
        "pip3",
        "uv",
        "sqlfluff",
        "black",
        "go",
        "golangci-lint",
        "npm",
        "npx",
        "pnpm",
        "yarn",
        "bun",
        "bunx",
        "deno",
        "tsc",
        "eslint",
        "prettier",
        "vitest",
        "jest",
        "playwright",
        "prisma",
        "next",
        "ng",
        "docker",
        "kubectl",
        "oc",
        "aws",
        "psql",
        "dotnet",
        "mvn",
        "mvnd",
        "gradlew",
        "gradle",
        "sbt",
        "ctest",
        "ast-grep",
        "sg",
        "php",
        "phpunit",
        "phpstan",
        "pest",
        "paratest",
        "ecs",
        "pint",
        "rake",
        "rubocop",
        "rspec",
    }
)

# POSIX coreutils supported by RTK ONLY in true POSIX shells when the binary exists on PATH.
# Note: `cat`, `head`, `tail`, `diff`, `rg`, `curl` stay lossless across all platforms so file
# reads, diffs, searches, and raw HTTP payloads are never silently truncated into summaries.
_RTK_POSIX_ONLY_CLIS: frozenset[str] = frozenset(
    {
        "ls",
        "find",
        "tree",
        "wc",
        "wget",
        "grep",
    }
)

# PowerShell aliases, cmd.exe builtins, and Windows System32 tools with incompatible UNIX flags
# (`find.exe`, `tree.com`, `curl` alias) or lossless file-read commands (`cat`, `head`, `tail`).
# If ANY segment in a PowerShell or cmd.exe command starts with one of these, RTK rewrite is skipped.
_NON_POSIX_UNSAFE_SEGMENT_HEADS: frozenset[str] = frozenset(
    {
        "ls",
        "dir",
        "gci",
        "get-childitem",
        "cat",
        "gc",
        "type",
        "get-content",
        "head",
        "tail",
        "find",
        "grep",
        "egrep",
        "fgrep",
        "select-string",
        "sls",
        "wc",
        "measure",
        "measure-object",
        "tree",
        "curl",
        "iwr",
        "irm",
        "invoke-webrequest",
        "invoke-restmethod",
        "wget",
        "cp",
        "copy",
        "cpi",
        "copy-item",
        "mv",
        "move",
        "mi",
        "move-item",
        "rm",
        "del",
        "erase",
        "ri",
        "remove-item",
        "rmdir",
        "rd",
        "ps",
        "gps",
        "get-process",
        "pwd",
        "gl",
        "get-location",
        "diff",
        "fc",
        "compare",
        "compare-object",
        "rg",
        "env",
        "gci",
        "sc",
        "set-content",
        "ni",
        "new-item",
    }
)

# Lossless file-read / search / diff / raw-HTTP heads excluded even in POSIX shells.
_ALWAYS_LOSSLESS_HEADS: frozenset[str] = frozenset(
    {
        "cat",
        "head",
        "tail",
        "diff",
        "rg",
        "curl",
    }
)

# RTK subcommands that are unsafe to run on Windows / PowerShell / cmd (proxy to POSIX coreutils or lossy file read).
_NON_POSIX_FORBIDDEN_RTK_SUBCMDS: frozenset[str] = frozenset(
    {
        "ls",
        "tree",
        "read",
        "find",
        "wc",
        "grep",
        "curl",
        "wget",
        "diff",
        "rg",
        "env",
    }
)

_ALREADY_RTK_RE = re.compile(
    r"^\s*(?:&\s*)?(?:[\"']?[^\s\"']*[/\\])?rtk(?:\.(?:exe|cmd|bat))?(?:[\"'])?(?:\s|$)",
    re.IGNORECASE,
)
_BARE_RTK_HEAD_RE = re.compile(
    r"^(\s*\(*\s*(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]*)\s+)*)"
    r"(?:&\s+)?"
    r"rtk(?:\.(?:exe|cmd|bat))?(?=\s|$)",
    re.IGNORECASE,
)
# Matches any bare `rtk` at start of string or after shell command-position delimiters `(`, `{`, `;`, `|`, `&`, `` ` ``, `\n`.
_UNPINNED_BARE_RTK_SCAN_RE = re.compile(
    r"(?:^|[({;|&\n`])\s*(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]*)\s+)*"
    r"rtk(?:\.(?:exe|cmd|bat))?(?=\s|$)",
    re.IGNORECASE,
)

_RTK_EXEMPT_GIT_SUBS: frozenset[str] = frozenset(
    {
        "diff",
        "show",
        "blame",
        "grep",
        "ls-files",
        "ls-tree",
        "cat-file",
        "rev-parse",
        "merge-base",
        "symbolic-ref",
        "for-each-ref",
        "config",
        "check-ignore",
        "describe",
    }
)
_RTK_GIT_LOG_EXEMPT_FLAGS: frozenset[str] = frozenset(
    {"-p", "--patch", "-u", "--raw", "--cc", "-m", "--numstat", "--name-only", "--name-status"}
)
_RTK_GIT_STATUS_EXEMPT_FLAGS: frozenset[str] = frozenset({"--porcelain", "-z"})

_RTK_GH_EXEMPT_SUBS: frozenset[str] = frozenset(
    {"api", "auth", "secret", "variable", "gist", "ssh-key", "gpg-key", "token", "config"}
)
_RTK_GH_EXEMPT_FLAGS: frozenset[str] = frozenset(
    {
        "--comments",
        "-c",
        "--json",
        "--jq",
        "--template",
        "-t",
        "--log",
        "--log-failed",
        "--web",
        "-w",
        "--raw-field",
        "-f",
    }
)

_RTK_ALLOWLISTED_WRAPPABLE_TOOLS: frozenset[str] = frozenset(
    {"git", "pytest", "go_test", "cargo_check", "npm_test", "bun_test"}
)
_RTK_WRAPPABLE_BASENAMES: frozenset[str] = frozenset({"git", "pytest", "go", "cargo", "npm", "bun"})

_RTK_EXEC_FAILURE_PATTERNS: tuple[str, ...] = (
    "rtk: failed to resolve ",
    "rtk: failed to run ",
    "[rtk: program not found]",
    "rtk: binary '",
)


def normalize_rtk_mode(raw: str | None) -> str:
    """Normalize `TASK_GATEWAY_RTK_COMPACT` into `'auto'` or `'off'`."""
    val = (raw or "").strip().lower()
    if val in ("0", "false", "off", "no", "disabled"):
        return "off"
    return "auto"


def apply_rtk_safe_env(env: dict[str, str]) -> dict[str, str]:
    """Return a copy of `env` with RTK tee/recall/telemetry safely disabled."""
    out = dict(env)
    out["RTK_TEE"] = "0"
    out["RTK_RECALL"] = "disabled"
    out["RTK_TELEMETRY_DISABLED"] = "1"
    out["RTK_SUPPRESS_HOOK_WARNING"] = "1"
    out["RTK_REWRITE_HOST"] = "openclaw"
    return out


def _detect_shell_dialect_for_bin(bin_path: str = "") -> str:
    """
    Detect actual shell dialect (`'powershell'`, `'cmd'`, or `'posix'`) for a shell binary path.

    Handles cross-platform binary names (`pwsh.exe`, `powershell.exe`, `cmd.exe`, `bash.exe`,
    `/bin/bash`, `/bin/sh`, `/usr/local/bin/pwsh`) and consults `TASK_GATEWAY_SHELL_BIN` when
    `bin_path` is omitted.
    """
    raw = (bin_path or "").strip().strip("\"'")
    if not raw:
        raw = os.environ.get("TASK_GATEWAY_SHELL_BIN", "").strip().strip("\"'")
    if raw:
        base = re.split(r"[/\\]", raw)[-1].lower()
        for ext in (".exe", ".com", ".bat", ".cmd"):
            if base != "cmd.exe" and base.endswith(ext):
                base = base[: -len(ext)]
                break
        if base in ("cmd", "cmd.exe", "command"):
            return "cmd"
        if base in ("powershell", "pwsh"):
            return "powershell"
        if base in ("bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "busybox"):
            return "posix"
        low_raw = raw.lower()
        if "powershell" in low_raw or "pwsh" in low_raw:
            return "powershell"
        if "cmd.exe" in low_raw:
            return "cmd"
        if any(tok in low_raw for tok in ("posix", "bash", "zsh", "/sh")):
            return "posix"
    return "powershell" if os.name == "nt" else "posix"


def _is_same_or_inside(candidate: Path, root: Path) -> bool:
    if os.name == "nt":
        c_norm = os.path.normcase(os.path.normpath(str(candidate)))
        r_norm = os.path.normcase(os.path.normpath(str(root))).rstrip("\\/")
        if not r_norm:
            return True
        return c_norm == r_norm or c_norm.startswith(r_norm + "\\")
    return candidate == root or root in candidate.parents


def _is_inside_root_lexical_or_resolved(cand_abs: Path, cand_res: Path, root: Path) -> bool:
    try:
        r_abs = Path(os.path.abspath(str(root)))
        r_res = root.resolve()
    except OSError:
        return True
    return (
        _is_same_or_inside(cand_abs, r_abs)
        or _is_same_or_inside(cand_res, r_res)
        or _is_same_or_inside(cand_abs, r_res)
        or _is_same_or_inside(cand_res, r_abs)
    )


def _is_executable_file(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        return True if os.name == "nt" else os.access(str(path), os.X_OK)
    except OSError:
        return False


def _is_in_any_dir(target: Path, dirs: Sequence[Path]) -> bool:
    for b in dirs:
        try:
            b_abs = Path(os.path.abspath(str(b)))
            if _is_same_or_inside(target, b_abs):
                return True
            if b.exists() and _is_same_or_inside(target, b.resolve()):
                return True
        except OSError:
            continue
    return False


def _is_broad_host_root(root: Path, home_abs: Path, home_res: Path) -> bool:
    """Return True iff `root` is a filesystem/drive root (`/`, `C:\\`) or an ancestor of `Path.home()`."""
    try:
        r_abs = Path(os.path.abspath(str(root)))
        r_res = root.resolve()
    except OSError:
        return False
    if r_res.parent == r_res or r_abs.parent == r_abs:
        return True
    return (
        _is_same_or_inside(home_res, r_res)
        or _is_same_or_inside(home_res, r_abs)
        or _is_same_or_inside(home_abs, r_abs)
        or _is_same_or_inside(home_abs, r_res)
    )


def _is_trusted_host_rtk(
    cand: Path,
    workspace_root: Path | None,
    extra_roots: Sequence[Path] = (),
) -> bool:
    """
    Verify `cand` is a trusted host executable rather than a repository trojan.

    - Completely outside `workspace_root` and all `extra_roots`: trusted (`True`).
    - Inside any narrow project root (whether `workspace_root` or an `extra_root`): rejected (`False`).
    - Inside a broad home/drive/filesystem root (e.g. `workspace_root=~` or `@drive_c -> C:\\` or `/`):
      trusted ONLY if `cand_abs` lives in a standard host binary entry directory (`WinGet\\Links`,
      `scoop\\shims`, `.cargo\\bin`, `.local\\bin`, `/opt/homebrew/bin`, `/usr/local/bin`, etc.) AND
      `cand_res` (resolved symlink target) independently lives in a trusted binary or package-cellar
      directory (`WinGet\\Packages`, `scoop\\apps`, `/opt/homebrew/Cellar`, `/nix/store`, etc.).
    """
    if not _is_executable_file(cand):
        return False
    try:
        cand_abs = Path(os.path.abspath(str(cand)))
        cand_res = cand.resolve()
    except OSError:
        return False

    all_roots = [r for r in (workspace_root, *extra_roots) if r is not None]
    containing_roots = [
        r for r in all_roots if _is_inside_root_lexical_or_resolved(cand_abs, cand_res, r)
    ]
    if not containing_roots:
        return True

    try:
        raw_home = Path.home()
        home_abs = Path(os.path.abspath(str(raw_home)))
        home_res = raw_home.resolve()
    except OSError:
        return False

    has_fs_root = False
    for r in containing_roots:
        if not _is_broad_host_root(r, home_abs, home_res):
            return False
        try:
            r_res = r.resolve()
            if r_res.parent == r_res:
                has_fs_root = True
        except OSError:
            return False

    allowed_entry_dirs: list[Path] = [
        home_res / ".local" / "bin",
        home_res / ".cargo" / "bin",
        home_res / "bin",
        home_res / ".nix-profile" / "bin",
    ]
    allowed_resolved_dirs: list[Path] = [
        home_res / ".local" / "share",
    ]

    if os.name == "nt":
        allowed_entry_dirs.append(home_res / "scoop" / "shims")
        allowed_resolved_dirs.append(home_res / "scoop" / "apps")
        winget_bases: list[Path] = [home_res / "AppData" / "Local" / "Microsoft" / "WinGet"]
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            winget_bases.append(Path(local_app) / "Microsoft" / "WinGet")
        for wb in winget_bases:
            allowed_entry_dirs.append(wb / "Links")
            allowed_resolved_dirs.append(wb / "Packages")
        if has_fs_root:
            for env_k in ("ProgramFiles", "ProgramFiles(x86)"):
                pf = os.environ.get(env_k, "").strip()
                if pf:
                    allowed_entry_dirs.append(Path(pf))
            choco = os.environ.get("ChocolateyInstall", "").strip()
            if choco:
                allowed_entry_dirs.append(Path(choco) / "bin")
            else:
                allowed_entry_dirs.append(Path("C:/ProgramData/chocolatey/bin"))

    if has_fs_root:
        for sys_bin in (
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/home/linuxbrew/.linuxbrew/bin",
            "/nix/var/nix/profiles/default/bin",
        ):
            allowed_entry_dirs.append(Path(sys_bin))
        for sys_store in (
            "/opt/homebrew/Cellar",
            "/opt/homebrew/opt",
            "/usr/local/Cellar",
            "/usr/local/opt",
            "/home/linuxbrew/.linuxbrew/Cellar",
            "/nix/store",
        ):
            allowed_resolved_dirs.append(Path(sys_store))

    all_resolved_dirs = [*allowed_entry_dirs, *allowed_resolved_dirs]

    abs_in_root = False
    res_in_root = False
    for r in containing_roots:
        try:
            r_abs = Path(os.path.abspath(str(r)))
            r_res = r.resolve()
        except OSError:
            return False
        if _is_same_or_inside(cand_abs, r_abs) or _is_same_or_inside(cand_abs, r_res):
            abs_in_root = True
        if _is_same_or_inside(cand_res, r_res) or _is_same_or_inside(cand_res, r_abs):
            res_in_root = True

    abs_ok = (not abs_in_root) or _is_in_any_dir(cand_abs, allowed_entry_dirs)
    res_ok = (not res_in_root) or _is_in_any_dir(cand_res, all_resolved_dirs)
    return abs_ok and res_ok


def resolve_rtk_binary(
    mode: str = "auto",
    *,
    workspace_root: Path | None = None,
    extra_roots: Sequence[Path] = (),
    bin_override: str = "",
) -> str | None:
    """
    Locate a trusted host `rtk` binary outside `workspace_root` and `extra_roots` (30s TTL cache).

    Security invariant: `_is_trusted_host_rtk` is enforced unconditionally on BOTH `bin_override`
    and `PATH` candidates so `TASK_GATEWAY_RTK_BIN` can never execute a workspace binary or symlink.
    """
    if normalize_rtk_mode(mode) == "off":
        return None

    override = (bin_override or "").strip()
    if override:
        has_sep = ("/" in override) or ("\\" in override)
        p = Path(override).expanduser()
        if p.is_absolute() or has_sep:
            if not p.is_absolute():
                # Relative paths (e.g. `./rtk`) are never trusted as host RTK overrides.
                return None
            if _is_trusted_host_rtk(p, workspace_root, extra_roots=extra_roots):
                try:
                    return str(p.resolve())
                except OSError:
                    return str(p)
            return None
        # Bare executable name in bin_override: scan PATH while skipping workspace roots
        return _scan_path_for_trusted_rtk(
            os.environ.get("PATH", ""),
            workspace_root=workspace_root,
            extra_roots=extra_roots,
            custom_name=override,
        )

    try:
        ws_key = str(workspace_root.resolve()) if workspace_root is not None else ""
    except OSError:
        ws_key = str(workspace_root or "")
    extra_key = "|".join(sorted(str(p) for p in extra_roots if p is not None))
    path_key = os.environ.get("PATH", "")
    pathext_key = os.environ.get("PATHEXT", "") if os.name == "nt" else ""
    cache_key = (ws_key, extra_key, path_key, pathext_key)
    now = time.monotonic()
    with _RTK_CACHE_LOCK:
        cached = _RTK_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _RTK_CACHE_TTL_SEC:
            return cached[1]

    resolved = _scan_path_for_trusted_rtk(
        path_key,
        workspace_root=workspace_root,
        extra_roots=extra_roots,
    )
    with _RTK_CACHE_LOCK:
        if len(_RTK_CACHE) > 32:
            _RTK_CACHE.clear()
        _RTK_CACHE[cache_key] = (now, resolved)
    return resolved


def _scan_path_for_trusted_rtk(
    path_str: str,
    *,
    workspace_root: Path | None,
    extra_roots: Sequence[Path] = (),
    custom_name: str = "",
) -> str | None:
    if custom_name:
        if os.name == "nt" and not custom_name.lower().endswith((".exe", ".cmd", ".bat")):
            names: tuple[str, ...] = (f"{custom_name}.exe", f"{custom_name}.cmd", f"{custom_name}.bat", custom_name)
        else:
            names = (custom_name,)
    else:
        names = ("rtk.exe", "rtk.cmd", "rtk.bat", "rtk") if os.name == "nt" else ("rtk",)

    for raw_dir in (path_str or "").split(os.pathsep):
        cleaned = raw_dir.strip().strip('"')
        if not cleaned or cleaned in (".", "./", ".\\"):
            continue
        dir_path = Path(cleaned).expanduser()
        if not dir_path.is_absolute():
            continue
        for name in names:
            cand = dir_path / name
            if _is_trusted_host_rtk(cand, workspace_root, extra_roots=extra_roots):
                try:
                    return str(cand.resolve())
                except OSError:
                    return str(cand)
    return None


def clear_rtk_binary_cache() -> None:
    """Clear cached `rtk` binary lookups (used in tests)."""
    with _RTK_CACHE_LOCK:
        _RTK_CACHE.clear()


def _split_shell_segments_with_seps(cmd: str, *, dialect: str = "posix") -> list[tuple[str, str]]:
    """Split a shell command on unquoted top-level separators (`&&`, `||`, `;`, `|`, `\\n`, plus `&` in cmd)."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    is_cmd = dialect == "cmd"
    is_ps = dialect == "powershell"
    while i < n:
        ch = cmd[i]
        if is_ps and ch == "`" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue
        if not is_ps and not is_cmd and ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue
        if not is_cmd and ch == "'" and not in_double:
            if is_ps and in_single and i + 1 < n and cmd[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if cmd[i : i + 2] in ("&&", "||"):
                parts.append(("".join(buf), cmd[i : i + 2]))
                buf = []
                i += 2
                continue
            if ch in (";", "|", "\n") or (is_cmd and ch == "&"):
                parts.append(("".join(buf), ch))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    parts.append(("".join(buf), ""))
    return parts


def _strip_segment_prefixes(seg: str) -> str:
    """Strip leading subshell `(`, `KEY=VAL` assignments, `command`/`env` wrappers, and PowerShell `&`."""
    cur = seg.strip().lstrip("(").strip()
    if cur.startswith("&") and (len(cur) == 1 or cur[1].isspace() or cur[1] in ("'", '"')):
        cur = cur[1:].lstrip()
    while cur:
        m_env = _ENV_ASSIGN_RE.match(cur)
        if m_env:
            cur = cur[m_env.end() :].lstrip()
            continue
        m_wrap = _WRAPPER_PREFIX_RE.match(cur)
        if m_wrap:
            cur = cur[m_wrap.end() :].lstrip()
            continue
        break
    return cur


def _tokenize_segment_loose(seg_body: str) -> list[str]:
    """Fast, non-throwing shell token splitter preserving bare flags and subcommand names."""
    if not seg_body:
        return []
    tokens: list[str] = []
    i = 0
    n = len(seg_body)
    while i < n:
        while i < n and seg_body[i].isspace():
            i += 1
        if i >= n:
            break
        buf: list[str] = []
        in_sq = False
        in_dq = False
        while i < n:
            ch = seg_body[i]
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                i += 1
                continue
            if ch == '"' and not in_sq:
                in_dq = not in_dq
                i += 1
                continue
            if not in_sq and not in_dq and ch.isspace():
                break
            buf.append(ch)
            i += 1
        tok = "".join(buf).rstrip(")")
        if tok:
            tokens.append(tok)
    return tokens


def _normalize_cli_head(token: str) -> str:
    base = re.split(r"[/\\]", token.strip().strip("\"'"))[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def extract_git_subcommand(args: list[str]) -> str:
    """Extract the git subcommand from raw args, skipping leading global flags like `-C`/`-c`."""
    idx = _find_git_subcommand_index(args)
    return str(args[idx]).strip().lower() if idx >= 0 else ""


def _find_git_subcommand_index(args: Sequence[str]) -> int:
    i = 0
    while i < len(args):
        tok = str(args[i]).strip()
        if tok in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix") and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return i
    return -1


def _is_exempt_git_args(args: Sequence[str]) -> bool:
    idx = _find_git_subcommand_index(args)
    if idx < 0:
        return False
    sub = str(args[idx]).strip().lower()
    if sub in _RTK_EXEMPT_GIT_SUBS:
        return True
    tail = [str(a).strip() for a in args[idx + 1 :]]
    if sub == "log":
        for t in tail:
            low = t.lower()
            if low in _RTK_GIT_LOG_EXEMPT_FLAGS or low.startswith(("-l", "--pretty=", "--format=")) or t.startswith("-L"):
                return True
    elif sub == "status":
        for t in tail:
            low = t.lower()
            if low in _RTK_GIT_STATUS_EXEMPT_FLAGS or low.startswith("--porcelain="):
                return True
    return False


def _is_exempt_gh_args(args: Sequence[str]) -> bool:
    """
    Return True for `gh` invocations whose structured, comment, diff, or raw API output must never be altered by RTK.

    Covers `gh pr diff`, `gh api`, `gh auth/secret/variable/gist`, and any `gh` call with
    `--comments`/`-c`, `--json`, `--jq`, `--template`/`-t`, `--log`/`--log-failed`, or `--web`.
    """
    cleaned = [str(a).strip() for a in args if str(a).strip()]
    if not cleaned:
        return False
    # Find primary gh command (skipping global flags like `-R owner/repo` or `--repo ...`)
    i = 0
    sub1 = ""
    sub2 = ""
    while i < len(cleaned):
        tok = cleaned[i]
        low = tok.lower()
        if low in ("-r", "--repo", "--hostname") and i + 1 < len(cleaned):
            i += 2
            continue
        if low.startswith(("--repo=", "--hostname=", "-r")) and len(tok) > 2 and tok.startswith("-"):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if not sub1:
            sub1 = low
        elif not sub2:
            sub2 = low
            break
        i += 1

    if sub1 in _RTK_GH_EXEMPT_SUBS:
        return True
    if sub1 == "pr" and sub2 == "diff":
        return True

    for tok in cleaned:
        low = tok.lower()
        opt = low.split("=", 1)[0]
        if opt in _RTK_GH_EXEMPT_FLAGS:
            return True
    return False


def _should_attempt_rtk_rewrite(
    command: str,
    *,
    dialect: str,
    env: dict[str, str] | None = None,
) -> bool:
    """
    O(1) 0ms in-memory pre-filter for `shell_exec` RTK rewrite.

    Returns True ONLY when:
    1. Every segment is free of lossless/structured exemptions (`git diff/show/blame/...`,
       `git log -p`, `rg`, `diff`, `gh pr diff`, `gh api`, `gh ... --comments/--json`, `cat/head/tail`).
    2. In non-POSIX dialects (`powershell`, `cmd`), NO segment starts with a PowerShell alias,
       cmd builtin, or incompatible Windows System32 utility (`ls`, `cat`, `find`, `tree`,
       `curl`, `wc`, `grep`, `cp`, `mv`, `rm`, `ps`, `pwd`, etc.).
    3. At least ONE segment starts with a recognized RTK-supported CLI family (avoiding the
       50-100ms `rtk rewrite` subprocess spawn on `python`, `node`, `echo`, etc.).
    """
    has_supported_cli = False
    is_posix_dialect = dialect == "posix"
    path_val = (env or {}).get("PATH") if env is not None else os.environ.get("PATH")

    for seg, _sep in _split_shell_segments_with_seps(command, dialect=dialect):
        body = _strip_segment_prefixes(seg)
        if not body:
            continue
        tokens = _tokenize_segment_loose(body)
        if not tokens:
            continue
        head = _normalize_cli_head(tokens[0])
        if not head:
            continue
        rest = tokens[1:]

        if head in _ALWAYS_LOSSLESS_HEADS:
            return False
        if not is_posix_dialect and head in _NON_POSIX_UNSAFE_SEGMENT_HEADS:
            return False
        if head == "git" and _is_exempt_git_args(rest):
            return False
        if head == "gh" and _is_exempt_gh_args(rest):
            return False

        if head in _RTK_CROSS_PLATFORM_CLIS:
            has_supported_cli = True
        elif is_posix_dialect and head in _RTK_POSIX_ONLY_CLIS:
            if os.name == "nt":
                # On Windows Git Bash (`bash.exe`), `rtk.exe` resolves subcommands via Win32 PATH,
                # and `System32\find.exe` / `tree.com` are incompatible with UNIX flags.
                if head in ("find", "tree"):
                    return False
                if not shutil.which(head, path=path_val):
                    return False
            has_supported_cli = True

    return has_supported_cli


def _format_shell_rtk_invocation(rtk_bin: str, dialect: str = "") -> str | None:
    """Format `rtk_bin` invocation for the exact shell dialect (`powershell`, `cmd`, or `posix`)."""
    if not rtk_bin or any(ch in rtk_bin for ch in ("\x00", "\r", "\n")):
        return None
    eff_dialect = dialect or _detect_shell_dialect_for_bin("")
    if eff_dialect == "powershell":
        escaped = rtk_bin.replace("'", "''")
        return f"& '{escaped}'"
    if eff_dialect == "cmd":
        if '"' in rtk_bin or "%" in rtk_bin:
            return None
        return f'"{rtk_bin}"'
    return shlex.quote(rtk_bin)


def _pin_rtk_executable_in_shell(rewritten: str, rtk_bin: str, *, dialect: str = "") -> str | None:
    """
    Pin every bare leading `rtk` token in unquoted command segments to `rtk_bin` for `dialect`.

    Fails open (returns `None`) if:
    - `rtk_bin` cannot be safely quoted for `dialect`;
    - zero `rtk` tokens were pinned;
    - a non-POSIX dialect rewrite targets a forbidden POSIX coreutil subcommand (`ls`, `tree`, `read`, ...);
    - ANY bare `rtk` token remains unpinned anywhere in the rewritten command (e.g. inside `$(rtk ...)`).
    """
    eff_dialect = dialect or _detect_shell_dialect_for_bin("")
    pinned_exec = _format_shell_rtk_invocation(rtk_bin, eff_dialect)
    if not pinned_exec:
        return None

    out_chunks: list[str] = []
    pinned_count = 0
    is_posix = eff_dialect == "posix"

    for seg, sep in _split_shell_segments_with_seps(rewritten, dialect=eff_dialect):
        m = _BARE_RTK_HEAD_RE.match(seg)
        if m is not None:
            after = seg[m.end() :].lstrip()
            sub_toks = _tokenize_segment_loose(after)
            # Skip leading rtk flags like `-v` / `--skip-env` to inspect the RTK subcommand
            rtk_sub = ""
            for st in sub_toks:
                if st.startswith("-"):
                    continue
                rtk_sub = st.lower()
                break
            if not is_posix and rtk_sub in _NON_POSIX_FORBIDDEN_RTK_SUBCMDS:
                return None
            if rtk_sub in ("diff", "rg", "read"):
                return None
            replaced = f"{m.group(1)}{pinned_exec}{seg[m.end():]}"
            pinned_count += 1
        else:
            replaced = seg

        # Check if any unquoted bare `rtk` token still remains in this segment
        if _has_unpinned_bare_rtk(replaced, dialect=eff_dialect):
            return None

        out_chunks.append(replaced)
        if sep:
            out_chunks.append(sep)

    if pinned_count == 0:
        return None
    return "".join(out_chunks)


def _has_unpinned_bare_rtk(segment: str, *, dialect: str) -> bool:
    """Return True if an unquoted command-position bare `rtk` token remains inside `segment`."""
    # Strip quoted literals so mentions like `git commit -m "rtk fix"` never false-positive.
    stripped_chars: list[str] = []
    in_sq = False
    in_dq = False
    is_cmd = dialect == "cmd"
    is_ps = dialect == "powershell"
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if is_ps and ch == "`" and not in_sq and i + 1 < n:
            stripped_chars.append("  ")
            i += 2
            continue
        if not is_ps and not is_cmd and ch == "\\" and not in_sq and i + 1 < n:
            stripped_chars.append("  ")
            i += 2
            continue
        if not is_cmd and ch == "'" and not in_dq:
            if is_ps and in_sq and i + 1 < n and segment[i + 1] == "'":
                i += 2
                continue
            in_sq = not in_sq
            stripped_chars.append("'")
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            stripped_chars.append('"')
            i += 1
            continue
        stripped_chars.append(" " if (in_sq or in_dq) else ch)
        i += 1
    unquoted = "".join(stripped_chars)
    return bool(_UNPINNED_BARE_RTK_SCAN_RE.search(unquoted))


def rewrite_shell_command(
    rtk_bin: str,
    command: str,
    *,
    env: dict[str, str] | None = None,
    shell_bin: str = "",
    shell_dialect: str = "",
    timeout_sec: float = 2.0,
) -> tuple[str, bool]:
    """
    Rewrite a supported shell command via `rtk rewrite` (`RTK_REWRITE_HOST=openclaw`) with dialect-exact pinning.

    Returns `(effective_command, rtk_used)`:
    - Already starts with `rtk`: `(command, True)` without double-wrapping.
    - Non-RTK command, PowerShell alias, or lossless/structured-exempt command: `(command, False)` in O(1) 0ms.
    - `rtk rewrite` exits `0` or `3` with a fully pinned, dialect-safe rewrite: `(pinned_rewritten, True)`.
    - Exit `1`, `2`, unpinned residual `rtk`, timeout, or subprocess error: fails open to `(command, False)`.
    """
    stripped = (command or "").strip()
    if not stripped:
        return command, False
    if _ALREADY_RTK_RE.match(stripped):
        return command, True

    eff_shell_bin = shell_bin or (env or {}).get("TASK_GATEWAY_SHELL_BIN", "") or os.environ.get("TASK_GATEWAY_SHELL_BIN", "")
    dialect = (shell_dialect or "").strip().lower() or _detect_shell_dialect_for_bin(eff_shell_bin)
    if dialect not in ("powershell", "cmd", "posix"):
        dialect = _detect_shell_dialect_for_bin(eff_shell_bin)

    if not _should_attempt_rtk_rewrite(stripped, dialect=dialect, env=env):
        return command, False

    run_env = apply_rtk_safe_env(env if env is not None else dict(os.environ))
    run_kwargs: dict[str, object] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": run_env,
        "timeout": timeout_sec,
        "check": False,
    }
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run([rtk_bin, "rewrite", command], **run_kwargs)  # type: ignore[arg-type]
    except (OSError, subprocess.SubprocessError):
        return command, False

    if proc.returncode in (0, 3):
        rewritten = (proc.stdout or "").strip()
        if rewritten:
            pinned = _pin_rtk_executable_in_shell(rewritten, rtk_bin, dialect=dialect)
            if pinned:
                return pinned, True
    return command, False


def wrap_allowlisted_argv(
    rtk_bin: str,
    tool: str,
    argv: list[str],
    args: list[str],
) -> tuple[list[str], bool]:
    """
    Wrap an already-validated allowlisted tool `argv` with `rtk` when supported.

    Never wraps `rg` (needs raw format for `filter_rg_sensitive_output`), `wt`,
    `session_sync`, `python_check`, non-supported interpreter basenames (e.g. `.venv/bin/python -m pytest`),
    or lossless/plumbing git subcommands (`diff`, `show`, `blame`, `grep`, `ls-files`, `rev-parse`, `log -p`, `status --porcelain`).
    """
    if not argv or tool not in _RTK_ALLOWLISTED_WRAPPABLE_TOOLS:
        return argv, False
    if tool == "git" and _is_exempt_git_args(args):
        return argv, False

    exe_base = re.split(r"[/\\]", argv[0])[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if exe_base.endswith(ext):
            exe_base = exe_base[: -len(ext)]
            break
    if exe_base not in _RTK_WRAPPABLE_BASENAMES:
        return argv, False

    return [rtk_bin, exe_base, *argv[1:]], True


def _coerce_probe_text(data: str | bytes | bytearray | None, limit: int = 4096) -> str:
    if not data:
        return ""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data[:limit]).decode("utf-8", errors="replace").lower()
    return str(data)[:limit].lower()


def is_rtk_exec_failure(
    exit_code: int | None,
    stdout: str | bytes | bytearray | None,
    stderr: str | bytes | bytearray | None,
) -> bool:
    """
    Return True when a non-zero exit was caused by `rtk` failing to resolve or spawn the target command.

    Used by `handle_shell`, `handle_exec`, and `_run_job_worker` to fail open and transparently
    re-execute the original un-rewritten command so users never see an RTK-induced failure.
    """
    if exit_code is None or exit_code == 0:
        return False
    combined = _coerce_probe_text(stderr) + "\n" + _coerce_probe_text(stdout)
    if any(pat in combined for pat in _RTK_EXEC_FAILURE_PATTERNS):
        return True
    if "rtk:" in combined and "failed to spawn process: program not found" in combined:
        return True
    return False
