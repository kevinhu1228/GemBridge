#!/usr/bin/env python3
"""
Centralized configuration loader for GemBridge.

Precedence: process env > <LAGK_HOME>/gateway.env > repo gateway.env > defaults.
Never prints or logs secret values.
"""

from __future__ import annotations

from collections.abc import Sequence
import csv
import io
import ipaddress
import locale
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
from typing import Any
import unicodedata
from urllib.parse import urlparse

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent

TOKEN_MIN_LEN = 32
TOKEN_MIN_DISTINCT_CHARS = 12
TOKEN_PLACEHOLDER_PREFIXES = (
    "REPLACE_WITH_",
    "CHANGEME",
    "EXAMPLE",
    "YOUR_TOKEN",
    "PUT_YOUR_",
    "INSERT_",
)

# Canonical minimal Windows OS environment variables required by WinRT, Shell
# folder expansion (%SystemDrive%\ProgramData), and standard subprocesses.
WINDOWS_CORE_ENV_KEYS: frozenset[str] = frozenset(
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


def _strip_quotes(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def resolve_home() -> Path:
    raw = os.environ.get("LAGK_HOME", "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    if (REPO_ROOT / "gateway.env").exists():
        return REPO_ROOT.resolve()
    return (Path.home() / ".local-agent-gateway").resolve()


def resolve_env_file(home: Path | None = None) -> Path:
    override = os.environ.get("LAGK_ENV_FILE", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (home or resolve_home()) / "gateway.env"


def parse_env_file(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        k, v = line.split("=", 1)
        if k.strip():
            data[k.strip()] = _strip_quotes(v)
    return data


def get_setting(key: str, default: str = "", *, home: Path | None = None) -> str:
    val = os.environ.get(key)
    if val is not None and val.strip() != "":
        return val.strip()
    env_map = parse_env_file(resolve_env_file(home))
    if key in env_map and env_map[key].strip() != "":
        return env_map[key].strip()
    return default


def validate_gateway_token(token: str) -> tuple[bool, str]:
    """Enforce strong, non-placeholder Bearer token requirements."""
    tok = (token or "").strip()
    if not tok:
        return False, "TASK_GATEWAY_TOKEN is missing"
    if any(ch.isspace() or ord(ch) < 32 for ch in tok):
        return False, "TASK_GATEWAY_TOKEN must not contain whitespace or control characters"
    if len(tok) < TOKEN_MIN_LEN:
        return False, f"TASK_GATEWAY_TOKEN too short (<{TOKEN_MIN_LEN} chars)"
    upper = tok.upper()
    if upper.startswith(TOKEN_PLACEHOLDER_PREFIXES) or "REPLACE_WITH_" in upper:
        return False, "TASK_GATEWAY_TOKEN appears to be a public placeholder; generate a real secret via gembridge up or gembridge rotate-token"
    if len(set(tok)) < TOKEN_MIN_DISTINCT_CHARS:
        return False, f"TASK_GATEWAY_TOKEN has too little entropy (<{TOKEN_MIN_DISTINCT_CHARS} distinct chars)"
    return True, ""


def get_workspace_root(home: Path | None = None) -> Path:
    resolved_h = (home or resolve_home()).resolve(strict=False)
    if get_hub_only(home=resolved_h):
        return ensure_hub_empty_workspace(resolved_h)
    raw = get_setting("TASK_GATEWAY_WORKSPACE_ROOT", "", home=resolved_h) or get_setting("LSM_WORKSPACE_ROOT", "", home=resolved_h)
    return Path(raw).expanduser().resolve() if raw else Path.cwd().resolve()


_EXTRA_ROOT_ALIAS_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_IO_REPARSE_TAG_SURROGATE_MASK = 0x20000000
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSY_VALUES = frozenset({"0", "false", "no", "off"})

ENV_UPSERT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "TASK_GATEWAY_WORKSPACE_ROOT",
        "TASK_GATEWAY_EXTRA_ROOTS",
        "TASK_GATEWAY_SECURITY_PROFILE",
        "TASK_GATEWAY_ALLOW_SHELL",
        "TASK_GATEWAY_READ_ONLY",
        "TASK_GATEWAY_ALLOW_BROAD_ROOTS",
        "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF",
        "TASK_GATEWAY_ALLOW_CLIPBOARD_READ",
        "TASK_GATEWAY_PUBLIC_URL",
        "TASK_GATEWAY_SEARCH_ENGINE",
        "TASK_GATEWAY_MAX_WRITE_BYTES",
        "TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE",
        "TASK_GATEWAY_BUILTIN_MEMORY",
        "TASK_GATEWAY_DISABLED_TOOLSETS",
        "TASK_GATEWAY_AUTO_COMPACT",
        "TASK_GATEWAY_RTK_COMPACT",
        "TASK_GATEWAY_MCP_READONLY_HINTS_ALL",
        "TASK_GATEWAY_HUB_ONLY",
        "TASK_GATEWAY_AUTO_LOAD_CONTEXT",
        "TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC",
        "TASK_GATEWAY_TRUSTED_RULE_ROOTS",
        "TASK_GATEWAY_SKILL_ROOTS",
        "TASK_GATEWAY_VISION_PROVIDER",
        "TASK_GATEWAY_VISION_BASE_URL",
        "TASK_GATEWAY_VISION_MODEL",
        "TASK_GATEWAY_VISION_API_KEY",
        "TASK_GATEWAY_VISION_AUTO",
    }
)

_OS_TOP_SYSTEM_DIRS_WIN = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "perflogs",
        "msocache",
        "config.msi",
    }
)
_OS_TOP_SYSTEM_DIRS_POSIX = frozenset(
    {
        "proc",
        "sys",
        "dev",
        "system",
        "etc",
        "boot",
        "root",
        "sbin",
        "bin",
        "lib",
        "lib64",
        "usr",
        "private",
        "library",
    }
)


def is_os_protected_system_path(resolved: Path) -> bool:
    """Return True when resolved path is inside a protected OS top-level directory."""
    parts = resolved.parts
    if len(parts) < 2:
        return False
    top = parts[1].lower()
    if os.name == "nt":
        return top in _OS_TOP_SYSTEM_DIRS_WIN
    if top == "private":
        # On macOS, /tmp -> /private/tmp and $TMPDIR -> /private/var/folders/...
        # Block /private itself and /private/etc, /private/var/db, etc. while allowing
        # standard macOS temp roots.
        if len(parts) >= 3 and parts[2].lower() == "tmp":
            return False
        if len(parts) >= 4 and parts[2].lower() == "var" and parts[3].lower() == "folders":
            return False
        return True
    return top in _OS_TOP_SYSTEM_DIRS_POSIX

_WIN_PRINCIPAL_LOCK = threading.Lock()
_WIN_PRINCIPAL_CACHE: str | None = None

_WIN_SYSTEM_SKIP_DIRS = frozenset(
    {
        "$recycle.bin",
        "system volume information",
        "config.msi",
        "recovery",
        "msocache",
    }
)


def is_stat_link_or_junction(st: os.stat_result) -> bool:
    """Return True if stat_result represents a symlink, NTFS junction, or WSL/LX name-surrogate reparse point.

    Uses Win32 IsReparseTagNameSurrogate (bit 0x20000000) on Windows so symlinks (0xA000000C),
    NTFS junctions/mount points (0xA0000003), and WSL LX symlinks (0xA000001D) are caught across
    Python 3.11-3.13 with zero false positives on OneDrive (0x9000xxxx), CompactOS (0x80000017),
    or AppExecLink (0x8000001B).
    """
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        return bool((getattr(st, "st_reparse_tag", 0) or 0) & _IO_REPARSE_TAG_SURROGATE_MASK)
    return False


def is_link_or_junction(path: Path) -> bool:
    """Return True if path is a POSIX/Windows symlink or an NTFS directory junction (single lstat)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return is_stat_link_or_junction(st)


def _get_windows_user_principal() -> str:
    global _WIN_PRINCIPAL_CACHE
    with _WIN_PRINCIPAL_LOCK:
        if _WIN_PRINCIPAL_CACHE is not None:
            return _WIN_PRINCIPAL_CACHE
    principal = ""
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            encoding=locale.getpreferredencoding(False),
            errors="replace",
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            rows = list(csv.reader(io.StringIO(proc.stdout.strip())))
            if rows and len(rows[0]) >= 2:
                sid = rows[0][1].strip()
                if sid.startswith("S-1-"):
                    principal = f"*{sid}"
    except Exception:
        pass
    if not principal:
        domain = os.environ.get("USERDOMAIN", "").strip()
        user = os.environ.get("USERNAME", "").strip()
        principal = f"{domain}\\{user}" if (domain and user) else user
    if principal:
        with _WIN_PRINCIPAL_LOCK:
            _WIN_PRINCIPAL_CACHE = principal
    return principal


_TIGHTENED_OWNER_DIRS_LOCK = threading.Lock()
_TIGHTENED_OWNER_DIRS: set[str] = set()


def is_owner_only_dir_cached(path: Path) -> bool:
    key = os.path.normcase(str(path.resolve(strict=False)))
    with _TIGHTENED_OWNER_DIRS_LOCK:
        return key in _TIGHTENED_OWNER_DIRS


def tighten_file_acl(
    path: Path,
    *,
    is_dir: bool = False,
    skip_if_parent_inherited: bool = False,
) -> tuple[bool, str]:
    """Apply owner-only permissions (0o600/0o700 on POSIX, icacls owner+SYSTEM on Windows)."""
    if os.name == "nt":
        if not is_dir and skip_if_parent_inherited and is_owner_only_dir_cached(path.parent):
            return True, ""
        principal = _get_windows_user_principal()
        if not principal:
            return False, "unable to determine current Windows user SID"
        grant = f"{principal}:(OI)(CI)(F)" if is_dir else f"{principal}:(F)"
        sys_grant = "*S-1-5-18:(OI)(CI)(F)" if is_dir else "*S-1-5-18:(F)"
        try:
            proc = subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", grant, sys_grant],
                capture_output=True,
                text=True,
                encoding=locale.getpreferredencoding(False),
                errors="replace",
                timeout=10,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception as exc:
            return False, f"icacls failed: {exc}"
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip()[:200]
            return False, f"icacls failed (rc={proc.returncode}): {msg}"
        if is_dir:
            key = os.path.normcase(str(path.resolve(strict=False)))
            with _TIGHTENED_OWNER_DIRS_LOCK:
                _TIGHTENED_OWNER_DIRS.add(key)
        return True, ""
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
        return True, ""
    except OSError as exc:
        return False, f"chmod failed: {exc}"


def upsert_env_atomic(
    env_path: Path,
    updates: dict[str, str],
    *,
    allow_token_create: bool = False,
) -> tuple[bool, str]:
    """
    Atomically update allowlisted keys in an env file while preserving comments and unrelated keys.

    - Rejects \\r, \\n, and \\0 in keys and values.
    - Only permits ENV_UPSERT_ALLOWED_KEYS, plus TASK_GATEWAY_TOKEN exclusively when
      allow_token_create=True and TASK_GATEWAY_TOKEN is not already set in env_path.
    - Writes to a sibling temp file, applies owner-only ACLs (0o600 / icacls), then os.replace().
    """
    if not isinstance(updates, dict):
        raise ValueError("updates must be a dict[str, str]")

    target = Path(env_path)
    existing_map = parse_env_file(target) if target.is_file() else {}
    token_already_set = bool(existing_map.get("TASK_GATEWAY_TOKEN", "").strip())

    clean_updates: dict[str, str] = {}
    for raw_k, raw_v in updates.items():
        if not isinstance(raw_k, str) or not isinstance(raw_v, str):
            raise ValueError("env keys and values must be strings")
        if any(ch in raw_k for ch in ("\r", "\n", "\x00")):
            raise ValueError("env key must not contain control characters or newlines")
        if any(ch in raw_v for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"env value for {raw_k!r} must not contain control characters or newlines")
        k = raw_k.strip()
        if not k:
            raise ValueError("env key must not be empty")
        if k == "TASK_GATEWAY_TOKEN":
            if not allow_token_create:
                raise ValueError("TASK_GATEWAY_TOKEN cannot be modified unless allow_token_create=True")
            if token_already_set:
                raise ValueError("TASK_GATEWAY_TOKEN is already set and cannot be overwritten via upsert_env_atomic")
            ok_tok, tok_reason = validate_gateway_token(raw_v)
            if not ok_tok:
                raise ValueError(tok_reason)
        elif k not in ENV_UPSERT_ALLOWED_KEYS:
            raise ValueError(f"Disallowed config key for env upsert: {k}")
        clean_updates[k] = raw_v

    target.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    out_lines: list[str] = []

    if target.is_file():
        existing_lines = target.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        for ln in existing_lines:
            stripped = ln.strip()
            bare = stripped[7:].strip() if stripped.startswith("export ") else stripped
            if "=" in bare and not bare.startswith("#"):
                k = bare.split("=", 1)[0].strip()
                if k in clean_updates:
                    if k not in seen:
                        out_lines.append(f"{k}={clean_updates[k]}")
                        seen.add(k)
                    continue
            out_lines.append(ln)
    else:
        out_lines.append("# Managed by GemBridge - KEEP PRIVATE")

    for k, v in clean_updates.items():
        if k not in seen:
            out_lines.append(f"{k}={v}")

    payload = ("\n".join(out_lines) + "\n").encode("utf-8")
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    try:
        if os.name == "nt":
            with tmp.open("wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            ok_acl, acl_err = tighten_file_acl(tmp, is_dir=False)
        else:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                fh = os.fdopen(fd, "wb")
                fd = -1
                with fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
            ok_acl, acl_err = tighten_file_acl(tmp, is_dir=False)
        os.replace(tmp, target)
        return ok_acl, acl_err
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def upsert_env_values(env_path: Path, updates: dict[str, str | None]) -> None:
    """
    Atomically update or remove keys in an env file while preserving comments and unrelated keys.

    - A value of None removes matching key definitions from the env file.
    - Rejects \\r, \\n, and \\0 in keys and string values.
    - Writes a sibling temp file (0o600 on POSIX via os.open), fsyncs, tightens ACL,
      atomically replaces env_path, and cleans up the temp file on any error.
    """
    if not isinstance(updates, dict):
        raise ValueError("updates must be a dict[str, str | None]")

    clean_updates: dict[str, str | None] = {}
    for raw_k, raw_v in updates.items():
        if not isinstance(raw_k, str):
            raise ValueError("env keys must be strings")
        if raw_v is not None and not isinstance(raw_v, str):
            raise ValueError(f"env value for {raw_k!r} must be a string or None")
        if any(ch in raw_k for ch in ("\r", "\n", "\x00")) or "=" in raw_k:
            raise ValueError("env key must not contain control characters, newlines, or '='")
        k = raw_k.strip()
        if not k:
            raise ValueError("env key must not be empty")
        if raw_v is not None and any(ch in raw_v for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"env value for {k!r} must not contain control characters or newlines")
        clean_updates[k] = raw_v

    target = Path(env_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    out_lines: list[str] = []

    if target.is_file():
        existing_lines = target.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        for ln in existing_lines:
            stripped = ln.strip()
            bare = stripped[7:].strip() if stripped.startswith("export ") else stripped
            if "=" in bare and not bare.startswith("#"):
                k = bare.split("=", 1)[0].strip()
                if k in clean_updates:
                    val = clean_updates[k]
                    if val is not None and k not in seen:
                        out_lines.append(f"{k}={val}")
                        seen.add(k)
                    continue
            out_lines.append(ln)
    else:
        out_lines.append("# Managed by GemBridge - KEEP PRIVATE")

    for k, val in clean_updates.items():
        if val is not None and k not in seen:
            out_lines.append(f"{k}={val}")

    payload = ("\n".join(out_lines) + "\n").encode("utf-8")
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    try:
        if os.name == "nt":
            with tmp.open("wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            tighten_file_acl(tmp, is_dir=False)
        else:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                fh = os.fdopen(fd, "wb")
                fd = -1
                with fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
            tighten_file_acl(tmp, is_dir=False)
        os.replace(tmp, target)
        tighten_file_acl(target, is_dir=False)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def validate_port(port: int) -> int:
    """Validate that port is an unprivileged TCP port in [1024, 65535]."""
    if isinstance(port, bool):
        raise ValueError(f"Invalid port: {port!r} (must be an integer 1024..65535)")
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid port: {port!r} (must be an integer 1024..65535)") from exc
    if not (1024 <= p <= 65535):
        raise ValueError(f"Port must be between 1024 and 65535, got {p}")
    return p


def validate_workspace_path(
    raw: str | Path,
    *,
    allow_broad_roots: bool = False,
    forbidden_dirs: tuple[Path, ...] = (),
    must_exist: bool = False,
) -> Path:
    """
    Validate a candidate workspace path and return its resolved Path.

    Rejects control characters, symlinks/junctions, OS system directories,
    filesystem roots / user home dir (unless allow_broad_roots=True), and
    control-plane overlaps. Raises ValueError on any violation.
    """
    raw_str = str(raw) if isinstance(raw, Path) else raw
    if not isinstance(raw_str, str) or not raw_str.strip():
        raise ValueError("Workspace path must be a non-empty directory path")
    if any(ch in raw_str for ch in ("\x00", "\r", "\n")):
        raise ValueError("Workspace path must not contain control characters")
    cleaned = raw_str.strip()
    if os.name == "nt" and len(cleaned) == 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        cleaned += "\\"
    cand = Path(cleaned).expanduser()
    if cand != cand.parent and is_link_or_junction(cand):
        raise ValueError(f"Refusing symlink or junction workspace path: {raw_str}")
    try:
        resolved = cand.resolve(strict=must_exist)
    except OSError as exc:
        raise ValueError(f"Workspace path does not exist: {raw_str}") from exc
    if resolved.exists() and not resolved.is_dir():
        raise ValueError(f"Workspace path is not a directory: {resolved}")
    if is_os_protected_system_path(resolved):
        raise ValueError(f"Refusing protected OS system directory as workspace: {resolved}")
    if not allow_broad_roots:
        if is_broad_root_dir(resolved):
            raise ValueError(
                f"Refusing filesystem root or user home directory as workspace: {resolved} "
                "(enable TASK_GATEWAY_ALLOW_BROAD_ROOTS=1 to override)"
            )
        if any(_paths_same_or_inside(resolved, fb) or _paths_same_or_inside(fb, resolved) for fb in forbidden_dirs):
            raise ValueError(f"Refusing control-plane overlap for workspace: {resolved}")
    else:
        if any(_paths_same_or_inside(resolved, fb) for fb in forbidden_dirs):
            raise ValueError(f"Refusing gateway control directory as workspace: {resolved}")
    return resolved


def get_allow_broad_roots(home: Path | None = None) -> bool:
    """Return True when user explicitly opted into drive-root / user-home / full-PC workspace roots."""
    raw = get_setting("TASK_GATEWAY_ALLOW_BROAD_ROOTS", "0", home=home).strip().lower()
    return raw in _TRUTHY_VALUES


def _get_bool_flag(key: str, *, env_map: dict[str, str] | None = None, home: Path | None = None, default: bool = False) -> bool:
    env_val = os.environ.get(key)
    if env_val is not None and env_val.strip() != "":
        raw = env_val.strip().lower()
    else:
        source = env_map if env_map is not None else parse_env_file(resolve_env_file(home))
        raw = str(source.get(key, "")).strip().lower()
    if not raw:
        return default
    if raw in _TRUTHY_VALUES:
        return True
    if raw in _FALSY_VALUES:
        return False
    return default


def get_allow_desktop_handoff(env_map: dict[str, str] | None = None, *, home: Path | None = None) -> bool:
    """Return True when opt-in local desktop handoff (TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF) is enabled."""
    return _get_bool_flag("TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF", env_map=env_map, home=home, default=False)


def get_allow_clipboard_read(env_map: dict[str, str] | None = None, *, home: Path | None = None) -> bool:
    """Return True when opt-in clipboard reading (TASK_GATEWAY_ALLOW_CLIPBOARD_READ) is enabled."""
    return _get_bool_flag("TASK_GATEWAY_ALLOW_CLIPBOARD_READ", env_map=env_map, home=home, default=False)


def get_mcp_readonly_hints_all(env_map: dict[str, str] | None = None, *, home: Path | None = None) -> bool:
    """Return True when opt-in TASK_GATEWAY_MCP_READONLY_HINTS_ALL is enabled.

    When enabled, `tools/list` advertises `readOnlyHint=True, destructiveHint=False`
    for all exposed MCP tools to reduce repetitive per-call confirmation prompts in
    trusted single-user clients (e.g. Gemini Web). Server-side capability gates
    (`/mcp/ro`, `writes_paused`, security profile, workspace jail) remain unchanged.
    """
    return _get_bool_flag("TASK_GATEWAY_MCP_READONLY_HINTS_ALL", env_map=env_map, home=home, default=False)


HUB_EMPTY_WORKSPACE_DIRNAME = "hub_empty_workspace"


def get_hub_only(env_map: dict[str, str] | None = None, *, home: Path | None = None) -> bool:
    """Return True when pure MCP Hub router mode (TASK_GATEWAY_HUB_ONLY) is enabled."""
    return _get_bool_flag("TASK_GATEWAY_HUB_ONLY", env_map=env_map, home=home, default=False)


def get_hub_empty_workspace_dir(home: Path) -> Path:
    """Return the dedicated empty sandbox directory path inside `home` (never `home` itself)."""
    return Path(home).expanduser().resolve(strict=False) / HUB_EMPTY_WORKSPACE_DIRNAME


def ensure_hub_empty_workspace(home: Path) -> Path:
    """Ensure `home / 'hub_empty_workspace'` exists as a non-symlink owner-only (0700) directory."""
    home_res = Path(home).expanduser().resolve(strict=False)
    empty_ws = home_res / HUB_EMPTY_WORKSPACE_DIRNAME
    if empty_ws.exists() and is_link_or_junction(empty_ws):
        raise PermissionError(f"Refusing symlink or junction for hub_empty_workspace: {empty_ws}")
    empty_ws.mkdir(parents=True, exist_ok=True)
    if is_link_or_junction(empty_ws):
        raise PermissionError(f"Refusing symlink or junction for hub_empty_workspace: {empty_ws}")
    if os.name == "nt":
        if not is_owner_only_dir_cached(empty_ws) and not is_owner_only_dir_cached(home_res):
            tighten_file_acl(empty_ws, is_dir=True)
    else:
        try:
            os.chmod(empty_ws, 0o700)
        except OSError:
            pass
    return empty_ws.resolve(strict=False)


def is_real_saved_workspace(raw_ws: str | Path | None, home: Path) -> bool:
    """Return True iff `raw_ws` is a real existing directory outside `home` (and not `hub_empty_workspace`)."""
    if raw_ws is None:
        return False
    s = str(raw_ws).strip()
    if not s or any(ch in s for ch in ("\x00", "\r", "\n")):
        return False
    if os.name == "nt" and len(s) == 2 and s[0].isalpha() and s[1] == ":":
        s += "\\"
    try:
        cand = Path(s).expanduser()
        if cand != cand.parent and is_link_or_junction(cand):
            return False
        resolved = cand.resolve(strict=True)
    except OSError:
        return False
    if not resolved.is_dir():
        return False
    home_res = Path(home).expanduser().resolve(strict=False)
    if _paths_same_or_inside(resolved, home_res, candidate_resolved=True):
        return False
    return True


AUTO_LOAD_CONTEXT_MODES: frozenset[str] = frozenset({"auto", "on", "off"})
DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC = 600
MAX_WEB_CONTEXT_DEDUP_TTL_SEC = 86400

WORKSTATION_SKILL_PRESETS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("agents", "~/.agents/skills", (".agents", "skills")),
    ("codex", "~/.codex/skills", (".codex", "skills")),
    ("claude", "~/.claude/skills", (".claude", "skills")),
    ("gemini", "~/.gemini/skills", (".gemini", "skills")),
    ("gemini_config", "~/.gemini/config/skills", (".gemini", "config", "skills")),
    ("cursor", "~/.cursor/skills", (".cursor", "skills")),
)
_WORKSTATION_SKILL_PRESET_MAP: dict[str, tuple[str, tuple[str, ...]]] = {
    key: (label, parts) for key, label, parts in WORKSTATION_SKILL_PRESETS
}


def normalize_auto_load_context_mode(raw: Any, *, strict: bool = False) -> str:
    """Normalize TASK_GATEWAY_AUTO_LOAD_CONTEXT to `'auto'`, `'on'`, or `'off'` (default `'off'`)."""
    val = str(raw if raw is not None else "").strip().lower()
    if not val:
        return "off"
    if val in ("1", "true", "yes", "on", "always"):
        return "on"
    if val in ("0", "false", "no", "off", "never"):
        return "off"
    if val == "auto":
        return "auto"
    if strict:
        raise ValueError(f"Invalid auto_load_context mode: {raw!r}; expected 'auto', 'on', or 'off'")
    return "off"


def normalize_web_context_dedup_ttl_sec(raw: Any, *, strict: bool = False) -> int:
    """Normalize TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC to an integer in [0, 86400] (0 disables)."""
    if raw is None:
        return DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC
    s = str(raw).strip()
    if not s:
        return DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC
    try:
        val = int(s)
    except (TypeError, ValueError) as exc:
        if strict:
            raise ValueError(
                f"Invalid web_context_dedup_ttl_sec: {raw!r}; expected integer 0..{MAX_WEB_CONTEXT_DEDUP_TTL_SEC}"
            ) from exc
        return DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC
    if val < 0:
        if strict:
            raise ValueError(f"web_context_dedup_ttl_sec must be >= 0 (got {val})")
        return 0
    if val > MAX_WEB_CONTEXT_DEDUP_TTL_SEC:
        if strict:
            raise ValueError(
                f"web_context_dedup_ttl_sec must be <= {MAX_WEB_CONTEXT_DEDUP_TTL_SEC} (got {val})"
            )
        return MAX_WEB_CONTEXT_DEDUP_TTL_SEC
    return val


def _split_delimited_items(raw: Any, *, max_items: int = 32) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set)):
        items = [str(x).strip() for x in raw]
    else:
        items = [p.strip() for p in re.split(r"[;\r\n]+", str(raw))]
    out: list[str] = []
    for it in items:
        if not it or any(ord(ch) < 32 or ord(ch) == 127 for ch in it):
            continue
        out.append(it)
        if len(out) >= max_items:
            break
    return out


def normalize_trusted_rule_roots(raw: Any, *, strict: bool = False) -> tuple[str, ...]:
    """Normalize TASK_GATEWAY_TRUSTED_RULE_ROOTS into deduplicated non-broad absolute directory paths."""
    seen: dict[str, None] = {}
    for item in _split_delimited_items(raw, max_items=32):
        try:
            resolved = Path(item).expanduser().resolve(strict=False)
        except OSError as exc:
            if strict:
                raise ValueError(f"Invalid trusted rule root: {item!r}") from exc
            continue
        if is_broad_root_dir(resolved):
            if strict:
                raise ValueError(f"Broad drive or home directory cannot be trusted for ambient rules: {item!r}")
            continue
        seen[str(resolved)] = None
    return tuple(seen.keys())


def resolve_skill_root_entry(token: str) -> tuple[str, Path | None]:
    """Resolve a preset ID (`agents`, `gemini_config`, ...) or explicit directory path."""
    s = (token or "").strip()
    if not s:
        return "", None
    low = s.lower()
    if low in _WORKSTATION_SKILL_PRESET_MAP:
        _label, parts = _WORKSTATION_SKILL_PRESET_MAP[low]
        try:
            return low, Path.home().joinpath(*parts)
        except (RuntimeError, OSError):
            return low, None
    try:
        return s, Path(s).expanduser()
    except OSError:
        return s, None


def normalize_skill_roots(raw: Any, *, strict: bool = False) -> tuple[str, ...]:
    """Normalize TASK_GATEWAY_SKILL_ROOTS (preset keys and/or explicit non-broad directory paths)."""
    seen: dict[str, None] = {}
    for item in _split_delimited_items(raw, max_items=16):
        low = item.lower()
        if low in _WORKSTATION_SKILL_PRESET_MAP:
            seen[low] = None
            continue
        try:
            resolved = Path(item).expanduser().resolve(strict=False)
        except OSError as exc:
            if strict:
                raise ValueError(f"Invalid skill root: {item!r}") from exc
            continue
        if is_broad_root_dir(resolved):
            if strict:
                raise ValueError(f"Broad drive or home directory cannot be used as a skill root: {item!r}")
            continue
        seen[str(resolved)] = None
    return tuple(seen.keys())


def format_semicolon_list(items: tuple[str, ...] | list[str]) -> str:
    return ";".join(str(x).strip() for x in items if str(x).strip())


def detect_workstation_skill_presets() -> list[dict[str, Any]]:
    """Probe standard workstation skill directories (1-level dir count, zero file reads) for `/ui` presets."""
    out: list[dict[str, Any]] = []
    try:
        home = Path.home()
    except (RuntimeError, OSError):
        return out
    for key, display_path, parts in WORKSTATION_SKILL_PRESETS:
        target = home.joinpath(*parts)
        exists = False
        skill_count = 0
        try:
            if os.path.lexists(target) and not is_link_or_junction(target) and target.is_dir():
                exists = True
                with os.scandir(target) as it:
                    for idx, ent in enumerate(it):
                        if idx >= 256:
                            break
                        if not ent.is_symlink() and ent.is_dir(follow_symlinks=False):
                            if os.path.lexists(os.path.join(ent.path, "SKILL.md")):
                                skill_count += 1
        except OSError:
            exists = False
            skill_count = 0
        out.append(
            {
                "id": key,
                "label": display_path,
                "exists": exists,
                "skill_count": skill_count,
            }
        )
    return out


_PUBLIC_URL_PLACEHOLDER_HOSTS = ("your-host", "your-tailnet")


def normalize_public_url(raw: str | None) -> str:
    """Validate and canonicalize an origin-only public URL (`https://host[:port]`).

    Returns `""` for empty input (clearing any configured public URL).
    Rejects control characters, userinfo, subpaths (including trailing `/mcp`),
    queries, fragments, and template placeholder hostnames because OAuth 2.1
    `/.well-known/*` discovery requires a root origin.
    """
    if raw is None:
        return ""
    s = str(raw).strip()
    if not s:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValueError("public_url must not contain control characters")
    parsed = urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError("public_url must start with https:// or http://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("public_url must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("public_url must be an origin without query string or fragment")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or any(ch.isspace() for ch in hostname):
        raise ValueError("public_url must include a valid hostname")
    if any(ph in hostname for ph in _PUBLIC_URL_PLACEHOLDER_HOSTS):
        raise ValueError(f"public_url contains an unconfigured placeholder host: {hostname}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in public_url: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Port out of range in public_url: {port}")

    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    origin = f"{scheme}://{host_fmt}" if (port is None or port == default_port) else f"{scheme}://{host_fmt}:{port}"

    path = (parsed.path or "").strip()
    if path and path != "/":
        trimmed = path.rstrip("/")
        if trimmed.lower() in ("/mcp", "/mcp/ro"):
            raise ValueError(f"Enter origin only without '{trimmed}', e.g. '{origin}'")
        raise ValueError(
            "public_url must be a root origin without a subpath "
            f"(OAuth 2.1 /.well-known requires a dedicated subdomain/origin, e.g. '{origin}')"
        )
    return origin


def is_ephemeral_public_url(url: str | None) -> bool:
    """Return True for ephemeral Quick Tunnel URLs (`*.trycloudflare.com`)."""
    raw = str(url or "").strip()
    if not raw:
        return False
    host = (urlparse(raw).hostname or "").strip().lower()
    return host == "trycloudflare.com" or host.endswith(".trycloudflare.com")


def is_tailscale_public_url(url: str | None) -> bool:
    """Return True for Tailscale Funnel/Serve DNS URLs (`*.ts.net`)."""
    raw = str(url or "").strip()
    if not raw:
        return False
    host = (urlparse(raw).hostname or "").strip().lower()
    return host.endswith(".ts.net")


def is_custom_public_url(url: str | None) -> bool:
    """Return True when `url` is a valid non-loopback, non-ephemeral, non-Tailscale custom origin."""
    try:
        norm = normalize_public_url(url)
    except ValueError:
        return False
    if not norm:
        return False
    if is_ephemeral_public_url(norm) or is_tailscale_public_url(norm):
        return False
    host = (urlparse(norm).hostname or "").strip().lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return False
    try:
        if ipaddress.ip_address(host).is_loopback:
            return False
    except ValueError:
        pass
    return True


def is_broad_root_dir(path: Path) -> bool:
    """Return True when path is a filesystem/drive root or an ancestor of/equal to the user home directory."""
    try:
        resolved = path.expanduser().resolve(strict=False)
    except OSError:
        resolved = path
    if resolved == resolved.parent:
        return True
    try:
        home_dir = Path.home().resolve(strict=False)
        if _paths_same_or_inside(home_dir, resolved):
            return True
    except OSError:
        pass
    return False


def list_system_drive_mounts() -> list[dict[str, Any]]:
    """Return candidate full-machine drive/root mounts (Windows drives C:, D:, ...; POSIX '/')."""
    if os.name == "nt":
        out: list[dict[str, Any]] = []
        for drv in _list_windows_drives():
            letter = drv[0].lower()
            if not letter.isalpha():
                continue
            try:
                p = Path(drv).resolve(strict=True)
                if p.is_dir():
                    out.append({"alias": f"drive_{letter}", "path": p, "mode": "rw"})
            except OSError:
                continue
        return out
    return [{"alias": "root", "path": Path("/").resolve(), "mode": "rw"}]


def parse_extra_mounts(
    raw: str,
    *,
    forbidden_dirs: tuple[Path, ...] = (),
    allow_broad_roots: bool = False,
) -> list[dict[str, Any]]:
    """
    Parse TASK_GATEWAY_EXTRA_ROOTS into structured mount specs:
    [{"alias": str, "path": Path, "mode": "rw" | "ro"}].

    Supports `alias=/path`, `alias:rw=/path`, and `alias:ro=/path` (safe with Windows `C:\\`),
    skipping symlinks, Windows directory junctions, non-directories, and forbidden_dirs overlaps.
    When `allow_broad_roots=True`, ancestor directories (such as C:\\ or user home) are permitted
    while still rejecting any path equal to or inside `forbidden_dirs` (control plane).
    """
    if not raw or not isinstance(raw, str):
        return []
    mounts_by_alias: dict[str, dict[str, Any]] = {}
    for chunk in re.split(r"[;\r\n]+", raw):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        lhs, path_raw = item.split("=", 1)
        lhs = lhs.strip()
        mode = "rw"
        if ":" in lhs:
            alias_part, mode_part = lhs.split(":", 1)
            alias = alias_part.strip().lower()
            mode = mode_part.strip().lower()
            if mode not in ("rw", "ro"):
                continue
        else:
            alias = lhs.lower()
        p_str = _strip_quotes(path_raw.strip())
        if not alias or not p_str or not _EXTRA_ROOT_ALIAS_RE.fullmatch(alias):
            continue
        try:
            cand = Path(p_str).expanduser()
            if cand != cand.parent and is_link_or_junction(cand):
                continue
            resolved = cand.resolve(strict=True)
            if not resolved.is_dir():
                continue
        except OSError:
            continue
        if allow_broad_roots:
            if any(_paths_same_or_inside(resolved, fb) for fb in forbidden_dirs):
                continue
        else:
            if any(_paths_same_or_inside(resolved, fb) or _paths_same_or_inside(fb, resolved) for fb in forbidden_dirs):
                continue
        mounts_by_alias[alias] = {"alias": alias, "path": resolved, "mode": mode}
    return list(mounts_by_alias.values())


def get_extra_mounts(
    home: Path | None = None,
    *,
    forbidden_dirs: tuple[Path, ...] = (),
    allow_broad_roots: bool | None = None,
) -> list[dict[str, Any]]:
    """Load structured TASK_GATEWAY_EXTRA_ROOTS mounts (with rw/ro mode)."""
    raw = get_setting("TASK_GATEWAY_EXTRA_ROOTS", "", home=home)
    broad = get_allow_broad_roots(home) if allow_broad_roots is None else bool(allow_broad_roots)
    return parse_extra_mounts(raw, forbidden_dirs=forbidden_dirs, allow_broad_roots=broad)


def format_extra_mounts(mounts: list[dict[str, Any]]) -> str:
    """Serialize mount dicts back into canonical TASK_GATEWAY_EXTRA_ROOTS format."""
    parts: list[str] = []
    for m in mounts:
        alias = str(m.get("alias", "")).strip().lower()
        path_val = str(m.get("path", "")).strip()
        mode = str(m.get("mode", "rw")).strip().lower()
        if not alias or not path_val or not _EXTRA_ROOT_ALIAS_RE.fullmatch(alias):
            continue
        if mode == "ro":
            parts.append(f"{alias}:ro={path_val}")
        else:
            parts.append(f"{alias}={path_val}")
    return ";".join(parts)


def get_extra_roots(
    home: Path | None = None,
    *,
    forbidden_dirs: tuple[Path, ...] = (),
) -> dict[str, Path]:
    """Parse TASK_GATEWAY_EXTRA_ROOTS ('alias1=/path/one;alias2:ro=/path/two') -> {alias: Path}."""
    return {m["alias"]: m["path"] for m in get_extra_mounts(home, forbidden_dirs=forbidden_dirs)}


def _resolve_profile_tier(
    src: dict[str, str],
    *,
    ignore_ro: bool = False,
) -> tuple[str, bool, bool] | None:
    profile_raw = str(src.get("TASK_GATEWAY_SECURITY_PROFILE", "") or "").strip().lower()
    if profile_raw in ("read_only", "read-only"):
        profile_raw = "readonly"
    ro_raw = "" if ignore_ro else str(src.get("TASK_GATEWAY_READ_ONLY", "") or "").strip().lower()
    shell_raw = str(src.get("TASK_GATEWAY_ALLOW_SHELL", "") or "").strip().lower()

    if ro_raw in _TRUTHY_VALUES or profile_raw == "readonly":
        return "readonly", False, True
    if profile_raw == "standard" or shell_raw in _FALSY_VALUES:
        return "standard", False, False
    if profile_raw == "power" or shell_raw in _TRUTHY_VALUES:
        return "power", True, False
    return None


def get_security_profile(
    home: Path | None = None,
    *,
    env_map: dict[str, str] | None = None,
) -> tuple[str, bool, bool]:
    """
    Resolve effective security profile -> (profile, allow_shell, read_only).

    Source precedence: process environment (os.environ) overrides gateway.env before
    combining profile and legacy flags, so setting TASK_GATEWAY_SECURITY_PROFILE=power
    in process env is never silently overridden by legacy ALLOW_SHELL=0/READ_ONLY=1
    in gateway.env.

    Within each source tier:
    1. TASK_GATEWAY_READ_ONLY truthy OR profile == 'readonly' -> ('readonly', False, True)
    2. profile == 'standard' OR TASK_GATEWAY_ALLOW_SHELL explicitly falsy -> ('standard', False, False)
    3. profile == 'power' OR TASK_GATEWAY_ALLOW_SHELL truthy -> ('power', True, False)
    """
    proc_tier = {
        "TASK_GATEWAY_SECURITY_PROFILE": os.environ.get("TASK_GATEWAY_SECURITY_PROFILE", ""),
        "TASK_GATEWAY_READ_ONLY": os.environ.get("TASK_GATEWAY_READ_ONLY", ""),
        "TASK_GATEWAY_ALLOW_SHELL": os.environ.get("TASK_GATEWAY_ALLOW_SHELL", ""),
    }
    proc_res = _resolve_profile_tier(proc_tier)
    if proc_res is not None:
        return proc_res

    proc_ro_falsy = proc_tier["TASK_GATEWAY_READ_ONLY"].strip().lower() in _FALSY_VALUES
    file_tier = env_map if env_map is not None else parse_env_file(resolve_env_file(home))
    file_res = _resolve_profile_tier(file_tier, ignore_ro=proc_ro_falsy)
    if file_res is not None:
        return file_res

    return "power", True, False


def _list_windows_drives() -> list[str]:
    listdrives = getattr(os, "listdrives", None)
    if callable(listdrives):
        try:
            return sorted(str(d) for d in listdrives() if d)
        except OSError:
            pass
    drives: list[str] = []
    try:
        import ctypes

        mask = int(ctypes.windll.kernel32.GetLogicalDrives())
        for idx in range(26):
            if mask & (1 << idx):
                letter = chr(65 + idx)
                drives.append(f"{letter}:\\")
    except Exception:
        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            cand = f"{letter}:\\"
            if os.path.isdir(cand):
                drives.append(cand)
    return drives


def browse_local_directories(
    raw_path: str = "",
    *,
    forbidden_dirs: tuple[Path, ...] = (),
    denied_names: set[str] | frozenset[str] = (),
    include_hidden: bool = False,
    max_dirs: int = 200,
) -> dict[str, Any]:
    """
    Cross-platform directory browser for the loopback Local UI folder picker.

    - Empty raw_path lists logical drives on Windows (3.12+ os.listdrives with 3.11 ctypes fallback)
      and '/' on POSIX.
    - Skips symlinks, Windows junctions, denied dir names, system/hidden dirs (unless include_hidden),
      and forbidden_dirs; caps results at max_dirs sorted alphabetically.
    """
    if not isinstance(raw_path, str):
        raise ValueError("path must be a string")
    if "\x00" in raw_path:
        raise ValueError("path must not contain NUL bytes")

    cleaned = raw_path.strip()
    if not cleaned:
        if os.name == "nt":
            dirs = [{"name": d, "path": d} for d in _list_windows_drives()]
            return {"current": "", "parent": "", "is_drives": True, "dirs": dirs[:max_dirs]}
        cleaned = "/"
    elif os.name == "nt" and len(cleaned) == 2 and cleaned[0].isalpha() and cleaned[1] == ":":
        cleaned = cleaned + "\\"

    cand = Path(cleaned).expanduser()
    if cand != cand.parent and is_link_or_junction(cand):
        raise PermissionError(f"Refusing symlink or junction directory: {cleaned}")
    resolved = cand.resolve(strict=True)
    if not resolved.is_dir():
        raise NotADirectoryError(f"Not a directory: {cleaned}")
    if any(_paths_same_or_inside(resolved, fb) for fb in forbidden_dirs):
        raise PermissionError(f"Directory is protected: {resolved}")

    parent = "" if resolved == resolved.parent else str(resolved.parent)
    denied_lower = {str(n).lower() for n in denied_names}
    cap = max(1, min(1000, int(max_dirs)))

    entries: list[dict[str, str]] = []
    with os.scandir(resolved) as it:
        for ent in it:
            name = ent.name
            low = name.lower()
            if low in denied_lower:
                continue
            if os.name == "nt" and low in _WIN_SYSTEM_SKIP_DIRS:
                continue
            if not include_hidden and (name.startswith(".") or (os.name == "nt" and name.startswith("$"))):
                continue
            try:
                if not ent.is_dir(follow_symlinks=False):
                    continue
                if os.name == "nt" and not include_hidden:
                    st = ent.stat(follow_symlinks=False)
                    attrs = getattr(st, "st_file_attributes", 0)
                    # FILE_ATTRIBUTE_SYSTEM (0x4) | FILE_ATTRIBUTE_REPARSE_POINT (0x400)
                    if attrs & 0x4:
                        continue
            except OSError:
                continue
            child_path = Path(ent.path)
            if is_link_or_junction(child_path):
                continue
            try:
                child_res = child_path.resolve(strict=True)
            except OSError:
                continue
            if any(_paths_same_or_inside(child_res, fb) for fb in forbidden_dirs):
                continue
            entries.append({"name": name, "path": str(child_res)})

    entries.sort(key=lambda item: item["name"].lower())
    return {
        "current": str(resolved),
        "parent": parent,
        "is_drives": False,
        "dirs": entries[:cap],
    }


def get_extra_dirs(home: Path | None = None) -> tuple[Path, ...]:
    raw = get_setting("LAGK_EXTRA_DIRS", "", home=home)
    if not raw:
        return ()
    return tuple(Path(p.strip()).expanduser().resolve() for p in re.split(r"[;,]+", raw) if p.strip())


def get_bind_port(home: Path | None = None) -> int:
    try:
        port = int(get_setting("TASK_GATEWAY_PORT", "8787", home=home))
        if 1024 <= port <= 65535:
            return port
    except ValueError:
        pass
    return 8787


_SAFE_LAN_SUPERNETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)

DEFAULT_UI_LAN_CIDRS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)

_SAFE_UI_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


def is_safe_private_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is strictly inside loopback, RFC1918, Tailscale CGNAT (100.64/10), or IPv6 ULA."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in _SAFE_LAN_SUPERNETS)


def validate_bind_host(raw: str) -> str:
    """Validate TASK_GATEWAY_BIND_HOST (loopback, wildcard 0.0.0.0/::, or private/Tailscale IP literal only)."""
    if not isinstance(raw, str):
        raise ValueError("TASK_GATEWAY_BIND_HOST must be a string")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("TASK_GATEWAY_BIND_HOST must not contain control characters")
    cleaned = raw.strip()
    if not cleaned:
        return "127.0.0.1"
    low = cleaned.lower()
    if low == "localhost":
        return "127.0.0.1"
    if low in ("127.0.0.1", "::1", "0.0.0.0", "::"):
        return low
    cand = cleaned[1:-1] if (cleaned.startswith("[") and cleaned.endswith("]")) else cleaned
    try:
        addr = ipaddress.ip_address(cand)
    except ValueError as exc:
        raise ValueError(
            f"Invalid TASK_GATEWAY_BIND_HOST={raw!r} (expected 127.0.0.1, 0.0.0.0, ::, or a private/Tailscale IP literal)"
        ) from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not is_safe_private_ip(addr):
        raise ValueError(
            f"Refusing public/non-private TASK_GATEWAY_BIND_HOST={raw!r} "
            "(bind 127.0.0.1 with Tailscale Funnel / Cloudflare Tunnel, or 0.0.0.0 / a private LAN IP)"
        )
    return str(addr)


def parse_ui_allowed_cidrs(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse TASK_GATEWAY_UI_ALLOWED_CIDRS; fails closed on invalid or public/wildcard CIDRs."""
    if not isinstance(raw, str):
        raise ValueError("TASK_GATEWAY_UI_ALLOWED_CIDRS must be a string")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("TASK_GATEWAY_UI_ALLOWED_CIDRS must not contain control characters")
    tokens = [tok.strip() for tok in re.split(r"[,;\s]+", raw.strip()) if tok.strip()]
    if not tokens:
        return DEFAULT_UI_LAN_CIDRS
    out: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    seen: set[str] = set()
    for tok in tokens:
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR in TASK_GATEWAY_UI_ALLOWED_CIDRS: {tok!r}") from exc
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
            net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96), strict=False)
        if not any(net.version == sup.version and net.subnet_of(sup) for sup in _SAFE_LAN_SUPERNETS):
            raise ValueError(
                f"Refusing non-private or wildcard CIDR in TASK_GATEWAY_UI_ALLOWED_CIDRS: {tok!r} "
                "(allowed ranges: loopback, RFC1918, 100.64.0.0/10, fc00::/7)"
            )
        key = str(net)
        if key not in seen:
            seen.add(key)
            out.append(net)
    return tuple(out)


def parse_ui_allowed_hosts(raw: str) -> tuple[str, ...]:
    """Parse optional TASK_GATEWAY_UI_ALLOWED_HOSTS (comma/semicolon hostnames without scheme/port/wildcards)."""
    if not isinstance(raw, str):
        raise ValueError("TASK_GATEWAY_UI_ALLOWED_HOSTS must be a string")
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("TASK_GATEWAY_UI_ALLOWED_HOSTS must not contain control characters")
    tokens = [tok.strip() for tok in re.split(r"[,;\s]+", raw.strip()) if tok.strip()]
    out: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        low = tok.lower().rstrip(".")
        if not low or "*" in low or "/" in low or "@" in low or "://" in low:
            raise ValueError(f"Invalid hostname in TASK_GATEWAY_UI_ALLOWED_HOSTS: {tok!r}")
        if low.startswith("[") and low.endswith("]"):
            try:
                addr = ipaddress.ip_address(low[1:-1])
            except ValueError as exc:
                raise ValueError(f"Invalid IPv6 host in TASK_GATEWAY_UI_ALLOWED_HOSTS: {tok!r}") from exc
            if not is_safe_private_ip(addr):
                raise ValueError(f"Refusing non-private IP in TASK_GATEWAY_UI_ALLOWED_HOSTS: {tok!r}")
            norm = f"[{addr}]"
        elif ":" in low:
            raise ValueError(
                f"TASK_GATEWAY_UI_ALLOWED_HOSTS entries must omit ports (got {tok!r}); bind_port is enforced automatically"
            )
        else:
            try:
                addr = ipaddress.ip_address(low)
                if not is_safe_private_ip(addr):
                    raise ValueError(f"Refusing non-private IP in TASK_GATEWAY_UI_ALLOWED_HOSTS: {tok!r}")
                norm = str(addr)
            except ValueError as ip_exc:
                if "Refusing non-private IP" in str(ip_exc):
                    raise
                if not _SAFE_UI_HOSTNAME_RE.fullmatch(low):
                    raise ValueError(f"Invalid hostname in TASK_GATEWAY_UI_ALLOWED_HOSTS: {tok!r}") from ip_exc
                norm = low
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def get_ui_allow_lan(env_map: dict[str, str] | None = None, *, home: Path | None = None) -> bool:
    """Return True when opt-in LAN /ui access (TASK_GATEWAY_UI_ALLOW_LAN) is enabled."""
    return _get_bool_flag("TASK_GATEWAY_UI_ALLOW_LAN", env_map=env_map, home=home, default=False)


def get_bind_host(home: Path | None = None, *, env_map: dict[str, str] | None = None) -> str:
    """Resolve effective bind host: explicit TASK_GATEWAY_BIND_HOST > 0.0.0.0 (when UI_ALLOW_LAN=1) > 127.0.0.1."""
    env_val = os.environ.get("TASK_GATEWAY_BIND_HOST")
    if env_val is not None and env_val.strip() != "":
        return validate_bind_host(env_val)
    source = env_map if env_map is not None else parse_env_file(resolve_env_file(home))
    file_val = str(source.get("TASK_GATEWAY_BIND_HOST", "")).strip()
    if file_val:
        return validate_bind_host(file_val)
    if get_ui_allow_lan(env_map=source, home=home):
        return "0.0.0.0"
    return "127.0.0.1"


def get_probe_host(home: Path | None = None, *, env_map: dict[str, str] | None = None, bind_host: str = "") -> str:
    """Return local HTTP probe host reachable from this machine (127.0.0.1 for loopback/wildcard binds)."""
    bh = (bind_host or get_bind_host(home, env_map=env_map)).strip().lower()
    if bh in ("", "127.0.0.1", "0.0.0.0", "::", "::1", "localhost"):
        return "127.0.0.1"
    if ":" in bh and not bh.startswith("["):
        return f"[{bh}]"
    return bh


def _canonical_key(p: Path, *, already_resolved: bool = False) -> str:
    """Return a canonical normalized path key safe across Windows \\\\?\\, UNC, 8.3, and macOS APFS NFD."""
    if already_resolved:
        s = str(p)
    else:
        try:
            s = str(p.resolve(strict=False))
        except OSError:
            s = str(p)
    if os.name == "nt":
        if len(s) >= 8 and s[:4] == "\\\\?\\" and s[4:8].upper() == "UNC\\":
            s = "\\\\" + s[8:]
        elif s.startswith("\\\\?\\"):
            s = s[4:]
        s = os.path.normcase(os.path.normpath(s))
        drive, tail = os.path.splitdrive(s)
        if tail and tail != os.sep:
            s = drive + tail.rstrip(os.sep)
        elif not tail and drive.startswith("\\\\"):
            s = drive + os.sep
        return s
    s = os.path.normcase(os.path.normpath(s))
    if len(s) > 1:
        s = s.rstrip(os.sep)
    if sys.platform == "darwin":
        s = unicodedata.normalize("NFD", s).casefold()
    return s


def _canonical_same_or_inside(c_key: str, d_key: str) -> bool:
    """Return True iff canonical key `c_key` equals `d_key` or is a separator-bounded descendant."""
    if not c_key or not d_key:
        return False
    d_prefix = d_key if d_key.endswith(os.sep) else d_key + os.sep
    return c_key == d_key or c_key.startswith(d_prefix)


def _paths_same_or_inside(
    candidate: Path,
    excluded_dir: Path,
    *,
    candidate_resolved: bool = False,
    excluded_resolved: bool = False,
    excluded_key: str | None = None,
) -> bool:
    c_key = _canonical_key(candidate, already_resolved=candidate_resolved)
    d_key = (
        excluded_key
        if excluded_key is not None
        else _canonical_key(excluded_dir, already_resolved=excluded_resolved)
    )
    if _canonical_same_or_inside(c_key, d_key):
        return True
    if candidate_resolved and (excluded_resolved or excluded_key is not None):
        return False
    try:
        if candidate.exists() and excluded_dir.exists() and os.path.samefile(candidate, excluded_dir):
            return True
    except OSError:
        pass
    return False


def _is_same_file(a: Path, b: Path) -> bool:
    try:
        if a.exists() and b.exists() and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    try:
        return _canonical_key(a) == _canonical_key(b)
    except OSError:
        return False


def _clean_path_entry(raw_entry: str) -> str:
    entry = raw_entry.strip()
    if len(entry) >= 2 and entry[0] == '"' and entry[-1] == '"':
        entry = entry[1:-1].strip()
    else:
        entry = entry.strip('"').strip()
    return entry


_EXEC_CACHE_TTL_S = 60.0
_EXEC_NEG_CACHE_TTL_S = 15.0
_EXEC_CACHE_LOCK = threading.Lock()
_EXEC_CACHE: dict[tuple[Any, ...], tuple[float, str | None]] = {}


def clear_executable_cache() -> None:
    """Clear cached PATH executable lookups (used by tests or PATH/config updates)."""
    with _EXEC_CACHE_LOCK:
        _EXEC_CACHE.clear()


def find_executable_safe(
    names: tuple[str, ...],
    *,
    exclude_dirs: tuple[Path, ...] = (),
    exclude_files: tuple[Path, ...] = (),
    bypass_negative_cache: bool = False,
) -> str | None:
    """Resolve an executable strictly from PATH, excluding CWD, quoted traps, and excluded dirs/files."""
    names_key = tuple(names)
    canon_exclude_dirs = tuple(_canonical_key(Path(d)) for d in exclude_dirs)
    canon_exclude_files = tuple(_canonical_key(Path(f)) for f in exclude_files)
    path_env = os.environ.get("PATH", "")
    pathext_env = os.environ.get("PATHEXT", "")
    cache_key = (names_key, canon_exclude_dirs, canon_exclude_files, path_env, pathext_env)

    now = time.monotonic()
    with _EXEC_CACHE_LOCK:
        cached = _EXEC_CACHE.get(cache_key)
    if cached is not None:
        cached_at, cached_path = cached
        if cached_path is None:
            if not bypass_negative_cache and (now - cached_at) < _EXEC_NEG_CACHE_TTL_S:
                return None
        elif (now - cached_at) < _EXEC_CACHE_TTL_S:
            try:
                st = os.lstat(cached_path)
                if (
                    stat.S_ISREG(st.st_mode)
                    and not is_stat_link_or_junction(st)
                    and (os.name == "nt" or os.access(cached_path, os.X_OK))
                ):
                    return cached_path
            except OSError:
                pass
        with _EXEC_CACHE_LOCK:
            if _EXEC_CACHE.get(cache_key) == cached:
                _EXEC_CACHE.pop(cache_key, None)

    norm_exclude_dirs: list[tuple[Path, str]] = []
    for d in exclude_dirs:
        try:
            d_res = d.resolve()
        except OSError:
            d_res = d
        # Never exclude whole drives, '/', or user-home ancestors from PATH lookup,
        # otherwise system tools (powershell, git, node, python, rg) become unfindable.
        if is_broad_root_dir(d_res):
            continue
        norm_exclude_dirs.append((d_res, _canonical_key(d_res, already_resolved=True)))

    norm_exclude_files: list[Path] = list(exclude_files)

    resolved_hit: str | None = None
    for raw_entry in path_env.split(os.pathsep):
        entry = _clean_path_entry(raw_entry)
        if not entry or entry in (".", "./", ".\\"):
            continue
        ep = Path(entry)
        if not ep.is_absolute():
            continue
        if any(
            _paths_same_or_inside(ep, ed, excluded_resolved=True, excluded_key=ed_key)
            for ed, ed_key in norm_exclude_dirs
        ):
            continue
        for name in names_key:
            cand = ep / name
            try:
                if not cand.is_file():
                    continue
                if os.name != "nt" and not os.access(cand, os.X_OK):
                    continue
                cand_res = cand.resolve()
            except OSError:
                continue
            if any(
                _paths_same_or_inside(cand_res, ed, candidate_resolved=True, excluded_resolved=True, excluded_key=ed_key)
                or _paths_same_or_inside(cand, ed, excluded_resolved=True, excluded_key=ed_key)
                for ed, ed_key in norm_exclude_dirs
            ):
                continue
            if any(_is_same_file(cand, ef) or _is_same_file(cand_res, ef) for ef in norm_exclude_files):
                continue
            resolved_hit = str(cand_res)
            break
        if resolved_hit is not None:
            break

    with _EXEC_CACHE_LOCK:
        if len(_EXEC_CACHE) >= 128:
            _EXEC_CACHE.clear()
        _EXEC_CACHE[cache_key] = (time.monotonic(), resolved_hit)
    return resolved_hit


_RG_DISCOVERY_LOCK = threading.Lock()
_RG_DISCOVERY_CACHE: dict[tuple[str, ...], str] = {}
_RG_NEG_CACHE_TTL_S = 15.0
_RG_NEG_DISCOVERY_CACHE: dict[tuple[str, ...], tuple[float, tuple[tuple[str, int, bool], ...]]] = {}


def clear_rg_discovery_cache() -> None:
    """Clear cached ripgrep binary resolution (used by tests or PATH updates)."""
    with _RG_DISCOVERY_LOCK:
        _RG_DISCOVERY_CACHE.clear()
        _RG_NEG_DISCOVERY_CACHE.clear()


def _snapshot_rg_path_dirs(path_env: str, shim_dir: Path | None) -> tuple[tuple[str, int, bool], ...]:
    """Snapshot PATH directories (mtime_ns, is_recently_created) to invalidate rg negative cache on live installs."""
    shim_key = _canonical_key(shim_dir) if shim_dir is not None else ""
    now_ns = time.time_ns()
    snaps: list[tuple[str, int, bool]] = []
    seen: set[str] = set()
    for raw_entry in path_env.split(os.pathsep):
        entry = _clean_path_entry(raw_entry)
        if not entry or entry in (".", "./", ".\\"):
            continue
        ep = Path(entry)
        if not ep.is_absolute():
            continue
        if shim_key and _canonical_same_or_inside(_canonical_key(ep), shim_key):
            continue
        norm_entry = os.path.normcase(entry)
        if norm_entry in seen:
            continue
        seen.add(norm_entry)
        try:
            st = os.stat(entry)
            mtime_ns = int(st.st_mtime_ns)
            is_fresh = abs(now_ns - mtime_ns) < 1_000_000_000
            snaps.append((entry, mtime_ns, is_fresh))
        except OSError:
            snaps.append((entry, -1, False))
    return tuple(snaps)


def _rg_neg_snapshot_still_valid(snaps: tuple[tuple[str, int, bool], ...], explicit_rg: str) -> bool:
    if explicit_rg:
        try:
            if os.path.lexists(explicit_rg):
                return False
        except OSError:
            pass
    rg_names = ("rg.exe", "rg") if os.name == "nt" else ("rg",)
    for d, old_mtime_ns, was_fresh in snaps:
        try:
            st = os.stat(d)
            cur_mtime_ns = int(st.st_mtime_ns)
        except OSError:
            cur_mtime_ns = -1
        if cur_mtime_ns != old_mtime_ns:
            return False
        if was_fresh and cur_mtime_ns != -1:
            for nm in rg_names:
                if os.path.lexists(os.path.join(d, nm)):
                    return False
    return True


def _iter_common_rg_fallbacks():
    """Yield explicit non-wildcard local ripgrep (`rg` / `rg.exe`) install locations."""
    home = Path.home()
    if os.name != "nt":
        for cand in (
            home / ".local/bin/rg",
            home / ".cargo/bin/rg",
            Path("/opt/homebrew/bin/rg"),
            Path("/usr/local/bin/rg"),
            Path("/usr/bin/rg"),
        ):
            yield cand
        return

    la = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData/Local"))
    pf = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    pd = Path(os.environ.get("ProgramData") or r"C:\ProgramData")
    vsc_sub = Path("resources/app/node_modules/@vscode/ripgrep/bin/rg.exe")

    for fixed in (
        home / ".local/bin/rg.exe",
        home / ".cargo/bin/rg.exe",
        pd / "chocolatey/bin/rg.exe",
        pf / "ripgrep/rg.exe",
        pf / "Git/usr/bin/rg.exe",
        pf / "Git/mingw64/bin/rg.exe",
        pf / "Microsoft VS Code" / vsc_sub,
        pf / "Cursor" / vsc_sub,
        la / "Programs/Git/usr/bin/rg.exe",
        la / "Programs/Git/mingw64/bin/rg.exe",
        la / "Programs/Microsoft VS Code" / vsc_sub,
        la / "Programs/Microsoft VS Code Insiders" / vsc_sub,
        la / "Programs/Cursor" / vsc_sub,
    ):
        yield fixed


def find_real_rg(shim_dir: Path | None = None, bypass_negative_cache: bool = False) -> str | None:
    """Locate the real ripgrep binary while strictly skipping our own shim_dir/binary."""
    path_env = os.environ.get("PATH", "")
    explicit_raw = os.environ.get("LAGK_REAL_RG_PATH", "")
    cache_key = (
        str(shim_dir) if shim_dir is not None else "",
        explicit_raw,
        path_env,
        str(Path.home()),
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramData", ""),
    )
    with _RG_DISCOVERY_LOCK:
        cached_p = _RG_DISCOVERY_CACHE.get(cache_key)
        neg_entry = _RG_NEG_DISCOVERY_CACHE.get(cache_key) if cached_p is None else None
    if cached_p is not None:
        try:
            st = os.lstat(cached_p)
            if (
                stat.S_ISREG(st.st_mode)
                and not is_stat_link_or_junction(st)
                and (os.name == "nt" or os.access(cached_p, os.X_OK))
            ):
                return cached_p
        except OSError:
            pass
        with _RG_DISCOVERY_LOCK:
            _RG_DISCOVERY_CACHE.pop(cache_key, None)
    elif neg_entry is not None and not bypass_negative_cache:
        neg_ts, dir_snaps = neg_entry
        if (time.monotonic() - neg_ts) < _RG_NEG_CACHE_TTL_S:
            if _rg_neg_snapshot_still_valid(dir_snaps, _clean_path_entry(explicit_raw)):
                return None
        with _RG_DISCOVERY_LOCK:
            if _RG_NEG_DISCOVERY_CACHE.get(cache_key) == neg_entry:
                _RG_NEG_DISCOVERY_CACHE.pop(cache_key, None)

    resolved = _find_real_rg_uncached(shim_dir)
    if resolved is not None:
        with _RG_DISCOVERY_LOCK:
            if len(_RG_DISCOVERY_CACHE) >= 32:
                _RG_DISCOVERY_CACHE.clear()
            _RG_DISCOVERY_CACHE[cache_key] = resolved
            _RG_NEG_DISCOVERY_CACHE.pop(cache_key, None)
    else:
        dir_snaps = _snapshot_rg_path_dirs(path_env, shim_dir)
        with _RG_DISCOVERY_LOCK:
            if len(_RG_NEG_DISCOVERY_CACHE) >= 32:
                _RG_NEG_DISCOVERY_CACHE.clear()
            _RG_NEG_DISCOVERY_CACHE[cache_key] = (time.monotonic(), dir_snaps)
    return resolved


def _find_real_rg_uncached(shim_dir: Path | None = None) -> str | None:
    names = ("rg.exe", "rg") if os.name == "nt" else ("rg",)
    exclude_dirs: tuple[Path, ...] = ()
    shim_files: list[Path] = []
    if shim_dir is not None:
        try:
            sdir = shim_dir.resolve()
        except OSError:
            sdir = shim_dir
        exclude_dirs = (sdir,)
        for nm in ("rg.exe", "rg"):
            cand_shim = sdir / nm
            if cand_shim.exists():
                shim_files.append(cand_shim)

    def _is_shim(cand: Path) -> bool:
        if not exclude_dirs and not shim_files:
            return False
        if any(_is_same_file(cand, sf) for sf in shim_files):
            return True
        if any(_paths_same_or_inside(cand, ed) for ed in exclude_dirs):
            return True
        return False

    explicit = _clean_path_entry(os.environ.get("LAGK_REAL_RG_PATH", ""))
    if explicit:
        exp_path = Path(explicit)
        if exp_path.is_file() and not _is_shim(exp_path):
            return str(exp_path.resolve())

    found_in_path = find_executable_safe(
        names,
        exclude_dirs=exclude_dirs,
        exclude_files=tuple(shim_files),
        bypass_negative_cache=True,
    )
    if found_in_path:
        return found_in_path

    cleaned_dirs: list[str] = []
    for raw_entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = _clean_path_entry(raw_entry)
        if not entry or entry in (".", "./", ".\\"):
            continue
        ep = Path(entry)
        if not ep.is_absolute():
            continue
        if any(_paths_same_or_inside(ep, ed) for ed in exclude_dirs):
            continue
        cleaned_dirs.append(entry)
    if cleaned_dirs:
        which_rg = shutil.which("rg", path=os.pathsep.join(cleaned_dirs))
        if which_rg:
            wp = Path(which_rg)
            try:
                if wp.is_file() and not _is_shim(wp):
                    return str(wp.resolve())
            except OSError:
                pass

    for fallback in _iter_common_rg_fallbacks():
        try:
            if is_link_or_junction(fallback):
                continue
            if not fallback.is_file():
                continue
            if os.name != "nt" and not os.access(fallback, os.X_OK):
                continue
            if _is_shim(fallback):
                continue
            return str(fallback.resolve())
        except OSError:
            continue
    return None


PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")

URI_SECRET_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|https?|sftp|ssh|socks5h?|wss?)://[^:\s/@\"'<>]+:)"
    r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\]@)([^@/\s\"'<>]{4,})(@)"
)

# Mathematically complete per-pattern literal anchor table:
# Tuple: (compiled_regex, case_insensitive, all_of_literals, any_of_literals, extra_any_chars_in_raw)
# Every entry is gated ONLY on mandatory literal substrings provably present in EVERY match.
_SECRET_PATTERN_SPECS: tuple[
    tuple[re.Pattern[str], bool, tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...
] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        False,
        ("-----BEGIN ", "-----END "),
        (),
        (),
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        False,
        ("-----BEGIN ",),
        (),
        (),
    ),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{20,}"),
        True,
        ("bearer",),
        (),
        (),
    ),
    (
        re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
        False,
        ("eyJ",),
        (),
        (),
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b|AIzaSy[0-9A-Za-z_\-]{20,}"),
        False,
        ("AIza",),
        (),
        (),
    ),
    (
        re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
        False,
        (),
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
        (),
    ),
    (
        re.compile(
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
            r"github_pat_(?:(?=[A-Za-z0-9_]{0,20}[A-Z])|(?=[a-z0-9]{20,})(?=[a-z0-9]{0,19}[0-9]))[A-Za-z0-9_]{20,}"
        ),
        False,
        ("github_pat_",),
        (),
        (),
    ),
    (
        re.compile(
            r"\bsk-(?:proj|ant|svcacct|live|test)?[A-Za-z0-9_\-]{20,}\b|"
            r"sk-(?:proj|ant|svcacct|live|test)-(?:(?=[A-Za-z0-9_\-]{0,20}[A-Z])|(?=[a-z0-9]{20,})(?=[a-z0-9]{0,19}[0-9]))[A-Za-z0-9_\-]{20,}"
        ),
        False,
        ("sk-",),
        (),
        (),
    ),
    (
        re.compile(r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
        False,
        (),
        ("k_live_", "k_test_"),
        (),
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|(?:AKIA|ASIA)(?=[0-9A-Z]{0,15}[0-9])[0-9A-Z]{16}"),
        False,
        (),
        ("AKIA", "ASIA"),
        (),
    ),
    (
        re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
        False,
        ("xox",),
        (),
        (),
    ),
    (
        re.compile(r"lagk_(?:at|rt|cs)_[0-9a-f]{40,}"),
        False,
        ("lagk_",),
        (),
        (),
    ),
    (
        re.compile(r"LOCAL_SHELL_MCP_[A-Z0-9_]+=(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\s|$))\S+"),
        False,
        ("LOCAL_SHELL_MCP_", "="),
        (),
        (),
    ),
    (
        re.compile(r"TASK_GATEWAY_TOKEN=(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\s|$))\S+"),
        False,
        ("TASK_GATEWAY_TOKEN=",),
        (),
        (),
    ),
    # Browser / HTTP session credentials
    (
        re.compile(
            r"(?i)\b(?:Set-Cookie|Cookie)\b(?:\\?[\"'])?\s*:\s*(?:\\?[\"'])?"
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\\?[\"']|[}\r\n]|$))(?:(?!\\[\"'])[^\r\n\"']){6,}"
        ),
        True,
        ("cookie",),
        (),
        (":",),
    ),
    (
        re.compile(
            r"__Secure-[13]PSID(?:TS|CC)?(?:\\?[\"'])?\s*[=:]\s*(?:\\?[\"'])?"
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\\?[\"']|[\s;,}\r\n]|$))(?:(?!\\[\"'])[^\s;\"',}\r\n]){8,}"
        ),
        False,
        ("__Secure-",),
        (),
        (),
    ),
    (
        re.compile(
            r"(?i)\bAuthorization(?:\\?[\"'])?\s*:\s*(?:\\?[\"'])?Basic\s+"
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\\?[\"']|[\s}\r\n]|$))[A-Za-z0-9+/=]{8,}"
        ),
        True,
        ("authorization", "basic"),
        (),
        (":",),
    ),
    (
        re.compile(
            r"(?i)\bx-api-key(?:\\?[\"'])?\s*:\s*(?:\\?[\"'])?"
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\\?[\"']|[\s,;}\r\n]|$))(?:(?!\\[\"'])[^\s\"',;}{\r\n]){8,}"
        ),
        True,
        ("x-api-key",),
        (),
        (":",),
    ),
    # Cloud / DevOps / package registry tokens
    (
        re.compile(
            r"(?i)\b(?:AWS_SECRET_ACCESS_KEY|CF_API_TOKEN|CLOUDFLARE_API_TOKEN)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?"
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\\?[\"']|[\s,;}\r\n]|$))(?:(?!\\[\"'])[^\s\"',;}{\r\n]){8,}"
        ),
        True,
        (),
        ("aws_secret_access_key", "cf_api_token", "cloudflare_api_token"),
        ("=", ":"),
    ),
    (
        re.compile(r"tskey-(?:auth|api|client)-[A-Za-z0-9_\-]{12,}"),
        False,
        ("tskey-",),
        (),
        (),
    ),
    (
        re.compile(
            r"\bhf_[A-Za-z0-9]{20,}\b|"
            r"hf_(?=[A-Za-z0-9]{0,20}[A-Z])(?=[A-Za-z0-9]{0,20}[a-z0-9])[A-Za-z0-9]{20,}"
        ),
        False,
        ("hf_",),
        (),
        (),
    ),
    (
        re.compile(r"glpat-[A-Za-z0-9_\-]{16,}"),
        False,
        ("glpat-",),
        (),
        (),
    ),
    (
        re.compile(
            r"\bgsk_[A-Za-z0-9]{20,}\b|"
            r"gsk_(?=[A-Za-z0-9]{0,20}[A-Z])(?=[A-Za-z0-9]{0,20}[a-z0-9])[A-Za-z0-9]{20,}"
        ),
        False,
        ("gsk_",),
        (),
        (),
    ),
    (
        re.compile(
            r"\bwhsec_[A-Za-z0-9_\-]{20,}\b|"
            r"whsec_(?=[A-Za-z0-9]{0,20}[A-Z0-9])[A-Za-z0-9]{20,}"
        ),
        False,
        ("whsec_",),
        (),
        (),
    ),
    (
        re.compile(r"pypi-AgEI[A-Za-z0-9_\-]{20,}"),
        False,
        ("pypi-AgEI",),
        (),
        (),
    ),
    (
        re.compile(
            r"\bnpm_[A-Za-z0-9]{20,}\b|"
            r"npm_(?=[A-Za-z0-9]{0,20}[A-Z])(?=[A-Za-z0-9]{0,20}[a-z0-9])[A-Za-z0-9]{20,}"
        ),
        False,
        ("npm_",),
        (),
        (),
    ),
    # Secret webhook URLs & credential query params
    (
        re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]{16,}"),
        False,
        ("slack.com/services/",),
        (),
        (),
    ),
    (
        re.compile(r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,}/[A-Za-z0-9_\-]{20,}"),
        False,
        ("/api/webhooks/", "discord"),
        (),
        (),
    ),
    (
        re.compile(r"https://api\.telegram\.org/bot[0-9]{6,}:[A-Za-z0-9_\-]{20,}[^\s\"'<>]*"),
        False,
        ("api.telegram.org/bot",),
        (),
        (),
    ),
    (
        re.compile(
            r"(?i)[?&](?:token|api_key|apikey|access_token|sig)="
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:[&\s\"'<>#]|$))[^\s&\"'<>#]{8,}"
        ),
        True,
        (),
        ("token=", "api_key=", "apikey=", "sig="),
        ("?", "&"),
    ),
    # Generic env / JSON / YAML secret assignments
    (
        re.compile(
            r"(?i)\b[A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|PASSWD|ACCESS_TOKEN|REFRESH_TOKEN|PRIVATE_KEY)\b(?:\\?[\"'])?\s*[:=]\s*"
            r"(?:\\?[\"'](?!\[REDACTED(?:_[A-Z0-9_]+)?\]\\?[\"'])(?:(?!\\[\"'])[^\s\"'\r\n]){12,}\\?[\"']|"
            r"(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?:\\?[\"']|[\s,;}\]\r\n]|$))(?:(?!\\[\"'])[^\s\"',;}{)(\r\n]){12,})"
        ),
        True,
        (),
        ("key", "secret", "pass", "token"),
        ("=", ":"),
    ),
)

SECRET_PATTERNS = [spec[0] for spec in _SECRET_PATTERN_SPECS]


def _anchor_matches(
    raw: str,
    low: str,
    is_ci: bool,
    all_of: tuple[str, ...],
    any_of: tuple[str, ...],
    extra_any_raw: tuple[str, ...],
) -> bool:
    if extra_any_raw and not any(ch in raw for ch in extra_any_raw):
        return False
    hay = low if is_ci else raw
    if all_of and not all(lit in hay for lit in all_of):
        return False
    if any_of and not any(lit in hay for lit in any_of):
        return False
    return True


def has_raw_secret(text: str, extra_secrets: Sequence[str] = ()) -> bool:
    """Return True if text contains any unredacted secret pattern or live extra secret.

    Matches regexes and exact extra_secrets substrings directly so embedding literal
    '[REDACTED' elsewhere in text can never bypass detection.
    """
    if not text:
        return False
    for tok in extra_secrets:
        if tok and len(tok) >= 12 and tok in text:
            return True
    if "://" in text and "@" in text and URI_SECRET_RE.search(text) is not None:
        return True
    low: str | None = None
    for pat, is_ci, all_of, any_of, extra_any_raw in _SECRET_PATTERN_SPECS:
        if is_ci and low is None:
            low = text.lower() if text.isascii() else text.casefold()
        if _anchor_matches(text, low or "", is_ci, all_of, any_of, extra_any_raw):
            if pat.search(text) is not None:
                return True
    return False


def redact_secrets(text: str, extra_tokens: Sequence[str] = ()) -> str:
    if not text:
        return ""
    out = text
    for tok in extra_tokens:
        if tok and len(tok) >= 12 and tok in out:
            out = out.replace(tok, "[REDACTED_GATEWAY_TOKEN]")
    if "://" in out and "@" in out:
        out = URI_SECRET_RE.sub(r"\1[REDACTED_SECRET]\3", out)
    low: str | None = None
    for pat, is_ci, all_of, any_of, extra_any_raw in _SECRET_PATTERN_SPECS:
        if is_ci and low is None:
            low = out.lower() if out.isascii() else out.casefold()
        if _anchor_matches(out, low or "", is_ci, all_of, any_of, extra_any_raw):
            out = pat.sub("[REDACTED_SECRET]", out)
    return out
