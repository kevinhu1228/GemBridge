#!/usr/bin/env python3
"""
MCP Hub Discovery, Preset, Shim-Resolution, and Validation Layer (`gateway/mcp_discovery.py`).

Zero third-party dependencies (Python 3.11+ stdlib only).

Capabilities:
- Validation & naming rules (`validate_server_name`, `sanitize_server_name`,
  `make_exposed_tool_name`, `is_forbidden_env_key`).
- Owner-only atomic JSON persistence (`_tighten_file_acl`, `_atomic_write_json`),
  canonical path & symlink/junction guards, and JSONC/TOML lenient loaders.
- Safe Windows `.cmd`/`.bat` shim resolution bypassing `cmd.exe` (CVE-2024-24576 / BatBadBut
  mitigation) via direct Node.js `.js` or native `.exe` resolution and strict metacharacter
  rejection on non-Node batch fallbacks.
- Multi-client stdio MCP auto-discovery (Claude Desktop, Claude Code, Cursor, Antigravity,
  Gemini CLI, VS Code, Windsurf, Codex CLI) returning metadata ONLY (never raw env values).
- Fast loopback Chrome CDP `:9222` probe and 5 curated opt-in desktop/browser MCP presets.
- Server entry, cached tool, read-only gate, config fingerprint, media size, and text
  truncation helpers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import socket
import sys
import tempfile
import tomllib
from typing import Any, Iterable, Sequence

from . import config as cfg
from .hub.net_guard import (
    VALID_TRANSPORTS,
    redact_url_secrets,
    validate_http_headers,
    validate_http_url,
)

log = logging.getLogger("gembridge.mcp_discovery")

# ---------------------------------------------------------------------------
# Constants & Validation Rules
# ---------------------------------------------------------------------------


def _resolve_hub_client_version() -> str:
    try:
        from . import __version__ as _pkg_version

        if isinstance(_pkg_version, str) and _pkg_version.strip():
            return _pkg_version.strip()
    except Exception:
        pass
    try:
        import gateway as _gw_pkg

        ver = getattr(_gw_pkg, "__version__", "")
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    except Exception:
        pass
    return "0.13.1"


HUB_CONFIG_FILENAME = "mcp_hub.json"
HUB_CLIENT_NAME = "gembridge-hub"
HUB_CLIENT_VERSION = _resolve_hub_client_version()
HUB_MCP_PROTOCOL_VERSION = "2025-03-26"

SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")
EXPOSED_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
RESERVED_SERVER_PREFIXES = (
    "workspace",
    "files",
    "exec",
    "job",
    "shell",
    "proc",
    "local",
    "mcp_hub",
)
NEVER_PASSTHROUGH_ENV_PREFIXES = (
    "TASK_GATEWAY_TOKEN",
    "LOCAL_SHELL_MCP_",
    "LAGK_ENV_FILE",
)
VALID_MODES = ("direct", "catalog")

MAX_MEDIA_PAYLOAD_BYTES = 4 * 1024 * 1024  # 4 MiB cap on bridged image/audio payloads
MAX_BRIDGED_TEXT_CHARS = 48_000  # 48 KB per text block budget for web AI context safety
MAX_BRIDGED_TOTAL_TEXT_CHARS = 64_000  # 64 KB total text budget across blocks
MAX_CMD_SHIM_READ_BYTES = 64 * 1024
MAX_DISCOVERY_FILE_BYTES = 2 * 1024 * 1024
MAX_CACHED_TOOLS_PER_SERVER = 500

CHROME_CDP_HOST = "127.0.0.1"
CHROME_CDP_PORT = 9222
CHROME_CDP_PROBE_TIMEOUT_SEC = 0.15

_CMD_FORBIDDEN_CHARS_RE = re.compile(r'[&|<>^%!"\'()\r\n\x00]')
_WIN_SET_RE = re.compile(r'^\s*set\s+(?:"([^"=]+)=([^"]*)"|([A-Za-z0-9_]+)=(.*))\s*$', re.IGNORECASE)
_WIN_NODE_EXEC_RE = re.compile(
    r'(?:^|[&\s])(?:"([^"]*(?:node(?:_exe|\.exe)?|_prog)[^"]*)"|(node(?:\.exe)?))\s+(.*?)\s+%\*\s*$',
    re.IGNORECASE,
)
_WIN_DIRECT_EXE_RE = re.compile(r'(?:^|[&\s])"([^"]+\.exe)"(?:\s+(.*?))?\s+%\*\s*$', re.IGNORECASE)
_WIN_NODE_MODULES_JS_RE = re.compile(r'node_modules[\\/][^"\'\r\n]+?\.(?:mjs|cjs|js)', re.IGNORECASE)
_WIN_VAR_REF_RE = re.compile(r"%([A-Za-z0-9_]+)%")

# ---------------------------------------------------------------------------
# Helpers: Security, Validation, Permissions, Lenient Loaders
# ---------------------------------------------------------------------------


def is_forbidden_env_key(key: str) -> bool:
    ku = (key or "").strip().upper()
    if not ku:
        return True
    return any(ku.startswith(prefix) for prefix in NEVER_PASSTHROUGH_ENV_PREFIXES)


def validate_server_name(name: str) -> str:
    """Validate an MCP Hub server identifier against regex and reserved prefixes."""
    if not isinstance(name, str):
        raise ValueError("Server name must be a string")
    cleaned = name.strip()
    if not SERVER_NAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid server name {name!r}: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,31}}$"
        )
    lower = cleaned.lower()
    for prefix in RESERVED_SERVER_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or lower.startswith(prefix + "-"):
            raise ValueError(
                f"Server name {cleaned!r} uses reserved prefix {prefix!r}"
            )
    return cleaned


def sanitize_server_name(raw_name: str) -> str:
    """Derive a valid hub server name from an arbitrary external client server key."""
    s = re.sub(r"[^a-zA-Z0-9_-]+", "_", (raw_name or "").strip()).strip("_-")
    if not s or not s[0].isalnum():
        s = f"srv_{s}" if s else "srv"
    s = s[:32]
    lower = s.lower()
    for prefix in RESERVED_SERVER_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or lower.startswith(prefix + "-"):
            s = f"mcp_{s}"[:32]
            break
    if not SERVER_NAME_RE.fullmatch(s):
        digest = hashlib.sha256((raw_name or "srv").encode("utf-8")).hexdigest()[:8]
        s = f"srv_{digest}"
    return validate_server_name(s)


def make_exposed_tool_name(server_name: str, raw_tool_name: str) -> str:
    """Build a valid ^[A-Za-z0-9_-]{1,64}$ exposed MCP tool name `<server>__<tool>`."""
    sanitized = re.sub(r"[^A-Za-z0-9_-]+", "_", (raw_tool_name or "").strip())
    if not sanitized:
        sanitized = "tool"
    candidate = f"{server_name}__{sanitized}"
    if (
        sanitized == raw_tool_name
        and len(candidate) <= 64
        and EXPOSED_TOOL_NAME_RE.fullmatch(candidate)
    ):
        return candidate
    short_hash = hashlib.sha256(f"{server_name}\0{raw_tool_name}".encode("utf-8")).hexdigest()[:8]
    max_prefix = 64 - 1 - len(short_hash)
    prefix = candidate[:max_prefix].rstrip("_-")
    if not prefix:
        prefix = f"{server_name[: max_prefix - 1]}_t"
    result = f"{prefix}_{short_hash}"
    if len(result) > 64:
        result = f"{result[: 64 - 1 - len(short_hash)]}_{short_hash}"
    return result


def _tighten_file_acl(path: Path) -> None:
    """Restrict file permissions to owner-only (reusing cached parent inheritance on Windows)."""
    if callable(getattr(cfg, "tighten_file_acl", None)):
        try:
            if os.name == "nt" and callable(getattr(cfg, "is_owner_only_dir_cached", None)):
                if not cfg.is_owner_only_dir_cached(path.parent):
                    cfg.tighten_file_acl(path.parent, is_dir=True)
            ok, err = cfg.tighten_file_acl(path, is_dir=False, skip_if_parent_inherited=True)
            if not ok and err:
                log.warning("Failed to apply owner-only ACL on %s: %s", path.name, err)
            return
        except Exception as exc:
            log.warning("Failed to apply owner-only ACL on %s: %s", path.name, exc)
            return
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            log.warning("Failed to chmod 0o600 on %s: %s", path.name, exc)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with owner-only ACL applied before os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        _tighten_file_acl(tmp_path)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _canonical_path_key(path: Path) -> str:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    return os.path.normcase(str(resolved))


def _is_symlink_or_junction(path: Path) -> bool:
    if callable(getattr(cfg, "is_link_or_junction", None)):
        try:
            return bool(cfg.is_link_or_junction(path))
        except Exception:
            pass
    try:
        if path.is_symlink():
            return True
        if os.name == "nt":
            is_junc = getattr(path, "is_junction", None)
            if callable(is_junc) and is_junc():
                return True
            st = os.lstat(path)
            tag = getattr(st, "st_reparse_tag", 0)
            if tag in (0xA0000003, 0xA000000C):
                return True
    except OSError:
        return False
    return False


def _strip_jsonc(raw: str) -> str:
    """Strip // comments, /* */ comments, and trailing commas while preserving strings."""
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in ("\r", "\n"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1

    # String-aware trailing-comma stripping (never mutates ",}" or ",]" inside JSON strings)
    no_comments = "".join(out)
    cleaned: list[str] = []
    i = 0
    m = len(no_comments)
    in_str = False
    esc = False
    while i < m:
        ch = no_comments[i]
        if in_str:
            cleaned.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in (" ", "\t", "\r", "\n"):
                j += 1
            if j < m and no_comments[j] in ("}", "]"):
                i += 1
                continue
        cleaned.append(ch)
        i += 1
    return "".join(cleaned)


def _load_json_lenient(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
        if st.st_size > MAX_DISCOVERY_FILE_BYTES:
            return None
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        try:
            obj = json.loads(_strip_jsonc(raw))
        except json.JSONDecodeError:
            return None
    return obj if isinstance(obj, dict) else None


def _load_toml_safe(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
        if st.st_size > MAX_DISCOVERY_FILE_BYTES:
            return None
        raw_bytes = path.read_bytes()
    except OSError:
        return None
    try:
        text = raw_bytes.decode("utf-8-sig", errors="strict")
        obj = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _load_discovery_doc(path: Path) -> dict[str, Any] | None:
    if path.suffix.lower() == ".toml":
        return _load_toml_safe(path)
    return _load_json_lenient(path)


def _truncate_bridged_text(text: str, max_chars: int) -> str:
    """Truncate bridged text output to `max_chars` with a clear GemBridge Hub suffix."""
    if not text:
        return ""
    if max_chars <= 0:
        return f"[truncated {len(text)} chars by GemBridge Hub]"
    if len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    suffix = f"\n[truncated {omitted} chars by GemBridge Hub]"
    if len(suffix) >= max_chars:
        return f"[truncated {len(text)} chars by GemBridge Hub]"
    keep = max_chars - len(suffix)
    omitted = len(text) - keep
    suffix = f"\n[truncated {omitted} chars by GemBridge Hub]"
    while keep > 0 and keep + len(suffix) > max_chars:
        keep -= 1
        omitted = len(text) - keep
        suffix = f"\n[truncated {omitted} chars by GemBridge Hub]"
    return text[:keep] + suffix


# ---------------------------------------------------------------------------
# Safe Windows .cmd/.bat Shim Launcher (BatBadBut CVE-2024-24576 Mitigation)
# ---------------------------------------------------------------------------


def _expand_batch_vars(text: str, dp0: Path, vars_map: dict[str, str]) -> str:
    dp0_str = str(dp0)
    dp0_sep = dp0_str if dp0_str.endswith(("\\", "/")) else (dp0_str + os.sep)
    out = re.sub(r"%~dp0[\\/]+", lambda _: dp0_sep, text, flags=re.IGNORECASE)
    out = re.sub(r"%~dp0", lambda _: dp0_sep, out, flags=re.IGNORECASE)
    out = re.sub(r"%dp0%[\\/]+", lambda _: dp0_sep, out, flags=re.IGNORECASE)
    out = re.sub(r"%dp0%", lambda _: dp0_sep, out, flags=re.IGNORECASE)

    for _ in range(4):
        changed = False

        def _repl(match: re.Match[str]) -> str:
            nonlocal changed
            key = match.group(1).upper()
            if key in vars_map:
                changed = True
                return vars_map[key]
            return match.group(0)

        out = _WIN_VAR_REF_RE.sub(_repl, out)
        if not changed:
            break
    if os.name != "nt" and "\\" in out:
        out = out.replace("\\", "/")
    return out


def _split_batch_tokens(segment: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(segment)
    while i < n:
        while i < n and segment[i].isspace():
            i += 1
        if i >= n:
            break
        if segment[i] == '"':
            i += 1
            start = i
            while i < n and segment[i] != '"':
                i += 1
            tokens.append(segment[start:i])
            if i < n and segment[i] == '"':
                i += 1
        else:
            start = i
            while i < n and not segment[i].isspace():
                i += 1
            tokens.append(segment[start:i])
    return tokens


def _locate_node_exe(dp0: Path, search_path: str) -> str | None:
    local_node = dp0 / "node.exe"
    if local_node.is_file():
        return str(local_node.resolve())
    found = shutil.which("node.exe", path=search_path) or shutil.which("node", path=search_path)
    return str(Path(found).resolve()) if found else None


def _resolve_windows_cmd_shim(
    shim_path: Path,
    args: Sequence[str],
    *,
    search_path: str,
) -> list[str]:
    """
    Resolve a Windows .cmd/.bat shim safely without invoking cmd.exe when possible.

    1. Parses Node.js npm/npx/pnpm shims to extract the real `.js` entrypoint (preserving
       hardcoded trailing arguments before `%*`) and returns
       `[node_exe, *node_flags, js_path, *script_args, *args]`.
    2. Parses native `.exe` shims (e.g., `"%~dp0node_modules\\...\\bin.exe" --stdio %*`) and
       returns `[exe_path, *exe_args, *args]`.
    3. For genuine non-Node `.cmd`/`.bat` scripts, rejects any argument or script path
       containing cmd.exe metacharacters (`&|<>^%!"'()\\r\\n\\x00`) before falling back to
       `[COMSPEC, "/d", "/s", "/c", "call", resolved, *args]`.
    """
    dp0 = shim_path.parent.resolve()
    try:
        raw_bytes = shim_path.read_bytes()[:MAX_CMD_SHIM_READ_BYTES]
        content = raw_bytes.decode("utf-8", errors="replace")
    except OSError:
        content = ""

    lines = content.splitlines()
    vars_map: dict[str, str] = {}
    for line in lines:
        m = _WIN_SET_RE.match(line)
        if not m:
            continue
        var_name = (m.group(1) or m.group(3) or "").strip().upper()
        raw_val = (m.group(2) if m.group(1) is not None else m.group(4)) or ""
        raw_val = raw_val.strip()
        if not var_name:
            continue
        expanded = _expand_batch_vars(raw_val, dp0, vars_map)
        # Keep static valid definitions; do not clobber them with dynamic FOR/%%F overrides.
        if var_name not in vars_map:
            if "%%" not in expanded:
                vars_map[var_name] = expanded
        else:
            if "%" not in expanded and Path(expanded).is_file():
                vars_map[var_name] = expanded

    # Pass 1: inspect execution lines (bottom-up) invoking `%*`.
    for line in reversed(lines):
        if "%*" not in line:
            continue
        m_node = _WIN_NODE_EXEC_RE.search(line)
        if m_node:
            middle = m_node.group(3) or ""
            tokens = _split_batch_tokens(middle)
            node_flags: list[str] = []
            target_file: Path | None = None
            script_args: list[str] = []
            for tok in tokens:
                expanded_tok = _expand_batch_vars(tok, dp0, vars_map)
                if target_file is not None:
                    script_args.append(expanded_tok)
                    continue
                if expanded_tok.startswith("-"):
                    node_flags.append(expanded_tok)
                    continue
                if "%" not in expanded_tok:
                    cand = Path(expanded_tok)
                    if not cand.is_absolute():
                        cand = dp0 / cand
                    try:
                        if cand.is_file():
                            target_file = cand.resolve()
                            continue
                    except OSError:
                        pass
            if target_file is not None:
                node_exe = _locate_node_exe(dp0, search_path)
                if node_exe:
                    return [node_exe, *node_flags, str(target_file), *script_args, *args]

        if not m_node:
            m_exe = _WIN_DIRECT_EXE_RE.search(line)
            if m_exe:
                expanded_exe = _expand_batch_vars(m_exe.group(1), dp0, vars_map)
                if "%" not in expanded_exe:
                    cand_exe = Path(expanded_exe)
                    if not cand_exe.is_absolute():
                        cand_exe = dp0 / cand_exe
                    try:
                        if cand_exe.is_file():
                            trailing = m_exe.group(2) or ""
                            exe_args = [
                                _expand_batch_vars(t, dp0, vars_map)
                                for t in _split_batch_tokens(trailing)
                            ]
                            return [str(cand_exe.resolve()), *exe_args, *args]
                    except OSError:
                        pass

    # Pass 2: fallback scan for node_modules/.../*.js inside the .cmd script.
    js_matches = _WIN_NODE_MODULES_JS_RE.findall(content)
    if js_matches:
        node_exe = _locate_node_exe(dp0, search_path)
        if node_exe:
            preferred = [m for m in js_matches if "npm-prefix.js" not in m.lower()] or js_matches
            for rel_js in reversed(preferred):
                cand = (dp0 / rel_js)
                try:
                    if cand.is_file():
                        return [node_exe, str(cand.resolve()), *args]
                except OSError:
                    continue

    # Pass 3: non-Node .cmd/.bat fallback with strict BatBadBut metacharacter rejection.
    resolved_str = str(shim_path.resolve())
    if _CMD_FORBIDDEN_CHARS_RE.search(resolved_str):
        raise ValueError(
            f"Refused to execute Windows batch script with unsafe path characters: {shim_path.name}"
        )
    for idx, arg in enumerate(args):
        if _CMD_FORBIDDEN_CHARS_RE.search(arg):
            raise ValueError(
                f"Refused to pass argument #{idx} containing cmd.exe metacharacters "
                f"(&|<>^%!\"'()\\r\\n) to batch script {shim_path.name} (BatBadBut protection)"
            )
    comspec = os.environ.get("COMSPEC") or shutil.which("cmd.exe", path=search_path) or "cmd.exe"
    # Use `/d /s /c call <script> <args...>` so Python's `subprocess.list2cmdline` quotes
    # space-containing paths AND arguments cleanly without `cmd.exe /c` stripping outer quotes
    # or `list2cmdline` escaping embedded quotes as `\"`.
    return [comspec, "/d", "/s", "/c", "call", resolved_str, *args]


def resolve_launch_argv(
    command: str,
    args: Sequence[str] = (),
    *,
    env: dict[str, str] | None = None,
) -> list[str]:
    """
    Resolve executable via PATH (`shutil.which`) and neutralize Windows `.cmd`/`.bat`
    shims (CVE-2024-24576) before spawning via `asyncio.create_subprocess_exec`.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("Server command must be a non-empty string")
    cmd = command.strip()
    if any(ch in cmd for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server command contains forbidden control characters")

    clean_args: list[str] = []
    for a in args:
        if not isinstance(a, str) or "\x00" in a:
            raise ValueError("All server args must be strings without NUL bytes")
        clean_args.append(a)

    search_path = (env.get("PATH") if env and env.get("PATH") else os.environ.get("PATH", ""))

    resolved: str | None = None
    has_sep = ("/" in cmd) or ("\\" in cmd) or (os.name == "nt" and len(cmd) >= 2 and cmd[1] == ":")
    if has_sep:
        cand = Path(cmd).expanduser()
        if cand.is_file():
            resolved = str(cand.resolve())
        elif os.name == "nt" and not cand.suffix:
            for ext in (".exe", ".cmd", ".bat", ".com"):
                c_ext = cand.with_suffix(ext)
                if c_ext.is_file():
                    resolved = str(c_ext.resolve())
                    break
    else:
        resolved = shutil.which(cmd, path=search_path)
        if not resolved and cmd.lower() == "agy-node":
            resolved = shutil.which("node", path=search_path)

    if not resolved:
        raise FileNotFoundError(f"Executable not found on PATH: {cmd}")

    resolved_path = Path(resolved)
    if os.name == "nt" and resolved_path.suffix.lower() in (".cmd", ".bat"):
        return _resolve_windows_cmd_shim(resolved_path, clean_args, search_path=search_path)

    return [str(resolved_path), *clean_args]


# ---------------------------------------------------------------------------
# Multi-Client Stdio MCP Auto-Discovery
# ---------------------------------------------------------------------------


def _candidate_discovery_sources(
    *,
    workspace_root: Path | None = None,
    user_home: Path | None = None,
    exclude_paths: Iterable[Path] = (),
) -> list[tuple[str, Path]]:
    """Return existing candidate client MCP config files across Windows/macOS/Linux."""
    home = (user_home or Path.home()).expanduser()
    candidates: list[tuple[str, Path]] = []

    # 1. Claude Desktop
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata and user_home is None:
            candidates.append(("Claude Desktop", Path(appdata) / "Claude" / "claude_desktop_config.json"))
        candidates.append(("Claude Desktop", home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json"))
    elif sys.platform == "darwin":
        candidates.append(("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"))
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base_cfg = Path(xdg) if (xdg and user_home is None) else (home / ".config")
        candidates.append(("Claude Desktop", base_cfg / "Claude" / "claude_desktop_config.json"))

    # 2. Claude Code (user + workspace)
    candidates.append(("Claude Code", home / ".claude.json"))
    if workspace_root is not None:
        candidates.append(("Claude Code (Workspace)", workspace_root / ".mcp.json"))

    # 3. Cursor
    candidates.append(("Cursor", home / ".cursor" / "mcp.json"))
    if workspace_root is not None:
        candidates.append(("Cursor (Workspace)", workspace_root / ".cursor" / "mcp.json"))

    # 4. Antigravity
    candidates.append(("Antigravity", home / ".gemini" / "config" / "mcp_config.json"))
    candidates.append(("Antigravity", home / ".gemini" / "antigravity" / "mcp_config.json"))
    plugins_dir = home / ".gemini" / "config" / "plugins"
    try:
        if plugins_dir.is_dir() and not _is_symlink_or_junction(plugins_dir):
            for entry in sorted(plugins_dir.iterdir(), key=lambda p: p.name.lower()):
                if entry.is_dir():
                    plugin_cfg = entry / "mcp_config.json"
                    candidates.append((f"Antigravity Plugin ({entry.name})", plugin_cfg))
    except OSError:
        pass

    # 5. Gemini CLI
    candidates.append(("Gemini CLI", home / ".gemini" / "settings.json"))

    # 6. VS Code (workspace + user)
    if workspace_root is not None:
        candidates.append(("VS Code (Workspace)", workspace_root / ".vscode" / "mcp.json"))
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata and user_home is None:
            candidates.append(("VS Code", Path(appdata) / "Code" / "User" / "mcp.json"))
        candidates.append(("VS Code", home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json"))
    elif sys.platform == "darwin":
        candidates.append(("VS Code", home / "Library" / "Application Support" / "Code" / "User" / "mcp.json"))
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base_cfg = Path(xdg) if (xdg and user_home is None) else (home / ".config")
        candidates.append(("VS Code", base_cfg / "Code" / "User" / "mcp.json"))

    # 7. Windsurf
    candidates.append(("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"))

    # 8. Codex CLI (TOML primary + JSON fallback)
    candidates.append(("Codex CLI", home / ".codex" / "config.toml"))
    candidates.append(("Codex CLI", home / ".codex" / "mcp.json"))

    excluded_keys = {_canonical_path_key(p) for p in exclude_paths}
    seen_keys: set[str] = set()
    existing: list[tuple[str, Path]] = []
    for label, path in candidates:
        try:
            if not path.is_file() or _is_symlink_or_junction(path):
                continue
            resolved = path.resolve()
            if resolved.name.lower() == HUB_CONFIG_FILENAME or resolved.suffix.lower() == ".env":
                continue
            key = _canonical_path_key(resolved)
        except OSError:
            continue
        if key in excluded_keys or key in seen_keys:
            continue
        seen_keys.add(key)
        existing.append((label, resolved))
    return existing


def _expand_config_vars(
    text: str,
    *,
    source_path: Path | None = None,
    workspace_root: Path | None = None,
    user_home: Path | None = None,
) -> str:
    if not text or "${" not in text:
        return text
    out = text
    if source_path is not None:
        plugin_dir = source_path.parent.resolve()
        plugin_root_str = str(plugin_dir)
        plugin_data_dir = plugin_dir / ".plugin_data"
        out = out.replace("${PLUGIN_ROOT}", plugin_root_str)
        out = out.replace("${CLAUDE_PLUGIN_ROOT}", plugin_root_str)
        out = out.replace("${PLUGIN_DATA}", str(plugin_data_dir))
    if workspace_root is not None:
        out = out.replace("${workspaceFolder}", str(workspace_root.resolve()))
    home_dir = (user_home or Path.home()).expanduser().resolve()
    out = out.replace("${userHome}", str(home_dir))
    return out


def _infer_server_transport(raw: dict[str, Any]) -> str:
    """Infer validated transport ('stdio' | 'http') from an explicit field or URL/command shape."""
    explicit = str(raw.get("transport") or raw.get("type") or "").strip().lower()
    if explicit in ("http", "streamable-http", "streamable_http", "streamablehttp", "remote"):
        return "http"
    if explicit == "stdio":
        return "stdio"
    if explicit:
        raise ValueError(f"Unsupported transport {explicit!r}: must be 'stdio' or 'http'")
    has_url = any(
        isinstance(raw.get(k), str) and bool(str(raw.get(k)).strip())
        for k in ("url", "serverUrl", "httpUrl")
    )
    has_cmd = isinstance(raw.get("command"), str) and bool(str(raw.get("command")).strip())
    if has_url and not has_cmd:
        return "http"
    return "stdio"


def _extract_servers_from_doc(
    doc: dict[str, Any],
    *,
    workspace_root: Path | None = None,
    source_path: Path | None = None,
    user_home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Extract raw stdio and Streamable HTTP MCP server definitions (`mcpServers`, `servers`, `mcp_servers`)."""
    out: dict[str, dict[str, Any]] = {}
    sections: list[dict[str, Any]] = []
    for container_key in ("mcpServers", "servers", "mcp_servers"):
        section = doc.get(container_key)
        if isinstance(section, dict):
            sections.append(section)

    # Claude Code ~/.claude.json may also store workspace-scoped servers under projects[<path>].mcpServers
    projects = doc.get("projects")
    if workspace_root is not None and isinstance(projects, dict):
        ws_key = _canonical_path_key(workspace_root)
        for proj_path, proj_cfg in projects.items():
            if not isinstance(proj_path, str) or not isinstance(proj_cfg, dict):
                continue
            try:
                if _canonical_path_key(Path(proj_path)) == ws_key:
                    p_srvs = proj_cfg.get("mcpServers")
                    if isinstance(p_srvs, dict):
                        sections.append(p_srvs)
            except OSError:
                continue

    is_plugin_cfg = bool(
        source_path is not None
        and source_path.parent.parent.name.lower() == "plugins"
    )

    for section in sections:
        for raw_name, entry in section.items():
            if not isinstance(raw_name, str) or not raw_name.strip() or not isinstance(entry, dict):
                continue
            transport_type = str(entry.get("type") or entry.get("transport") or "").strip().lower()
            if transport_type == "sse":
                continue

            raw_url = ""
            for k in ("url", "serverUrl", "httpUrl"):
                v = entry.get(k)
                if isinstance(v, str) and v.strip():
                    raw_url = v.strip()
                    break

            cmd = entry.get("command")
            has_cmd = isinstance(cmd, str) and bool(cmd.strip())
            is_explicit_http = transport_type in ("http", "streamable-http", "streamable_http", "streamablehttp", "remote")
            if raw_url and (is_explicit_http or not has_cmd):
                url_exp = _expand_config_vars(
                    raw_url,
                    source_path=source_path,
                    workspace_root=workspace_root,
                    user_home=user_home,
                )
                raw_hdrs = (
                    entry.get("headers")
                    if isinstance(entry.get("headers"), dict)
                    else (
                        entry.get("httpHeaders")
                        if isinstance(entry.get("httpHeaders"), dict)
                        else entry.get("http_headers")
                    )
                )
                hdrs_clean: dict[str, str] = {}
                if isinstance(raw_hdrs, dict):
                    for hk, hv in raw_hdrs.items():
                        if isinstance(hk, str) and hk.strip() and hv is not None:
                            hdrs_clean[hk.strip()] = _expand_config_vars(
                                str(hv),
                                source_path=source_path,
                                workspace_root=workspace_root,
                                user_home=user_home,
                            )
                out[raw_name.strip()] = {
                    "transport": "http",
                    "url": url_exp,
                    "headers": hdrs_clean,
                    "allow_private_http": bool(entry.get("allow_private_http", False)),
                    "allow_private_network": bool(entry.get("allow_private_network", False)),
                    "command": "",
                    "args": [],
                    "env": {},
                    "cwd": "",
                }
                continue

            if transport_type in ("http", "streamable-http", "streamable_http", "streamablehttp", "remote"):
                continue
            if not has_cmd:
                continue
            cmd_exp = _expand_config_vars(
                str(cmd).strip(),
                source_path=source_path,
                workspace_root=workspace_root,
                user_home=user_home,
            )
            raw_args = entry.get("args")
            args = (
                [
                    _expand_config_vars(
                        str(a),
                        source_path=source_path,
                        workspace_root=workspace_root,
                        user_home=user_home,
                    )
                    for a in raw_args
                ]
                if isinstance(raw_args, list)
                else []
            )
            raw_env = entry.get("env")
            env_clean: dict[str, str] = {}
            if isinstance(raw_env, dict):
                for ek, ev in raw_env.items():
                    if isinstance(ek, str) and ek.strip() and ev is not None:
                        env_clean[ek.strip()] = _expand_config_vars(
                            str(ev),
                            source_path=source_path,
                            workspace_root=workspace_root,
                            user_home=user_home,
                        )
            cwd_raw = _expand_config_vars(
                str(entry.get("cwd") or "").strip(),
                source_path=source_path,
                workspace_root=workspace_root,
                user_home=user_home,
            )
            if not cwd_raw and is_plugin_cfg and source_path is not None:
                cwd_raw = str(source_path.parent.resolve())
            out[raw_name.strip()] = {
                "transport": "stdio",
                "url": "",
                "headers": {},
                "command": cmd_exp,
                "args": args,
                "env": env_clean,
                "cwd": cwd_raw,
            }
    return out


def _extract_stdio_servers_from_doc(
    doc: dict[str, Any],
    *,
    workspace_root: Path | None = None,
    source_path: Path | None = None,
    user_home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Extract raw stdio MCP server definitions (`mcpServers`, `servers`, or Codex `mcp_servers`), skipping remote URL entries."""
    all_srvs = _extract_servers_from_doc(
        doc,
        workspace_root=workspace_root,
        source_path=source_path,
        user_home=user_home,
    )
    return {k: v for k, v in all_srvs.items() if v.get("transport") == "stdio"}


def discover_local_configs(
    existing_names: Iterable[str] = (),
    *,
    workspace_root: Path | None = None,
    user_home: Path | None = None,
    exclude_paths: Iterable[Path] = (),
) -> list[dict[str, Any]]:
    """
    Scan standard local MCP client configs for stdio and Streamable HTTP servers.

    SECURITY: Returns metadata ONLY (`source`, `path`, `servers: [{name, transport,
    command/url, env_keys/header_keys, already_added, ...}]`). NEVER returns raw secret values!
    """
    existing_set = {str(n).strip() for n in existing_names if str(n).strip()}
    results: list[dict[str, Any]] = []
    for source_label, cfg_path in _candidate_discovery_sources(
        workspace_root=workspace_root,
        user_home=user_home,
        exclude_paths=exclude_paths,
    ):
        doc = _load_discovery_doc(cfg_path)
        if not doc:
            continue
        raw_servers = _extract_servers_from_doc(
            doc,
            workspace_root=workspace_root,
            source_path=cfg_path,
            user_home=user_home,
        )
        if not raw_servers:
            continue
        server_items: list[dict[str, Any]] = []
        for srv_name, spec in raw_servers.items():
            try:
                suggested = validate_server_name(srv_name)
            except ValueError:
                suggested = sanitize_server_name(srv_name)
            transport = spec.get("transport", "stdio")
            env_keys = sorted(k for k in spec.get("env", {}).keys() if not is_forbidden_env_key(k))
            header_keys = sorted(spec.get("headers", {}).keys())
            masked_url, _ = redact_url_secrets(spec.get("url", "")) if transport == "http" else ("", [])
            server_items.append(
                {
                    "name": srv_name,
                    "suggested_name": suggested,
                    "transport": transport,
                    "url": masked_url,
                    "header_keys": header_keys,
                    "command": spec.get("command", ""),
                    "args": list(spec.get("args", [])),
                    "cwd": spec.get("cwd", ""),
                    "env_keys": env_keys,
                    "already_added": (srv_name in existing_set or suggested in existing_set),
                }
            )
        results.append(
            {
                "source": source_label,
                "path": str(cfg_path),
                "servers": server_items,
            }
        )
    return results


# ---------------------------------------------------------------------------
# Curated Opt-In 1-Click Desktop & Browser MCP Presets
# ---------------------------------------------------------------------------

_PRESET_ORDER: tuple[str, ...] = (
    "chrome-devtools",
    "playwright",
    "context7",
    "memory",
    "sequential-thinking",
)


def _probe_chrome_cdp(
    host: str = CHROME_CDP_HOST,
    port: int = CHROME_CDP_PORT,
    timeout_sec: float = CHROME_CDP_PROBE_TIMEOUT_SEC,
) -> bool:
    """Fast bounded loopback TCP probe (<=150ms) for a running Chrome remote-debugging instance."""
    timeout = max(0.02, min(0.5, float(timeout_sec)))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        return sock.connect_ex((host, int(port))) == 0
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _build_preset_entry(
    preset_id: str,
    *,
    search_path: str,
    existing_set: set[str],
    cdp_detected: bool | None = None,
) -> dict[str, Any]:
    pid = str(preset_id or "").strip().lower()
    npx_avail = bool(shutil.which("npx", path=search_path))
    cdp_url_default = f"http://{CHROME_CDP_HOST}:{CHROME_CDP_PORT}"

    if pid == "chrome-devtools":
        has_cdp = _probe_chrome_cdp() if cdp_detected is None else bool(cdp_detected)
        args = ["-y", "chrome-devtools-mcp@latest"]
        if has_cdp:
            args.append(f"--browserUrl={cdp_url_default}")
        return {
            "id": "chrome-devtools",
            "name": "chrome-devtools",
            "label": "Chrome DevTools",
            "category": "browser",
            "badge": "CDP Detected" if has_cdp else "Browser",
            "description": (
                "Inspect, debug, screenshot, and automate Chrome via DevTools Protocol "
                "(auto-attaches to http://127.0.0.1:9222 when debug Chrome is detected)."
            ),
            "command": "npx",
            "args": args,
            "env": {},
            "cwd": "",
            "mode": "catalog",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "chrome-devtools" in existing_set,
            "opt_in": True,
            "detected_cdp": has_cdp,
            "cdp_url": cdp_url_default if has_cdp else "",
        }

    if pid == "playwright":
        return {
            "id": "playwright",
            "name": "playwright",
            "label": "Playwright Browser",
            "category": "browser",
            "badge": "Browser",
            "description": (
                "Headless and headed browser automation, accessibility snapshots, "
                "and E2E web interaction via @playwright/mcp."
            ),
            "command": "npx",
            "args": ["-y", "@playwright/mcp@latest"],
            "env": {},
            "cwd": "",
            "mode": "catalog",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "playwright" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    if pid == "context7":
        return {
            "id": "context7",
            "name": "context7",
            "label": "Context7 Docs",
            "category": "docs",
            "badge": "Docs",
            "description": (
                "Fetch live, up-to-date library and framework documentation and code examples "
                "via @upstash/context7-mcp."
            ),
            "command": "npx",
            "args": ["-y", "@upstash/context7-mcp@latest"],
            "env": {},
            "cwd": "",
            "mode": "direct",
            "read_only": True,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "context7" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    if pid == "memory":
        return {
            "id": "memory",
            "name": "memory",
            "label": "Knowledge Memory",
            "category": "productivity",
            "badge": "Memory",
            "description": (
                "Persistent local knowledge graph memory server for storing entities, "
                "relations, and observations across sessions."
            ),
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-memory"],
            "env": {},
            "cwd": "",
            "mode": "direct",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "memory" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    if pid == "sequential-thinking":
        return {
            "id": "sequential-thinking",
            "name": "sequential-thinking",
            "label": "Sequential Thinking",
            "category": "reasoning",
            "badge": "Reasoning",
            "description": (
                "Structured multi-step reasoning and hypothesis revision tool "
                "(@modelcontextprotocol/server-sequential-thinking)."
            ),
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
            "env": {},
            "cwd": "",
            "mode": "direct",
            "read_only": False,
            "keep_alive": False,
            "available": npx_avail,
            "already_added": "sequential-thinking" in existing_set,
            "opt_in": True,
            "detected_cdp": False,
        }

    raise ValueError(
        f"Unknown MCP Hub preset {preset_id!r}; expected one of: {', '.join(_PRESET_ORDER)}"
    )


def list_presets(
    existing_names: Iterable[str] = (),
    *,
    env: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """
    Return the 5 curated opt-in MCP Hub desktop/browser presets with local runtime probes
    (zero external network calls; includes <=150ms loopback Chrome CDP probe on 127.0.0.1:9222).
    """
    existing_set = {str(n).strip() for n in existing_names if str(n).strip()}
    search_path = (env.get("PATH") if env and env.get("PATH") else os.environ.get("PATH", ""))
    cdp_detected = _probe_chrome_cdp()
    return [
        _build_preset_entry(
            pid,
            search_path=search_path,
            existing_set=existing_set,
            cdp_detected=cdp_detected if pid == "chrome-devtools" else False,
        )
        for pid in _PRESET_ORDER
    ]


def build_preset_config(
    preset_id: str,
    overrides: dict[str, Any] | None = None,
    *,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """
    Build a validated opt-in server configuration dict for a curated preset ID.
    Suitable for passing directly to `McpHub.upsert_from_json(...)` or `upsert_server(...)`.
    """
    if overrides is not None and not isinstance(overrides, dict):
        raise ValueError("Preset 'overrides' must be a dict or None")
    ov = overrides or {}
    search_path = (env.get("PATH") if env and env.get("PATH") else os.environ.get("PATH", ""))
    base = _build_preset_entry(preset_id, search_path=search_path, existing_set=set())

    name_raw = str(ov.get("name") or base["name"]).strip()
    name = validate_server_name(name_raw)

    command = str(ov.get("command") or base["command"]).strip()
    if not command:
        raise ValueError("Preset 'command' must be a non-empty string")

    if "args" in ov and ov["args"] is not None:
        if not isinstance(ov["args"], list) or not all(isinstance(a, str) for a in ov["args"]):
            raise ValueError("Preset override 'args' must be a list of strings")
        args = list(ov["args"])
    else:
        args = list(base["args"])
        if base["id"] == "chrome-devtools" and ("browser_url" in ov or "cdp_url" in ov):
            custom_url = ov.get("browser_url") if "browser_url" in ov else ov.get("cdp_url")
            args = [a for a in args if not a.startswith("--browserUrl")]
            if isinstance(custom_url, str) and custom_url.strip():
                args.append(f"--browserUrl={custom_url.strip()}")
        extra_args = ov.get("extra_args")
        if extra_args is not None:
            if not isinstance(extra_args, list) or not all(isinstance(a, str) for a in extra_args):
                raise ValueError("Preset override 'extra_args' must be a list of strings")
            args.extend(extra_args)

    raw_env = ov.get("env")
    if raw_env is None:
        cfg_env: dict[str, str] = dict(base.get("env") or {})
    elif isinstance(raw_env, dict):
        cfg_env = {str(k): ("" if v is None else str(v)) for k, v in raw_env.items()}
    else:
        raise ValueError("Preset override 'env' must be a dict of string key/values")

    cwd = str(ov.get("cwd") if "cwd" in ov and ov["cwd"] is not None else base.get("cwd", "")).strip()
    mode = str(ov.get("mode") or base["mode"]).strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")
    enabled = bool(ov.get("enabled", True))
    read_only = bool(ov.get("read_only", base["read_only"]))
    keep_alive = bool(ov.get("keep_alive", base["keep_alive"]))

    # Validate eagerly against standard hub entry rules (including forbidden env check)
    validated = _normalize_server_entry(
        {
            "command": command,
            "args": args,
            "env": cfg_env,
            "cwd": cwd,
            "enabled": enabled,
            "mode": mode,
            "read_only": read_only,
            "keep_alive": keep_alive,
        },
        reject_forbidden_env=True,
    )

    result: dict[str, Any] = {
        "preset_id": base["id"],
        "name": name,
        "command": validated["command"],
        "args": validated["args"],
        "env": validated["env"],
        "cwd": validated["cwd"],
        "enabled": validated["enabled"],
        "mode": validated["mode"],
        "read_only": validated["read_only"],
        "keep_alive": validated["keep_alive"],
        "detected_cdp": bool(base.get("detected_cdp", False)),
        "meta": {
            "preset_id": base["id"],
            "label": base["label"],
            "category": base["category"],
            "badge": base["badge"],
            "description": base["description"],
            "available": bool(base["available"]),
            "detected_cdp": bool(base.get("detected_cdp", False)),
        },
    }
    if base["id"] == "chrome-devtools":
        result["cdp_url"] = base.get("cdp_url", "")
        result["meta"]["cdp_url"] = base.get("cdp_url", "")
    return result


# ---------------------------------------------------------------------------
# Tool Normalization & Read-Only Gate Helpers
# ---------------------------------------------------------------------------


def _normalize_cached_tools(raw_tools: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_tools, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_tools[:MAX_CACHED_TOOLS_PER_SERVER]:
        if not isinstance(item, dict):
            continue
        tname = str(item.get("name") or "").strip()
        if not tname or tname in seen:
            continue
        seen.add(tname)
        desc = str(item.get("description") or "").strip()[:2000]
        schema = item.get("inputSchema")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        norm: dict[str, Any] = {
            "name": tname,
            "description": desc,
            "inputSchema": schema,
        }
        if isinstance(item.get("title"), str) and item["title"].strip():
            norm["title"] = item["title"].strip()[:200]
        if isinstance(item.get("annotations"), dict):
            norm["annotations"] = dict(item["annotations"])
        out.append(norm)
    return out


def _is_bridged_tool_readonly(server_cfg: dict[str, Any], tool_def: dict[str, Any] | None) -> bool:
    """Allow when server `read_only=True`, or tool `annotations.readOnlyHint is True and not destructiveHint`."""
    if bool(server_cfg.get("read_only", False)):
        return True
    if not isinstance(tool_def, dict):
        return False
    ann = tool_def.get("annotations")
    if not isinstance(ann, dict):
        return False
    return ann.get("readOnlyHint") is True and not bool(ann.get("destructiveHint", False))


def _config_fingerprint(entry: dict[str, Any]) -> str:
    payload = {
        "transport": entry.get("transport", "stdio"),
        "url": entry.get("url", ""),
        "headers": entry.get("headers", {}),
        "allow_private_http": bool(entry.get("allow_private_http", False)),
        "allow_private_network": bool(entry.get("allow_private_network", False)),
        "command": entry.get("command", ""),
        "args": entry.get("args", []),
        "env": entry.get("env", {}),
        "cwd": entry.get("cwd", ""),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _estimate_base64_decoded_bytes(data: str) -> int:
    if not data:
        return 0
    # Strip whitespace quickly for size estimate
    s = data.strip()
    n = len(s)
    if n > (MAX_MEDIA_PAYLOAD_BYTES * 4 // 3) + 64:
        return (n * 3) // 4
    pad = 0
    if s.endswith("=="):
        pad = 2
    elif s.endswith("="):
        pad = 1
    try:
        return len(base64.b64decode(s, validate=False))
    except Exception:
        return max(0, (n * 3) // 4 - pad)


def _normalize_server_entry(
    raw: dict[str, Any],
    *,
    reject_forbidden_env: bool = False,
    self_bind_port: int | None = None,
    self_public_url: str = "",
) -> dict[str, Any]:
    transport = _infer_server_transport(raw)
    if transport not in VALID_TRANSPORTS:
        raise ValueError(f"Unsupported transport {transport!r}")

    mode = str(raw.get("mode") or "direct").strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")

    def _finite_pos_float(val: Any) -> float | None:
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            cand = float(val)
            if math.isfinite(cand) and cand > 0:
                return cand
        return None

    cached_tools_updated_at = _finite_pos_float(raw.get("cached_tools_updated_at"))
    cached_tools_source_mtime = _finite_pos_float(raw.get("cached_tools_source_mtime"))

    if transport == "http":
        raw_url = raw.get("url")
        if not (isinstance(raw_url, str) and raw_url.strip()):
            raw_url = raw.get("serverUrl") or raw.get("httpUrl") or ""
        allow_priv_http = bool(raw.get("allow_private_http", False))
        allow_priv_net = bool(raw.get("allow_private_network", False))
        clean_url = validate_http_url(
            str(raw_url or ""),
            allow_private_http=allow_priv_http,
            allow_private_network=allow_priv_net,
            self_bind_port=self_bind_port,
            self_public_url=self_public_url,
        )
        raw_hdrs = (
            raw.get("headers")
            if "headers" in raw
            else (raw.get("httpHeaders") if "httpHeaders" in raw else raw.get("http_headers"))
        )
        clean_headers = validate_http_headers(raw_hdrs)
        return {
            "transport": "http",
            "url": clean_url,
            "headers": clean_headers,
            "allow_private_http": allow_priv_http,
            "allow_private_network": allow_priv_net,
            "command": "",
            "args": [],
            "env": {},
            "cwd": "",
            "enabled": bool(raw.get("enabled", True)),
            "mode": mode,
            "read_only": bool(raw.get("read_only", False)),
            "keep_alive": bool(raw.get("keep_alive", False)),
            "refresh_cached_tools_on_start": bool(raw.get("refresh_cached_tools_on_start", False)),
            "cached_tools": _normalize_cached_tools(raw.get("cached_tools", [])),
            "cached_tools_updated_at": cached_tools_updated_at,
            "cached_tools_source_mtime": None,
        }

    command = str(raw.get("command") or "").strip()
    if not command or len(command) > 1024 or any(ch in command for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server 'command' must be a non-empty single-line string (<=1024 chars)")

    raw_args = raw.get("args", [])
    if not isinstance(raw_args, list):
        raise ValueError("Server 'args' must be a list of strings")
    if len(raw_args) > 100:
        raise ValueError("Server 'args' cannot exceed 100 items")
    args: list[str] = []
    for a in raw_args:
        if not isinstance(a, str) or "\x00" in a or len(a) > 4096:
            raise ValueError("Each item in 'args' must be a string (<=4096 chars, no NUL)")
        args.append(a)

    raw_env = raw.get("env", {})
    if raw_env is None:
        raw_env = {}
    if not isinstance(raw_env, dict):
        raise ValueError("Server 'env' must be an object mapping strings to strings")
    if len(raw_env) > 100:
        raise ValueError("Server 'env' cannot exceed 100 variables")
    env: dict[str, str] = {}
    for k, v in raw_env.items():
        if not isinstance(k, str):
            raise ValueError("Environment variable names must be strings")
        ks = k.strip()
        if not ks or any(ch in ks for ch in ("=", "\x00", "\r", "\n")) or len(ks) > 128:
            raise ValueError(f"Invalid environment variable key: {k!r}")
        if is_forbidden_env_key(ks):
            if reject_forbidden_env:
                raise ValueError(f"Forbidden environment variable key: {ks!r}")
            continue
        vs = "" if v is None else str(v)
        if "\x00" in vs or len(vs) > 8192:
            raise ValueError(f"Invalid environment variable value for key {ks!r}")
        env[ks] = vs

    cwd = str(raw.get("cwd") or "").strip()
    if len(cwd) > 1024 or any(ch in cwd for ch in ("\x00", "\r", "\n")):
        raise ValueError("Server 'cwd' must be a single-line path string (<=1024 chars)")

    return {
        "transport": "stdio",
        "url": "",
        "headers": {},
        "allow_private_http": False,
        "allow_private_network": False,
        "command": command,
        "args": args,
        "env": env,
        "cwd": cwd,
        "enabled": bool(raw.get("enabled", True)),
        "mode": mode,
        "read_only": bool(raw.get("read_only", False)),
        "keep_alive": bool(raw.get("keep_alive", False)),
        # Opt-in escape hatch: when true, startup prewarm re-probes this server
        # even if its non-empty cached tool list is still within TTL and mtime.
        "refresh_cached_tools_on_start": bool(raw.get("refresh_cached_tools_on_start", False)),
        "cached_tools": _normalize_cached_tools(raw.get("cached_tools", [])),
        "cached_tools_updated_at": cached_tools_updated_at,
        "cached_tools_source_mtime": cached_tools_source_mtime,
    }
