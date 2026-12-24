#!/usr/bin/env python3
"""
Security guardrails, authentication, audit logging, redaction, and PathJail for Task-Gateway.

All stateful checks operate strictly against an explicit `GatewayContext` instance so
multiple in-process gateway apps maintain independent auth rate-limiters, write-pause
gates, audit logs, token redaction, and workspace/mount roots.
"""

from __future__ import annotations

import asyncio
import collections
from dataclasses import dataclass
import fnmatch
import gzip
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any, Sequence

from starlette.requests import Request
from starlette.responses import JSONResponse

from . import config as cfg
from .oauth_server import (
    PROFILE_RANK,
    RESERVED_ALIASES,
    VALID_GRANT_PROFILES,
    _sha256_hex,
    compute_effective_profile,
    normalize_grant_profile,
    run_in_control_executor,
)
from .context import (
    AUTH_GLOBAL_RECOVERY_MAX_PER_SEC,
    AUTH_MAX_FAILS,
    AUTH_MAX_TRACKED_IPS,
    AUTH_RECOVERY_COOLDOWN_S,
    AUTH_WINDOW_S,
    MAX_REQUEST_BODY_BYTES,
    GatewayContext,
)


class GatewayPermissionError(PermissionError):
    """PermissionError carrying an actionable 1-line recovery hint."""

    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.hint = hint


class BodyTooLargeError(Exception):
    """Raised when an HTTP request body exceeds MAX_REQUEST_BODY_BYTES."""


@dataclass(frozen=True)
class CallerIdentity:
    auth_kind: str  # "oauth" | "bearer" | "local_ui"
    principal_id: str
    author: str
    client_id: str = ""
    family_id: str = ""
    trust: str = "agent"  # "human" | "agent"
    max_profile: str = "inherit"
    resource: str = ""
    client_name: str = ""
    redirect_host: str = ""


LOCAL_HUMAN_IDENTITY = CallerIdentity(
    auth_kind="local_ui",
    principal_id="local:human",
    author="human",
    trust="human",
)

_SAFE_CLIENT_HDR_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")


DENIED_DIR_NAMES = {
    ".git",
    ".local-agent-gateway",
    ".lsm-gateway",
    ".local-shell-mcp",
    "lsm-gateway",
    ".cloudflared",
    ".ssh",
    ".aws",
    ".kube",
    ".docker",
    ".gnupg",
}
DENIED_REL_SUBPATHS = (".git/config", ".git-credentials", "mcp_config.json")
DENIED_NAME_GLOBS = (
    ".git",
    ".env",
    ".env.*",
    "*.env",
    ".envrc",
    "*.pem",
    "*.key",
    "*.ppk",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    "*.cred",
    "*.secret",
    "*.secrets",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    "hosts.yml",
    "config.local.json",
)
SECRET_CONFIG_EXTS = frozenset(
    {
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".properties",
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".ppk",
        ".jks",
        ".keystore",
        ".kdbx",
        ".cred",
        ".secret",
        ".secrets",
    }
)
SAFE_SOURCE_CODE_EXTS = frozenset(
    {
        ".py",
        ".pyi",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".groovy",
        ".gradle",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hh",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".dart",
        ".zig",
        ".lua",
        ".nim",
        ".ex",
        ".exs",
        ".erl",
        ".clj",
        ".cljs",
        ".r",
        ".jl",
        ".m",
        ".mm",
        ".md",
        ".mdx",
        ".markdown",
        ".rst",
        ".adoc",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".styl",
        ".vue",
        ".svelte",
        ".astro",
        ".pug",
        ".ejs",
        ".hbs",
        ".twig",
        ".jinja",
        ".jinja2",
        ".njk",
        ".sql",
        ".prisma",
        ".graphql",
        ".proto",
        ".tf",
        ".hcl",
        ".sol",
        ".move",
        ".gd",
        ".wgsl",
        ".glsl",
        ".hlsl",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
    }
)
SAFE_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
SECRET_CONFIG_GLOBS = tuple(
    f"*{kw}*{ext}"
    for kw in ("secret", "credential")
    for ext in (".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".xml")
) + ("secrets", "credentials", ".secrets", ".credentials")
SAFE_ENGINEERING_TXT_NAMES = frozenset(
    {
        "cmakelists.txt",
        "robots.txt",
        "llms.txt",
        "license.txt",
        "notice.txt",
        "authors.txt",
        "contributors.txt",
        "version.txt",
    }
)
SAFE_ENGINEERING_TXT_PREFIXES = ("requirements", "constraints")
ALWAYS_WRITE_PROTECTED_ROOT_FILES = {"active_sessions.md"}
STANDARD_WRITE_PROTECTED_ROOT_FILES = {"agents.md", "claude.md", "gemini.md"}
WRITE_PROTECTED_ROOT_FILES = ALWAYS_WRITE_PROTECTED_ROOT_FILES | STANDARD_WRITE_PROTECTED_ROOT_FILES
SUBDIR_GOVERNANCE_NAMES = {"agents.md", "claude.md", "gemini.md", ".cursorrules", "copilot-instructions.md"}
SUBDIR_GOVERNANCE_SUBPATHS = (".vscode/tasks.json", ".claude/settings.json")
PROTECTED_RULE_DIR_PREFIXES = (
    ".claude/rules/",
    ".cursor/rules/",
    ".github/instructions/",
    ".gemini/rules/",
    ".agents/skills/",
    ".codex/skills/",
    ".claude/skills/",
    ".gemini/skills/",
    ".cursor/skills/",
)
_BROAD_MOUNT_HOME_SHIELD_SUBPATHS = (
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".agents",
    ".config/claude",
    ".config/codex",
)
_VIRTUAL_SKILL_PREFIX = "@skill:"
_SAFE_SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")


def is_protected_rule_dir_path(rel_posix: str) -> bool:
    """Return True if `rel_posix` targets or resides inside a protected rule/skill directory."""
    low = (rel_posix or "").replace("\\", "/").lower().strip("/")
    if not low:
        return False
    for pref in PROTECTED_RULE_DIR_PREFIXES:
        trimmed = pref.rstrip("/")
        if low == trimmed or low.startswith(pref) or ("/" + pref) in low or low.endswith("/" + trimmed):
            return True
    return False


def classify_governance_write_policy(
    ctx: GatewayContext,
    rel_posix: str,
    *,
    root_prefix: str = "",
    effective_profile: str | None = None,
) -> tuple[str, str] | None:
    """Single-seam write-protection policy check; returns `(error, hint)` if blocked else `None`."""
    low_rel = (rel_posix or "").replace("\\", "/").lower().strip("/")
    if not low_rel:
        return (
            "Write protected root directory",
            "Workspace and mount root directories cannot be overwritten or deleted directly.",
        )
    if not root_prefix and low_rel in ALWAYS_WRITE_PROTECTED_ROOT_FILES:
        return (
            "Write protected path",
            "ACTIVE_SESSIONS.md is always read-only; use tool='session_sync' to update it.",
        )
    eff_prof = (
        effective_profile if effective_profile is not None else ctx.runtime.get_security_profile()
    ).strip().lower()
    if not root_prefix and low_rel in STANDARD_WRITE_PROTECTED_ROOT_FILES and eff_prof != "power":
        return (
            "Write protected governance file",
            "Root AGENTS.md, CLAUDE.md, and GEMINI.md are write-protected in Standard/Read-Only mode; switch to Power mode in /ui to edit them.",
        )
    if eff_prof != "power" and is_protected_rule_dir_path(low_rel):
        return (
            "Write protected rule/skill file",
            "Protected rule and skill directories (.claude/rules/, .cursor/rules/, .github/instructions/, .gemini/rules/, .*/skills/) are write-protected in Standard/Read-Only mode; switch to Power mode in /ui to edit them.",
        )
    if ctx.protect_subdir_governance:
        base_name = low_rel.rsplit("/", 1)[-1]
        if base_name in SUBDIR_GOVERNANCE_NAMES or any(
            low_rel == sub or low_rel.endswith("/" + sub) for sub in SUBDIR_GOVERNANCE_SUBPATHS
        ):
            return (
                "Write protected governance file",
                "TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE=1 blocks modifying subdirectory governance/IDE task files.",
            )
    return None


def _win_get_final_path_for_fd(fd: int) -> Path | None:
    if os.name != "nt":
        return None
    try:
        import ctypes
        import msvcrt

        handle = msvcrt.get_osfhandle(fd)
        k32 = ctypes.windll.kernel32
        fn = k32.GetFinalPathNameByHandleW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
        buf_len = 512
        for _ in range(3):
            buf = ctypes.create_unicode_buffer(buf_len)
            res = int(fn(ctypes.c_void_p(handle), buf, ctypes.c_uint32(buf_len), ctypes.c_uint32(0)))
            if res == 0:
                return None
            if res < buf_len:
                s = buf.value
                if s.startswith("\\\\?\\UNC\\"):
                    s = "\\\\" + s[8:]
                elif s.startswith("\\\\?\\"):
                    s = s[4:]
                return Path(s)
            buf_len = res + 2
    except Exception:
        return None
    return None


def safe_read_regular_in_root(
    target_path: Path,
    base_root: Path,
    *,
    max_bytes: int,
) -> tuple[bytes, bool] | None:
    """TOCTOU-hardened regular text file read strictly anchored inside `base_root` (Windows & POSIX)."""
    if max_bytes <= 0:
        return None
    try:
        root_res = base_root.resolve(strict=False)
        if not os.path.lexists(root_res) or _is_link_or_junction(root_res):
            return None
        try:
            rel_parts = target_path.relative_to(base_root).parts
        except ValueError:
            try:
                rel_parts = target_path.relative_to(root_res).parts
            except ValueError:
                return None
        if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
            return None

        # Pre-check every path component from base_root down to target_path for symlinks/junctions.
        probe = root_res
        for part in rel_parts:
            probe = probe / part
            if not os.path.lexists(probe) or _is_link_or_junction(probe):
                return None

        if os.name != "nt" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            dfd = os.open(str(root_res), dir_flags)
            try:
                for part in rel_parts[:-1]:
                    nxt = os.open(part, dir_flags, dir_fd=dfd)
                    os.close(dfd)
                    dfd = nxt
                fd = os.open(rel_parts[-1], file_flags, dir_fd=dfd)
            finally:
                os.close(dfd)
            try:
                fh = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            with fh:
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                    return None
                raw = fh.read(max_bytes + 1)
        else:
            lst = os.lstat(probe)
            if not stat.S_ISREG(lst.st_mode) or (lst.st_nlink > 1):
                return None
            open_flags = (
                os.O_RDONLY
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            fd = os.open(str(probe), open_flags)
            try:
                fh = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            with fh:
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                    return None
                if lst.st_ino and fst.st_ino and (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
                    return None
                if os.name == "nt":
                    final_p = _win_get_final_path_for_fd(fh.fileno())
                    if final_p is None or not cfg._paths_same_or_inside(final_p, root_res, excluded_resolved=True):
                        return None
                raw = fh.read(max_bytes + 1)
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    truncated = len(raw) > max_bytes
    return (raw[:max_bytes] if truncated else raw), truncated


def derive_session_cache_key(
    ctx: GatewayContext,
    request: Request | None,
) -> tuple[str, str, str] | None:
    """Return `(principal_key, effective_profile, session_id)` for session-scoped context ledgers."""
    if request is None:
        return None
    state = getattr(request, "state", None)
    raw_sid = str(getattr(state, "mcp_session_id", "") or "").strip() if state is not None else ""
    if not raw_sid:
        hdrs = getattr(request, "headers", None)
        raw_sid = (hdrs.get("mcp-session-id") or "").strip() if hdrs is not None else ""
    sid = raw_sid[:128]
    if not sid:
        return None
    pk = str(getattr(state, "mcp_principal_key", "") or "").strip() if state is not None else ""
    if not pk:
        ident = getattr(state, "caller_identity", None) if state is not None else None
        pid = str(getattr(ident, "principal_id", "") or "")
        if pid.startswith("oauth:") and pid != "oauth:unknown":
            pk = pid
        else:
            hdrs = getattr(request, "headers", None)
            auth_hdr = (hdrs.get("authorization") or "") if hdrs is not None else ""
            tok = _extract_bearer_token(auth_hdr)
            pk = f"bearer:{_sha256_hex(tok)[:16]}" if tok else "anon"
    eff_profile = resolve_effective_profile(ctx, request)
    return (pk, eff_profile, sid)


def validate_mutable_subtree(
    ctx: GatewayContext,
    src_dir: Path,
    src_base_root: Path,
    *,
    dst_dir: Path | None = None,
    dst_base_root: Path | None = None,
    src_root_prefix: str = "",
    dst_root_prefix: str = "",
    effective_profile: str | None = None,
    max_entries: int | None = None,
    check_links: bool = True,
    check_sensitive: bool = True,
    check_hardlinks: bool = True,
    skip_dirs: Sequence[str] = (),
    action: str = "modify",
) -> None:
    """Bounded single-seam subtree validator for recursive delete, directory move, and mutating git."""
    limit = int(max_entries if max_entries is not None else ctx.max_recursive_delete_entries)
    skip_set = frozenset(d.lower() for d in skip_dirs)
    src_root_res = src_base_root.resolve(strict=False)
    dst_root_res = (dst_base_root or src_base_root).resolve(strict=False)
    seen = 0

    # Also validate src_dir and dst_dir themselves (catches empty protected dirs on move/delete).
    try:
        src_self_rel = src_dir.resolve(strict=False).relative_to(src_root_res).as_posix()
    except ValueError:
        src_self_rel = ""
    if src_self_rel and src_self_rel != ".":
        src_self_gov = classify_governance_write_policy(
            ctx, src_self_rel, root_prefix=src_root_prefix, effective_profile=effective_profile
        )
        if src_self_gov is not None:
            raise GatewayPermissionError(
                f"Refusing {action} on protected path '{src_self_rel}': {src_self_gov[0]}",
                hint=src_self_gov[1],
            )
    if dst_dir is not None:
        try:
            dst_self_rel = dst_dir.resolve(strict=False).relative_to(dst_root_res).as_posix()
        except ValueError as exc:
            raise GatewayPermissionError(
                f"Refusing {action} targeting path outside root: {dst_dir.name}",
                hint="Destination subtree must remain strictly inside the allowed root.",
            ) from exc
        if dst_self_rel and dst_self_rel != ".":
            dst_self_gov = classify_governance_write_policy(
                ctx, dst_self_rel, root_prefix=dst_root_prefix, effective_profile=effective_profile
            )
            if dst_self_gov is not None:
                raise GatewayPermissionError(
                    f"Refusing {action} into protected path '{dst_self_rel}': {dst_self_gov[0]}",
                    hint=dst_self_gov[1],
                )

    for root_s, dirnames, filenames in os.walk(src_dir, followlinks=False):
        if skip_set:
            dirnames[:] = [d for d in dirnames if d.lower() not in skip_set]
        root_p = Path(root_s)
        try:
            rel_sub = root_p.relative_to(src_dir)
        except ValueError:
            rel_sub = Path(".")
        for name in (*dirnames, *filenames):
            seen += 1
            if seen > limit:
                raise GatewayPermissionError(
                    f"Subtree {action} exceeds maximum entry cap ({limit})",
                    hint="Use narrower target paths or smaller subdirectories.",
                )
            p = root_p / name
            if check_links and _is_link_or_junction(p):
                raise GatewayPermissionError(
                    f"Refusing {action} containing symlink/junction: {p.name}",
                    hint="Remove symlinks/junctions before modifying the parent directory.",
                )
            p_res = p.resolve(strict=False)
            try:
                p_rel = p_res.relative_to(src_root_res).as_posix()
            except ValueError as exc:
                raise GatewayPermissionError(
                    f"Refusing {action} escaping root: {p.name}",
                    hint="Target directory contains an entry outside the allowed root.",
                ) from exc
            if check_sensitive and _is_sensitive_path(ctx, p_res, p_rel, base_root=src_root_res, resolved_already=True):
                raise GatewayPermissionError(
                    f"Refusing {action} containing sensitive path: {p_rel}",
                    hint="Directories containing .git, .env, keys, or secret configs cannot be modified recursively.",
                )
            gov_err = classify_governance_write_policy(
                ctx,
                p_rel,
                root_prefix=src_root_prefix,
                effective_profile=effective_profile,
            )
            if gov_err is not None:
                raise GatewayPermissionError(
                    f"Refusing {action} containing protected path '{p_rel}': {gov_err[0]}",
                    hint=gov_err[1],
                )
            if dst_dir is not None:
                mapped_dst = (dst_dir / rel_sub / name).resolve(strict=False)
                try:
                    mapped_rel = mapped_dst.relative_to(dst_root_res).as_posix()
                except ValueError as exc:
                    raise GatewayPermissionError(
                        f"Refusing {action} targeting path outside root: {mapped_dst.name}",
                        hint="Destination subtree must remain strictly inside the allowed root.",
                    ) from exc
                if check_sensitive and _is_sensitive_path(
                    ctx, mapped_dst, mapped_rel, base_root=dst_root_res, resolved_already=True
                ):
                    raise GatewayPermissionError(
                        f"Refusing {action} into sensitive destination path: {mapped_rel}",
                        hint="Cannot move entries into sensitive or credential paths.",
                    )
                dst_gov = classify_governance_write_policy(
                    ctx,
                    mapped_rel,
                    root_prefix=dst_root_prefix,
                    effective_profile=effective_profile,
                )
                if dst_gov is not None:
                    raise GatewayPermissionError(
                        f"Refusing {action} into protected path '{mapped_rel}': {dst_gov[0]}",
                        hint=dst_gov[1],
                    )
            if check_hardlinks and not _is_link_or_junction(p) and p.is_file():
                try:
                    if os.stat(p).st_nlink > 1:
                        raise GatewayPermissionError(
                            f"Refusing {action} containing hardlinked file: {p_rel}",
                            hint="Hardlinked files are blocked from recursive modification.",
                        )
                except OSError:
                    pass

_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_OS_TOP_SYSTEM_DIRS_WIN = cfg._OS_TOP_SYSTEM_DIRS_WIN
_OS_TOP_SYSTEM_DIRS_POSIX = cfg._OS_TOP_SYSTEM_DIRS_POSIX


def redact(ctx: GatewayContext, text: str) -> str:
    return ctx.redact(text)


def _redact_obj(ctx: GatewayContext, obj: Any) -> Any:
    if isinstance(obj, str):
        return ctx.redact(obj)
    if isinstance(obj, list):
        return [_redact_obj(ctx, x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _redact_obj(ctx, v) for k, v in obj.items()}
    return obj


def _error_json(
    ctx: GatewayContext,
    status: int,
    error: str,
    hint: str = "",
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    payload: dict[str, Any] = {"ok": False, "error": ctx.redact(error)}
    if hint:
        payload["hint"] = hint
    return JSONResponse(payload, status_code=status, headers=headers)


def _setup_required_response(ctx: GatewayContext) -> JSONResponse:
    return _error_json(
        ctx,
        503,
        "Gateway setup required before API/MCP requests can be served",
        hint=f"Open http://127.0.0.1:{ctx.bind_port}/ui to choose your workspace folder and finish first-run setup.",
    )


class _SetupGateMiddleware:
    """Pure-ASGI middleware returning 503 for /mcp, /oauth/authorize, /v1/*, /jobs* while setup_required is active."""

    def __init__(self, app: Any, *, ctx: GatewayContext) -> None:
        self.app = app
        self.ctx = ctx

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and self.ctx.runtime.is_setup_required():
            path = str(scope.get("path") or "")
            if (
                path in ("/mcp", "/mcp/ro")
                or path == "/oauth/authorize"
                or path.startswith("/v1/")
                or path == "/jobs"
                or path.startswith("/jobs/")
            ):
                resp = _setup_required_response(self.ctx)
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


_GZIP_ALLOWED_MIMES = frozenset(
    {
        "application/json",
        "application/javascript",
        "text/javascript",
        "text/css",
        "text/plain",
    }
)
_GZIP_NO_BODY_STATUSES = frozenset({202, 204, 304})


def _is_breach_excluded_path(path: str) -> bool:
    """BREACH (CVE-2013-3587), MCP Streamable HTTP & SSE denylist.

    Never compress secrets, CSRF/HTML, event streams, or `/mcp` JSON-RPC responses
    (zero 127.0.0.1 loopback gain, avoids bimodal Content-Encoding: gzip middlebox
    framing bugs across tunnels and cloud Web-AI MCP connectors, and eliminates
    cross-layer compression side channels on authenticated workspace file outputs).
    """
    return (
        path == "/mcp"
        or path.startswith("/mcp/")
        or path == "/ui"
        or path.startswith("/ui/")
        or path == "/oauth"
        or path.startswith("/oauth/")
        or path == "/_local/api/token"
        or path.startswith("/_local/api/token/")
        or path == "/_local/api/auth"
        or path.startswith("/_local/api/auth/")
        or path == "/_local/oauth"
        or path.startswith("/_local/oauth/")
        or path == "/_local/api/events"
    )


def _accepts_gzip_rfc9110(raw_headers: list[tuple[bytes, bytes]] | tuple[tuple[bytes, bytes], ...]) -> bool:
    """Strict RFC 9110 Accept-Encoding parser requiring explicit `gzip` with q > 0."""
    ae_parts: list[str] = []
    for k_raw, v_raw in raw_headers:
        if k_raw.lower() == b"accept-encoding":
            val = v_raw.decode("latin-1", errors="ignore").strip()
            if val:
                ae_parts.append(val)
    if not ae_parts:
        return False

    saw_gzip_positive = False
    for raw_val in ae_parts:
        for item in raw_val.split(","):
            seg = item.strip()
            if not seg:
                continue
            pieces = [p.strip() for p in seg.split(";")]
            coding = pieces[0].lower()
            if coding != "gzip":
                continue
            q_val = 1.0
            for param in pieces[1:]:
                if "=" not in param:
                    continue
                pk, pv = param.split("=", 1)
                if pk.strip().lower() == "q":
                    try:
                        q_val = float(pv.strip())
                    except ValueError:
                        q_val = 0.0
                    break
            if q_val <= 0.0 or not (q_val == q_val):  # reject 0, negative, NaN
                return False
            saw_gzip_positive = True
    return saw_gzip_positive


class SafeGZipMiddleware:
    """BREACH-safe, SSE-safe single-shot ASGI gzip middleware for GemBridge.

    Enforces all 5 red-team invariants:
    (a) Never compresses /oauth/*, /_local/api/token, /_local/api/auth/*, /_local/oauth/*, or /ui HTML.
    (b) Single-shot guard: passes through untouched if more_body=True, text/event-stream,
        status in (202, 204, 304) or <200, method == HEAD, or Content-Encoding already set.
    (c) Strict RFC 9110 Accept-Encoding (gzip with q > 0), >= 1024 B threshold, allowlisted MIME,
        gzip.compress(..., compresslevel=4).
    (d) Atomic header rewrite: updates Content-Length, appends Accept-Encoding to Vary,
        weakens strong ETag `"..."` -> `W/"..."`.
    """

    def __init__(self, app: Any, *, minimum_size: int = 1024, compresslevel: int = 4) -> None:
        self.app = app
        self.minimum_size = max(1, int(minimum_size))
        self.compresslevel = max(1, min(9, int(compresslevel)))

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        if str(scope.get("method") or "").upper() == "HEAD":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path") or "")
        if _is_breach_excluded_path(path):
            await self.app(scope, receive, send)
            return
        if not _accepts_gzip_rfc9110(scope.get("headers") or ()):
            await self.app(scope, receive, send)
            return

        start_msg: dict[str, Any] | None = None
        passthrough = False

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal start_msg, passthrough
            if passthrough:
                await send(message)
                return

            mtype = message.get("type")
            if mtype == "http.response.start":
                status = int(message.get("status", 200))
                if status < 200 or status in _GZIP_NO_BODY_STATUSES:
                    passthrough = True
                    await send(message)
                    return

                content_type = ""
                has_content_encoding = False
                for k_raw, v_raw in message.get("headers") or ():
                    k_low = k_raw.lower()
                    if k_low == b"content-encoding" and v_raw.strip():
                        has_content_encoding = True
                        break
                    if k_low == b"content-type":
                        content_type = v_raw.decode("latin-1", errors="ignore")

                mime = content_type.split(";", 1)[0].strip().lower()
                if has_content_encoding or mime.startswith("text/event-stream") or mime not in _GZIP_ALLOWED_MIMES:
                    passthrough = True
                    await send(message)
                    return

                start_msg = message
                return

            if mtype == "http.response.body":
                if start_msg is None:
                    await send(message)
                    return
                saved_start = start_msg
                start_msg = None
                body = bytes(message.get("body") or b"")
                more_body = bool(message.get("more_body", False))
                if more_body or len(body) < self.minimum_size:
                    passthrough = True
                    await send(saved_start)
                    await send(message)
                    return

                gz_body = gzip.compress(body, compresslevel=self.compresslevel)
                new_headers: list[tuple[bytes, bytes]] = []
                vary_parts: list[str] = []
                for k_raw, v_raw in saved_start.get("headers") or ():
                    k_low = k_raw.lower()
                    if k_low == b"content-length":
                        continue
                    if k_low == b"vary":
                        v_str = v_raw.decode("latin-1", errors="ignore").strip()
                        if v_str:
                            vary_parts.append(v_str)
                        continue
                    if k_low == b"etag":
                        v_str = v_raw.decode("latin-1", errors="ignore").strip()
                        if v_str and not v_str.startswith(("W/", "w/")):
                            v_raw = f"W/{v_str}".encode("latin-1")
                        new_headers.append((k_raw, v_raw))
                        continue
                    new_headers.append((k_raw, v_raw))

                existing_vary = {
                    tok.strip().lower()
                    for part in vary_parts
                    for tok in part.split(",")
                    if tok.strip()
                }
                if "accept-encoding" not in existing_vary:
                    vary_parts.append("Accept-Encoding")
                new_headers.append((b"vary", ", ".join(vary_parts).encode("latin-1")))
                new_headers.append((b"content-encoding", b"gzip"))
                new_headers.append((b"content-length", str(len(gz_body)).encode("ascii")))

                rewritten_start = {**saved_start, "headers": new_headers}
                passthrough = True
                await send(rewritten_start)
                await send({"type": "http.response.body", "body": gz_body, "more_body": False})
                return

            if start_msg is not None:
                saved = start_msg
                start_msg = None
                passthrough = True
                await send(saved)
            await send(message)

        await self.app(scope, receive, _send_wrapper)
        if start_msg is not None:
            saved = start_msg
            start_msg = None
            await send(saved)


def _sanitize_args_for_audit(ctx: GatewayContext, args: list[str]) -> list[str]:
    out: list[str] = []
    for a in args[:10]:
        s = ctx.redact(str(a))
        out.append(s[:120] + ("..." if len(s) > 120 else ""))
    if len(args) > 10:
        out.append(f"...(+{len(args) - 10} more)")
    return out


def audit_event(
    ctx: GatewayContext,
    client_ip: str,
    method: str,
    path: str,
    status: int,
    detail: dict[str, Any] | None = None,
) -> None:
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ip": str(client_ip)[:64],
        "method": method,
        "path": path,
        "status": status,
        "detail": _redact_obj(ctx, detail or {}),
    }
    ctx.audit_logger.info(json.dumps(rec, ensure_ascii=False))


def _read_tail_utf8_lines(path: Path, limit: int, *, chunk_bytes: int = 65536, max_scan_bytes: int = 1048576) -> list[str]:
    """Read last `limit` non-empty lines via EOF reverse chunking without loading multi-MB audit logs."""
    if limit <= 0 or not path.is_file():
        return []
    chunks: list[bytes] = []
    scanned = 0
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        while pos > 0 and scanned < max_scan_bytes:
            step = min(chunk_bytes, pos, max_scan_bytes - scanned)
            pos -= step
            fh.seek(pos, os.SEEK_SET)
            data = fh.read(step)
            if not data:
                break
            chunks.append(data)
            scanned += len(data)
            raw_lines = b"".join(reversed(chunks)).splitlines()
            if pos > 0 and raw_lines:
                raw_lines = raw_lines[1:]
            non_empty = sum(1 for raw_ln in raw_lines if raw_ln.strip())
            if non_empty >= limit:
                break
    if not chunks:
        return []
    all_lines = b"".join(reversed(chunks)).decode("utf-8", errors="replace").splitlines()
    if pos > 0 and all_lines:
        all_lines = all_lines[1:]
    return [ln for ln in all_lines if ln.strip()][-limit:]


def _read_recent_audit_events(ctx: GatewayContext, limit: int = 40) -> list[dict[str, Any]]:
    flush_fn = getattr(ctx, "flush_audit_log", None)
    if callable(flush_fn):
        try:
            flush_fn(timeout=0.5)
        except Exception:
            pass
    if not ctx.audit_log.is_file():
        return []
    try:
        lines = _read_tail_utf8_lines(ctx.audit_log, max(1, int(limit)))
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for ln in reversed(lines):
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    return out


def _is_writes_paused(ctx: GatewayContext) -> bool:
    return ctx.is_writes_paused()


def _set_writes_paused(ctx: GatewayContext, paused: bool) -> bool:
    return ctx.set_writes_paused(paused)


def resolve_effective_profile(ctx: GatewayContext, request: Request | None) -> str:
    """Compute monotonic min(global_profile, caller.max_profile, endpoint_cap, token_resource)."""
    global_profile = ctx.runtime.get_security_profile()
    if request is None:
        return compute_effective_profile(global_profile)
    state = getattr(request, "state", None)
    identity = getattr(state, "caller_identity", None) if state is not None else None
    grant_max = getattr(identity, "max_profile", "inherit") if identity is not None else "inherit"
    token_res = getattr(identity, "resource", "") if identity is not None else ""
    raw_ep = getattr(state, "endpoint_profile_cap", "power") if state is not None else "power"
    endpoint_cap = str(raw_ep or "power")
    return compute_effective_profile(global_profile, grant_max, endpoint_cap, token_res)


def _check_write_allowed(
    ctx: GatewayContext,
    ip: str,
    method: str,
    endpoint: str,
    *,
    request: Request | None = None,
    require_shell: bool = False,
) -> JSONResponse | None:
    eff = resolve_effective_profile(ctx, request)
    if eff == "readonly":
        reason = "read_only_mode" if ctx.runtime.is_read_only() else "caller_read_only"
        audit_event(ctx, ip, method, endpoint, 403, {"reason": reason, "effective_profile": eff})
        msg = (
            "Gateway is in read-only mode (security_profile=readonly)"
            if ctx.runtime.is_read_only()
            else "Caller is restricted to read-only access (effective_profile=readonly)"
        )
        return _error_json(
            ctx,
            403,
            msg,
            hint="Switch to Standard or Power mode in /ui (or use a non-readonly grant on /mcp) to allow writes.",
        )
    if require_shell and (eff != "power" or not ctx.runtime.is_allow_shell()):
        audit_event(ctx, ip, method, endpoint, 403, {"reason": "shell_requires_power", "effective_profile": eff})
        return _error_json(
            ctx,
            403,
            "Shell execution is disabled (requires Power mode / effective_profile=power)",
            hint="Switch to Power mode in /ui (and ensure this grant is not capped to standard/readonly).",
        )
    if ctx.is_writes_paused():
        audit_event(ctx, ip, method, endpoint, 423, {"reason": "writes_paused_ui"})
        return _error_json(
            ctx,
            423,
            "Writes are currently paused from the local console (/ui)",
            hint=f"Open http://127.0.0.1:{ctx.bind_port}/ui and resume writes to re-enable mutations.",
        )
    return None


def _normalize_ip(raw: str) -> str | None:
    s = (raw or "").strip()
    if not s or len(s) > 45:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _client_ip(ctx: GatewayContext, request: Request) -> str:
    peer_raw = request.client.host if request.client else "unknown"
    peer = _normalize_ip(peer_raw) or peer_raw[:45]
    if ctx.trusted_proxy_hops > 0 and peer in ("127.0.0.1", "::1"):
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if len(parts) >= ctx.trusted_proxy_hops:
                cand = _normalize_ip(parts[-ctx.trusted_proxy_hops])
                if cand:
                    return cand
    return peer


def _prune_auth_locked(ctx: GatewayContext, now: float, ip: str) -> collections.deque[float] | None:
    dq = ctx.auth_fails.get(ip)
    if dq is not None:
        while dq and now - dq[0] > AUTH_WINDOW_S:
            dq.popleft()
        if not dq:
            ctx.auth_fails.pop(ip, None)
            ctx.auth_recovery_last.pop(ip, None)
            dq = None
        else:
            ctx.auth_fails.move_to_end(ip)

    while ctx.global_recovery_checks and now - ctx.global_recovery_checks[0] > 1.0:
        ctx.global_recovery_checks.popleft()

    while len(ctx.auth_fails) > AUTH_MAX_TRACKED_IPS:
        old_ip, _ = ctx.auth_fails.popitem(last=False)
        ctx.auth_recovery_last.pop(old_ip, None)
    while len(ctx.auth_recovery_last) > AUTH_MAX_TRACKED_IPS:
        ctx.auth_recovery_last.popitem(last=False)
    return dq


def _is_valid_bearer(ctx: GatewayContext, tok: str) -> bool:
    if not tok:
        return False
    cur_tok = ctx.runtime.get_api_token()
    if cur_tok and hmac.compare_digest(tok, cur_tok):
        return True
    return ctx.oauth_store.verify_access_token(tok)


async def _is_valid_bearer_async(ctx: GatewayContext, tok: str) -> bool:
    if not tok:
        return False
    cur_tok = ctx.runtime.get_api_token()
    if cur_tok and hmac.compare_digest(tok, cur_tok):
        return True
    fast_fn = getattr(ctx.oauth_store, "resolve_access_token_fast", None)
    if callable(fast_fn):
        handled, fast_info = fast_fn(tok)
        if handled:
            return bool(fast_info)
    return bool(await run_in_control_executor(ctx.oauth_store.verify_access_token, tok))


def _prune_oauth_auth_locked(ctx: GatewayContext, now: float, ip: str) -> collections.deque[float] | None:
    dq = ctx.oauth_auth_fails.get(ip)
    if dq is not None:
        while dq and now - dq[0] > AUTH_WINDOW_S:
            dq.popleft()
        if not dq:
            ctx.oauth_auth_fails.pop(ip, None)
            dq = None
        else:
            ctx.oauth_auth_fails.move_to_end(ip)
    while len(ctx.oauth_auth_fails) > AUTH_MAX_TRACKED_IPS:
        ctx.oauth_auth_fails.popitem(last=False)
    return dq


def _record_oauth_auth_failure(ctx: GatewayContext, ip: str) -> None:
    now = time.monotonic()
    with ctx.auth_lock:
        dq = ctx.oauth_auth_fails.get(ip)
        if dq is None:
            dq = collections.deque()
            ctx.oauth_auth_fails[ip] = dq
        dq.append(now)
        ctx.oauth_auth_fails.move_to_end(ip)
        _prune_oauth_auth_locked(ctx, now, ip)


def _is_oauth_ip_rate_limited(ctx: GatewayContext, ip: str) -> bool:
    now = time.monotonic()
    with ctx.auth_lock:
        dq = _prune_oauth_auth_locked(ctx, now, ip)
        return dq is not None and len(dq) >= AUTH_MAX_FAILS


def _clear_auth_failures(ctx: GatewayContext, ip: str) -> None:
    with ctx.auth_lock:
        ctx.auth_fails.pop(ip, None)
        ctx.auth_recovery_last.pop(ip, None)


def _record_auth_failure(ctx: GatewayContext, ip: str) -> None:
    now = time.monotonic()
    with ctx.auth_lock:
        dq = ctx.auth_fails.get(ip)
        if dq is None:
            dq = collections.deque()
            ctx.auth_fails[ip] = dq
        dq.append(now)
        ctx.auth_fails.move_to_end(ip)
        _prune_auth_locked(ctx, now, ip)


def _is_ip_rate_limited(ctx: GatewayContext, ip: str) -> bool:
    now = time.monotonic()
    with ctx.auth_lock:
        dq = _prune_auth_locked(ctx, now, ip)
        return dq is not None and len(dq) >= AUTH_MAX_FAILS


def _extract_bearer_token(auth_header: str) -> str:
    s = (auth_header or "").strip()
    if len(s) >= 7 and s[:6].lower() == "bearer" and s[6].isspace():
        return s[7:].strip()
    return ""


def _is_loopback_ip(ip: str) -> bool:
    s = (ip or "").strip().lower()
    if s in ("127.0.0.1", "::1", "localhost"):
        return True
    try:
        return ipaddress.ip_address(s).is_loopback
    except ValueError:
        return False


def _build_static_bearer_identity(request: Request, ip: str) -> CallerIdentity:
    author = ""
    hdr_raw = (request.headers.get("x-gembridge-client") or "").strip()
    if hdr_raw and _SAFE_CLIENT_HDR_RE.match(hdr_raw) and hdr_raw.lower() not in RESERVED_ALIASES:
        author = hdr_raw
    if not author:
        state = getattr(request, "state", None)
        if state is not None:
            sess_raw = str(
                getattr(state, "mcp_session_client_name", "") or getattr(state, "mcp_client_name", "")
            ).strip()
            if sess_raw and _SAFE_CLIENT_HDR_RE.match(sess_raw) and sess_raw.lower() not in RESERVED_ALIASES:
                author = sess_raw
    if not author:
        author = "local-bearer" if _is_loopback_ip(ip) else f"bearer-{ip}"
    return CallerIdentity(
        auth_kind="bearer",
        principal_id=f"bearer:{author}",
        author=author,
        trust="agent",
    )


def _identity_from_oauth_info(info: dict[str, Any]) -> CallerIdentity:
    family_id = str(info.get("family_id") or "").strip()
    client_id = str(info.get("client_id") or "").strip()
    principal_id = str(
        info.get("principal_id") or (f"oauth:{family_id}" if family_id else f"oauth-client:{client_id}")
    )
    author = str(info.get("alias") or info.get("client_name") or "").strip() or "oauth-client"
    if author.lower() in RESERVED_ALIASES:
        suffix = family_id[4:8] if family_id.startswith("fam_") and len(family_id) >= 8 else (client_id[-4:] or "0000")
        author = f"oauth-{suffix}"
    max_profile = normalize_grant_profile(info.get("max_profile"), default="inherit", strict=False)
    resource = str(info.get("resource") or "").strip()
    client_name = str(info.get("client_name") or "").strip()
    redirect_host = str(info.get("redirect_host") or "").strip().lower()
    return CallerIdentity(
        auth_kind="oauth",
        principal_id=principal_id,
        author=author,
        client_id=client_id,
        family_id=family_id,
        trust="agent",
        max_profile=max_profile,
        resource=resource,
        client_name=client_name,
        redirect_host=redirect_host,
    )


def _authenticate_bearer(ctx: GatewayContext, request: Request, tok: str, ip: str) -> CallerIdentity | None:
    if not tok:
        return None
    cur_tok = ctx.runtime.get_api_token()
    if cur_tok and hmac.compare_digest(tok, cur_tok):
        return _build_static_bearer_identity(request, ip)
    resolve_fn = getattr(ctx.oauth_store, "resolve_access_token", None)
    if callable(resolve_fn):
        info = resolve_fn(tok)
        if not info:
            return None
        return _identity_from_oauth_info(info)
    if ctx.oauth_store.verify_access_token(tok):
        return CallerIdentity(
            auth_kind="oauth",
            principal_id="oauth:unknown",
            author="oauth-client",
            trust="agent",
        )
    return None


_STALE_OAUTH_FLIGHT = object()
_MAX_OAUTH_SINGLEFLIGHT_RETRIES = 4
_FALLBACK_OAUTH_INFLIGHT: dict[tuple[int, int, str], tuple[int | None, asyncio.Future[Any]]] = {}


def _get_oauth_inflight_map(ctx: Any) -> dict[tuple[int, int, str], tuple[int | None, asyncio.Future[Any]]]:
    inflight = getattr(ctx, "_oauth_inflight", None)
    if isinstance(inflight, dict):
        return inflight
    return _FALLBACK_OAUTH_INFLIGHT


def _get_oauth_mutation_seq(oauth_store: Any) -> int | None:
    getter = getattr(oauth_store, "get_mutation_seq", None)
    if callable(getter):
        try:
            return int(getter())
        except Exception:
            return None
    return None


async def _authenticate_bearer_async(ctx: GatewayContext, request: Request, tok: str, ip: str) -> CallerIdentity | None:
    if not tok:
        return None
    cur_tok = ctx.runtime.get_api_token()
    if cur_tok and hmac.compare_digest(tok, cur_tok):
        return _build_static_bearer_identity(request, ip)
    oauth_store = ctx.oauth_store
    fast_fn = getattr(oauth_store, "resolve_access_token_fast", None)
    if callable(fast_fn):
        handled, fast_info = fast_fn(tok)
        if handled:
            return _identity_from_oauth_info(fast_info) if fast_info else None
    resolve_fn = getattr(oauth_store, "resolve_access_token", None)
    if callable(resolve_fn):
        loop = asyncio.get_running_loop()
        inflight = _get_oauth_inflight_map(ctx)
        key = (id(loop), id(oauth_store), _sha256_hex(tok))
        for attempt in range(_MAX_OAUTH_SINGLEFLIGHT_RETRIES):
            if attempt > 0 and callable(fast_fn):
                handled, fast_info = fast_fn(tok)
                if handled:
                    return _identity_from_oauth_info(fast_info) if fast_info else None
            cur_seq = _get_oauth_mutation_seq(oauth_store)
            existing = inflight.get(key)
            if existing is not None:
                flight_seq, flight_fut = existing
                if not flight_fut.done() and cur_seq == flight_seq:
                    res = await asyncio.shield(flight_fut)
                    if res is _STALE_OAUTH_FLIGHT:
                        continue
                    return _identity_from_oauth_info(res) if res else None
            fut: asyncio.Future[Any] = loop.create_future()
            entry = (cur_seq, fut)
            inflight[key] = entry
            try:
                info = await run_in_control_executor(resolve_fn, tok)
            except BaseException as exc:
                if inflight.get(key) is entry:
                    inflight.pop(key, None)
                if not fut.done():
                    if isinstance(exc, Exception):
                        fut.set_exception(exc)
                        fut.exception()
                    else:
                        fut.set_result(_STALE_OAUTH_FLIGHT)
                raise
            if inflight.get(key) is entry:
                inflight.pop(key, None)
            seq_after = _get_oauth_mutation_seq(oauth_store)
            if cur_seq is not None and seq_after != cur_seq:
                if not fut.done():
                    fut.set_result(_STALE_OAUTH_FLIGHT)
                continue
            if not fut.done():
                fut.set_result(info)
            return _identity_from_oauth_info(info) if info else None
        info = await run_in_control_executor(resolve_fn, tok)
        return _identity_from_oauth_info(info) if info else None
    if await run_in_control_executor(oauth_store.verify_access_token, tok):
        return CallerIdentity(
            auth_kind="oauth",
            principal_id="oauth:unknown",
            author="oauth-client",
            trust="agent",
        )
    return None


def _attach_caller_identity(request: Request, identity: CallerIdentity) -> None:
    if hasattr(request, "state"):
        request.state.caller_identity = identity


def get_caller_identity(request: Request) -> CallerIdentity:
    """Return server-verified CallerIdentity attached to request.state (or a safe unknown fallback)."""
    state = getattr(request, "state", None)
    ident = getattr(state, "caller_identity", None) if state is not None else None
    if isinstance(ident, CallerIdentity):
        return ident
    return CallerIdentity(
        auth_kind="bearer",
        principal_id="bearer:unknown",
        author="unknown",
        trust="agent",
    )


def _is_hub_only_blocked_rest_path(path: str, method: str) -> bool:
    """Return True for local workspace REST endpoints disabled when `TASK_GATEWAY_HUB_ONLY=1`."""
    if path.startswith("/v1/") and path != "/v1/spec":
        return True
    if path == "/jobs" and method.upper() == "POST":
        return True
    return False


def _hub_only_post_auth_gate(ctx: GatewayContext, request: Request) -> JSONResponse | None:
    """Enforce hub-only REST endpoint blocking strictly AFTER authentication succeeds."""
    if not ctx.runtime.is_hub_only():
        return None
    path = request.url.path
    method = request.method
    if not _is_hub_only_blocked_rest_path(path, method):
        return None
    audit_event(ctx, _client_ip(ctx, request), method, path, 403, {"reason": "hub_only"})
    return JSONResponse(
        {
            "ok": False,
            "code": "hub_only",
            "error": "Endpoint disabled in hub-only mode (TASK_GATEWAY_HUB_ONLY=1)",
        },
        status_code=403,
    )


async def _check_auth_async(ctx: GatewayContext, request: Request) -> tuple[bool, JSONResponse | None]:
    if ctx.runtime.is_setup_required():
        return False, _setup_required_response(ctx)
    state = getattr(request, "state", None)
    if (
        state is not None
        and getattr(state, "_gembridge_pre_authenticated", False)
        and isinstance(getattr(state, "caller_identity", None), CallerIdentity)
    ):
        hub_err = _hub_only_post_auth_gate(ctx, request)
        if hub_err is not None:
            return False, hub_err
        return True, None
    ip = _client_ip(ctx, request)
    now = time.monotonic()
    bearer_tok = _extract_bearer_token(request.headers.get("authorization", ""))
    has_bearer = bool(bearer_tok)

    with ctx.auth_lock:
        dq = _prune_auth_locked(ctx, now, ip)
        is_limited = dq is not None and len(dq) >= AUTH_MAX_FAILS
        can_recover = False
        if is_limited and has_bearer:
            last_rec = ctx.auth_recovery_last.get(ip, 0.0)
            if (
                (now - last_rec) >= AUTH_RECOVERY_COOLDOWN_S
                and len(ctx.global_recovery_checks) < AUTH_GLOBAL_RECOVERY_MAX_PER_SEC
            ):
                ctx.auth_recovery_last[ip] = now
                ctx.auth_recovery_last.move_to_end(ip)
                ctx.global_recovery_checks.append(now)
                can_recover = True

    if is_limited:
        if can_recover:
            ident = await _authenticate_bearer_async(ctx, request, bearer_tok, ip)
            if ident is not None:
                _attach_caller_identity(request, ident)
                with ctx.auth_lock:
                    ctx.auth_fails.pop(ip, None)
                    ctx.auth_recovery_last.pop(ip, None)
                hub_err = _hub_only_post_auth_gate(ctx, request)
                if hub_err is not None:
                    return False, hub_err
                return True, None
        audit_event(ctx, ip, request.method, request.url.path, 429, {"reason": "auth_rate_limited"})
        return False, _error_json(
            ctx,
            429,
            "Too many failed auth attempts",
            hint="Wait 2s and retry with a valid Authorization: Bearer <token> header.",
            headers={"Retry-After": "2"},
        )

    if has_bearer:
        ident = await _authenticate_bearer_async(ctx, request, bearer_tok, ip)
        if ident is not None:
            _attach_caller_identity(request, ident)
            hub_err = _hub_only_post_auth_gate(ctx, request)
            if hub_err is not None:
                return False, hub_err
            return True, None

    _record_auth_failure(ctx, ip)
    audit_event(ctx, ip, request.method, request.url.path, 401, {"reason": "unauthorized"})
    return False, _error_json(
        ctx,
        401,
        "Unauthorized",
        hint="Pass a valid Authorization: Bearer <TASK_GATEWAY_TOKEN> header.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _check_auth(ctx: GatewayContext, request: Request) -> tuple[bool, JSONResponse | None]:
    if ctx.runtime.is_setup_required():
        return False, _setup_required_response(ctx)
    ip = _client_ip(ctx, request)
    now = time.monotonic()
    bearer_tok = _extract_bearer_token(request.headers.get("authorization", ""))
    has_bearer = bool(bearer_tok)

    with ctx.auth_lock:
        dq = _prune_auth_locked(ctx, now, ip)
        is_limited = dq is not None and len(dq) >= AUTH_MAX_FAILS
        can_recover = False
        if is_limited and has_bearer:
            last_rec = ctx.auth_recovery_last.get(ip, 0.0)
            if (
                (now - last_rec) >= AUTH_RECOVERY_COOLDOWN_S
                and len(ctx.global_recovery_checks) < AUTH_GLOBAL_RECOVERY_MAX_PER_SEC
            ):
                ctx.auth_recovery_last[ip] = now
                ctx.auth_recovery_last.move_to_end(ip)
                ctx.global_recovery_checks.append(now)
                can_recover = True

    if is_limited:
        if can_recover:
            ident = _authenticate_bearer(ctx, request, bearer_tok, ip)
            if ident is not None:
                _attach_caller_identity(request, ident)
                with ctx.auth_lock:
                    ctx.auth_fails.pop(ip, None)
                    ctx.auth_recovery_last.pop(ip, None)
                hub_err = _hub_only_post_auth_gate(ctx, request)
                if hub_err is not None:
                    return False, hub_err
                return True, None
        audit_event(ctx, ip, request.method, request.url.path, 429, {"reason": "auth_rate_limited"})
        return False, _error_json(
            ctx,
            429,
            "Too many failed auth attempts",
            hint="Wait 2s and retry with a valid Authorization: Bearer <token> header.",
            headers={"Retry-After": "2"},
        )

    if has_bearer:
        ident = _authenticate_bearer(ctx, request, bearer_tok, ip)
        if ident is not None:
            _attach_caller_identity(request, ident)
            hub_err = _hub_only_post_auth_gate(ctx, request)
            if hub_err is not None:
                return False, hub_err
            return True, None

    _record_auth_failure(ctx, ip)
    audit_event(ctx, ip, request.method, request.url.path, 401, {"reason": "unauthorized"})
    return False, _error_json(
        ctx,
        401,
        "Unauthorized",
        hint="Pass a valid Authorization: Bearer <TASK_GATEWAY_TOKEN> header.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def _read_json_body(request: Request, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> dict[str, Any]:
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        try:
            if int(cl_raw) > max_bytes:
                raise BodyTooLargeError(f"Request body exceeds {max_bytes} bytes")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise BodyTooLargeError(f"Request body exceeds {max_bytes} bytes")
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw.strip():
        return {}
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    return data


def _is_link_or_junction(path: Path) -> bool:
    return cfg.is_link_or_junction(path)


def _validate_raw_path_hygiene(raw_path: str) -> str:
    if not isinstance(raw_path, str):
        raise ValueError("path must be a string")
    if "\x00" in raw_path:
        raise ValueError("path must not contain NUL bytes")
    cleaned = raw_path.strip()
    if cleaned in ("", "."):
        return cleaned

    segs = cleaned.replace("\\", "/").split("/")
    for idx, seg in enumerate(segs):
        if not seg or seg in (".", ".."):
            continue
        if seg.endswith(".") or seg.endswith(" "):
            raise GatewayPermissionError(
                f"Path segment has forbidden trailing dot or space: {raw_path}",
                hint="Remove trailing dots or spaces from every path segment.",
            )
        if ":" in seg:
            is_win_drive = idx == 0 and len(segs) >= 2 and len(seg) == 2 and seg[0].isalpha() and seg[1] == ":"
            if not is_win_drive:
                raise GatewayPermissionError(
                    f"Forbidden colon/ADS or bare drive in path: {raw_path}",
                    hint="Use workspace-relative paths or full absolute paths (bare drive like 'D:' and NTFS ADS are blocked).",
                )
    return cleaned


def _check_pre_resolve_links(
    ctx: GatewayContext,
    cleaned: str,
    cand: Path,
    *,
    reject_links: bool,
    base_root: Path | None = None,
) -> None:
    if not reject_links:
        return
    eff_root = base_root if base_root is not None else ctx.get_workspace_root()
    if _is_link_or_junction(cand):
        raise GatewayPermissionError(
            f"Refusing symlink/junction path: {cleaned}",
            hint="Target the canonical path inside the allowed workspace root without symlinks or junctions.",
        )

    def _walk_logical_from_root(root: Path, segs: list[str]) -> None:
        cur = root
        for seg in segs:
            if not seg or seg == ".":
                continue
            if seg == "..":
                cur = cur.parent
                continue
            cur = cur / seg
            if _is_link_or_junction(cur):
                raise GatewayPermissionError(
                    f"Refusing symlink/junction ancestor: {cleaned}",
                    hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                )

    if not Path(cleaned).is_absolute():
        raw_segs = [seg for seg in cleaned.replace("\\", "/").split("/") if seg and seg != "."]
        # 1) Raw walk: catches `existing_symlink/../other` before `..` collapses.
        cur = eff_root
        for seg in raw_segs:
            cur = cur / seg
            if seg != ".." and _is_link_or_junction(cur):
                raise GatewayPermissionError(
                    f"Refusing symlink/junction ancestor: {cleaned}",
                    hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                )
        # 2) Logical normalized walk: catches `nonexistent/../existing_symlink[/...]` where raw lstat
        # gets ENOENT on `nonexistent` while Path.resolve(strict=False) collapses `..` and follows the link.
        if ".." in raw_segs:
            logical_segs: list[str] = []
            for seg in raw_segs:
                if seg == "..":
                    if logical_segs and logical_segs[-1] != "..":
                        logical_segs.pop()
                    else:
                        logical_segs.append("..")
                else:
                    logical_segs.append(seg)
            _walk_logical_from_root(eff_root, logical_segs)
    else:
        try:
            eff_root_key = cfg._canonical_key(eff_root, already_resolved=True)
            eff_root_prefix = eff_root_key if eff_root_key.endswith(os.sep) else (eff_root_key + os.sep)

            # 1) Raw segment check below eff_root when `..` is present (catches `ws/existing_symlink/../real`)
            raw_cand_str = str(cand).replace("/", os.sep)
            raw_eff_str = str(eff_root).replace("/", os.sep).rstrip(os.sep)
            if os.path.normcase(raw_cand_str).startswith(os.path.normcase(raw_eff_str) + os.sep):
                raw_tail = raw_cand_str[len(raw_eff_str) + 1 :]
                raw_tail_segs = [seg for seg in raw_tail.replace("\\", "/").split("/") if seg and seg != "."]
                if ".." in raw_tail_segs:
                    cur = eff_root
                    for seg in raw_tail_segs:
                        cur = cur / seg
                        if seg != ".." and _is_link_or_junction(cur):
                            raise GatewayPermissionError(
                                f"Refusing symlink/junction ancestor: {cleaned}",
                                hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                            )

            # 2) Normalized absolute path walk (catches `ws/nonexistent/../existing_symlink[/...]`,
            # `\\?\` prefixes, APFS NFD/case variants, and external symlinks pointing into workspace).
            norm_cand_p = Path(os.path.normpath(str(cand)))
            if _is_link_or_junction(norm_cand_p):
                raise GatewayPermissionError(
                    f"Refusing symlink/junction path: {cleaned}",
                    hint="Target the canonical path inside the allowed workspace root without symlinks or junctions.",
                )
            norm_cand_key = cfg._canonical_key(norm_cand_p, already_resolved=True)
            if norm_cand_key.startswith(eff_root_prefix):
                cur = norm_cand_p
                while True:
                    cur_key = cfg._canonical_key(cur, already_resolved=True)
                    if cur_key == eff_root_key or cur == cur.parent:
                        break
                    if _is_link_or_junction(cur):
                        raise GatewayPermissionError(
                            f"Refusing symlink/junction ancestor: {cleaned}",
                            hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                        )
                    cur = cur.parent
            elif norm_cand_key != eff_root_key:
                cur = norm_cand_p
                while cur != cur.parent:
                    if sys.platform == "darwin" and str(cur) in ("/var", "/tmp", "/etc"):
                        cur = cur.parent
                        continue
                    cur_key = cfg._canonical_key(cur, already_resolved=True)
                    if cur_key == eff_root_key:
                        break
                    if _is_link_or_junction(cur):
                        raise GatewayPermissionError(
                            f"Refusing symlink/junction ancestor: {cleaned}",
                            hint="Target the canonical path inside the allowed workspace root without traversing symlinks or junctions.",
                        )
                    cur = cur.parent
        except GatewayPermissionError:
            raise
        except OSError:
            pass


def _is_os_protected_system_path(resolved: Path) -> bool:
    return cfg.is_os_protected_system_path(resolved)


def _is_sensitive_path(
    ctx: GatewayContext,
    resolved: Path,
    rel_posix: str,
    *,
    base_root: Path | None = None,
    resolved_already: bool = False,
) -> bool:
    # Steel-wall control-plane isolation even when broad drive/home roots are enabled
    home_key = getattr(ctx, "_home_dir_canon_key", "")
    home_src = getattr(ctx, "_home_dir_canon_src", None)
    if not home_key or (home_src is not None and home_src != ctx.home_dir):
        home_key = cfg._canonical_key(ctx.home_dir)
        try:
            setattr(ctx, "_home_dir_canon_key", home_key)
            setattr(ctx, "_home_dir_canon_src", ctx.home_dir)
        except Exception:
            pass
    if cfg._paths_same_or_inside(
        resolved,
        ctx.home_dir,
        candidate_resolved=resolved_already,
        excluded_resolved=True,
        excluded_key=home_key,
    ):
        return True
    if _is_os_protected_system_path(resolved):
        return True
    eff_root = base_root if base_root is not None else ctx.get_workspace_root()
    # Broad-mount $HOME shield: prevent silent access to personal agent configs/creds via drive/~ mounts.
    if cfg.is_broad_root_dir(eff_root):
        try:
            user_home = Path.home().resolve(strict=False)
            for sub in _BROAD_MOUNT_HOME_SHIELD_SUBPATHS:
                shield_dir = user_home / sub
                if cfg._paths_same_or_inside(
                    resolved,
                    shield_dir,
                    candidate_resolved=resolved_already,
                    excluded_resolved=False,
                ):
                    return True
        except (RuntimeError, OSError):
            pass
    low_rel = rel_posix.lower().strip("/")
    try:
        rel_parts = [p.lower() for p in resolved.relative_to(eff_root).parts]
    except ValueError:
        rel_parts = [p.lower() for p in resolved.parts]
    if any(d in rel_parts for d in DENIED_DIR_NAMES):
        return True
    if any(low_rel == sub or low_rel.endswith("/" + sub) for sub in DENIED_REL_SUBPATHS):
        return True
    name_low = resolved.name.lower()
    if name_low == ".git":
        return True
    if any(name_low.endswith(ts) for ts in SAFE_TEMPLATE_SUFFIXES):
        base_before_tpl = name_low
        for ts in SAFE_TEMPLATE_SUFFIXES:
            if base_before_tpl.endswith(ts):
                base_before_tpl = base_before_tpl[: -len(ts)]
                break
        if base_before_tpl.endswith((".pem", ".key", ".ppk", ".p12", ".pfx", ".jks", ".keystore", ".kdbx")):
            return True
        # Allow example/sample/template files (e.g. .env.example, secrets.yaml.sample) for developer UX.
        return False
    if any(fnmatch.fnmatch(name_low, pat) for pat in DENIED_NAME_GLOBS):
        return True
    stem_low = resolved.stem.lower()
    suffix = resolved.suffix.lower()
    is_sensitive_name = (
        any(tok in name_low for tok in ("secret", "credential", "password", "passwd", "apikey", "api_key"))
        or stem_low in ("token", "tokens")
    )
    if is_sensitive_name:
        if suffix in SECRET_CONFIG_EXTS or not suffix:
            return True
        if suffix == ".txt":
            if name_low not in SAFE_ENGINEERING_TXT_NAMES and not any(
                name_low.startswith(pref) for pref in SAFE_ENGINEERING_TXT_PREFIXES
            ):
                return True
        elif suffix not in SAFE_SOURCE_CODE_EXTS:
            return True
    return False


def _format_display_rel(ctx: GatewayContext, resolved: Path) -> str:
    ws = ctx.get_workspace_root()
    try:
        rel = resolved.relative_to(ws)
        return rel.as_posix() if str(rel) != "." else "."
    except ValueError:
        pass
    for alias, eroot in ctx.runtime.get_extra_roots().items():
        try:
            rel = resolved.relative_to(eroot)
            rel_p = rel.as_posix()
            return f"@{alias}" if rel_p in ("", ".") else f"@{alias}/{rel_p}"
        except ValueError:
            continue
    return "."


def _split_mount_prefix(
    ctx: GatewayContext,
    raw_path: str,
    *,
    allow_virtual_skills: bool = False,
) -> tuple[Path, str, str]:
    s = (raw_path or "").strip()
    if s.startswith("@"):
        norm = s.replace("\\", "/")
        parts = norm.split("/", 1)
        head = parts[0]
        sub = parts[1] if len(parts) > 1 else "."
        if head.lower().startswith(_VIRTUAL_SKILL_PREFIX):
            if not allow_virtual_skills:
                raise GatewayPermissionError(
                    f"Virtual skill namespace is read-only and restricted to file inspection: {head}",
                    hint="Use files_read / files_list / files_outline to inspect @skill:<id>/SKILL.md.",
                )
            skill_id = head[len(_VIRTUAL_SKILL_PREFIX) :].strip().lower()
            if not skill_id or not _SAFE_SKILL_ID_RE.fullmatch(skill_id):
                raise GatewayPermissionError(
                    f"Invalid virtual skill identifier: {head}",
                    hint="Skill IDs must match [a-z0-9][a-z0-9._-]{0,79}.",
                )
            resolver = getattr(ctx, "resolve_virtual_skill_dir", None)
            skill_dir = resolver(skill_id) if callable(resolver) else None
            if skill_dir is None:
                raise GatewayPermissionError(
                    f"Unknown or disabled virtual skill: {_VIRTUAL_SKILL_PREFIX}{skill_id}",
                    hint="Enable workstation skill roots in /ui -> Workspace (TASK_GATEWAY_SKILL_ROOTS) or check workspace_spec(include=['skills']).",
                )
            return Path(skill_dir).resolve(strict=False), f"{_VIRTUAL_SKILL_PREFIX}{skill_id}", (sub or ".")
        alias = head[1:].strip().lower()
        extra_roots = ctx.runtime.get_extra_roots()
        if not alias or alias not in extra_roots:
            avail = ", ".join(f"@{k}" for k in sorted(extra_roots)) or "(none configured)"
            raise GatewayPermissionError(
                f"Unknown extra workspace mount: {head}",
                hint=f"Available extra mounts: {avail}. Configure TASK_GATEWAY_EXTRA_ROOTS='alias=/path' in gateway.env or /ui.",
            )
        return extra_roots[alias], f"@{alias}", (sub or ".")
    return ctx.get_workspace_root(), "", s


def _get_mount_mode(ctx: GatewayContext, root_prefix: str) -> str:
    if not root_prefix or not root_prefix.startswith("@"):
        return "rw"
    if root_prefix.lower().startswith(_VIRTUAL_SKILL_PREFIX):
        return "ro"
    alias = root_prefix[1:].strip().lower()
    return ctx.runtime.get_mount_modes().get(alias, "rw")


def _active_write_protected_root_files(
    ctx: GatewayContext,
    *,
    effective_profile: str | None = None,
) -> set[str]:
    prof = (
        effective_profile if effective_profile is not None else ctx.runtime.get_security_profile()
    ).strip().lower()
    if prof == "power":
        return set(ALWAYS_WRITE_PROTECTED_ROOT_FILES)
    return set(WRITE_PROTECTED_ROOT_FILES)


def resolve_workspace_path_with_root(
    ctx: GatewayContext,
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    effective_profile: str | None = None,
    allow_virtual_skills: bool = False,
) -> tuple[Path, str, Path, str]:
    ws_root = ctx.get_workspace_root()
    extra_roots = ctx.runtime.get_extra_roots()
    base_root, root_prefix, inner_raw = _split_mount_prefix(
        ctx,
        raw_path,
        allow_virtual_skills=(allow_virtual_skills and not for_write),
    )
    is_virtual_skill = root_prefix.lower().startswith(_VIRTUAL_SKILL_PREFIX)
    if is_virtual_skill:
        reject_links = True
    cleaned = _validate_raw_path_hygiene(inner_raw)
    if root_prefix and (Path(cleaned).is_absolute() or cleaned.startswith(("/", "\\"))):
        raise GatewayPermissionError(
            f"Absolute path not allowed after mount prefix {root_prefix}: {raw_path}",
            hint=f"Use a relative path under {root_prefix}, e.g. '{root_prefix}/README.md'.",
        )

    if not root_prefix and cleaned not in ("", ".") and Path(cleaned).is_absolute():
        cand = Path(cleaned)
        resolved_probe = cand.resolve(strict=False)
        matched_root: Path | None = None
        matched_prefix = ""
        try:
            resolved_probe.relative_to(ws_root)
            matched_root = ws_root
        except ValueError:
            for alias, eroot in extra_roots.items():
                try:
                    resolved_probe.relative_to(eroot)
                    matched_root = eroot
                    matched_prefix = f"@{alias}"
                    break
                except ValueError:
                    continue
        if matched_root is not None:
            base_root = matched_root
            root_prefix = matched_prefix
    else:
        cand = base_root if cleaned in ("", ".") else (base_root / cleaned)

    _check_pre_resolve_links(ctx, cleaned, cand, reject_links=for_write or reject_links, base_root=base_root)

    resolved = cand.resolve(strict=False)
    try:
        rel = resolved.relative_to(base_root)
    except ValueError as exc:
        raise GatewayPermissionError(
            f"Path escapes workspace root: {raw_path}",
            hint="Use a relative path inside WORKSPACE_ROOT (or an allowed @mount) without escaping '..' segments or external symlinks.",
        ) from exc

    rel_posix = rel.as_posix() if str(rel) != "." else ""
    if _is_sensitive_path(ctx, resolved, rel_posix, base_root=base_root, resolved_already=True):
        raise GatewayPermissionError(
            f"Access denied for sensitive path: {raw_path}",
            hint="Secret files, credential stores, and .git internals are blocked from direct file access.",
        )

    if for_write:
        if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro): {raw_path}",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace or TASK_GATEWAY_EXTRA_ROOTS to modify files under it.",
            )
        gov_err = classify_governance_write_policy(
            ctx,
            rel_posix,
            root_prefix=root_prefix,
            effective_profile=effective_profile,
        )
        if gov_err is not None:
            raise GatewayPermissionError(f"{gov_err[0]}: {raw_path}", hint=gov_err[1])

    if resolved.exists() and resolved.is_file() and os.stat(resolved).st_nlink > 1:
        raise GatewayPermissionError(
            f"Refusing hardlinked file: {raw_path}",
            hint="Hardlinked files (st_nlink > 1) are blocked to prevent aliasing outside the workspace.",
        )

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Path not found: {raw_path}")

    if root_prefix:
        display_rel = f"{root_prefix}/{rel_posix}" if rel_posix else root_prefix
    else:
        display_rel = rel_posix or "."
    return resolved, display_rel, base_root, root_prefix


def resolve_workspace_path(
    ctx: GatewayContext,
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    effective_profile: str | None = None,
    allow_virtual_skills: bool = False,
) -> tuple[Path, str]:
    resolved, display_rel, _, _ = resolve_workspace_path_with_root(
        ctx,
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
        effective_profile=effective_profile,
        allow_virtual_skills=allow_virtual_skills,
    )
    return resolved, display_rel


def _resolve_relative_to_cwd_with_root(
    ctx: GatewayContext,
    raw_arg: str,
    cwd_resolved: Path,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    effective_profile: str | None = None,
) -> tuple[Path, str, Path, str]:
    _validate_raw_path_hygiene(raw_arg)
    s = raw_arg.strip()
    if s.startswith("@") or s.startswith(("/", "\\")) or Path(s).is_absolute():
        return resolve_workspace_path_with_root(
            ctx,
            s,
            for_write=for_write,
            must_exist=must_exist,
            reject_links=reject_links,
            effective_profile=effective_profile,
        )
    return resolve_workspace_path_with_root(
        ctx,
        str(cwd_resolved / s),
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
        effective_profile=effective_profile,
    )


def _resolve_relative_to_cwd(
    ctx: GatewayContext,
    raw_arg: str,
    cwd_resolved: Path,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    effective_profile: str | None = None,
) -> tuple[Path, str]:
    resolved, rel, _, _ = _resolve_relative_to_cwd_with_root(
        ctx,
        raw_arg,
        cwd_resolved,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
        effective_profile=effective_profile,
    )
    return resolved, rel
