#!/usr/bin/env python3
"""Stateless project-root identity, scope derivation, and metadata-only entry-doc discovery."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING, Any

from . import config as cfg
from . import memory_store
from .security import _is_link_or_junction, _is_sensitive_path

if TYPE_CHECKING:
    from .context import GatewayContext

PROJECT_MANIFEST_MARKERS: tuple[str, ...] = (
    "pyproject.toml",
    "package.json",
    "Cargo.toml",
    "go.mod",
)
PROJECT_DOC_MARKERS: tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
)
ENTRY_DOC_NAMES: tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CONTRIBUTING.md",
    "INDEX.md",
    "README.md",
)
ENTRY_DOC_ORDER: dict[str, int] = {name.lower(): idx for idx, name in enumerate(ENTRY_DOC_NAMES)}
MAX_ENTRY_DOC_LINE_COUNT_BYTES = 1024 * 1024
_MAX_MULTI_REPO_CHILD_PROBE = 200


@dataclass(frozen=True)
class ProjectResolution:
    project_root: Path | None
    project_rel: str
    scope: str
    base_root: Path
    root_prefix: str


def safe_project_scope(name: str) -> str:
    """Format a directory name into a validated `project:<name>` scope (or `'global'` on invalid names)."""
    raw = str(name or "").strip()
    if not raw:
        return "global"
    ws_norm = re.sub(r"[ \u00a0\u3000]+", "_", raw)
    if memory_store._SAFE_PROJECT_RE.match(ws_norm):
        try:
            return memory_store.normalize_scope(f"project:{ws_norm}", allow_empty=False)
        except ValueError:
            pass
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", raw)
    cleaned = re.sub(r"^[^A-Za-z0-9]+", "", cleaned).rstrip("._-")[:80]
    if not cleaned:
        return "global"
    try:
        return memory_store.normalize_scope(f"project:{cleaned}", allow_empty=False)
    except ValueError:
        return "global"


def is_valid_git_marker(dir_path: Path) -> bool:
    """Return True iff `dir_path/.git` exists as a non-symlink directory or worktree gitfile."""
    git_entry = dir_path / ".git"
    try:
        if not os.path.lexists(git_entry) or _is_link_or_junction(git_entry):
            return False
        return git_entry.is_dir() or git_entry.is_file()
    except OSError:
        return False


def _has_regular_marker(dir_path: Path, marker_names: Sequence[str]) -> bool:
    for m_name in marker_names:
        cand = dir_path / m_name
        try:
            if not os.path.lexists(cand) or _is_link_or_junction(cand):
                continue
            if cand.is_file():
                return True
        except OSError:
            continue
    return False


def is_multi_repo_parent_dir(stop_root: Path) -> bool:
    """Detect a non-git parent folder containing one or more child `.git` repositories."""
    if cfg.is_broad_root_dir(stop_root):
        return False
    if is_valid_git_marker(stop_root) or _has_regular_marker(stop_root, PROJECT_MANIFEST_MARKERS):
        return False
    child_dirs: list[tuple[str, Path]] = []
    try:
        with os.scandir(stop_root) as it:
            for ent in it:
                name = ent.name
                if not name or name.startswith((".", "$")):
                    continue
                try:
                    if ent.is_symlink() or not ent.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                cp = Path(ent.path)
                if _is_link_or_junction(cp):
                    continue
                child_dirs.append((name.lower(), cp))
    except OSError:
        return False
    child_dirs.sort(key=lambda pair: pair[0])
    for _, cp in child_dirs[:_MAX_MULTI_REPO_CHILD_PROBE]:
        if is_valid_git_marker(cp):
            return True
    return False


def _has_link_between(stop_root: Path, target: Path) -> bool:
    """Return True if any existing path component from `stop_root` down to `target` is a link/junction."""
    try:
        rel_parts = target.relative_to(stop_root).parts
    except ValueError:
        return True
    probe = stop_root
    if _is_link_or_junction(probe):
        return True
    for part in rel_parts:
        probe = probe / part
        if not os.path.lexists(probe):
            break
        if _is_link_or_junction(probe):
            return True
    return False


def resolve_project_root_and_scope(
    ctx: GatewayContext,
    rel_paths: Sequence[str] | None = None,
) -> ProjectResolution:
    """Resolve enclosing project root and `project:<name>` / `'global'` scope across workspace and `@mount`s."""
    raw_ws = ctx.get_workspace_root()
    ws_res = raw_ws.resolve(strict=False)
    extra_roots = ctx.runtime.get_extra_roots()
    extra_roots_low = {k.lower(): (k, v) for k, v in extra_roots.items()}

    ordered_paths: list[str] = []
    dot_fallback: list[str] = []
    for rp in rel_paths or ():
        s = str(rp or "").strip().replace("\\", "/")
        if not s:
            continue
        if s == ".":
            dot_fallback.append(s)
        else:
            ordered_paths.append(s)
    had_explicit_non_dot = bool(ordered_paths)
    ordered_paths.extend(dot_fallback)
    if not ordered_paths:
        ordered_paths.append(".")

    unscoped_fallback: ProjectResolution | None = None
    for s in ordered_paths:
        try:
            root_prefix = ""
            stop_root = ws_res
            raw_target: Path | None = None
            if s.startswith("@"):
                parts_m = s.split("/", 1)
                alias_key = parts_m[0][1:]
                matched_er = extra_roots_low.get(alias_key.lower())
                if matched_er is None:
                    continue
                canon_alias, eroot = matched_er
                stop_root = eroot.resolve(strict=False)
                root_prefix = f"@{canon_alias}"
                sub_s = parts_m[1].strip("/") if len(parts_m) > 1 else ""
                if sub_s and ".." in sub_s.split("/"):
                    continue
                raw_target = (stop_root / sub_s) if (sub_s and sub_s != ".") else stop_root
            else:
                p_obj = Path(s)
                if p_obj.is_absolute():
                    if ".." in p_obj.parts or _is_link_or_junction(p_obj):
                        continue
                    probe = p_obj.resolve(strict=False)
                    if probe.is_relative_to(ws_res):
                        if (p_obj.is_relative_to(ws_res) and _has_link_between(ws_res, p_obj)) or (
                            p_obj.is_relative_to(raw_ws) and _has_link_between(raw_ws, p_obj)
                        ):
                            continue
                        raw_target = probe
                        stop_root = ws_res
                    else:
                        matched = False
                        for alias, eroot in extra_roots.items():
                            er_res = eroot.resolve(strict=False)
                            if probe.is_relative_to(er_res):
                                if (p_obj.is_relative_to(er_res) and _has_link_between(er_res, p_obj)) or (
                                    p_obj.is_relative_to(eroot) and _has_link_between(eroot, p_obj)
                                ):
                                    break
                                raw_target = probe
                                stop_root = er_res
                                root_prefix = f"@{alias}"
                                matched = True
                                break
                        if not matched:
                            continue
                else:
                    if ".." in s.split("/"):
                        continue
                    raw_target = ws_res if s == "." else (ws_res / s)
                    stop_root = ws_res

            if raw_target is None or _has_link_between(stop_root, raw_target):
                continue
            cur = raw_target.resolve(strict=False)
            if not cur.is_relative_to(stop_root):
                continue

            while (not cur.exists() or not cur.is_dir()) and cur != stop_root and cur != cur.parent:
                parent = cur.parent
                if not parent.is_relative_to(stop_root):
                    break
                cur = parent

            stop_is_broad = cfg.is_broad_root_dir(stop_root)
            tier1: Path | None = None
            tier2: Path | None = None
            tier3: Path | None = None

            walk = cur
            while walk.is_relative_to(stop_root):
                if stop_is_broad and walk == stop_root:
                    break
                if is_valid_git_marker(walk):
                    tier1 = walk
                    break
                if tier2 is None and _has_regular_marker(walk, PROJECT_MANIFEST_MARKERS):
                    tier2 = walk
                if tier3 is None and _has_regular_marker(walk, PROJECT_DOC_MARKERS):
                    tier3 = walk
                if walk == stop_root or walk == walk.parent:
                    break
                walk = walk.parent

            chosen: Path | None = None
            if (
                tier1 is None
                and tier2 is None
                and (tier3 is None or tier3 == stop_root)
                and not stop_is_broad
                and is_multi_repo_parent_dir(stop_root)
            ):
                if cur != stop_root:
                    rel_parts = cur.relative_to(stop_root).parts
                    if rel_parts:
                        first_dir = stop_root / rel_parts[0]
                        if first_dir.is_dir() and not _is_link_or_junction(first_dir):
                            chosen = first_dir
            else:
                chosen = tier1 or tier2 or tier3
                if chosen is None and not stop_is_broad:
                    chosen = stop_root

            if chosen is None:
                if unscoped_fallback is None:
                    unscoped_fallback = ProjectResolution(
                        project_root=None,
                        project_rel=(root_prefix or "."),
                        scope="global",
                        base_root=stop_root,
                        root_prefix=root_prefix,
                    )
                continue

            rel_sub = chosen.relative_to(stop_root).as_posix()
            if root_prefix:
                project_rel = f"{root_prefix}/{rel_sub}" if rel_sub != "." else root_prefix
            else:
                project_rel = "." if rel_sub == "." else rel_sub
            return ProjectResolution(
                project_root=chosen,
                project_rel=project_rel,
                scope=safe_project_scope(chosen.name),
                base_root=stop_root,
                root_prefix=root_prefix,
            )
        except Exception:
            continue

    if unscoped_fallback is not None:
        return unscoped_fallback
    if had_explicit_non_dot:
        # Explicit non-'.' paths were all unmounted/rejected/outside jail: never misattribute them to ws_res.
        return ProjectResolution(None, ".", "global", ws_res, "")
    if cfg.is_broad_root_dir(ws_res) or is_multi_repo_parent_dir(ws_res):
        return ProjectResolution(None, ".", "global", ws_res, "")
    return ProjectResolution(ws_res, ".", safe_project_scope(ws_res.name), ws_res, "")


def derive_project_scope_for_paths(
    ctx: GatewayContext,
    rel_paths: Sequence[str] | None = None,
) -> str:
    """Derive `project:<name>` or `'global'` for activity logs and checkpoint path filtering."""
    res = resolve_project_root_and_scope(ctx, rel_paths)
    if res.project_root is not None and res.scope != "global":
        return res.scope

    extra_roots = ctx.runtime.get_extra_roots()
    extra_roots_low = {k.lower(): v for k, v in extra_roots.items()}
    for rp in rel_paths or ():
        s = str(rp or "").strip().replace("\\", "/")
        if not s or s == "." or s.startswith("/"):
            continue
        raw_parts = [seg for seg in s.split("/") if seg and seg != "."]
        if not raw_parts or ".." in raw_parts or ":" in raw_parts[0]:
            continue
        segs = raw_parts
        if segs[0].startswith("@"):
            alias_key = segs[0][1:]
            eroot = extra_roots_low.get(alias_key.lower())
            if eroot is None:
                continue
            er_res = eroot.resolve(strict=False)
            if cfg.is_broad_root_dir(er_res) or is_multi_repo_parent_dir(er_res):
                if len(segs) >= 2:
                    cand_scope = safe_project_scope(segs[1])
                    if cand_scope != "global":
                        return cand_scope
            else:
                cand_scope = safe_project_scope(er_res.name)
                if cand_scope != "global":
                    return cand_scope
        elif len(segs) >= 2:
            cand_scope = safe_project_scope(segs[0])
            if cand_scope != "global":
                return cand_scope
    return res.scope


def _inspect_entry_doc_file(
    path: Path,
    max_bytes: int = MAX_ENTRY_DOC_LINE_COUNT_BYTES,
    *,
    expected_dev_ino: tuple[int, int] | None = None,
) -> dict[str, int] | None:
    """Safely open an entry doc with O_NOFOLLOW/fstat hardlink & dev/ino checks, sniff binary head, and count lines."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(str(path), flags)
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        fst = os.fstat(fh.fileno())
        if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
            return None
        if expected_dev_ino is not None and (fst.st_dev, fst.st_ino) != expected_dev_ino:
            return None
        if fst.st_size > max_bytes:
            if b"\x00" in fh.read(4096):
                return None
            return {"bytes": int(fst.st_size)}
        total_read = 0
        newlines = 0
        last_byte = b""
        checked_head = False
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            if not checked_head:
                if b"\x00" in chunk[:4096]:
                    return None
                checked_head = True
            total_read += len(chunk)
            if total_read > max_bytes:
                return {"bytes": int(max(fst.st_size, total_read))}
            newlines += chunk.count(b"\n")
            last_byte = chunk[-1:]
        if total_read == 0:
            return {"lines": 0}
        return {"lines": int(newlines + (0 if last_byte == b"\n" else 1))}


def collect_entry_docs_metadata(
    ctx: GatewayContext,
    scan_dir: Path | None,
    base_root: Path,
    root_prefix: str = "",
) -> list[dict[str, Any]]:
    """Collect metadata-only `{path, lines}` (or `{path, bytes}`) for canonical entry docs in `scan_dir`."""
    if scan_dir is None or _is_link_or_junction(scan_dir):
        return []
    jail = base_root.resolve(strict=False)
    if (scan_dir.is_relative_to(jail) and _has_link_between(jail, scan_dir)) or (
        scan_dir.is_relative_to(base_root) and _has_link_between(base_root, scan_dir)
    ):
        return []
    target = scan_dir.resolve(strict=False)
    if not target.is_relative_to(jail) or _has_link_between(jail, target):
        return []
    matched: list[tuple[int, str, Path, tuple[int, int]]] = []
    try:
        with os.scandir(target) as it:
            for ent in it:
                order = ENTRY_DOC_ORDER.get(ent.name.lower())
                if order is None:
                    continue
                try:
                    if ent.is_symlink() or not ent.is_file(follow_symlinks=False):
                        continue
                    # On Windows, DirEntry.stat() populates from WIN32_FIND_DATA where
                    # st_nlink is always 0. Query os.stat(..., follow_symlinks=False) so
                    # Windows calls GetFileInformationByHandle for real NTFS link counts.
                    st = os.stat(ent.path, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                    continue
                cp = Path(ent.path)
                if _is_link_or_junction(cp):
                    continue
                try:
                    rel_posix = cp.resolve(strict=False).relative_to(jail).as_posix()
                except ValueError:
                    continue
                if _is_sensitive_path(ctx, cp, rel_posix, base_root=jail):
                    continue
                disp = f"{root_prefix}/{rel_posix}" if root_prefix else rel_posix
                matched.append((order, disp, cp, (st.st_dev, st.st_ino)))
    except OSError:
        return []

    matched.sort(key=lambda item: (item[0], item[1].lower()))
    docs: list[dict[str, Any]] = []
    for _ord, disp, cp, dev_ino in matched:
        try:
            meta = _inspect_entry_doc_file(cp, expected_dev_ino=dev_ino)
            if meta is not None:
                docs.append({"path": disp, **meta})
        except OSError:
            continue
    return docs
