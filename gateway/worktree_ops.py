#!/usr/bin/env python3
"""
Isolated Git Worktree lifecycle, objective Git diff/evidence capture,
10 MiB symlink-guarded handoff artifacts, and local coding-agent discovery
for GemBridge Multi-Agent DAG Collaboration Workbench (v0.13.0).

Zero third-party dependencies (pure Python 3.11+ stdlib + git CLI).
"""

from __future__ import annotations

import hashlib
import mimetypes
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

MAX_HANDOFF_TOTAL_BYTES = 10 * 1024 * 1024  # 10 MiB per task
MAX_HANDOFF_SINGLE_BYTES = 10 * 1024 * 1024
MAX_HANDOFF_FILES = 24
MAX_DIFF_CAPTURE_CHARS = 120_000
MAX_UNTRACKED_PREVIEW_BYTES = 64 * 1024
MAX_VERIFY_OUTPUT_CHARS = 16_000
MAX_DIRTY_SYNC_SINGLE_BYTES = 5 * 1024 * 1024
MAX_DIRTY_SYNC_TOTAL_BYTES = 25 * 1024 * 1024

_SAFE_TASK_ID_RE = re.compile(r"^tsk_[a-z0-9_]{4,32}$")
_SAFE_HANDOFF_FILENAME_RE = re.compile(r"^[A-Za-z0-9._\-\u4e00-\u9fff]{1,120}$")
_EPHEMERAL_DIRTY_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "node_modules",
        ".venv",
        "venv",
        ".worktrees",
        "collab_worktrees",
    }
)
_SKIP_SCAN_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "appdata",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        ".worktrees",
        "collab_worktrees",
    }
)


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C.UTF-8"
    return env


def _run_git(
    args: list[str],
    *,
    cwd: Path,
    timeout_sec: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=_git_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
        creationflags=CREATE_NO_WINDOW,
    )


def _run_git_bytes(
    args: list[str],
    *,
    cwd: Path,
    timeout_sec: float = 20.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=_git_env(),
        capture_output=True,
        timeout=timeout_sec,
        check=False,
        creationflags=CREATE_NO_WINDOW,
    )


def validate_task_id(task_id: str) -> str:
    s = str(task_id or "").strip()
    if not _SAFE_TASK_ID_RE.fullmatch(s):
        raise ValueError(f"Invalid task_id format: {task_id!r}")
    return s


def managed_collab_root(home_dir: Path) -> Path:
    root = (Path(home_dir).expanduser().resolve() / "collab_worktrees").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _ensure_inside(child: Path, parent: Path) -> Path:
    rp_parent = parent.resolve()
    rp_child = child.resolve()
    if rp_child != rp_parent and rp_parent not in rp_child.parents:
        raise PermissionError(f"Path escapes managed collaboration root: {child}")
    return rp_child


def inspect_git_repo(candidate: Path) -> dict[str, Any] | None:
    """Return `{repo_root, branch, head_sha}` if `candidate` lies inside a valid Git worktree."""
    try:
        p = Path(candidate).expanduser().resolve()
    except OSError:
        return None
    if not p.is_dir():
        return None
    top = _run_git(["rev-parse", "--show-toplevel"], cwd=p, timeout_sec=5.0)
    if top.returncode != 0:
        return None
    raw_top = top.stdout.strip()
    if not raw_top:
        return None
    repo_root = Path(raw_top).resolve()
    head = _run_git(["rev-parse", "HEAD"], cwd=repo_root, timeout_sec=5.0)
    if head.returncode != 0 or not head.stdout.strip():
        return None
    br = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root, timeout_sec=5.0)
    branch = br.stdout.strip() if br.returncode == 0 and br.stdout.strip() else "HEAD"
    return {
        "repo_root": str(repo_root),
        "branch": branch,
        "head_sha": head.stdout.strip(),
        "short_sha": head.stdout.strip()[:7],
    }


_REPO_LIST_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_PRIORITY_CONTAINER_RE = re.compile(r"(github|dev|proj|repo|code|work|src)", re.IGNORECASE)


def _is_path_within_authorized_roots(
    candidate: Path,
    *,
    home_dir: Path | None,
    workspace_root: Path | None,
    extra_mounts: list[dict[str, Any]] | None = None,
) -> bool:
    """Return True if `candidate` is safely inside `workspace_root` or an authorized `extra_mount` (never `home_dir`)."""
    try:
        rp = candidate.expanduser().resolve()
    except OSError:
        return False
    if home_dir is not None:
        try:
            hp = Path(home_dir).expanduser().resolve()
            if rp == hp or hp in rp.parents:
                return False
        except OSError:
            return False

    if workspace_root is not None:
        try:
            ws = Path(workspace_root).expanduser().resolve()
            if rp == ws or ws in rp.parents:
                return True
        except OSError:
            pass

    for m in extra_mounts or []:
        m_path = m.get("path")
        if not m_path:
            continue
        try:
            mp = Path(m_path).expanduser().resolve()
            if rp == mp or mp in rp.parents:
                return True
        except OSError:
            continue
    return False


def _format_repo_rel_hint(
    repo_root: Path,
    *,
    workspace_root: Path | None,
    extra_mounts: list[dict[str, Any]] | None = None,
) -> tuple[str, str]:
    """Return `(display_label, repo_path_hint)` for `repo_root`."""
    rp = repo_root.resolve()
    if workspace_root is not None:
        try:
            ws = Path(workspace_root).expanduser().resolve()
            if rp == ws:
                return (ws.name or str(ws), ".")
            if ws in rp.parents:
                rel = rp.relative_to(ws).as_posix()
                label = f"{rp.name} ({rel})" if "/" in rel else rp.name
                return (label, str(rp))
        except OSError:
            pass
    for m in extra_mounts or []:
        alias = str(m.get("alias") or "").strip()
        m_path = m.get("path")
        if not alias or not m_path:
            continue
        try:
            mp = Path(m_path).expanduser().resolve()
            if rp == mp:
                return (f"@{alias} ({mp.name})", f"@{alias}")
            if mp in rp.parents:
                rel = rp.relative_to(mp).as_posix()
                return (f"{rp.name} (@{alias}/{rel})", str(rp))
        except OSError:
            continue
    return (rp.name or str(rp), str(rp))


def list_workspace_git_repos(
    workspace_root: Path | None,
    extra_mounts: list[dict[str, Any]] | None = None,
    *,
    home_dir: Path | None = None,
    recent_repos: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Discover recent + workspace + @mount Git repos (60s TTL cached for sub-10ms UI responsiveness)."""
    rec_tuple = tuple(str(x).strip() for x in (recent_repos or []) if str(x).strip())
    cache_key = f"{workspace_root}|{[ (m.get('alias'), str(m.get('path'))) for m in (extra_mounts or []) ]}|{rec_tuple}"
    now_m = time.monotonic()
    hit = _REPO_LIST_CACHE.get(cache_key)
    if hit is not None and (now_m - hit[0]) < 60.0:
        return list(hit[1])

    found: list[dict[str, Any]] = []
    seen_roots: set[str] = set()

    def _add_repo(info: dict[str, Any], label: str, rel_hint: str, *, pinned_recent: bool = False) -> None:
        key = info["repo_root"].lower() if IS_WIN else info["repo_root"]
        if key in seen_roots:
            return
        seen_roots.add(key)
        found.append(
            {
                "label": label,
                "repo_path": rel_hint,
                "repo_root": info["repo_root"],
                "branch": info["branch"],
                "head_sha": info["head_sha"],
                "short_sha": info["short_sha"],
                "recent": pinned_recent,
            }
        )

    for raw_rec in rec_tuple[:12]:
        try:
            cand = Path(raw_rec).expanduser().resolve()
        except OSError:
            continue
        if not _is_path_within_authorized_roots(
            cand,
            home_dir=home_dir,
            workspace_root=workspace_root,
            extra_mounts=extra_mounts,
        ):
            continue
        info = inspect_git_repo(cand)
        if info is None:
            continue
        rr = Path(info["repo_root"]).resolve()
        if not _is_path_within_authorized_roots(
            rr,
            home_dir=home_dir,
            workspace_root=workspace_root,
            extra_mounts=extra_mounts,
        ):
            continue
        lbl, hint_val = _format_repo_rel_hint(rr, workspace_root=workspace_root, extra_mounts=extra_mounts)
        _add_repo(info, lbl, hint_val, pinned_recent=True)

    if workspace_root is not None:
        try:
            ws = Path(workspace_root).expanduser().resolve()
        except OSError:
            ws = None
        if ws is not None and ws.is_dir():
            direct = inspect_git_repo(ws)
            if direct is not None and Path(direct["repo_root"]).resolve() == ws:
                _add_repo(direct, ws.name or ".", ".")
            else:
                deadline = time.monotonic() + 5.0
                try:
                    children = sorted(ws.iterdir(), key=lambda x: x.name.lower())
                except OSError:
                    children = []
                level2_containers: list[tuple[Path, str]] = []
                for ch in children[:200]:
                    if len(found) >= 30 or time.monotonic() > deadline:
                        break
                    if ch.name.startswith((".", "$")) or ch.name.lower() in _SKIP_SCAN_DIRS:
                        continue
                    try:
                        if not ch.is_dir() or ch.is_symlink():
                            continue
                        if (ch / ".git").exists():
                            info = inspect_git_repo(ch)
                            if info is not None:
                                _add_repo(info, ch.name, ch.name)
                        else:
                            level2_containers.append((ch, ch.name))
                    except OSError:
                        continue
                level2_containers.sort(key=lambda pair: (0 if _PRIORITY_CONTAINER_RE.search(pair[1]) else 1, pair[1].lower()))
                for parent_dir, parent_rel in level2_containers[:30]:
                    if len(found) >= 30 or time.monotonic() > deadline:
                        break
                    try:
                        sub_children = sorted(parent_dir.iterdir(), key=lambda x: x.name.lower())
                    except OSError:
                        continue
                    for sub in sub_children[:120]:
                        if len(found) >= 30 or time.monotonic() > deadline:
                            break
                        if sub.name.startswith((".", "$")) or sub.name.lower() in _SKIP_SCAN_DIRS:
                            continue
                        try:
                            if not sub.is_dir() or sub.is_symlink():
                                continue
                            if (sub / ".git").exists():
                                info = inspect_git_repo(sub)
                                if info is not None:
                                    rel2 = f"{parent_rel}/{sub.name}"
                                    _add_repo(info, rel2, rel2)
                        except OSError:
                            continue

    for m in extra_mounts or []:
        alias = str(m.get("alias") or "").strip()
        m_path = m.get("path")
        if not alias or not m_path:
            continue
        try:
            mp = Path(m_path).expanduser().resolve()
        except OSError:
            continue
        if (mp / ".git").exists():
            info = inspect_git_repo(mp)
            if info is not None:
                _add_repo(info, f"@{alias} ({mp.name})", f"@{alias}")

    if len(_REPO_LIST_CACHE) > 16:
        _REPO_LIST_CACHE.clear()
    _REPO_LIST_CACHE[cache_key] = (time.monotonic(), list(found))
    return found


def resolve_target_repo_dir(
    *,
    home_dir: Path,
    workspace_root: Path | None,
    repo_hint: str = "",
    extra_mounts: list[dict[str, Any]] | None = None,
    default_repo: str = "",
    recent_repos: list[str] | None = None,
) -> Path:
    """Resolve `repo_hint` ('.', absolute/relative folder path, repo basename, '@alias[/sub]', or '_demo') safely."""
    hint = str(repo_hint or "").strip()
    c_root = managed_collab_root(home_dir)
    demo_dir = (c_root / "_demo_repo").resolve()
    if hint == "_demo" or (hint and os.path.isabs(hint) and Path(hint).resolve() == demo_dir):
        if not (demo_dir / ".git").exists():
            ensure_demo_git_repo(home_dir)
        return demo_dir

    def _try_authorized_candidate(cand_path: Path) -> Path | None:
        if not _is_path_within_authorized_roots(
            cand_path,
            home_dir=home_dir,
            workspace_root=workspace_root,
            extra_mounts=extra_mounts,
        ):
            return None
        info = inspect_git_repo(cand_path)
        if info is None:
            return None
        rr = Path(info["repo_root"]).resolve()
        if not _is_path_within_authorized_roots(
            rr,
            home_dir=home_dir,
            workspace_root=workspace_root,
            extra_mounts=extra_mounts,
        ):
            return None
        return rr

    repos = list_workspace_git_repos(
        workspace_root,
        extra_mounts=extra_mounts,
        home_dir=home_dir,
        recent_repos=recent_repos,
    )

    if not hint or hint == ".":
        # If workspace_root itself is directly a Git repo root, prefer it immediately
        if workspace_root is not None:
            ws_info = inspect_git_repo(workspace_root)
            if ws_info is not None and Path(ws_info["repo_root"]).resolve() == Path(workspace_root).expanduser().resolve():
                return Path(ws_info["repo_root"]).resolve()
        # Otherwise prefer operator's active Cockpit default_repo if valid!
        if default_repo.strip():
            if default_repo.strip() == "_demo":
                if not (demo_dir / ".git").exists():
                    ensure_demo_git_repo(home_dir)
                return demo_dir
            try:
                def_hit = _try_authorized_candidate(Path(default_repo.strip()))
                if def_hit is not None:
                    return def_hit
            except OSError:
                pass
        if repos:
            return Path(repos[0]["repo_root"]).resolve()
        if workspace_root is not None:
            ws_hit = _try_authorized_candidate(Path(workspace_root))
            if ws_hit is not None:
                return ws_hit
        raise ValueError("No Git repository found in workspace. Browse and select a Git repository folder in Collab.")

    # 1. Exact or case-insensitive match against discovered/recent repos (including folder basename!)
    hint_norm = hint.replace("\\", "/").rstrip("/")
    hint_low = hint_norm.lower()
    for r in repos:
        r_root = str(r["repo_root"])
        r_path = str(r["repo_path"])
        r_name = Path(r_root).name
        if hint in (r_path, r["label"], r_root, r_name):
            return Path(r_root).resolve()
        if hint_low in (
            r_path.replace("\\", "/").rstrip("/").lower(),
            r_root.replace("\\", "/").rstrip("/").lower(),
            r_name.lower(),
        ):
            return Path(r_root).resolve()

    # 2. @mount_alias or @mount_alias/subpath
    if hint.startswith("@"):
        raw_alias, _, sub_rel = hint[1:].replace("\\", "/").partition("/")
        for m in extra_mounts or []:
            if str(m.get("alias") or "").strip().lower() == raw_alias.strip().lower() and m.get("path"):
                mp = Path(m["path"]).expanduser().resolve()
                cand = (mp / sub_rel).resolve() if sub_rel.strip() else mp
                if cand == mp or mp in cand.parents:
                    m_hit = _try_authorized_candidate(cand)
                    if m_hit is not None:
                        return m_hit

    # 3. Direct absolute path inside workspace_root or extra_mounts (e.g. from /ui Folder Picker or Gemini Chat!)
    if os.path.isabs(hint):
        try:
            abs_hit = _try_authorized_candidate(Path(hint))
            if abs_hit is not None:
                return abs_hit
        except OSError:
            pass

    # 4. Relative subpath under workspace_root
    if workspace_root is not None and not os.path.isabs(hint):
        try:
            ws_res = Path(workspace_root).expanduser().resolve()
            cand = (ws_res / hint).resolve()
            if cand == ws_res or ws_res in cand.parents:
                rel_hit = _try_authorized_candidate(cand)
                if rel_hit is not None:
                    return rel_hit
        except OSError:
            pass

    raise ValueError(f"Repository {hint!r} is not an authorized Git repository under workspace or @mounts")


def ensure_task_handoff_dir(home_dir: Path, task_id: str) -> Path:
    tid = validate_task_id(task_id)
    c_root = managed_collab_root(home_dir)
    ho_root = (c_root / "handoffs").resolve()
    ho_root.mkdir(parents=True, exist_ok=True)
    target = _ensure_inside(ho_root / tid, ho_root)
    target.mkdir(parents=True, exist_ok=True)
    return target


def _is_ephemeral_dirty_rel(rel_path: str) -> bool:
    clean = str(rel_path or "").strip().replace("\\", "/").strip("/")
    if not clean:
        return True
    parts = Path(clean).parts
    if ".." in parts:
        return True
    low = clean.lower()
    if low.endswith((".pyc", ".pyo", ".ds_store", "thumbs.db")):
        return True
    return any(seg.lower() in _EPHEMERAL_DIRTY_DIRS for seg in parts)


def _has_symlink_component(root: Path, rel_path: str) -> bool:
    cur = root
    for part in Path(rel_path).parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
    return False


def inspect_repo_dirty_state(repo_dir: Path) -> dict[str, Any]:
    """Inspect uncommitted tracked & non-ignored untracked changes in `repo_dir` without mutating Git state."""
    info = inspect_git_repo(repo_dir)
    if info is None:
        return {
            "is_dirty": False,
            "dirty_count": 0,
            "dirty_files": [],
            "tracked_dirty_files": [],
            "untracked_files": [],
            "deleted_files": [],
            "has_staged": False,
        }
    repo_root = Path(info["repo_root"]).resolve()
    st = _run_git(["status", "--porcelain=v1", "-z", "-uall"], cwd=repo_root, timeout_sec=8.0)
    if st.returncode != 0 or not st.stdout:
        return {
            "is_dirty": False,
            "dirty_count": 0,
            "dirty_files": [],
            "tracked_dirty_files": [],
            "untracked_files": [],
            "deleted_files": [],
            "has_staged": False,
        }

    tracked_dirty: list[str] = []
    untracked: list[str] = []
    deleted: list[str] = []
    dirty_all: list[str] = []
    seen_all: set[str] = set()
    seen_tracked: set[str] = set()
    seen_untracked: set[str] = set()
    seen_deleted: set[str] = set()
    has_staged = False

    tokens = st.stdout.split("\0")
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if len(entry) < 4:
            continue
        xy = entry[:2]
        rel_p = entry[3:].replace("\\", "/").strip("/")
        orig_p = ""
        if "R" in xy or "C" in xy:
            if idx < len(tokens):
                orig_p = tokens[idx].replace("\\", "/").strip("/")
                idx += 1
        if xy == "!!":
            continue
        if _is_ephemeral_dirty_rel(rel_p):
            continue
        if xy[0] not in (" ", "?", "!"):
            has_staged = True
        if xy == "??":
            if rel_p not in seen_untracked:
                seen_untracked.add(rel_p)
                untracked.append(rel_p)
        else:
            if rel_p not in seen_tracked:
                seen_tracked.add(rel_p)
                tracked_dirty.append(rel_p)
            if "D" in xy and rel_p not in seen_deleted:
                seen_deleted.add(rel_p)
                deleted.append(rel_p)
            if orig_p and not _is_ephemeral_dirty_rel(orig_p) and "R" in xy and orig_p not in seen_deleted:
                seen_deleted.add(orig_p)
                deleted.append(orig_p)
        if rel_p not in seen_all:
            seen_all.add(rel_p)
            dirty_all.append(rel_p)

    return {
        "is_dirty": len(dirty_all) > 0,
        "dirty_count": len(dirty_all),
        "dirty_files": dirty_all,
        "tracked_dirty_files": tracked_dirty,
        "untracked_files": untracked,
        "deleted_files": deleted,
        "has_staged": has_staged,
    }


def create_task_worktree(
    *,
    home_dir: Path,
    repo_dir: Path,
    task_id: str,
    base_ref: str = "",
    sync_dirty: bool = True,
) -> dict[str, Any]:
    """Create an isolated Git worktree (`gembridge/<task_id>`) under `<home_dir>/collab_worktrees/wt/`.

    When `sync_dirty` is True and the main repository has uncommitted local files, mirrors those live
    working-tree edits into an isolated baseline snapshot commit on `gembridge/<task_id>` so:
    1. Background AI workers see the user's actual current files (not a stale HEAD),
    2. Task diffs & AI Judge audits only show the AI worker's delta against that baseline, and
    3. Merging back applies only the worker's verified delta safely without losing unrelated local WIP.
    """
    tid = validate_task_id(task_id)
    info = inspect_git_repo(repo_dir)
    if info is None:
        raise ValueError(f"Target directory is not a valid Git repository with commits: {repo_dir}")

    repo_root = Path(info["repo_root"]).resolve()
    target_branch = info["branch"]
    repo_head_commit = info["head_sha"]
    base_commit = repo_head_commit
    if base_ref.strip():
        rev = _run_git(["rev-parse", "--verify", base_ref.strip() + "^{commit}"], cwd=repo_root, timeout_sec=5.0)
        if rev.returncode == 0 and rev.stdout.strip():
            base_commit = rev.stdout.strip()
            repo_head_commit = base_commit

    c_root = managed_collab_root(home_dir)
    wt_parent = (c_root / "wt").resolve()
    wt_parent.mkdir(parents=True, exist_ok=True)
    repo_hash = hashlib.sha1(str(repo_root).encode("utf-8")).hexdigest()[:8]
    wt_dir = _ensure_inside(wt_parent / f"{repo_hash}_{tid}", wt_parent)
    branch_name = f"gembridge/{tid}"

    _run_git(["worktree", "prune"], cwd=repo_root, timeout_sec=10.0)
    if wt_dir.exists():
        # Reuse existing worktree if already initialized for this task (e.g. R2/3 rework!)
        existing = inspect_git_repo(wt_dir)
        if existing is not None:
            handoff_dir = ensure_task_handoff_dir(home_dir, tid)
            return {
                "repo_root": str(repo_root),
                "worktree_path": str(wt_dir),
                "worktree_branch": branch_name,
                "target_branch": target_branch,
                "base_commit": base_commit,
                "repo_head_commit": repo_head_commit,
                "head_commit": existing["head_sha"],
                "handoff_dir": str(handoff_dir),
                "reused": True,
                "dirty_synced": False,
                "base_dirty_files": [],
                "skipped_dirty_files": [],
            }
        shutil.rmtree(wt_dir, ignore_errors=True)

    add_res = _run_git(
        ["worktree", "add", "-B", branch_name, str(wt_dir), base_commit],
        cwd=repo_root,
        timeout_sec=30.0,
    )
    if add_res.returncode != 0:
        err_msg = (add_res.stderr or add_res.stdout or "git worktree add failed").strip()
        raise RuntimeError(f"Failed to create isolated Git worktree: {err_msg}")

    dirty_info = inspect_repo_dirty_state(repo_root)
    dirty_synced = False
    synced_dirty_files: list[str] = []
    skipped_dirty_files: list[str] = []

    if sync_dirty and not base_ref.strip() and dirty_info["is_dirty"]:
        bytes_copied = 0
        for del_rel in dirty_info["deleted_files"]:
            if _has_symlink_component(wt_dir, del_rel):
                continue
            try:
                wt_del_p = _ensure_inside(wt_dir / del_rel, wt_dir)
            except PermissionError:
                continue
            if wt_del_p.is_file() and not wt_del_p.is_symlink():
                try:
                    wt_del_p.unlink()
                    if del_rel not in synced_dirty_files:
                        synced_dirty_files.append(del_rel)
                except OSError:
                    pass

        for rel_p in dirty_info["dirty_files"]:
            if _has_symlink_component(repo_root, rel_p) or _has_symlink_component(wt_dir, rel_p):
                skipped_dirty_files.append(rel_p)
                continue
            try:
                src_p = _ensure_inside(repo_root / rel_p, repo_root)
                dst_p = _ensure_inside(wt_dir / rel_p, wt_dir)
            except PermissionError:
                skipped_dirty_files.append(rel_p)
                continue

            if not src_p.exists():
                if dst_p.is_file() and not dst_p.is_symlink():
                    try:
                        dst_p.unlink()
                    except OSError:
                        pass
                if rel_p not in synced_dirty_files:
                    synced_dirty_files.append(rel_p)
                continue

            if not src_p.is_file():
                continue

            try:
                fsize = src_p.stat().st_size
            except OSError:
                skipped_dirty_files.append(rel_p)
                continue

            if fsize > MAX_DIRTY_SYNC_SINGLE_BYTES or (bytes_copied + fsize) > MAX_DIRTY_SYNC_TOTAL_BYTES:
                skipped_dirty_files.append(rel_p)
                continue

            try:
                dst_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_p, dst_p)
                bytes_copied += fsize
                if rel_p not in synced_dirty_files:
                    synced_dirty_files.append(rel_p)
            except OSError:
                skipped_dirty_files.append(rel_p)

        st_wt = _run_git(["status", "--porcelain", "-uall"], cwd=wt_dir, timeout_sec=10.0)
        if (st_wt.stdout or "").strip():
            _run_git(["add", "-A"], cwd=wt_dir, timeout_sec=15.0)
            c_base = _run_git(
                [
                    "-c",
                    "user.name=GemBridge Baseline",
                    "-c",
                    "user.email=collab@gembridge.local",
                    "commit",
                    "-m",
                    f"collab({tid}): baseline snapshot of local uncommitted workspace",
                ],
                cwd=wt_dir,
                timeout_sec=15.0,
            )
            if c_base.returncode == 0:
                rev_b = _run_git(["rev-parse", "HEAD"], cwd=wt_dir, timeout_sec=5.0)
                if rev_b.returncode == 0 and rev_b.stdout.strip():
                    base_commit = rev_b.stdout.strip()
                    dirty_synced = True

    handoff_dir = ensure_task_handoff_dir(home_dir, tid)
    return {
        "repo_root": str(repo_root),
        "worktree_path": str(wt_dir),
        "worktree_branch": branch_name,
        "target_branch": target_branch,
        "base_commit": base_commit,
        "repo_head_commit": repo_head_commit,
        "head_commit": base_commit,
        "handoff_dir": str(handoff_dir),
        "reused": False,
        "dirty_synced": dirty_synced,
        "base_dirty_files": synced_dirty_files if dirty_synced else dirty_info["dirty_files"],
        "skipped_dirty_files": skipped_dirty_files,
    }


def save_handoff_file(
    *,
    home_dir: Path,
    task_id: str,
    filename: str,
    content_bytes: bytes,
) -> dict[str, Any]:
    """Safely write a handoff artifact (<=10 MiB total, no symlinks or traversal) for `task_id`."""
    ho_dir = ensure_task_handoff_dir(home_dir, task_id)
    fname = str(filename or "").strip()
    if not _SAFE_HANDOFF_FILENAME_RE.fullmatch(fname) or fname in (".", ".."):
        raise ValueError(f"Invalid handoff filename: {filename!r}")
    if len(content_bytes) > MAX_HANDOFF_SINGLE_BYTES:
        raise ValueError("Handoff file exceeds 10 MiB limit")

    existing_total = 0
    existing_count = 0
    for item in ho_dir.iterdir():
        if item.is_symlink():
            continue
        if item.is_file() and item.name != fname:
            existing_count += 1
            existing_total += item.stat().st_size
    if existing_count >= MAX_HANDOFF_FILES:
        raise ValueError(f"Maximum handoff files ({MAX_HANDOFF_FILES}) exceeded")
    if existing_total + len(content_bytes) > MAX_HANDOFF_TOTAL_BYTES:
        raise ValueError("Total handoff artifacts for this task exceed 10 MiB cap")

    dest = _ensure_inside(ho_dir / fname, ho_dir)
    if dest.exists() and dest.is_symlink():
        raise PermissionError("Refusing to overwrite symlink in handoff directory")
    dest.write_bytes(content_bytes)
    return {"name": fname, "bytes": len(content_bytes), "path": str(dest)}


def list_handoff_files(
    home_dir: Path,
    task_id: str,
    *,
    redact_fn: Callable[[str], str] | None = None,
) -> list[dict[str, Any]]:
    """Inspect non-symlink handoff files in `<home_dir>/collab_worktrees/handoffs/<task_id>`."""
    tid = validate_task_id(task_id)
    c_root = managed_collab_root(home_dir)
    ho_dir = (c_root / "handoffs" / tid).resolve()
    if not ho_dir.is_dir():
        return []
    _ensure_inside(ho_dir, c_root / "handoffs")

    items: list[dict[str, Any]] = []
    for p in sorted(ho_dir.iterdir(), key=lambda x: x.name.lower())[:MAX_HANDOFF_FILES]:
        if p.is_symlink() or not p.is_file():
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        mime, _ = mimetypes.guess_type(p.name)
        mime_str = mime or "application/octet-stream"
        is_image = mime_str.startswith("image/")
        is_text = (
            mime_str.startswith("text/")
            or p.suffix.lower() in (".md", ".txt", ".json", ".yaml", ".yml", ".py", ".ts", ".tsx", ".js", ".css", ".html", ".log")
        )
        preview = ""
        if is_text and st.st_size <= 32 * 1024:
            try:
                raw_txt = p.read_text(encoding="utf-8", errors="replace")[:2000]
                preview = redact_fn(raw_txt) if callable(redact_fn) else raw_txt
            except OSError:
                preview = ""
        items.append(
            {
                "name": p.name,
                "bytes": int(st.st_size),
                "mime_type": mime_str,
                "is_text": is_text,
                "is_image": is_image,
                "preview": preview,
                "updated_at": float(st.st_mtime),
            }
        )
    return items


def _synthesize_untracked_diff(wt_dir: Path, rel_path: str) -> tuple[int, str]:
    target = (wt_dir / rel_path).resolve()
    if wt_dir not in target.parents or not target.is_file() or target.is_symlink():
        return 0, ""
    try:
        raw = target.read_bytes()
    except OSError:
        return 0, ""
    if b"\x00" in raw[:4096]:
        return 0, f"diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\nBinary file b/{rel_path} added\n"
    clipped = raw[:MAX_UNTRACKED_PREVIEW_BYTES].decode("utf-8", errors="replace")
    lines = clipped.splitlines()
    plus_lines = "\n".join(f"+{ln}" for ln in lines[:400])
    hdr = (
        f"diff --git a/{rel_path} b/{rel_path}\n"
        f"new file mode 100644\n"
        f"--- /dev/null\n"
        f"+++ b/{rel_path}\n"
        f"@@ -0,0 +1,{min(len(lines), 400)} @@\n"
        f"{plus_lines}\n"
    )
    return len(lines), hdr


def apply_worktree_file_changes(
    *,
    home_dir: Path,
    worktree_path: str | Path,
    changes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Apply structured file edits (`content`, `search`/`replace`, `hunks`, `delete`) strictly inside `worktree_path`."""
    if not isinstance(changes, list) or not changes:
        raise ValueError("'changes' must be a non-empty list of file edit objects")
    if len(changes) > 32:
        raise ValueError("Maximum 32 file change entries per submission")

    c_root = managed_collab_root(home_dir)
    wt_root = (c_root / "wt").resolve()
    wt_dir = _ensure_inside(Path(worktree_path), wt_root)
    if not wt_dir.is_dir():
        raise ValueError("Isolated worktree directory does not exist")

    def _replace_once_with_trim_fallback(orig_text: str, s_txt: str, r_txt: str) -> tuple[str, bool]:
        nl = "\r\n" if "\r\n" in orig_text else "\n"
        norm = orig_text.replace("\r\n", "\n")
        sn = s_txt.replace("\r\n", "\n")
        rn = r_txt.replace("\r\n", "\n")
        if sn and sn in norm:
            out = norm.replace(sn, rn, 1)
            return (out.replace("\n", "\r\n") if nl == "\r\n" else out), True
        c_lines = norm.split("\n")
        s_lines = [ln.strip() for ln in sn.split("\n")]
        if not s_lines or not any(s_lines):
            return orig_text, False
        w_len = len(s_lines)
        hits = [
            i for i in range(0, len(c_lines) - w_len + 1)
            if [c_lines[i + j].strip() for j in range(w_len)] == s_lines
        ]
        if len(hits) == 1:
            idx0 = hits[0]
            out = "\n".join(c_lines[:idx0] + rn.split("\n") + c_lines[idx0 + w_len :])
            return (out.replace("\n", "\r\n") if nl == "\r\n" else out), True
        return orig_text, False

    applied: list[str] = []
    for idx, item in enumerate(changes):
        if not isinstance(item, dict):
            raise ValueError(f"Change #{idx + 1} must be an object")
        rel_raw = str(item.get("path") or "").strip().replace("\\", "/").lstrip("/")
        if not rel_raw or rel_raw == ".git" or rel_raw.startswith(".git/") or ".." in Path(rel_raw).parts:
            raise PermissionError(f"Unsafe relative file path in changes: {rel_raw!r}")
        target = _ensure_inside((wt_dir / rel_raw).resolve(), wt_dir)
        if target.exists() and target.is_symlink():
            raise PermissionError(f"Refusing to modify symlink inside worktree: {rel_raw}")

        if bool(item.get("delete", False)):
            if target.is_file():
                target.unlink()
                if rel_raw not in applied:
                    applied.append(rel_raw)
            continue

        if "content" in item and item["content"] is not None:
            text_val = str(item["content"])
            if len(text_val.encode("utf-8")) > 1024 * 1024:
                raise ValueError(f"File content exceeds 1 MiB limit: {rel_raw}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text_val, encoding="utf-8")
            if rel_raw not in applied:
                applied.append(rel_raw)
            continue

        hunks = item.get("hunks")
        if not isinstance(hunks, list):
            if "search" in item or "replace" in item:
                hunks = [{"search": item.get("search", ""), "replace": item.get("replace", "")}]
            else:
                raise ValueError(f"Change for {rel_raw!r} must provide 'content', 'search'/'replace', 'hunks', or 'delete'")

        if not target.is_file():
            if len(hunks) == 1 and not str(hunks[0].get("search") or "").strip():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(str(hunks[0].get("replace") or ""), encoding="utf-8")
                if rel_raw not in applied:
                    applied.append(rel_raw)
                continue
            raise FileNotFoundError(f"File not found in isolated worktree for search/replace: {rel_raw}")

        cur_text = target.read_text(encoding="utf-8", errors="replace")
        for h_idx, hk in enumerate(hunks):
            if not isinstance(hk, dict):
                raise ValueError(f"Invalid hunk #{h_idx + 1} for {rel_raw}")
            s_val = str(hk.get("search") or "")
            r_val = str(hk.get("replace") or "")
            cur_text, matched = _replace_once_with_trim_fallback(cur_text, s_val, r_val)
            if not matched:
                raise ValueError(f"Search block #{h_idx + 1} did not match existing lines in {rel_raw}")
        target.write_text(cur_text, encoding="utf-8")
        if rel_raw not in applied:
            applied.append(rel_raw)

    return {"ok": True, "applied_files": applied}


def capture_objective_evidence(
    *,
    home_dir: Path,
    task_id: str,
    worktree_path: str,
    base_commit: str,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Independently inspect a task's isolated Git worktree without trusting agent claims."""
    tid = validate_task_id(task_id)
    c_root = managed_collab_root(home_dir)
    wt_root = (c_root / "wt").resolve()
    if not worktree_path or not str(worktree_path).strip():
        return {
            "captured_at": time.time(),
            "worktree_exists": False,
            "head_commit": "",
            "short_base": (base_commit or "")[:7],
            "short_head": "",
            "dirty_uncommitted": False,
            "changed_files": [],
            "total_additions": 0,
            "total_deletions": 0,
            "diff_text": "",
            "diff_truncated": False,
            "handoff_files": list_handoff_files(home_dir, tid, redact_fn=redact_fn),
        }

    wt_dir = _ensure_inside(Path(worktree_path), wt_root)
    if not wt_dir.is_dir():
        return {
            "captured_at": time.time(),
            "worktree_exists": False,
            "head_commit": "",
            "short_base": (base_commit or "")[:7],
            "short_head": "",
            "dirty_uncommitted": False,
            "changed_files": [],
            "total_additions": 0,
            "total_deletions": 0,
            "diff_text": "",
            "diff_truncated": False,
            "handoff_files": list_handoff_files(home_dir, tid, redact_fn=redact_fn),
        }

    head_res = _run_git(["rev-parse", "HEAD"], cwd=wt_dir, timeout_sec=5.0)
    head_commit = head_res.stdout.strip() if head_res.returncode == 0 else ""
    base_ref = (base_commit or "").strip() or "HEAD"

    st_res = _run_git(["status", "--porcelain", "-uall"], cwd=wt_dir, timeout_sec=10.0)
    porcelain_lines = [ln for ln in (st_res.stdout or "").splitlines() if ln.strip()]
    dirty_uncommitted = len(porcelain_lines) > 0

    _EPHEMERAL_DIRS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules"})
    untracked_rels: list[str] = []
    for ln in porcelain_lines:
        if ln.startswith("?? "):
            rel_u = ln[3:].strip().strip('"').replace("\\", "/")
            if not rel_u or ".." in Path(rel_u).parts:
                continue
            low_u = rel_u.lower()
            if low_u.endswith((".pyc", ".pyo", ".ds_store")) or any(seg in _EPHEMERAL_DIRS for seg in low_u.split("/")):
                continue
            untracked_rels.append(rel_u)

    # Compare base_commit against live working tree so both committed and unstaged changes are caught
    numstat = _run_git(["diff", "--numstat", base_ref], cwd=wt_dir, timeout_sec=15.0)
    name_status = _run_git(["diff", "--name-status", base_ref], cwd=wt_dir, timeout_sec=15.0)
    status_map: dict[str, str] = {}
    for ln in (name_status.stdout or "").splitlines():
        parts = ln.split("\t")
        if len(parts) >= 2:
            code = parts[0].strip()[:1] or "M"
            fpath = parts[-1].strip().replace("\\", "/")
            status_map[fpath] = code

    changed_files: list[dict[str, Any]] = []
    total_add = 0
    total_del = 0
    seen_paths: set[str] = set()

    for ln in (numstat.stdout or "").splitlines():
        parts = ln.split("\t")
        if len(parts) < 3:
            continue
        raw_a, raw_d, raw_p = parts[0].strip(), parts[1].strip(), parts[2].strip().replace("\\", "/")
        is_bin = raw_a == "-" or raw_d == "-"
        add_n = 0 if is_bin else int(raw_a or "0")
        del_n = 0 if is_bin else int(raw_d or "0")
        total_add += add_n
        total_del += del_n
        seen_paths.add(raw_p)
        changed_files.append(
            {
                "path": raw_p,
                "status": status_map.get(raw_p, "M"),
                "additions": add_n,
                "deletions": del_n,
                "binary": is_bin,
            }
        )

    diff_res = _run_git(["diff", "--no-color", "--unified=3", base_ref], cwd=wt_dir, timeout_sec=20.0)
    diff_chunks: list[str] = [diff_res.stdout or ""]

    for u_rel in untracked_rels[:30]:
        if u_rel in seen_paths:
            continue
        add_u, syn_diff = _synthesize_untracked_diff(wt_dir, u_rel)
        total_add += add_u
        seen_paths.add(u_rel)
        changed_files.append(
            {
                "path": u_rel,
                "status": "A",
                "additions": add_u,
                "deletions": 0,
                "binary": "Binary file" in syn_diff,
                "untracked": True,
            }
        )
        if syn_diff:
            diff_chunks.append(syn_diff)

    raw_diff_text = "\n".join(ch for ch in diff_chunks if ch)
    diff_truncated = len(raw_diff_text) > MAX_DIFF_CAPTURE_CHARS
    if diff_truncated:
        raw_diff_text = raw_diff_text[:MAX_DIFF_CAPTURE_CHARS] + "\n... [diff truncated at 120,000 chars]\n"
    if callable(redact_fn) and raw_diff_text:
        raw_diff_text = redact_fn(raw_diff_text)

    return {
        "captured_at": time.time(),
        "worktree_exists": True,
        "head_commit": head_commit,
        "short_base": (base_commit or "")[:7],
        "short_head": head_commit[:7],
        "dirty_uncommitted": dirty_uncommitted,
        "changed_files": changed_files,
        "total_additions": total_add,
        "total_deletions": total_del,
        "diff_text": raw_diff_text,
        "diff_truncated": diff_truncated,
        "handoff_files": list_handoff_files(home_dir, tid, redact_fn=redact_fn),
    }


def run_worktree_verify_command(
    *,
    home_dir: Path,
    worktree_path: str,
    verify_cmd: str,
    timeout_sec: float = 45.0,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Run a task's verification command inside its isolated Git worktree (human-triggered)."""
    cmd = str(verify_cmd or "").strip()
    if not cmd:
        raise ValueError("No verification command configured on this task")
    c_root = managed_collab_root(home_dir)
    wt_dir = _ensure_inside(Path(worktree_path), (c_root / "wt").resolve())
    if not wt_dir.is_dir():
        raise FileNotFoundError(f"Isolated worktree directory no longer exists: {wt_dir}")

    t0 = time.monotonic()
    ps_cmd = f"& {cmd}" if (IS_WIN and cmd.startswith('"')) else cmd
    shell_args = ["powershell.exe", "-NoProfile", "-Command", ps_cmd] if IS_WIN else ["/bin/sh", "-c", cmd]
    v_env = dict(os.environ)
    v_env["PYTHONDONTWRITEBYTECODE"] = "1"
    v_env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            shell_args,
            cwd=str(wt_dir),
            env=v_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(3.0, min(120.0, float(timeout_sec))),
            check=False,
            creationflags=CREATE_NO_WINDOW,
        )
        dur_ms = int((time.monotonic() - t0) * 1000)
        combined = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
        if len(combined) > MAX_VERIFY_OUTPUT_CHARS:
            combined = combined[:MAX_VERIFY_OUTPUT_CHARS] + "\n... [output truncated]"
        if callable(redact_fn) and combined:
            combined = redact_fn(combined)
        return {
            "ok": proc.returncode == 0,
            "exit_code": int(proc.returncode),
            "duration_ms": dur_ms,
            "output": combined,
            "ran_at": time.time(),
        }
    except subprocess.TimeoutExpired:
        dur_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "exit_code": 124,
            "duration_ms": dur_ms,
            "output": f"Verification command timed out after {timeout_sec:.0f}s",
            "ran_at": time.time(),
        }


def translate_git_merge_error(
    raw_err: str,
    conflict_files: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Translate raw Git merge stderr/stdout into a 1-sentence plain-language explanation + exact file list."""
    files: list[str] = []
    seen: set[str] = set()

    def _push(p: str) -> None:
        clean = str(p or "").strip().strip("'\"").replace("\\", "/").strip("/")
        if clean and clean not in seen and not clean.startswith("error:"):
            seen.add(clean)
            files.append(clean)

    for cf in conflict_files or []:
        _push(cf)

    txt = str(raw_err or "")
    for m in re.finditer(r"CONFLICT\s*\([^)]+\):\s*Merge conflict in\s+(.+)", txt):
        _push(m.group(1))
    for m in re.finditer(r"CONFLICT\s*\([^)]+\):\s*(.+?)\s+deleted in\s+", txt):
        _push(m.group(1))
    for m in re.finditer(r"Entry\s+'([^']+)'\s+not uptodate", txt):
        _push(m.group(1))

    lines = txt.splitlines()
    in_overwrite_block = False
    for ln in lines:
        low_ln = ln.strip().lower()
        if "would be overwritten by merge" in low_ln:
            in_overwrite_block = True
            continue
        if in_overwrite_block:
            if not ln.strip() or low_ln.startswith(("please ", "aborting", "commit ", "error:")):
                in_overwrite_block = False
                continue
            _push(ln.strip())

    if files:
        shown = ", ".join(files[:3])
        if len(files) > 3:
            shown += f" (+{len(files) - 3} more)"
        msg = (
            f"Merge paused safely because {shown} also changed in your main project while the AI was working; "
            "your project files were left untouched and the isolated safe copy is still intact."
        )
    else:
        msg = (
            "Merge paused safely because overlapping edits were detected in your main project; "
            "your project files were left untouched and the isolated safe copy is still intact."
        )
    return msg, files


def _git_blob_bytes(wt_dir: Path, rev: str, rel_path: str) -> bytes | None:
    res = _run_git_bytes(["show", f"{rev}:{rel_path}"], cwd=wt_dir, timeout_sec=10.0)
    if res.returncode != 0:
        return None
    return res.stdout


def _norm_lf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def _match_line_endings(content: bytes, reference: bytes | None) -> bytes:
    if b"\x00" in content or reference is None or b"\x00" in reference:
        return content
    if b"\r\n" in reference and b"\r\n" not in content:
        return content.replace(b"\n", b"\r\n")
    if b"\r\n" not in reference and b"\n" in reference and b"\r\n" in content:
        return content.replace(b"\r\n", b"\n")
    return content


def _three_way_merge_bytes(
    *,
    repo_root: Path,
    live_bytes: bytes,
    base_bytes: bytes,
    worker_bytes: bytes,
) -> tuple[bool, bytes]:
    if b"\x00" in live_bytes or b"\x00" in base_bytes or b"\x00" in worker_bytes:
        return False, b""
    import tempfile as _tempfile

    with _tempfile.TemporaryDirectory(prefix="gb_m3_") as td:
        td_p = Path(td)
        f_live = td_p / "live"
        f_base = td_p / "base"
        f_worker = td_p / "worker"
        f_live.write_bytes(_norm_lf(live_bytes))
        f_base.write_bytes(_norm_lf(base_bytes))
        f_worker.write_bytes(_norm_lf(worker_bytes))
        res = _run_git_bytes(
            ["merge-file", "-p", str(f_live), str(f_base), str(f_worker)],
            cwd=repo_root,
            timeout_sec=10.0,
        )
        if res.returncode != 0:
            return False, b""
        return True, _match_line_endings(res.stdout, live_bytes)


def merge_and_cleanup_worktree(
    *,
    home_dir: Path,
    repo_dir: Path,
    task_id: str,
    worktree_path: str,
    worktree_branch: str,
    task_title: str = "",
    base_commit: str = "",
    dirty_synced: bool = False,
    cleanup_after: bool = True,
) -> dict[str, Any]:
    """Safely auto-commit uncommitted worktree edits, conflict-check merge into `repo_dir`, and prune worktree.

    Supports both clean repositories (standard Git merge commit) and dirty working trees (atomic 3-way
    working-tree delta overlay that preserves all unrelated local uncommitted files and refuses to overwrite
    conflicting post-dispatch user edits).
    """
    tid = validate_task_id(task_id)
    c_root = managed_collab_root(home_dir)
    wt_root = (c_root / "wt").resolve()
    wt_dir = _ensure_inside(Path(worktree_path), wt_root)
    repo_root = Path(repo_dir).expanduser().resolve()
    if not (repo_root / ".git").exists():
        info = inspect_git_repo(repo_root)
        if info is None:
            raise ValueError(f"Invalid target Git repository: {repo_dir}")
        repo_root = Path(info["repo_root"]).resolve()

    if wt_dir.is_dir():
        st = _run_git(["status", "--porcelain", "-uall"], cwd=wt_dir, timeout_sec=10.0)
        if (st.stdout or "").strip():
            _run_git(["add", "-A"], cwd=wt_dir, timeout_sec=15.0)
            msg = f"collab({tid}): {(task_title or 'completed task').strip()[:72]}"
            c_res = _run_git(
                [
                    "-c",
                    "user.name=GemBridge Collab",
                    "-c",
                    "user.email=collab@gembridge.local",
                    "commit",
                    "-m",
                    msg,
                ],
                cwd=wt_dir,
                timeout_sec=15.0,
            )
            if c_res.returncode != 0 and "nothing to commit" not in (c_res.stdout + c_res.stderr).lower():
                raise RuntimeError(f"Failed to finalize worktree commit: {(c_res.stderr or c_res.stdout).strip()}")

    wt_head_res = _run_git(["rev-parse", "HEAD"], cwd=wt_dir, timeout_sec=5.0) if wt_dir.is_dir() else None
    wt_head_sha = wt_head_res.stdout.strip() if (wt_head_res and wt_head_res.returncode == 0) else ""
    eff_base = (base_commit or "").strip()
    if eff_base and wt_dir.is_dir():
        chk_b = _run_git(["rev-parse", "--verify", eff_base + "^{commit}"], cwd=wt_dir, timeout_sec=5.0)
        if chk_b.returncode != 0:
            eff_base = ""
    if not eff_base:
        repo_h = _run_git(["rev-parse", "HEAD"], cwd=repo_root, timeout_sec=5.0)
        eff_base = repo_h.stdout.strip() if repo_h.returncode == 0 else ""

    # Compute exact worker file delta (eff_base -> wt_head_sha)
    worker_ops: list[tuple[str, str]] = []
    if wt_dir.is_dir() and eff_base and wt_head_sha:
        ns_res = _run_git(
            ["diff", "--no-renames", "--name-status", "-z", eff_base, wt_head_sha],
            cwd=wt_dir,
            timeout_sec=15.0,
        )
        if ns_res.returncode == 0 and ns_res.stdout:
            toks = ns_res.stdout.split("\0")
            i = 0
            while i + 1 < len(toks):
                st_code = toks[i].strip()[:1].upper() or "M"
                rel_p = toks[i + 1].replace("\\", "/").strip("/")
                i += 2
                if rel_p and not _is_ephemeral_dirty_rel(rel_p):
                    worker_ops.append((st_code, rel_p))

    worker_paths_set = {p for _, p in worker_ops}
    repo_dirty = inspect_repo_dirty_state(repo_root)
    can_use_clean_git_merge = (
        not dirty_synced
        and (
            not repo_dirty["is_dirty"]
            or (
                not repo_dirty["has_staged"]
                and worker_paths_set.isdisjoint(set(repo_dirty["dirty_files"]))
            )
        )
    )

    branch = (worktree_branch or f"gembridge/{tid}").strip()
    if can_use_clean_git_merge:
        merge_msg = f"Merge {branch}: {(task_title or tid).strip()[:72]}"
        m_res = _run_git(
            [
                "-c",
                "user.name=GemBridge Collab",
                "-c",
                "user.email=collab@gembridge.local",
                "merge",
                "--no-edit",
                "-m",
                merge_msg,
                branch,
            ],
            cwd=repo_root,
            timeout_sec=25.0,
        )
        if m_res.returncode != 0:
            _run_git(["merge", "--abort"], cwd=repo_root, timeout_sec=10.0)
            err_txt = (m_res.stderr or m_res.stdout or "Merge conflict detected").strip()
            plain_msg, conflict_files = translate_git_merge_error(err_txt)
            return {
                "ok": False,
                "conflict": True,
                "conflict_files": conflict_files,
                "error": plain_msg,
                "raw_error": err_txt,
            }

        head_after = _run_git(["rev-parse", "HEAD"], cwd=repo_root, timeout_sec=5.0)
        merged_sha = head_after.stdout.strip() if head_after.returncode == 0 else ""
        _REPO_LIST_CACHE.clear()

        if cleanup_after:
            cleanup_task_worktree(
                home_dir=home_dir,
                repo_dir=repo_root,
                task_id=tid,
                worktree_path=str(wt_dir),
                worktree_branch=branch,
            )

        return {
            "ok": True,
            "merged_commit": merged_sha,
            "short_merged_commit": merged_sha[:7],
            "merge_mode": "git_commit",
            "applied_files": [p for _, p in worker_ops],
            "cleaned_up": cleanup_after,
        }

    # Dirty-tree safe 3-way working-tree delta overlay (all-or-nothing pre-flight check first!)
    planned_writes: list[tuple[Path, bytes, int | None, str]] = []
    planned_deletes: list[tuple[Path, str]] = []
    conflict_files: list[str] = []
    backup_records: list[dict[str, Any]] = []

    for st_code, rel_p in worker_ops:
        if _has_symlink_component(repo_root, rel_p) or _has_symlink_component(wt_dir, rel_p):
            conflict_files.append(rel_p)
            continue
        try:
            target_p = _ensure_inside(repo_root / rel_p, repo_root)
            wt_file_p = _ensure_inside(wt_dir / rel_p, wt_dir)
        except PermissionError:
            conflict_files.append(rel_p)
            continue

        base_b = _git_blob_bytes(wt_dir, eff_base, rel_p)
        worker_b = wt_file_p.read_bytes() if wt_file_p.is_file() else _git_blob_bytes(wt_dir, wt_head_sha, rel_p)
        live_b = target_p.read_bytes() if (target_p.exists() and target_p.is_file()) else None
        wt_mode: int | None = None
        if wt_file_p.is_file():
            try:
                wt_mode = wt_file_p.stat().st_mode & 0o777
            except OSError:
                wt_mode = None

        if st_code == "D" or worker_b is None:
            if live_b is None:
                continue
            is_bin = b"\x00" in live_b or (base_b is not None and b"\x00" in base_b)
            if base_b is not None and (live_b == base_b or (not is_bin and _norm_lf(live_b) == _norm_lf(base_b))):
                planned_deletes.append((target_p, rel_p))
                backup_records.append({"path": rel_p, "existed": True, "sha256": hashlib.sha256(live_b).hexdigest()})
            else:
                conflict_files.append(rel_p)
            continue

        if base_b is None:
            # Worker added a new file
            if live_b is None:
                planned_writes.append((target_p, worker_b, wt_mode, rel_p))
                backup_records.append({"path": rel_p, "existed": False})
            else:
                is_bin = b"\x00" in live_b or b"\x00" in worker_b
                if live_b == worker_b or (not is_bin and _norm_lf(live_b) == _norm_lf(worker_b)):
                    continue
                ok_3w, merged_b = _three_way_merge_bytes(
                    repo_root=repo_root,
                    live_bytes=live_b,
                    base_bytes=b"",
                    worker_bytes=worker_b,
                )
                if ok_3w:
                    planned_writes.append((target_p, merged_b, wt_mode, rel_p))
                    backup_records.append({"path": rel_p, "existed": True, "sha256": hashlib.sha256(live_b).hexdigest()})
                else:
                    conflict_files.append(rel_p)
            continue

        # Worker modified an existing baseline file
        if live_b is None:
            conflict_files.append(rel_p)
            continue

        is_bin = b"\x00" in live_b or b"\x00" in base_b or b"\x00" in worker_b
        if live_b == base_b or (not is_bin and _norm_lf(live_b) == _norm_lf(base_b)):
            final_b = _match_line_endings(worker_b, live_b)
            planned_writes.append((target_p, final_b, wt_mode, rel_p))
            backup_records.append({"path": rel_p, "existed": True, "sha256": hashlib.sha256(live_b).hexdigest()})
        elif live_b == worker_b or (not is_bin and _norm_lf(live_b) == _norm_lf(worker_b)):
            continue
        else:
            ok_3w, merged_b = _three_way_merge_bytes(
                repo_root=repo_root,
                live_bytes=live_b,
                base_bytes=base_b,
                worker_bytes=worker_b,
            )
            if ok_3w:
                planned_writes.append((target_p, merged_b, wt_mode, rel_p))
                backup_records.append({"path": rel_p, "existed": True, "sha256": hashlib.sha256(live_b).hexdigest()})
            else:
                conflict_files.append(rel_p)

    if conflict_files:
        plain_msg, norm_conflicts = translate_git_merge_error("", conflict_files=conflict_files)
        return {
            "ok": False,
            "conflict": True,
            "conflict_files": norm_conflicts,
            "error": plain_msg,
        }

    # Persist lightweight pre-merge manifest in handoff_dir, then apply atomically
    try:
        import json as _json

        save_handoff_file(
            home_dir=home_dir,
            task_id=tid,
            filename="pre-merge-manifest.json",
            content_bytes=_json.dumps(
                {"merged_at": time.time(), "mode": "working_tree", "files": backup_records},
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8"),
        )
    except Exception:
        pass

    applied_files: list[str] = []
    for del_target, rel_p in planned_deletes:
        if del_target.is_file() and not del_target.is_symlink():
            del_target.unlink()
            applied_files.append(rel_p)

    for write_target, data_b, mode_bits, rel_p in planned_writes:
        write_target.parent.mkdir(parents=True, exist_ok=True)
        tmp_target = write_target.parent / f".gb_merge_{tid}_{os.getpid()}.tmp"
        try:
            tmp_target.write_bytes(data_b)
            if mode_bits is not None and not IS_WIN:
                try:
                    os.chmod(tmp_target, mode_bits)
                except OSError:
                    pass
            os.replace(tmp_target, write_target)
            applied_files.append(rel_p)
        finally:
            if tmp_target.exists():
                try:
                    tmp_target.unlink()
                except OSError:
                    pass

    head_cur = _run_git(["rev-parse", "HEAD"], cwd=repo_root, timeout_sec=5.0)
    cur_sha = head_cur.stdout.strip() if head_cur.returncode == 0 else ""
    _REPO_LIST_CACHE.clear()

    if cleanup_after:
        cleanup_task_worktree(
            home_dir=home_dir,
            repo_dir=repo_root,
            task_id=tid,
            worktree_path=str(wt_dir),
            worktree_branch=branch,
        )

    return {
        "ok": True,
        "merged_commit": cur_sha,
        "short_merged_commit": cur_sha[:7],
        "merge_mode": "working_tree",
        "applied_files": applied_files,
        "cleaned_up": cleanup_after,
    }


def cleanup_task_worktree(
    *,
    home_dir: Path,
    repo_dir: Path | str | None,
    task_id: str,
    worktree_path: str = "",
    worktree_branch: str = "",
) -> dict[str, Any]:
    """Remove an isolated Git worktree directory and temporary branch."""
    tid = validate_task_id(task_id)
    c_root = managed_collab_root(home_dir)
    wt_root = (c_root / "wt").resolve()
    removed_dir = False

    repo_root: Path | None = None
    if repo_dir:
        try:
            cand = Path(repo_dir).expanduser().resolve()
            if cand.is_dir():
                repo_root = cand
        except OSError:
            repo_root = None

    if worktree_path:
        try:
            wt_dir = _ensure_inside(Path(worktree_path), wt_root)
        except PermissionError:
            wt_dir = None
        if wt_dir is not None and wt_dir.exists():
            if repo_root is not None:
                _run_git(["worktree", "remove", "--force", str(wt_dir)], cwd=repo_root, timeout_sec=15.0)
            if wt_dir.exists():
                shutil.rmtree(wt_dir, ignore_errors=True)
            removed_dir = not wt_dir.exists()

    if repo_root is not None:
        _run_git(["worktree", "prune"], cwd=repo_root, timeout_sec=10.0)
        br = (worktree_branch or f"gembridge/{tid}").strip()
        if br.startswith("gembridge/"):
            _run_git(["branch", "-D", br], cwd=repo_root, timeout_sec=10.0)

    return {"ok": True, "removed_dir": removed_dir}


def detect_local_coding_agents(*, bind_port: int = 8787) -> list[dict[str, Any]]:
    """Detect installed local Coding Agents and generate 1-click loopback MCP snippets (zero credential reads)."""
    loopback_url = f"http://127.0.0.1:{int(bind_port)}/mcp"
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    user_home = Path.home()

    def _has_cmd(binaries: tuple[str, ...], extra_paths: tuple[Path, ...] = ()) -> bool:
        for b in binaries:
            if shutil.which(b):
                return True
        for ep in extra_paths:
            try:
                if ep.exists():
                    return True
            except OSError:
                continue
        return False

    agy_detected = _has_cmd(
        ("agy", "antigravity"),
        (
            Path(local_app_data) / "agy" / "bin" / "agy.exe" if local_app_data else user_home / ".nonexistent",
            user_home / ".gemini" / "antigravity",
            Path(local_app_data) / "Programs" / "Antigravity" if local_app_data else user_home / ".nonexistent",
        ),
    )
    claude_detected = _has_cmd(
        ("claude",),
        (user_home / ".claude",),
    )
    codex_detected = _has_cmd(
        ("codex",),
        (user_home / ".codex",),
    )
    cursor_detected = _has_cmd(
        ("cursor",),
        (
            user_home / ".cursor",
            Path(local_app_data) / "Programs" / "cursor" if local_app_data else user_home / ".nonexistent",
        ),
    )
    gemini_win_detected = _has_cmd(
        ("gemini",),
        (
            Path(local_app_data) / "Google" / "Gemini" if local_app_data else user_home / ".nonexistent",
            user_home / ".gemini",
        ),
    )

    return [
        {
            "id": "antigravity",
            "name": "Antigravity",
            "short": "AGY",
            "role": "worker",
            "detected": agy_detected,
            "endpoint": loopback_url,
            "setup_cmd": f'{{"gembridge-local": {{"serverUrl": "{loopback_url}"}}}}',
            "worker_prompt": 'Call collab_board(action="dag_list") on gembridge-local, claim the next queued task with action="dag_claim", work strictly inside worktree_path, and submit via action="dag_submit".',
        },
        {
            "id": "claude-code",
            "name": "Claude Code",
            "short": "CC",
            "role": "worker",
            "detected": claude_detected,
            "endpoint": loopback_url,
            "setup_cmd": f"claude mcp add --transport http gembridge-local {loopback_url}",
            "worker_prompt": 'Use gembridge-local collab_board(action="dag_list") to inspect queued DAG tasks, claim via dag_claim, edit inside worktree_path, and submit via dag_submit.',
        },
        {
            "id": "codex",
            "name": "OpenAI Codex",
            "short": "CDX",
            "role": "worker",
            "detected": codex_detected,
            "endpoint": loopback_url,
            "setup_cmd": f"codex mcp add gembridge-local --url {loopback_url}",
            "worker_prompt": 'Check collab_board(action="dag_list"), claim a queued task with dag_claim, run edits & tests inside the isolated worktree_path, then report with dag_submit.',
        },
        {
            "id": "cursor",
            "name": "Cursor",
            "short": "CUR",
            "role": "worker",
            "detected": cursor_detected,
            "endpoint": loopback_url,
            "setup_cmd": f'{{"mcpServers": {{"gembridge-local": {{"url": "{loopback_url}"}}}}}}',
            "worker_prompt": 'Query gembridge-local collab_board(action="dag_list") and claim an available DAG node.',
        },
        {
            "id": "gemini-sentinel",
            "name": "Gemini Windows (7x24 Sentinel)",
            "short": "GEM",
            "role": "sentinel",
            "detected": gemini_win_detected,
            "endpoint": "/mcp",
            "setup_cmd": '@Gembridge collab_board(action="dag_list")',
            "worker_prompt": 'Patrol workspace health read-only via @Gembridge. Do not mutate the main branch directly; propose structured task DAGs with collab_board(action="dag_plan", ...).',
        },
    ]


def ensure_demo_git_repo(home_dir: Path) -> dict[str, Any]:
    """Create or reset a genuine local sandbox Git repository for interactive hands-on DAG testing."""
    c_root = managed_collab_root(home_dir)
    demo_dir = (c_root / "_demo_repo").resolve()
    if demo_dir.exists():
        _run_git(["worktree", "prune"], cwd=demo_dir, timeout_sec=5.0)
        shutil.rmtree(demo_dir, ignore_errors=True)
    demo_dir.mkdir(parents=True, exist_ok=True)

    _run_git(["init", "-b", "main"], cwd=demo_dir, timeout_sec=10.0)
    (demo_dir / "src").mkdir(exist_ok=True)
    (demo_dir / "src" / "index.css").write_text(
        ":root {\n"
        "  --bg-canvas: #18181b;\n"
        "  --card-surface: #27272a;\n"
        "  --border-line: rgba(255, 255, 255, 0.14);\n"
        "  --text-main: #f4f4f5;\n"
        "}\n\n"
        ".workbench-shell {\n"
        "  display: grid;\n"
        "  grid-template-columns: 240px 1fr;\n"
        "  background: var(--bg-canvas);\n"
        "}\n",
        encoding="utf-8",
    )
    (demo_dir / "src" / "card.tsx").write_text(
        "export function TaskCard({ title, status }: { title: string; status: string }) {\n"
        "  return (\n"
        '    <div className="task-card" data-status={status}>\n'
        "      <h3>{title}</h3>\n"
        "    </div>\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )
    (demo_dir / "src" / "rail.tsx").write_text(
        "export function LeftRail({ collapsed = false }: { collapsed?: boolean }) {\n"
        '  return <aside className={collapsed ? "rail is-collapsed" : "rail"}>GemBridge</aside>;\n'
        "}\n",
        encoding="utf-8",
    )
    (demo_dir / "src" / "sandbox_guard.py").write_text(
        "def verify_sandbox_path(root: str, target: str) -> bool:\n"
        "    return target.startswith(root)\n",
        encoding="utf-8",
    )
    _run_git(["add", "-A"], cwd=demo_dir, timeout_sec=10.0)
    _run_git(
        [
            "-c",
            "user.name=GemBridge Sandbox",
            "-c",
            "user.email=sandbox@gembridge.local",
            "commit",
            "-m",
            "chore: initial v0.13.0 workbench baseline",
        ],
        cwd=demo_dir,
        timeout_sec=10.0,
    )
    info = inspect_git_repo(demo_dir)
    assert info is not None
    return info


def populate_demo_worktree_edits(
    *,
    home_dir: Path,
    task_id: str,
    worktree_path: str,
    variant: str,
) -> dict[str, Any]:
    """Write realistic code commits and handoff files inside a demo task's isolated Git worktree."""
    tid = validate_task_id(task_id)
    c_root = managed_collab_root(home_dir)
    wt_dir = _ensure_inside(Path(worktree_path), (c_root / "wt").resolve())

    if variant == "tokens":
        (wt_dir / "src" / "index.css").write_text(
            ":root {\n"
            "  --bg-canvas: #0b0c0e;\n"
            "  --card-surface: #131519;\n"
            "  --card-elevated: #181b20;\n"
            "  --border-hairline: rgba(255, 255, 255, 0.08);\n"
            "  --accent-cyan: #22d3ee;\n"
            "  --text-main: #f4f4f5;\n"
            "}\n\n"
            ".workbench-shell {\n"
            "  display: grid;\n"
            "  grid-template-columns: 224px 1fr;\n"
            "  background: var(--bg-canvas);\n"
            "  border-top: 1px solid var(--border-hairline);\n"
            "}\n",
            encoding="utf-8",
        )
        (wt_dir / "src" / "card.tsx").write_text(
            "export function TaskCard({ title, status, round }: { title: string; status: string; round: string }) {\n"
            "  return (\n"
            '    <article className="task-card hairline-border" data-status={status}>\n'
            "      <header>\n"
            "        <h3>{title}</h3>\n"
            '        <span className="round-pill">{round}</span>\n'
            "      </header>\n"
            "    </article>\n"
            "  );\n"
            "}\n",
            encoding="utf-8",
        )
        _run_git(["add", "-A"], cwd=wt_dir, timeout_sec=10.0)
        _run_git(
            [
                "-c",
                "user.name=Claude Code Worker",
                "-c",
                "user.email=claude-worker@gembridge.local",
                "commit",
                "-m",
                "feat(ui): unify obsidian dark palette and 1px hairline card borders",
            ],
            cwd=wt_dir,
            timeout_sec=10.0,
        )
        save_handoff_file(
            home_dir=home_dir,
            task_id=tid,
            filename="design-tokens-summary.md",
            content_bytes=(
                "# Dark Theme & Hairline Border Tokens\n\n"
                "- Unified `--bg-canvas` (`#0b0c0e`) and `--card-surface` (`#131519`)\n"
                "- Replaced heavy borders with `1px` `--border-hairline`\n"
                "- Verified contrast ratio >= 7.2:1 across node status badges\n"
            ).encode("utf-8"),
        )
    elif variant == "collapsible_rail":
        (wt_dir / "src" / "rail.tsx").write_text(
            "export function LeftRail({ collapsed = false, onToggle }: { collapsed?: boolean; onToggle?: () => void }) {\n"
            "  return (\n"
            '    <aside className={collapsed ? "rail is-collapsed" : "rail"} data-width={collapsed ? 56 : 224}>\n'
            '      <div className="rail-head">\n'
            "        <span>GemBridge</span>\n"
            '        <button type="button" onClick={onToggle} aria-label="Toggle rail">Collapse</button>\n'
            "      </div>\n"
            "    </aside>\n"
            "  );\n"
            "}\n",
            encoding="utf-8",
        )
        _run_git(["add", "-A"], cwd=wt_dir, timeout_sec=10.0)
        _run_git(
            [
                "-c",
                "user.name=Codex Worker",
                "-c",
                "user.email=codex-worker@gembridge.local",
                "commit",
                "-m",
                "feat(rail): implement keyboard-accessible collapsible navigation rail",
            ],
            cwd=wt_dir,
            timeout_sec=10.0,
        )
        save_handoff_file(
            home_dir=home_dir,
            task_id=tid,
            filename="rail-interaction-spec.md",
            content_bytes=(
                "# Collapsible Navigation Rail\n\n"
                "- Collapsed width: `56px` icon-only mode\n"
                "- Expanded width: `224px` full label + badge mode\n"
                "- Persisted in `localStorage` (`gembridge-rail-collapsed`)\n"
            ).encode("utf-8"),
        )
    elif variant == "sandbox_audit":
        (wt_dir / "src" / "sandbox_guard.py").write_text(
            "from pathlib import Path\n\n\n"
            "def verify_sandbox_path(root: str, target: str) -> bool:\n"
            "    rp_root = Path(root).resolve()\n"
            "    rp_target = Path(target).resolve()\n"
            "    return rp_target == rp_root or rp_root in rp_target.parents\n",
            encoding="utf-8",
        )

    info = inspect_git_repo(wt_dir)
    return {"head_sha": info["head_sha"] if info else ""}
