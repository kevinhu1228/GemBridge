#!/usr/bin/env python3
"""
Git Worktree Multi-Agent Parallel Helper (wt.py)

Creates collision-safe isolated worktrees under:
  - <repo_parent>/<repo_name>-worktrees/<sanitized_task> (multi-repo workspace)
  - <WORKSPACE_ROOT>/.worktrees/<sanitized_task> (when repo == WORKSPACE_ROOT)
with branch name:
  wt/<sanitized_task>

Usage:
  python gateway/wt.py create <repo> <task_name> [base_branch] [--session <sid>]
  python gateway/wt.py list <repo>
  python gateway/wt.py diff <repo> <task_name>
  python gateway/wt.py merge <repo> <task_name> [--abort-on-conflict] [--session <sid>]
  python gateway/wt.py clean <repo> <task_name> [--force] [--session <sid>]
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SCRIPT_DIR = Path(__file__).resolve().parent
if __package__ in (None, ""):
    _repo_root = str(SCRIPT_DIR.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    from gateway import config as cfg
else:
    from . import config as cfg

SESSION_SYNC_PY = SCRIPT_DIR / "session_sync.py"
WORKSPACE_ROOT = cfg.get_workspace_root()
ALLOWED_EXTRA_DIRS = cfg.get_extra_dirs()

WIN_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _is_gateway_mode() -> bool:
    return os.environ.get("LAGK_GATEWAY_MODE", "").strip() == "1"


def _effective_base_root() -> Path:
    """Return active jail root: LAGK_WT_BASE_ROOT when set in gateway mode, else WORKSPACE_ROOT."""
    if _is_gateway_mode():
        raw = os.environ.get("LAGK_WT_BASE_ROOT", "").strip()
        if raw:
            return Path(raw).expanduser().resolve(strict=False)
    return WORKSPACE_ROOT.resolve()


def _resolve_caller_actor() -> str:
    raw = os.environ.get("LAGK_CALLER_AUTHOR", "").strip()
    if not raw or raw.startswith("-") or any(ch in raw for ch in ("\x00", "\r", "\n")):
        return "wt.py"
    return raw[:64]


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(str(a.resolve(strict=False))) == os.path.normcase(str(b.resolve(strict=False)))


def _resolve_git_exe() -> str:
    """Resolve git executable strictly from PATH while excluding CWD and non-broad workspace/mount roots."""
    candidate_roots = [WORKSPACE_ROOT.resolve()]
    eff_root = _effective_base_root()
    if not _same_path(eff_root, candidate_roots[0]):
        candidate_roots.append(eff_root)

    excluded_roots: list[Path] = []
    for root in candidate_roots:
        is_broad = (root == root.parent) or _is_within(Path.home(), root)
        if not is_broad:
            excluded_roots.append(root)

    explicit = os.environ.get("LAGK_GIT_EXE", "").strip()
    if explicit:
        ep = Path(explicit)
        if ep.is_file() and not any(_is_within(ep, ex) for ex in excluded_roots):
            return str(ep.resolve())

    excluded_norms = []
    for ex in excluded_roots:
        ex_norm = os.path.normcase(str(ex))
        ex_prefix = ex_norm if ex_norm.endswith(os.sep) else (ex_norm + os.sep)
        excluded_norms.append((ex_norm, ex_prefix))

    cwd_resolved = Path.cwd().resolve()
    cwd_in_excluded = any(_is_within(cwd_resolved, ex) for ex in excluded_roots)
    cwd_norm = os.path.normcase(str(cwd_resolved))
    names = ("git.exe", "git") if os.name == "nt" else ("git",)

    for raw_entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = raw_entry.strip().strip('"').strip()
        if not entry or entry in (".", "./", ".\\"):
            continue
        try:
            ed = Path(entry).expanduser().resolve()
        except OSError:
            continue
        ed_norm = os.path.normcase(str(ed))
        if any(ed_norm == ex_norm or ed_norm.startswith(ex_prefix) for ex_norm, ex_prefix in excluded_norms):
            continue
        if cwd_in_excluded and ed_norm == cwd_norm:
            continue
        for name in names:
            cand = ed / name
            if cand.is_file():
                return str(cand.resolve())

    for fallback in (Path("/usr/bin/git"), Path("/usr/local/bin/git")):
        if fallback.is_file():
            return str(fallback)
    raise FileNotFoundError("git executable not found on PATH (outside workspace/CWD)")


def _git_subprocess_env(target_path: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    base_root = _effective_base_root()
    base_parent = base_root.parent
    if base_parent != base_root and (_is_gateway_mode() or (target_path is not None and _is_within(target_path, base_root))):
        env["GIT_CEILING_DIRECTORIES"] = str(base_parent)
    return env


def run_git(repo: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    git_exe = _resolve_git_exe()
    proc = subprocess.run(
        [git_exe, "--no-pager", "-c", "core.quotepath=false", "-c", "protocol.ext.allow=never", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_git_subprocess_env(repo),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if check and proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {msg}")
    return proc


def resolve_repo(repo_arg: str) -> Path:
    """Resolve main repository root via --git-common-dir even from a worktree or subdir."""
    if not isinstance(repo_arg, str) or "\x00" in repo_arg or not repo_arg.strip():
        raise ValueError("Invalid repository path")
    raw = repo_arg.strip()
    base_root = _effective_base_root()
    if Path(raw).is_absolute():
        p = Path(raw)
    else:
        cwd_res = Path.cwd().resolve()
        if _is_within(cwd_res, base_root) and (cwd_res / raw).exists():
            p = cwd_res / raw
        else:
            p = base_root / raw
    if _is_gateway_mode() and not _is_within(p, base_root):
        raise PermissionError(f"Repository path escapes allowed root: {repo_arg}")
    p = p.resolve()
    if not p.exists():
        raise FileNotFoundError(f"Path not found: {p}")

    proc = run_git(p, ["rev-parse", "--git-common-dir"], check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise FileNotFoundError(f"Not a git repository: {p}")

    bare_proc = run_git(p, ["rev-parse", "--is-bare-repository"], check=False)
    if bare_proc.returncode == 0 and bare_proc.stdout.strip().lower() == "true":
        raise RuntimeError(f"Bare git repository is not supported: {p}")

    common_raw = proc.stdout.strip()
    common_dir = Path(common_raw)
    if not common_dir.is_absolute():
        common_dir = (p / common_dir).resolve()
    else:
        common_dir = common_dir.resolve()

    if common_dir.name.lower() == ".git":
        repo_root = common_dir.parent
    else:
        top = run_git(p, ["rev-parse", "--show-toplevel"]).stdout.strip()
        repo_root = Path(top).resolve()

    if _is_gateway_mode() and not _is_within(repo_root, base_root):
        raise PermissionError(f"Resolved repository root escapes allowed root: {repo_arg}")
    return repo_root


def _is_win_reserved(name: str) -> bool:
    stem = name.split(".", 1)[0].strip().upper()
    return stem in WIN_RESERVED_NAMES


def sanitize_task(name: str) -> str:
    """Normalize task name into a collision-safe, git-valid, cross-platform slug."""
    raw = (name or "").strip()
    if not raw:
        raise ValueError("Invalid task name: empty")
    if raw in {".", ".."} or raw.startswith(".") or ".." in raw:
        raise ValueError(f"Forbidden task name (dot/traversal): {name!r}")
    if raw.lower().endswith(".lock"):
        raise ValueError(f"Forbidden task name (.lock suffix): {name!r}")
    if _is_win_reserved(raw):
        raise ValueError(f"Forbidden Windows reserved device name: {name!r}")

    lower = raw.lower()
    has_non_ascii = any(ord(ch) > 127 for ch in raw)
    cleaned = re.sub(r"[^a-z0-9_-]+", "-", lower)
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-")

    was_modified = has_non_ascii or (cleaned != lower)
    if was_modified:
        short_hash = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:6]
        if cleaned:
            prefix = cleaned[:60].rstrip("-")
            slug = f"{prefix}-{short_hash}" if prefix else f"task-{short_hash}"
        else:
            slug = f"task-{short_hash}"
    else:
        slug = cleaned[:64]

    if (
        not slug
        or slug.startswith(".")
        or slug.startswith("-")
        or ".." in slug
        or slug.endswith(".lock")
        or _is_win_reserved(slug)
        or not re.fullmatch(r"[a-z0-9_-]+", slug)
    ):
        raise ValueError(f"Invalid sanitized task slug: {slug!r} (from {name!r})")

    chk = subprocess.run(
        [_resolve_git_exe(), "check-ref-format", "--branch", f"wt/{slug}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_git_subprocess_env(),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if chk.returncode != 0:
        raise ValueError(
            f"Generated branch 'wt/{slug}' failed git check-ref-format: {(chk.stderr or chk.stdout).strip()}"
        )
    return slug


def worktree_dir(repo: Path, task: str) -> Path:
    base_root = _effective_base_root()
    repo_res = repo.resolve()
    if _same_path(repo_res, base_root):
        target = base_root / ".worktrees" / task
    else:
        target = repo_res.parent / f"{repo_res.name}-worktrees" / task
    if _is_gateway_mode() and not _is_within(target, base_root):
        raise PermissionError(f"Worktree target escapes allowed root: {target}")
    return target


def _ensure_worktrees_excluded(repo: Path) -> None:
    """Idempotently add `.worktrees/` to repo-local info/exclude (keeps git status clean without touching .gitignore)."""
    proc = run_git(repo, ["rev-parse", "--git-path", "info/exclude"], check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return
    excl_raw = proc.stdout.strip()
    excl_path = Path(excl_raw) if Path(excl_raw).is_absolute() else (repo / excl_raw)
    try:
        excl_path.parent.mkdir(parents=True, exist_ok=True)
        existing = excl_path.read_text(encoding="utf-8", errors="replace") if excl_path.exists() else ""
        lines = {ln.strip() for ln in existing.splitlines()}
        if lines & {".worktrees", ".worktrees/", "/.worktrees", "/.worktrees/"}:
            return
        prefix = "\n" if existing and not existing.endswith("\n") else ""
        with open(excl_path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"{prefix}.worktrees/\n")
    except OSError:
        pass


def _norm_path(p: Path) -> str:
    return os.path.normcase(str(p.resolve()))


def list_registered_worktrees(repo: Path) -> list[dict[str, str]]:
    out = run_git(repo, ["worktree", "list", "--porcelain"]).stdout
    blocks = [b.strip() for b in out.strip().split("\n\n") if b.strip()]
    entries: list[dict[str, str]] = []
    for b in blocks:
        info: dict[str, str] = {}
        for line in b.splitlines():
            parts = line.split(" ", 1)
            info[parts[0]] = parts[1] if len(parts) > 1 else ""
        if info.get("worktree"):
            entries.append(info)
    return entries


def _is_path_accessible(target: Path) -> bool:
    base_root = _effective_base_root()
    roots = (base_root, WORKSPACE_ROOT) if _is_gateway_mode() else (base_root, WORKSPACE_ROOT, *ALLOWED_EXTRA_DIRS)
    for root in roots:
        if _is_within(target, root):
            return True
    return False


def _bind_session(session_id: str, repo: Path, branch: str, wt_path: str) -> None:
    if not SESSION_SYNC_PY.exists():
        print(f"[WARN] session_sync.py not found at {SESSION_SYNC_PY}; skipped --session binding", file=sys.stderr)
        return
    actor = _resolve_caller_actor()
    proc = subprocess.run(
        [
            sys.executable,
            str(SESSION_SYNC_PY),
            "bind-worktree",
            session_id,
            "--project",
            str(repo),
            "--branch",
            branch,
            "--worktree",
            wt_path,
            "--actor",
            actor,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"Failed to bind worktree to session {session_id}: {detail}")
    print(f"  Session: bound {session_id} -> {branch} ({wt_path or 'cleared'})")


def cmd_create(args: argparse.Namespace) -> None:
    repo = resolve_repo(args.repo)
    task = sanitize_task(args.task)
    branch = f"wt/{task}"
    target = worktree_dir(repo, task)

    registered = {_norm_path(Path(e["worktree"])) for e in list_registered_worktrees(repo)}
    if target.exists():
        if _norm_path(target) in registered:
            print(f"[EXISTS] Worktree already registered: {target}")
            if args.session:
                _bind_session(args.session, repo, branch, str(target))
            return
        raise RuntimeError(
            f"Target path already exists but is NOT a registered git worktree: {target}. "
            "Please remove or move it manually before creating the worktree."
        )

    base_root = _effective_base_root()
    target.parent.mkdir(parents=True, exist_ok=True)
    if _same_path(repo, base_root):
        _ensure_worktrees_excluded(repo)

    base = args.base.strip() if isinstance(args.base, str) else None
    if base:
        if base.startswith("-") or "\x00" in base:
            raise ValueError(f"Invalid base ref (cannot start with '-'): {base!r}")
        chk_base = run_git(repo, ["rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"], check=False)
        if chk_base.returncode != 0:
            raise ValueError(f"Invalid base commit/branch: {base!r}")
    else:
        base = run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
        if base == "HEAD":
            base = run_git(repo, ["rev-parse", "HEAD"]).stdout.strip()

    exists = run_git(repo, ["show-ref", "--verify", f"refs/heads/{branch}"], check=False).returncode == 0
    if exists:
        run_git(repo, ["worktree", "add", str(target), branch])
    else:
        run_git(repo, ["worktree", "add", "-b", branch, str(target), base])

    try:
        prompt_path = target.resolve().relative_to(WORKSPACE_ROOT.resolve()).as_posix()
    except ValueError:
        try:
            prompt_path = target.resolve().relative_to(base_root).as_posix()
        except ValueError:
            prompt_path = str(target.resolve())

    print("[OK] Created worktree")
    print(f"  Repo   : {repo}")
    print(f"  Branch : {branch} (from {base})")
    print(f"  Path   : {target}")
    print(f"  Prompt : Confine edits to `{prompt_path}` (branch `{branch}`).")

    if not _is_path_accessible(target):
        print(
            f"  [WARN] Worktree `{target}` is outside WORKSPACE_ROOT (`{WORKSPACE_ROOT}`) "
            "and LAGK_EXTRA_DIRS; remote agents may not have access to it."
        )

    if args.session:
        _bind_session(args.session, repo, branch, str(target))


def cmd_list(args: argparse.Namespace) -> None:
    repo = resolve_repo(args.repo)
    entries = list_registered_worktrees(repo)
    print(f"=== Worktrees for {repo.name} ({len(entries)}) ===")
    for info in entries:
        wt_path = Path(info["worktree"])
        branch = info.get("branch", "detached").replace("refs/heads/", "")
        if wt_path.exists():
            st = run_git(wt_path, ["status", "--short"], check=False).stdout.strip()
            dirty = f"dirty ({len(st.splitlines())} files)" if st else "clean"
        else:
            dirty = "missing (prunable)"
        print(f"- {branch:28s} | {dirty:18s} | {wt_path}")


def cmd_diff(args: argparse.Namespace) -> None:
    repo = resolve_repo(args.repo)
    task = sanitize_task(args.task)
    branch = f"wt/{task}"
    cur = run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    print(f"=== Diff stat: {cur}...{branch} ===")
    print(run_git(repo, ["diff", "--stat", f"{cur}...{branch}"]).stdout or "(no committed diff)")
    target = worktree_dir(repo, task)
    if target.exists():
        st = run_git(target, ["status", "--short"], check=False).stdout.strip()
        if st:
            print("=== Uncommitted changes inside worktree ===")
            print(st)


def cmd_merge(args: argparse.Namespace) -> None:
    repo = resolve_repo(args.repo)
    task = sanitize_task(args.task)
    branch = f"wt/{task}"
    target = worktree_dir(repo, task)

    cur = run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    if cur == "HEAD":
        raise RuntimeError(
            f"Main repository {repo} is in Detached HEAD state. Checkout a target branch first."
        )

    if target.exists():
        st = run_git(target, ["status", "--short"], check=False).stdout.strip()
        if st:
            raise RuntimeError(f"Worktree {target} has uncommitted changes. Commit or stash before merging.")

    cur_st = run_git(repo, ["status", "--short"]).stdout.strip()
    if cur_st:
        raise RuntimeError(f"Main repo {repo} has uncommitted changes. Clean main working tree before merging.")

    res = run_git(repo, ["merge", "--no-ff", branch, "-m", f"Merge {branch} into {cur}"], check=False)
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        if args.abort_on_conflict:
            run_git(repo, ["merge", "--abort"], check=False)
            raise RuntimeError(f"Merge conflict merging {branch} into {cur}; aborted.\nDetails: {detail}")
        raise RuntimeError(f"Merge failed / conflict merging {branch} into {cur}.\nDetails: {detail}")

    print(res.stdout.strip() or f"[OK] Merged {branch} into {cur}")
    if args.session:
        _bind_session(args.session, repo, cur, "")


def cmd_clean(args: argparse.Namespace) -> None:
    repo = resolve_repo(args.repo)
    task = sanitize_task(args.task)
    branch = f"wt/{task}"
    target = worktree_dir(repo, task)

    run_git(repo, ["worktree", "prune"], check=False)
    registered = {_norm_path(Path(e["worktree"])) for e in list_registered_worktrees(repo)}
    if target.exists() or _norm_path(target) in registered:
        rm_args = ["worktree", "remove"]
        if args.force:
            rm_args.append("--force")
        rm_args.append(str(target))
        run_git(repo, rm_args)
        print(f"[OK] Removed worktree: {target}")
    else:
        print(f"[SKIP] Worktree directory not found: {target}")

    run_git(repo, ["worktree", "prune"], check=False)
    del_flag = "-D" if args.force else "-d"
    res = run_git(repo, ["branch", del_flag, branch], check=False)
    if res.returncode == 0:
        print(f"[OK] Deleted branch: {branch}")
    else:
        print(f"[NOTE] Branch {branch} kept: {(res.stderr or res.stdout).strip()}")

    wt_parent = target.parent
    if wt_parent.exists() and wt_parent.is_dir():
        try:
            if not any(wt_parent.iterdir()):
                wt_parent.rmdir()
                print(f"[OK] Removed empty worktrees directory: {wt_parent}")
        except OSError:
            pass

    if args.session:
        cur = run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"], check=False).stdout.strip()
        _bind_session(args.session, repo, "" if cur == "HEAD" else cur, "")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Git Worktree helper for parallel multi-agent workflows",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create isolated worktree", allow_abbrev=False)
    p_create.add_argument("repo", help="Repo folder name under workspace or absolute path")
    p_create.add_argument("task", help="Short task slug (creates branch wt/<sanitized>)")
    p_create.add_argument("base", nargs="?", default=None, help="Optional base branch (defaults to HEAD)")
    p_create.add_argument("--session", default="", help="Optional session_id to bind via session_sync.py")
    p_create.set_defaults(func=cmd_create)

    p_list = sub.add_parser("list", help="List all worktrees and dirty status", allow_abbrev=False)
    p_list.add_argument("repo")
    p_list.set_defaults(func=cmd_list)

    p_diff = sub.add_parser(
        "diff",
        help="Show diff stat between main branch and worktree branch",
        allow_abbrev=False,
    )
    p_diff.add_argument("repo")
    p_diff.add_argument("task")
    p_diff.set_defaults(func=cmd_diff)

    p_merge = sub.add_parser(
        "merge",
        help="Merge committed worktree branch into current main branch",
        allow_abbrev=False,
    )
    p_merge.add_argument("repo")
    p_merge.add_argument("task")
    p_merge.add_argument("--abort-on-conflict", action="store_true", help="Abort merge automatically on conflict")
    p_merge.add_argument("--session", default="", help="Optional session_id to update after merge")
    p_merge.set_defaults(func=cmd_merge)

    p_clean = sub.add_parser("clean", help="Remove worktree and delete branch", allow_abbrev=False)
    p_clean.add_argument("repo")
    p_clean.add_argument("task")
    p_clean.add_argument("--force", action="store_true", help="Force remove dirty worktree / unmerged branch")
    p_clean.add_argument("--session", default="", help="Optional session_id to clear worktree binding")
    p_clean.set_defaults(func=cmd_clean)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
