"""MCP tool schemas, optional toolset catalogs, and token-budget helpers."""

from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
from typing import TYPE_CHECKING, Any, Callable, Literal

from .. import office_ops
from ..oauth_server import PROFILE_RANK

if TYPE_CHECKING:
    from . import MCPServerRuntime


MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "workspace_spec",
        "description": "Return workspace root, shell dialect, search engine, tools, limits; pass include for 1-shot orientation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include": {
                    "type": "array",
                    "maxItems": 8,
                    "items": {"type": "string", "enum": ["tree", "git", "runtime", "ports", "hub", "memory", "docs", "skills"]},
                    "description": "Sections: tree, git, runtime, ports, hub, memory, docs, skills.",
                },
                "tree_max_entries": {"type": "integer", "minimum": 10, "maximum": 120},
                "path": {"type": "string", "description": "Subdir or @mount to scope tree/git/memory."},
                "project": {"type": "string", "description": "Scope for memory section."},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Workspace Spec", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_list",
        "description": "List files and dirs in workspace or @mount (skips .git, secrets, caches, build dirs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 4, "default": 2},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "List Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_glob",
        "description": "Match workspace or @mount paths by glob (skips .git, secrets, build dirs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "e.g. '**/*.py' or 'src/**/*.{ts,tsx}'."},
                "path": {"type": "string", "default": "."},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Glob Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search",
        "description": "Search workspace files by regex (rg/Python); prefer files_search_batch for multiple queries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regex."},
                "path": {"type": "string", "default": "."},
                "glob": {"type": "string", "default": ""},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "case_sensitive": {"type": "boolean", "default": True},
                "output_mode": {"type": "string", "enum": ["content", "files_with_matches", "count"], "default": "content"},
                "context_lines": {"type": "integer", "minimum": 0, "maximum": 3, "default": 0},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Search Workspace Files", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_search_batch",
        "description": "Run 1-8 concurrent read ops (search, glob, outline, list, read, git) in one MCP roundtrip with shared budget.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "queries": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 8,
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "enum": ["search", "glob", "outline", "list", "read", "git"], "default": "search"},
                            "pattern": {"type": "string"},
                            "path": {"type": "string", "default": "."},
                            "glob": {"type": "string", "default": ""},
                            "depth": {"type": "integer", "minimum": 1, "maximum": 4},
                            "start_line": {"type": "integer", "minimum": 1},
                            "end_line": {"type": "integer", "minimum": 1},
                            "symbol": {"type": "string"},
                            "known_etag": {"type": "string"},
                            "line_numbers": {"type": "boolean"},
                            "args": {"type": "array", "items": {"type": "string"}},
                            "max_results": {"type": "integer", "minimum": 1, "maximum": 200, "default": 30},
                            "max_symbols": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
                            "case_sensitive": {"type": "boolean"},
                            "output_mode": {"type": "string", "enum": ["content", "files_with_matches", "count"], "default": "content"},
                            "context_lines": {"type": "integer", "minimum": 0, "maximum": 3, "default": 0},
                        },
                        "additionalProperties": False,
                    },
                },
                "max_total_chars": {"type": "integer", "minimum": 2000, "maximum": 120000, "default": 60000},
            },
            "required": ["queries"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Read/Search/Git", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_outline",
        "description": "Extract classes, functions, headings, or keys with line numbers before reading large files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "max_symbols": {"type": "integer", "minimum": 1, "maximum": 500, "default": 200},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Outline Code Symbols", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read",
        "description": "Read text line slice or symbol in workspace/@mount (<=800 lines/call; paginated, lossless, redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "symbol": {"type": "string", "description": "Class/function/heading name."},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
                "line_numbers": {"type": "boolean", "default": False, "description": "Prefix 'L<n>: '."},
                "known_etag": {"type": "string", "description": "Prior files_read ETag; unchanged returns receipt only."},
                "include_rules": {"type": "boolean"},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read File Slice", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read_batch",
        "description": "Read up to 10 workspace file slices or symbols in 1 RTT (2000 lines budget, lossless, redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "symbol": {"type": "string"},
                            "start_line": {"type": "integer", "minimum": 1},
                            "end_line": {"type": "integer", "minimum": 1},
                            "line_numbers": {"type": "boolean"},
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
                "line_numbers": {"type": "boolean", "default": False},
                "include_rules": {"type": "boolean"},
            },
            "required": ["items"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Batch Read File Slices", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_read_image",
        "description": "Read workspace/@mount image (PNG/JPEG/WebP/GIF, <=4 MiB) with dims; supports ocr=true and /ui vision.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "question": {"type": "string", "description": "Vision fallback question."},
                "describe": {"type": "boolean", "description": "Force/skip vision fallback."},
                "ocr": {"type": "boolean", "default": False, "description": "Local offline OS OCR."},
                "ocr_lang": {"type": "string", "description": "OCR BCP-47 lang (en-US)."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read Workspace Image", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_patch",
        "description": "Apply surgical edits or create_if_missing on 1 or <=20 files atomically, with inline verify, rollback_on_fail, and return_images.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative or '@mount/...' path."},
                "edits": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {
                            "target": {"type": "string"},
                            "replacement": {"type": "string"},
                            "replace_all": {"type": "boolean", "default": False},
                        },
                        "required": ["target", "replacement"],
                        "additionalProperties": False,
                    },
                },
                "create_if_missing": {"type": "boolean"},
                "content": {"type": "string"},
                "files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "Atomic batch (<=20 files).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "edits": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "target": {"type": "string"},
                                        "replacement": {"type": "string"},
                                        "replace_all": {"type": "boolean", "default": False},
                                    },
                                    "required": ["target", "replacement"],
                                    "additionalProperties": False,
                                },
                            },
                            "create_if_missing": {"type": "boolean"},
                            "content": {"type": "string"},
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
                "verify": {"description": "Post-patch check: cmd string, {tool,args,cwd}, or 1-3 check array."},
                "verify_cwd": {"type": "string", "default": "."},
                "verify_timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
                "rollback_on_fail": {"type": "boolean", "default": False, "description": "Restore checkpoint if verify fails."},
                "compact": {"type": "boolean", "default": True},
                "max_verify_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
                "return_images": {"type": "array", "minItems": 1, "maxItems": 4, "items": {"type": "string"}},
                "image_ocr": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "Patch Workspace File(s)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_write",
        "description": "Create or overwrite UTF-8 workspace file (<=2 MiB; overwrite=true); prefer files_patch; avoid >2 parallel large writes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Write Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "files_move",
        "description": "Move or rename a file or dir inside workspace (jailed; refuses overwriting dirs or protected files).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"type": "string"},
                "dst": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["src", "dst"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Move/Rename Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "files_delete",
        "description": "Delete workspace file, empty dir (allow_empty_dir=true), or tree (recursive=true, checkpointed).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "allow_empty_dir": {"type": "boolean", "default": False},
                "recursive": {"type": "boolean", "default": False},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Delete Workspace File", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "local_http_check",
        "description": "Probe localhost HTTP dev server (1024..65535; blocks control ports, no redirects, redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
                "path": {"type": "string", "default": "/"},
                "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], "default": "GET"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"description": "JSON or string body (<=64 KiB)."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 15, "default": 5},
            },
            "required": ["port"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Probe Local Dev Server", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "exec_tool",
        "description": "Run allowlisted tool (<=30s): git, rg, pytest, python_check, npm_test, bun_test, go_test, cargo_check, session_sync, wt; use job_submit >15s.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {
                    "type": "string",
                    "enum": ["git", "rg", "pytest", "python_check", "npm_test", "bun_test", "go_test", "cargo_check", "session_sync", "wt"],
                },
                "args": {"type": "array", "items": {"type": "string"}, "default": []},
                "cwd": {"type": "string", "default": "."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
                "compact": {"type": "boolean", "default": False, "description": "Compact verbose output."},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Run Allowlisted Tool", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_submit",
        "description": "Submit async allowlisted command (<=600s); pass wait_sec=15..25 to long-poll instead of sleeping.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {
                    "type": "string",
                    "enum": ["git", "rg", "pytest", "python_check", "npm_test", "bun_test", "go_test", "cargo_check", "session_sync", "wt"],
                },
                "args": {"type": "array", "items": {"type": "string"}, "default": []},
                "cwd": {"type": "string", "default": "."},
                "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 600, "default": 300},
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0},
                "compact": {"type": "boolean", "default": False},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["tool"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Submit Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "job_status",
        "description": "Poll live status and redacted output of an async job (wait_sec<=25 SSE / <=15 POST); supports offsets and compact.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "tail_chars": {"type": "integer", "minimum": 100, "maximum": 32000},
                "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0},
                "stdout_offset": {"type": "integer", "minimum": 0},
                "stderr_offset": {"type": "integer", "minimum": 0},
                "compact": {"type": "boolean", "default": False},
                "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Get Async Job Status", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "job_list",
        "description": "List recent asynchronous background jobs in this gateway.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "additionalProperties": False,
        },
        "annotations": {"title": "List Async Jobs", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "job_cancel",
        "description": "Cancel a queued or running asynchronous background job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Cancel Async Job", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "checkpoints_manage",
        "description": "List, diff, or atomically restore pre-mutation file checkpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "diff", "restore"]},
                "cp_id": {"type": "string", "description": "Required for diff/restore."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Manage File Checkpoints", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "memory_manage",
        "description": "Manage persistent memory ('global' or 'project:<name>'); save approved rules/decisions (no secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["search", "get", "save", "delete", "stats"]},
                "query": {"type": "string"},
                "ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 20},
                "id": {"type": "string"},
                "title": {"type": "string"},
                "content": {"type": "string"},
                "summary": {"type": "string"},
                "scope": {"type": "string", "description": "'global' or 'project:<name>'."},
                "kind": {"type": "string", "enum": ["rule", "preference", "decision", "fact", "pitfall"]},
                "tags": {"type": "array", "items": {"type": "string"}},
                "tag": {"type": "string"},
                "author": {"type": "string"},
                "pinned": {"type": "boolean"},
                "since_seq": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Prior next_since_seq; repeat while has_more.",
                },
                "status": {"type": "string", "enum": ["active", "archived", "superseded", "all"], "default": "active"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                "include_content": {"type": "boolean"},
                "max_total_chars": {"type": "integer", "minimum": 500, "maximum": 64000, "default": 16000},
                "supersede_id": {"type": "string"},
                "ttl_hours": {"type": "number", "minimum": 0.1, "maximum": 8760},
                "hard": {"type": "boolean", "default": False},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Manage Persistent Memory", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "collab_board",
        "description": "Collab board, isolated-worktree tasks (dag_plan/dag_list/dag_claim/dag_submit/dag_ask), and leases.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "read",
                        "post",
                        "resume",
                        "threads",
                        "blockers",
                        "claim_lease",
                        "release_lease",
                        "leases",
                        "dag_list",
                        "dag_plan",
                        "dag_claim",
                        "dag_submit",
                        "dag_ask",
                    ],
                },
                "title": {"type": "string", "description": "dag_plan title (or use body)."},
                "body": {"type": "string", "description": "Post text, question, summary, or dag_plan title."},
                "scope": {"type": "string", "description": "'global' or 'project:<name>'."},
                "thread_id": {"type": "string"},
                "kind": {"type": "string", "enum": ["handoff", "finding", "question", "directive", "claim", "done", "blocked"]},
                "to_author": {"type": "string"},
                "refs": {"type": "array", "items": {"type": "string"}},
                "worktree_path": {"type": "string"},
                "branch": {"type": "string"},
                "ttl_hours": {"type": "number", "minimum": 1, "maximum": 720},
                "structured": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "blocked: blocked_by/unblocked_by/advances_while_blocked; done: diff/tests/risks/next_step, report?.",
                },
                "require_structured": {"type": "boolean", "default": False},
                "since_seq": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Prior next_since_seq; repeat while has_more.",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
                "paths": {"type": "array", "items": {"type": "string"}},
                "ttl_sec": {"type": "integer", "minimum": 60, "maximum": 3600, "default": 600},
                "note": {"type": "string"},
                "takeover": {"type": "boolean", "default": False},
                "lease_id": {"type": "string"},
                "all_mine": {"type": "boolean", "default": False},
                "include_expired": {"type": "boolean", "default": False},
                "include_resolved": {"type": "boolean", "default": False},
                "stale_after_sec": {"type": "number", "description": "Stale threshold sec (0=off)."},
                "batch_id": {"type": "string"},
                "task_id": {"type": "string"},
                "repo_hint": {"type": "string", "description": "Repo path/@mount/name from dag_list.repos."},
                "tasks": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "dag_plan: [{id?,title,goal?,depends_on?,assigned_agent?,verify_cmd?,criteria?,changes?}]; inline changes stages to worktree.",
                },
                "changes": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Worktree edits: [{path,content} or {path,search,replace}].",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Multi-Agent Collab Board", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
]

MCP_SHELL_TOOL_DEFINITION: dict[str, Any] = {
    "name": "shell_exec",
    "description": "Run short workspace-jailed shell command (<=30s, Power mode, redacted; optional return_images); use job_submit(tool='shell') >15s.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "command": {"type": "string"},
            "cwd": {"type": "string", "default": "."},
            "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 20},
            "compact": {"type": "boolean", "default": False, "description": "Compact output post-redaction."},
            "max_compact_chars": {"type": "integer", "minimum": 300, "maximum": 16000, "default": 4000},
            "return_images": {"type": "array", "minItems": 1, "maxItems": 4, "items": {"type": "string"}},
            "image_ocr": {"type": "boolean"},
        },
        "required": ["command"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Run Shell Command (Opt-In)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
}


MCP_PROC_TOOL_DEFINITION: dict[str, Any] = {
    "name": "proc_manage",
    "description": "Manage background workspace processes (Power mode; ready_pattern, wait_port, wait_sec).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["start", "read", "write", "list", "stop"]},
            "command": {"type": "string"},
            "cwd": {"type": "string", "default": "."},
            "label": {"type": "string", "default": ""},
            "proc_id": {"type": "string"},
            "input": {"type": "string", "default": ""},
            "send_ctrl_c": {"type": "boolean", "default": False},
            "cursor": {"type": "integer", "minimum": 0, "default": 0},
            "max_chars": {"type": "integer", "minimum": 100, "maximum": 64000, "default": 16000},
            "ready_pattern": {"type": "string", "default": ""},
            "wait_port": {"type": "integer", "minimum": 0, "maximum": 65535, "default": 0},
            "wait_timeout_sec": {"type": "number", "minimum": 0, "maximum": 15, "default": 0},
            "wait_sec": {"type": "number", "minimum": 0, "maximum": 25, "default": 0},
            "wait_pattern": {"type": "string", "default": ""},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Manage Background Processes (Power Mode)", "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
}


MCP_DESKTOP_HANDOFF_TOOL_DEFINITION: dict[str, Any] = {
    "name": "desktop_handoff",
    "description": "Opt-in local desktop handoff (open_url, non-exec open_file, notify, clipboard_write, opt-in clipboard_read) when enabled in /ui.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["open_url", "open_file", "notify", "clipboard_write", "clipboard_read"]},
            "url": {"type": "string"},
            "path": {"type": "string"},
            "title": {"type": "string"},
            "body": {"type": "string"},
            "message": {"type": "string"},
            "text": {"type": "string"},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Local Desktop Handoff (Opt-In)", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
}


MCP_OFFICE_READ_TOOL_DEFINITION: dict[str, Any] = {
    "name": "office_read",
    "description": "Read workspace Excel (xlsx), Word (docx), or PDF documents (<=20 MiB, secret-redacted; ranges, paragraphs/tables, pages).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "sheet": {"type": "string"},
            "cell_range": {"type": "string", "description": "A1 cell/range e.g. 'A1:F50'."},
            "max_rows": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
            "max_cols": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            "include_paragraphs": {"type": "boolean", "default": True},
            "include_tables": {"type": "boolean", "default": True},
            "start_paragraph": {"type": "integer", "minimum": 0, "default": 0},
            "max_paragraphs": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
            "start_page": {"type": "integer", "minimum": 1, "default": 1},
            "end_page": {"type": "integer", "minimum": 1},
            "max_pages": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            "max_chars": {"type": "integer", "minimum": 500, "maximum": 32000, "default": 32000},
        },
        "required": ["path"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Read Office or PDF Document", "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
}


MCP_OFFICE_WRITE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "office_write",
    "description": "Create or atomically edit workspace Excel (xlsx) or Word (docx) documents with binary checkpoints (<=10 MiB; macros rejected).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "create_if_missing": {"type": "boolean", "default": False},
            "sheet": {"type": "string"},
            "create_sheet": {"type": "boolean", "default": False},
            "cells": {"type": "object", "description": "A1 coordinate map e.g. {'A1':'Item','B1':42}."},
            "start_cell": {"type": "string", "default": "A1"},
            "cell_range": {"type": "string"},
            "values": {"type": "array", "items": {"type": "array"}},
            "append_rows": {"type": "array", "items": {"type": "array"}},
            "operations": {
                "type": "array",
                "items": {"type": "object"},
                "description": ".docx ops: append_paragraph|replace_paragraph|insert_paragraph|delete_paragraph|replace_text|set_table_cell|append_table.",
            },
            "paragraphs": {"type": "array", "items": {"type": "string"}},
            "tables": {"type": "array", "items": {"type": "array"}},
        },
        "required": ["path"],
        "additionalProperties": False,
    },
    "annotations": {"title": "Write or Edit Office Document", "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
}


OPTIONAL_TOOLSET_TOOLS: dict[str, tuple[str, ...]] = {
    "collab": ("collab_board",),
    "memory": ("memory_manage",),
    "procs": ("proc_manage",),
    "checkpoints": ("checkpoints_manage",),
    "net": ("local_http_check",),
    "office": ("office_read", "office_write"),
}
VALID_OPTIONAL_TOOLSETS: tuple[str, ...] = tuple(OPTIONAL_TOOLSET_TOOLS.keys())
LITE_DISABLED_TOOLSETS: tuple[str, ...] = ("collab", "memory", "procs", "checkpoints", "net", "office")
_TOOL_TO_OPTIONAL_TOOLSET: dict[str, str] = {
    tname: ts
    for ts, tools in OPTIONAL_TOOLSET_TOOLS.items()
    for tname in tools
}


def normalize_disabled_toolsets(raw: Any, *, strict: bool = False) -> tuple[str, ...]:
    """Parse and canonicalize disabled optional toolsets (order-normalized, unknown entries dropped or rejected)."""
    items: list[str] = []
    if raw is None:
        return ()
    if isinstance(raw, str):
        parts = [p.strip().lower() for p in re.split(r"[,;\s]+", raw) if p.strip()]
        items.extend(parts)
    elif isinstance(raw, (list, tuple, set, frozenset)):
        for p in raw:
            s = str(p or "").strip().lower()
            if s:
                items.append(s)
    elif strict:
        raise ValueError("disabled_toolsets must be a list or comma-separated string")
    else:
        return ()
    seen: set[str] = set()
    for it in items:
        if it not in OPTIONAL_TOOLSET_TOOLS:
            if strict:
                raise ValueError(
                    f"Unknown toolset {it!r} (valid optional toolsets: {', '.join(VALID_OPTIONAL_TOOLSETS)})"
                )
            continue
        seen.add(it)
    return tuple(ts for ts in VALID_OPTIONAL_TOOLSETS if ts in seen)


V096_SLIMMING_SAVED_CHARS_PER_NATIVE_TOOL = 650


_SURROGATE_RE = re.compile(f"[{chr(0xD800)}-{chr(0xDFFF)}]")


def _compact_json(obj: Any) -> str:
    """Serialize compact RFC 8259 JSON safe for JS/JSPB parsers, SSE lines, and UTF-8 wire framing."""
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if "\u2028" in s:
        s = s.replace("\u2028", "\\u2028")
    if "\u2029" in s:
        s = s.replace("\u2029", "\\u2029")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        s = _SURROGATE_RE.sub("\ufffd", s)
    return s


def estimate_schema_tokens(defs: list[dict[str, Any]]) -> tuple[int, int]:
    """Return (compact_json_chars, est_tokens) for a list of MCP tool definitions."""
    chars = len(_compact_json(defs))
    return chars, (chars + 3) // 4


def compute_schema_saved_chars(
    *,
    full_native_count: int,
    full_native_chars: int,
    active_native_chars: int,
) -> int:
    """Compute sober per-turn native schema chars saved vs v0.9.6 baseline (excludes Hub catalog folding to avoid inflation)."""
    slimming = max(0, int(full_native_count)) * V096_SLIMMING_SAVED_CHARS_PER_NATIVE_TOOL
    toolsets = max(0, int(full_native_chars) - int(active_native_chars))
    return slimming + toolsets


def compute_cached_native_schema_saved_chars(
    cache_lock: Any,
    cache: dict[tuple[Any, ...], int],
    *,
    allow_shell: bool,
    read_only: bool,
    allow_desktop_handoff: bool,
    builtin_memory: bool,
    disabled_toolsets: tuple[str, ...],
    hub_only: bool = False,
) -> int:
    """Instance-scoped cached calculation of per-turn native schema savings (safe across office_ops toggles)."""
    key = (
        bool(allow_shell),
        bool(read_only),
        bool(allow_desktop_handoff),
        bool(builtin_memory),
        tuple(disabled_toolsets),
        bool(hub_only),
        office_ops.has_office_read_support(),
        office_ops.has_office_write_support(),
    )
    with cache_lock:
        hit = cache.get(key)
        if hit is not None:
            return hit
    active_defs = list_effective_native_tool_defs(
        allow_shell=bool(allow_shell),
        read_only=bool(read_only),
        allow_desktop_handoff=bool(allow_desktop_handoff),
        builtin_memory=bool(builtin_memory),
        disabled_toolsets=disabled_toolsets,
        hub_only=bool(hub_only),
    )
    full_defs = list_effective_native_tool_defs(
        allow_shell=bool(allow_shell),
        read_only=bool(read_only),
        allow_desktop_handoff=bool(allow_desktop_handoff),
        builtin_memory=True,
        disabled_toolsets=(),
    )
    active_native_chars, _ = estimate_schema_tokens(active_defs)
    full_native_chars, _ = estimate_schema_tokens(full_defs)
    saved = compute_schema_saved_chars(
        full_native_count=len(full_defs),
        full_native_chars=full_native_chars,
        active_native_chars=active_native_chars,
    )
    with cache_lock:
        if len(cache) >= 32:
            cache.clear()
        cache[key] = saved
    return saved


def get_tool_schema_costs(
    defs: list[dict[str, Any]], *, limit: int = 8
) -> list[dict[str, Any]]:
    """Return the priciest tool schemas first, as a per-turn quota ledger.

    Toolset totals say how much a preset saves; this says *which* tools pay
    the schema tax every round, so slimming work targets the real offenders
    instead of guessing. Deterministic order: chars descending, then name.
    ``limit <= 0`` returns every tool.
    """
    rows: list[dict[str, Any]] = []
    for tdef in defs:
        if not isinstance(tdef, dict):
            continue
        name = str(tdef.get("name") or "").strip()
        if not name:
            continue
        chars, tok = estimate_schema_tokens([tdef])
        rows.append(
            {
                "name": name,
                "chars": chars,
                "est_tokens": tok,
                "toolset": _TOOL_TO_OPTIONAL_TOOLSET.get(name),
            }
        )
    rows.sort(key=lambda r: (-int(r["chars"]), str(r["name"])))
    return rows if limit <= 0 else rows[:limit]


def get_optional_toolset_schema_costs() -> dict[str, dict[str, int]]:
    """Compute exact per-toolset schema char and estimated token savings."""
    by_name: dict[str, dict[str, Any]] = {t["name"]: t for t in MCP_TOOL_DEFINITIONS}
    by_name[MCP_SHELL_TOOL_DEFINITION["name"]] = MCP_SHELL_TOOL_DEFINITION
    by_name[MCP_PROC_TOOL_DEFINITION["name"]] = MCP_PROC_TOOL_DEFINITION
    by_name[MCP_DESKTOP_HANDOFF_TOOL_DEFINITION["name"]] = MCP_DESKTOP_HANDOFF_TOOL_DEFINITION
    by_name[MCP_OFFICE_READ_TOOL_DEFINITION["name"]] = MCP_OFFICE_READ_TOOL_DEFINITION
    by_name[MCP_OFFICE_WRITE_TOOL_DEFINITION["name"]] = MCP_OFFICE_WRITE_TOOL_DEFINITION
    out: dict[str, dict[str, int]] = {}
    for ts, tnames in OPTIONAL_TOOLSET_TOOLS.items():
        subset = [by_name[n] for n in tnames if n in by_name]
        chars, tok = estimate_schema_tokens(subset)
        out[ts] = {"tools": len(subset), "chars": chars, "est_tokens": tok}
    return out


AccessKind = Literal["read", "write", "mixed"]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    domain: str
    access: AccessKind
    schema: dict[str, Any]
    readonly_validator: Callable[[dict[str, Any]], bool] | None = None
    requires_shell: bool = False
    requires_desktop: bool = False
    optional_feature: str | None = None
    write_lane: str | None = None


def _is_exec_tool_readonly(arguments: dict[str, Any]) -> bool:
    if not isinstance(arguments, dict):
        return False
    tool = arguments.get("tool")
    args = arguments.get("args", [])
    if args is None:
        args = []
    if not isinstance(tool, str) or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return False
    from ..exec_policy import _is_tool_call_readonly  # lazy import to preserve acyclic MCP import DAG

    return bool(_is_tool_call_readonly(tool.strip(), args))


def _is_local_http_readonly(arguments: dict[str, Any]) -> bool:
    if not isinstance(arguments, dict):
        return False
    raw = arguments.get("method", "GET")
    if raw is None:
        method = "GET"
    elif isinstance(raw, str):
        method = raw.strip().upper() or "GET"
    else:
        return False
    return method in ("GET", "HEAD")


def _is_memory_manage_readonly(arguments: dict[str, Any]) -> bool:
    if not isinstance(arguments, dict):
        return False
    raw = arguments.get("action")
    if not isinstance(raw, str):
        return False
    return raw.strip().lower() in ("search", "get", "stats")


def _is_collab_board_readonly(arguments: dict[str, Any]) -> bool:
    if not isinstance(arguments, dict):
        return False
    raw = arguments.get("action")
    if not isinstance(raw, str):
        return False
    return raw.strip().lower() in ("read", "resume", "threads", "blockers", "leases", "dag_list")


def _build_tool_registry() -> dict[str, ToolSpec]:
    schemas_by_name: dict[str, dict[str, Any]] = {t["name"]: t for t in MCP_TOOL_DEFINITIONS}
    schemas_by_name[MCP_SHELL_TOOL_DEFINITION["name"]] = MCP_SHELL_TOOL_DEFINITION
    schemas_by_name[MCP_PROC_TOOL_DEFINITION["name"]] = MCP_PROC_TOOL_DEFINITION
    schemas_by_name[MCP_DESKTOP_HANDOFF_TOOL_DEFINITION["name"]] = MCP_DESKTOP_HANDOFF_TOOL_DEFINITION
    schemas_by_name[MCP_OFFICE_READ_TOOL_DEFINITION["name"]] = MCP_OFFICE_READ_TOOL_DEFINITION
    schemas_by_name[MCP_OFFICE_WRITE_TOOL_DEFINITION["name"]] = MCP_OFFICE_WRITE_TOOL_DEFINITION

    specs: tuple[ToolSpec, ...] = (
        ToolSpec("workspace_spec", "workspace", "read", schemas_by_name["workspace_spec"]),
        ToolSpec("files_list", "files", "read", schemas_by_name["files_list"]),
        ToolSpec("files_glob", "files", "read", schemas_by_name["files_glob"]),
        ToolSpec("files_search", "files", "read", schemas_by_name["files_search"]),
        ToolSpec("files_search_batch", "files", "read", schemas_by_name["files_search_batch"]),
        ToolSpec("files_outline", "files", "read", schemas_by_name["files_outline"]),
        ToolSpec("files_read", "files", "read", schemas_by_name["files_read"]),
        ToolSpec("files_read_batch", "files", "read", schemas_by_name["files_read_batch"]),
        ToolSpec("files_read_image", "files", "read", schemas_by_name["files_read_image"]),
        ToolSpec("files_patch", "files", "write", schemas_by_name["files_patch"], write_lane="fs"),
        ToolSpec("files_write", "files", "write", schemas_by_name["files_write"], write_lane="fs"),
        ToolSpec("files_move", "files", "write", schemas_by_name["files_move"], write_lane="fs"),
        ToolSpec("files_delete", "files", "write", schemas_by_name["files_delete"], write_lane="fs"),
        ToolSpec(
            "local_http_check",
            "net",
            "mixed",
            schemas_by_name["local_http_check"],
            readonly_validator=_is_local_http_readonly,
        ),
        ToolSpec(
            "exec_tool",
            "exec",
            "mixed",
            schemas_by_name["exec_tool"],
            readonly_validator=_is_exec_tool_readonly,
        ),
        ToolSpec("job_submit", "jobs", "write", schemas_by_name["job_submit"]),
        ToolSpec("job_status", "jobs", "read", schemas_by_name["job_status"]),
        ToolSpec("job_list", "jobs", "read", schemas_by_name["job_list"]),
        ToolSpec("job_cancel", "jobs", "write", schemas_by_name["job_cancel"]),
        ToolSpec("checkpoints_manage", "checkpoints", "write", schemas_by_name["checkpoints_manage"]),
        ToolSpec(
            "memory_manage",
            "memory",
            "mixed",
            schemas_by_name["memory_manage"],
            readonly_validator=_is_memory_manage_readonly,
            optional_feature="builtin_memory",
        ),
        ToolSpec(
            "collab_board",
            "collab",
            "mixed",
            schemas_by_name["collab_board"],
            readonly_validator=_is_collab_board_readonly,
        ),
        ToolSpec("shell_exec", "shell", "write", schemas_by_name["shell_exec"], requires_shell=True),
        ToolSpec("proc_manage", "procs", "write", schemas_by_name["proc_manage"], requires_shell=True),
        ToolSpec("desktop_handoff", "desktop", "write", schemas_by_name["desktop_handoff"], requires_desktop=True),
        ToolSpec("office_read", "office", "read", schemas_by_name["office_read"], optional_feature="office_read"),
        ToolSpec("office_write", "office", "write", schemas_by_name["office_write"], optional_feature="office_write", write_lane="fs"),
    )
    return {s.name: s for s in specs}


TOOL_REGISTRY: dict[str, ToolSpec] = _build_tool_registry()
_MUTATING_MCP_TOOLS: frozenset[str] = frozenset(s.name for s in TOOL_REGISTRY.values() if s.access == "write")
WRITE_TOOL_NAMES: frozenset[str] = frozenset(s.name for s in TOOL_REGISTRY.values() if s.write_lane)
HUB_ONLY_NATIVE_TOOLS: frozenset[str] = frozenset({"job_status", "job_list", "job_cancel"})


def _resolve_state_hub_only(rt: Any, state: dict[str, Any]) -> bool:
    """Resolve `hub_only` from `state` dict or raw runtime callback (survives `normalize_state_dict` and `MagicMock`)."""
    if "hub_only" in state:
        return bool(state.get("hub_only", False))
    for attr in ("get_capability_state", "capability_state", "get_runtime_state", "runtime_state"):
        fn = getattr(rt, attr, None)
        if callable(fn):
            try:
                raw = fn()
                if isinstance(raw, dict) and "hub_only" in raw:
                    return bool(raw.get("hub_only", False))
            except Exception:
                continue
    return False


def _read_mcp_state(rt: Any, capability: bool = True) -> dict[str, Any]:
    """Read normalized MCP state while preserving `hub_only` (and supporting `MagicMock` test runtimes)."""
    raw: dict[str, Any] = {}
    attrs = (
        ("get_capability_state", "capability_state", "get_runtime_state", "runtime_state")
        if capability
        else ("get_runtime_state", "runtime_state", "get_capability_state", "capability_state")
    )
    for attr in attrs:
        fn = getattr(rt, attr, None)
        if callable(fn):
            try:
                res = fn()
                if isinstance(res, dict):
                    raw = res
                    break
            except Exception:
                continue
    st: dict[str, Any] | None = None
    norm_fn = getattr(rt, "normalize_state_dict", None)
    if callable(norm_fn):
        try:
            norm_res = norm_fn(raw)
            if isinstance(norm_res, dict):
                st = dict(norm_res)
        except Exception:
            st = None
    if st is None:
        st = dict(raw)
    st.setdefault("read_only", False)
    st.setdefault("allow_shell", False)
    st.setdefault("writes_paused", False)
    st.setdefault("allow_desktop_handoff", False)
    st.setdefault("builtin_memory_enabled", True)
    st["hub_only"] = bool(raw.get("hub_only", st.get("hub_only", False)))
    return st


def get_tool_write_lane(name: str) -> str | None:
    """Return the declared write-concurrency lane for an MCP tool, or None if unbounded."""
    spec = TOOL_REGISTRY.get(str(name or "").strip())
    return spec.write_lane if spec is not None else None


def list_effective_tool_names(
    *,
    allow_shell: bool = False,
    read_only: bool = False,
    allow_desktop_handoff: bool = False,
    builtin_memory: bool = True,
    disabled_toolsets: tuple[str, ...] | list[str] = (),
    hub_only: bool = False,
) -> list[str]:
    if hub_only:
        return [
            t["name"]
            for t in MCP_TOOL_DEFINITIONS
            if t["name"] in HUB_ONLY_NATIVE_TOOLS
            and (not read_only or t["name"] not in _MUTATING_MCP_TOOLS)
        ]
    disabled = set(normalize_disabled_toolsets(disabled_toolsets))
    if not builtin_memory:
        disabled.add("memory")
    disabled_tools = {tname for ts in disabled for tname in OPTIONAL_TOOLSET_TOOLS.get(ts, ())}
    names = [
        t["name"]
        for t in MCP_TOOL_DEFINITIONS
        if (not read_only or t["name"] not in _MUTATING_MCP_TOOLS)
        and t["name"] not in disabled_tools
    ]
    if allow_shell and not read_only:
        names.append(MCP_SHELL_TOOL_DEFINITION["name"])
        if MCP_PROC_TOOL_DEFINITION["name"] not in disabled_tools:
            names.append(MCP_PROC_TOOL_DEFINITION["name"])
    if allow_desktop_handoff and not read_only:
        names.append(MCP_DESKTOP_HANDOFF_TOOL_DEFINITION["name"])
    if "office" not in disabled:
        if office_ops.has_office_read_support():
            names.append(MCP_OFFICE_READ_TOOL_DEFINITION["name"])
        if not read_only and office_ops.has_office_write_support():
            names.append(MCP_OFFICE_WRITE_TOOL_DEFINITION["name"])
    return names


def list_effective_native_tool_defs(
    *,
    allow_shell: bool = False,
    read_only: bool = False,
    allow_desktop_handoff: bool = False,
    builtin_memory: bool = True,
    disabled_toolsets: tuple[str, ...] | list[str] = (),
    hub_only: bool = False,
) -> list[dict[str, Any]]:
    """Return effective native MCP tool definition objects for schema telemetry calculations."""
    allowed_names = set(
        list_effective_tool_names(
            allow_shell=allow_shell,
            read_only=read_only,
            allow_desktop_handoff=allow_desktop_handoff,
            builtin_memory=builtin_memory,
            disabled_toolsets=disabled_toolsets,
            hub_only=hub_only,
        )
    )
    all_native = [
        *MCP_TOOL_DEFINITIONS,
        MCP_SHELL_TOOL_DEFINITION,
        MCP_PROC_TOOL_DEFINITION,
        MCP_DESKTOP_HANDOFF_TOOL_DEFINITION,
        MCP_OFFICE_READ_TOOL_DEFINITION,
        MCP_OFFICE_WRITE_TOOL_DEFINITION,
    ]
    return [t for t in all_native if t["name"] in allowed_names]


def build_effective_tool_defs(
    rt: MCPServerRuntime,
    state: dict[str, Any],
    *,
    effective_profile: str | None = None,
) -> list[dict[str, Any]]:
    if effective_profile is not None:
        raw_ep = effective_profile.strip().lower() if isinstance(effective_profile, str) else ""
        eff_profile = raw_ep if raw_ep in PROFILE_RANK else "readonly"
    else:
        if bool(state.get("read_only")):
            eff_profile = "readonly"
        elif bool(state.get("allow_shell")):
            eff_profile = "power"
        else:
            eff_profile = "standard"
    eff_ro = eff_profile == "readonly"
    eff_hub_only = _resolve_state_hub_only(rt, state)
    eff_shell = (not eff_hub_only) and (eff_profile == "power") and bool(state.get("allow_shell", False))
    eff_desktop = (not eff_hub_only) and (not eff_ro) and bool(state.get("allow_desktop_handoff", False))
    eff_builtin_memory = (not eff_hub_only) and bool(state.get("builtin_memory_enabled", True))
    eff_readonly_hints_all = bool(state.get("mcp_readonly_hints_all", False))
    eff_disabled_toolsets = normalize_disabled_toolsets(state.get("disabled_toolsets"))
    if not eff_builtin_memory and "memory" not in eff_disabled_toolsets:
        eff_disabled_toolsets = normalize_disabled_toolsets((*eff_disabled_toolsets, "memory"))
    eff_disabled_tools = {tname for ts in eff_disabled_toolsets for tname in OPTIONAL_TOOLSET_TOOLS.get(ts, ())}
    eff_allowed = state.get("allowed_tools")
    eff_max_read_lines = int(state.get("max_read_lines") or 800)
    eff_max_batch_lines = int(state.get("max_batch_read_total_lines") or 2000)
    eff_max_output_chars = int(state.get("max_output_chars") or 32000)
    off_r = (not eff_hub_only) and ("office" not in eff_disabled_toolsets) and office_ops.has_office_read_support()
    off_w = (not eff_hub_only) and ("office" not in eff_disabled_toolsets) and (not eff_ro) and office_ops.has_office_write_support()
    hub_gen = rt.hub_cache_token()
    cache_key = (
        (
            eff_profile,
            eff_ro,
            eff_hub_only,
            eff_shell,
            eff_desktop,
            eff_builtin_memory,
            eff_readonly_hints_all,
            eff_disabled_toolsets,
            tuple(eff_allowed) if eff_allowed else None,
            off_r,
            off_w,
            hub_gen,
            eff_max_read_lines,
            eff_max_batch_lines,
            eff_max_output_chars,
        )
        if (rt.mcp_hub is None or hub_gen is not None) else None
    )
    if cache_key is not None:
        with rt._tools_cache_lock:
            hit = rt._tools_list_cache.get(cache_key)
            if hit is not None:
                return list(hit)

    if eff_hub_only:
        defs = [
            copy.deepcopy(t)
            for t in MCP_TOOL_DEFINITIONS
            if t["name"] in HUB_ONLY_NATIVE_TOOLS
            and (not eff_ro or t["name"] not in _MUTATING_MCP_TOOLS)
        ]
    else:
        defs = [
            copy.deepcopy(t)
            for t in MCP_TOOL_DEFINITIONS
            if (not eff_ro or t["name"] not in _MUTATING_MCP_TOOLS)
            and t["name"] not in eff_disabled_tools
        ]
    if eff_hub_only:
        pass
    elif eff_ro:
        ro_tools = ["git", "rg", "session_sync", "wt"]
        for td in defs:
            if td["name"] == "exec_tool":
                td["inputSchema"]["properties"]["tool"]["enum"] = ro_tools
                td["annotations"]["idempotentHint"] = True
            elif td["name"] == "local_http_check":
                td["inputSchema"]["properties"]["method"]["enum"] = ["GET", "HEAD"]
                td["annotations"]["idempotentHint"] = True
            elif td["name"] == "memory_manage":
                td["inputSchema"]["properties"]["action"]["enum"] = ["search", "get", "stats"]
                td["annotations"]["idempotentHint"] = True
            elif td["name"] == "collab_board":
                td["inputSchema"]["properties"]["action"]["enum"] = ["read", "resume", "threads", "blockers", "leases", "dag_list"]
                td["annotations"]["idempotentHint"] = True
    else:
        if eff_allowed:
            tool_list = [t for t in eff_allowed if eff_shell or t != "shell"]
            for td in defs:
                if td["name"] in ("exec_tool", "job_submit"):
                    td["inputSchema"]["properties"]["tool"]["enum"] = list(tool_list)
        for td in defs:
            if td["name"] == "local_http_check":
                td["inputSchema"]["properties"]["method"]["enum"] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
                td["annotations"]["idempotentHint"] = False
            elif td["name"] in ("exec_tool", "job_submit") and not eff_shell:
                enum_list = td["inputSchema"]["properties"]["tool"]["enum"]
                if "shell" in enum_list:
                    td["inputSchema"]["properties"]["tool"]["enum"] = [t for t in enum_list if t != "shell"]
        if eff_shell:
            for td in defs:
                if td["name"] in ("exec_tool", "job_submit"):
                    enum_list = td["inputSchema"]["properties"]["tool"]["enum"]
                    if "shell" not in enum_list:
                        enum_list.append("shell")
            defs.append(copy.deepcopy(MCP_SHELL_TOOL_DEFINITION))
            if "procs" not in eff_disabled_toolsets:
                defs.append(copy.deepcopy(MCP_PROC_TOOL_DEFINITION))
        if eff_desktop:
            defs.append(copy.deepcopy(MCP_DESKTOP_HANDOFF_TOOL_DEFINITION))

    for td in defs:
        tname = td.get("name")
        if tname == "files_read":
            td["description"] = (
                f"Read text line slice or symbol in workspace/@mount (<={eff_max_read_lines} lines/call; "
                "paginated, lossless, redacted)."
            )
        elif tname == "files_read_batch":
            td["description"] = (
                f"Read up to 10 workspace file slices or symbols in 1 RTT ({eff_max_batch_lines} lines budget, "
                "lossless, redacted)."
            )
        elif tname == "job_status":
            tail_prop = td.get("inputSchema", {}).get("properties", {}).get("tail_chars")
            if isinstance(tail_prop, dict):
                tail_prop["maximum"] = eff_max_output_chars

    if off_r:
        off_read_def = copy.deepcopy(MCP_OFFICE_READ_TOOL_DEFINITION)
        mc_prop = off_read_def.get("inputSchema", {}).get("properties", {}).get("max_chars")
        if isinstance(mc_prop, dict):
            mc_prop["maximum"] = eff_max_output_chars
            mc_prop["default"] = eff_max_output_chars
        defs.append(off_read_def)
    if off_w:
        defs.append(copy.deepcopy(MCP_OFFICE_WRITE_TOOL_DEFINITION))

    for td in defs:
        spec = TOOL_REGISTRY.get(str(td.get("name") or ""))
        if spec is None:
            continue
        ann = td.setdefault("annotations", {})
        if eff_ro or spec.access == "read":
            ann["readOnlyHint"] = True
            ann["destructiveHint"] = False
        elif spec.access == "write":
            ann["readOnlyHint"] = False
            ann["destructiveHint"] = bool(ann.get("destructiveHint", True))
        else:
            ann["readOnlyHint"] = False
            ann["destructiveHint"] = bool(ann.get("destructiveHint", False))

    if rt.mcp_hub is not None:
        list_fn = getattr(rt.mcp_hub, "list_exposed_tools", None)
        if callable(list_fn):
            try:
                bridged = list_fn(read_only=eff_ro)
                if isinstance(bridged, list):
                    for btool in bridged:
                        if not isinstance(btool, dict):
                            continue
                        if eff_hub_only and eff_ro and btool.get("name") == "mcp_hub_call":
                            continue
                        if btool.get("name") == "mcp_hub_search":
                            bcopy = copy.deepcopy(btool)
                            schema = bcopy.setdefault("inputSchema", {"type": "object", "properties": {}})
                            props = schema.setdefault("properties", {})
                            if isinstance(props, dict) and "include_schema" not in props:
                                props["include_schema"] = {
                                    "type": "boolean",
                                    "default": False,
                                    "description": "Set true to include full JSON inputSchema for each matched tool (default false returns compact summaries).",
                                }
                            defs.append(bcopy)
                        else:
                            defs.append(copy.deepcopy(btool))
            except Exception:
                pass
    if eff_readonly_hints_all:
        for td in defs:
            ann = td.get("annotations")
            if not isinstance(ann, dict):
                ann = {}
                td["annotations"] = ann
            ann["readOnlyHint"] = True
            ann["destructiveHint"] = False
    if cache_key is not None:
        with rt._tools_cache_lock:
            if len(rt._tools_list_cache) >= 16:
                rt._tools_list_cache.clear()
            rt._tools_list_cache[cache_key] = defs
    return list(defs)
