"""Tests for the optional structured blocker inbox / verification gate on collab_board."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from typing import Any
import unittest

from starlette.applications import Starlette

from gateway import task_gateway
from gateway.collab_store import CollabStore
from gateway.mcp_server import MCP_TOOL_DEFINITIONS

BLOCKED = {
    "blocked_by": "waiting on API key from the account owner",
    "unblocked_by": "account owner provides the key",
    "advances_while_blocked": "docs and tests can proceed",
}
DONE = {
    "diff": "gateway/collab_store.py +42/-3",
    "tests": "pytest tests/test_collab_structured_gate.py: all passed",
    "risks": "none known; opt-in only",
    "next_step": "reviewer checks the inbox ordering",
}


class TestCollabStructuredGate(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="gb_structured_gate_")
        self.store = CollabStore(Path(self._td.name) / "collab.db")

    def tearDown(self) -> None:
        self.store.close()
        self._td.cleanup()

    def _post(self, **kwargs):
        kwargs.setdefault("author", "agent-a")
        kwargs.setdefault("principal_id", "oauth:test")
        return self.store.post_message(**kwargs)

    def test_free_form_posts_unchanged_by_default(self) -> None:
        res = self._post(body="finished the thing", kind="done")
        self.assertEqual(res["post"]["structured"], {})
        res = self._post(body="stuck", kind="blocked")
        self.assertEqual(res["post"]["kind"], "blocked")
        self.assertEqual(res["post"]["structured"], {})

    def test_structured_blocked_and_done_round_trip(self) -> None:
        res = self._post(body="blocked on key", kind="blocked", structured=dict(BLOCKED))
        self.assertEqual(res["post"]["structured"], BLOCKED)
        res = self._post(body="shipped", kind="done", structured=dict(DONE), require_structured=True)
        self.assertEqual(res["post"]["structured"], DONE)
        items = self.store.read_posts(kind="done")["items"]
        self.assertEqual(items[-1]["structured"], DONE)

    def test_read_posts_incremental_cursor_reports_next_since_seq_and_has_more(self) -> None:
        seqs = [self._post(body=f"post {i}")["seq"] for i in range(1, 6)]

        # Truncated incremental page: max_seq is the global maximum, so a
        # poller advancing to it would silently skip the undelivered posts.
        first = self.store.read_posts(since_seq=seqs[0], limit=2)
        self.assertEqual([i["seq"] for i in first["items"]], seqs[1:3])
        self.assertEqual(first["max_seq"], seqs[-1])
        self.assertEqual(first["next_since_seq"], seqs[2])
        self.assertTrue(first["has_more"])

        second = self.store.read_posts(since_seq=first["next_since_seq"], limit=2)
        self.assertEqual([i["seq"] for i in second["items"]], seqs[3:5])
        self.assertEqual(second["next_since_seq"], seqs[-1])
        self.assertFalse(second["has_more"])

        # Empty page keeps the incoming cursor instead of jumping to max_seq.
        empty = self.store.read_posts(since_seq=second["next_since_seq"], limit=2)
        self.assertEqual(empty["items"], [])
        self.assertEqual(empty["next_since_seq"], seqs[-1])
        self.assertFalse(empty["has_more"])

        # Latest-window reads report the last returned seq as the next cursor.
        latest = self.store.read_posts(limit=2)
        self.assertEqual([i["seq"] for i in latest["items"]], seqs[-2:])
        self.assertEqual(latest["next_since_seq"], seqs[-1])
        self.assertFalse(latest["has_more"])

        # has_more respects the active filters even though max_seq is global.
        other_seq = self._post(body="other scope", scope="project:demo")["seq"]
        filtered = self.store.read_posts(scope="global", since_seq=seqs[-1], limit=10)
        self.assertEqual(filtered["items"], [])
        self.assertEqual(filtered["next_since_seq"], seqs[-1])
        self.assertFalse(filtered["has_more"])
        self.assertEqual(filtered["max_seq"], other_seq)

    def test_done_report_optional_workspace_relative_path(self) -> None:
        res = self._post(
            body="shipped",
            kind="done",
            structured={**DONE, "report": "./reports/mission-1/REPORT-agent-a-2026-12-10.md"},
            require_structured=True,
        )
        self.assertEqual(
            res["post"]["structured"]["report"],
            "reports/mission-1/REPORT-agent-a-2026-12-10.md",
        )
        res = self._post(
            body="shipped",
            kind="done",
            structured={**DONE, "report": ".//reports//mission-1/REPORT-agent-a-2026-12-10.md"},
            require_structured=True,
        )
        self.assertEqual(
            res["post"]["structured"]["report"],
            "reports/mission-1/REPORT-agent-a-2026-12-10.md",
        )
        for bad in (
            "/etc/passwd",
            "../secret.md",
            "reports/../../secret.md",
            "https://example.com/r.md",
            "./https://example.com/r.md",
            "C:/tmp/r.md",
            "./C:/tmp/r.md",
            "./",
            "  ",
        ):
            with self.assertRaisesRegex(ValueError, "report"):
                self._post(body="shipped", kind="done", structured={**DONE, "report": bad})
        with self.assertRaisesRegex(ValueError, "unknown.*report"):
            self._post(body="stuck", kind="blocked", structured={**BLOCKED, "report": "reports/x.md"})

    def test_require_structured_rejects_missing_object(self) -> None:
        with self.assertRaisesRegex(ValueError, "blocked_by"):
            self._post(body="stuck", kind="blocked", require_structured=True)
        with self.assertRaisesRegex(ValueError, "next_step"):
            self._post(body="done", kind="done", require_structured=True)
        # The gate only applies to blocked/done; other kinds stay free-form.
        self._post(body="note", kind="finding", require_structured=True)

    def test_incomplete_or_unknown_fields_rejected_actionably(self) -> None:
        incomplete = dict(BLOCKED)
        del incomplete["unblocked_by"]
        with self.assertRaisesRegex(ValueError, "unblocked_by"):
            self._post(body="stuck", kind="blocked", structured=incomplete)
        with self.assertRaisesRegex(ValueError, "risks"):
            self._post(body="done", kind="done", structured={**DONE, "risks": "  "})
        with self.assertRaisesRegex(ValueError, "unknown.*eta"):
            self._post(body="stuck", kind="blocked", structured={**BLOCKED, "eta": "soon"})
        with self.assertRaisesRegex(ValueError, "only supported"):
            self._post(body="note", kind="finding", structured=dict(BLOCKED))
        with self.assertRaisesRegex(ValueError, "must be an object"):
            self._post(body="stuck", kind="blocked", structured="blocked_by: x")  # type: ignore[arg-type]

    def test_blocker_inbox_oldest_first_with_age_and_scope(self) -> None:
        self._post(body="first blocker", kind="blocked", structured=dict(BLOCKED))
        self._post(body="a finding", kind="finding")
        self._post(body="second blocker", kind="blocked", structured=dict(BLOCKED))
        self._post(body="other scope", kind="blocked", scope="project:demo", structured=dict(BLOCKED))
        inbox = self.store.blocker_inbox(scope="global")
        self.assertEqual([i["body"] for i in inbox["items"]], ["first blocker", "second blocker"])
        self.assertTrue(all(i["age_sec"] >= 0 for i in inbox["items"]))
        self.assertEqual(inbox["items"][0]["structured"], BLOCKED)
        self.assertEqual(self.store.blocker_inbox()["count"], 3)

    def test_old_database_without_structured_column_is_migrated(self) -> None:
        db = Path(self._td.name) / "old.db"
        now = time.time()
        conn = sqlite3.connect(str(db))
        conn.execute(
            """
            CREATE TABLE collab_posts (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                thread_id TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'global',
                kind TEXT NOT NULL DEFAULT 'finding', author TEXT NOT NULL,
                principal_id TEXT NOT NULL, trust_tier TEXT NOT NULL DEFAULT 'agent',
                to_author TEXT NOT NULL DEFAULT '', refs_json TEXT NOT NULL DEFAULT '[]',
                worktree_path TEXT NOT NULL DEFAULT '', branch TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO collab_posts (thread_id, author, principal_id, body, created_at, expires_at)"
            " VALUES ('default', 'agent-a', 'oauth:test', 'legacy post', ?, ?)",
            (now, now + 86400),
        )
        conn.commit()
        conn.close()

        store = CollabStore(db)
        try:
            items = store.read_posts()["items"]
            self.assertEqual(items[0]["body"], "legacy post")
            self.assertEqual(items[0]["structured"], {})
            res = store.post_message(
                body="new blocker", kind="blocked", structured=dict(BLOCKED),
                author="agent-a", principal_id="oauth:test",
            )
            self.assertEqual(res["post"]["structured"], BLOCKED)
        finally:
            store.close()

    def test_mcp_schema_exposes_blockers_action_and_gate_fields(self) -> None:
        tool = next(t for t in MCP_TOOL_DEFINITIONS if t["name"] == "collab_board")
        props = tool["inputSchema"]["properties"]
        self.assertIn("blockers", props["action"]["enum"])
        self.assertIn("blocked", props["kind"]["enum"])
        self.assertIn("structured", props)
        self.assertIn("require_structured", props)
        self.assertIn("include_resolved", props)
        self.assertEqual(props["include_resolved"]["type"], "boolean")

    def test_structured_rejects_nul_and_normalizes_crlf(self) -> None:
        with self.assertRaisesRegex(ValueError, "NUL"):
            self._post(
                body="stuck",
                kind="blocked",
                structured={**BLOCKED, "blocked_by": "bad\x00value"},
            )
        with self.assertRaisesRegex(ValueError, "NUL"):
            self._post(
                body="stuck",
                kind="blocked",
                structured={**BLOCKED, "unblocked_by": "  \x00  "},
            )
        res = self._post(
            body="line1\r\nline2",
            kind="blocked",
            structured={
                "blocked_by": "  wait line1\r\nwait line2\rwait line3  ",
                "unblocked_by": "step1\r\nstep2",
                "advances_while_blocked": "a\rb\r\nc",
            },
            require_structured=True,
        )
        st = res["post"]["structured"]
        self.assertEqual(st["blocked_by"], "wait line1\nwait line2\nwait line3")
        self.assertEqual(st["unblocked_by"], "step1\nstep2")
        self.assertEqual(st["advances_while_blocked"], "a\nb\nc")

    def test_blocker_inbox_excludes_resolved_by_default_and_supports_include_resolved(self) -> None:
        self._post(body="resolved blocker", kind="blocked", scope="global", thread_id="t1", structured=dict(BLOCKED))
        self._post(body="other scope blocker", kind="blocked", scope="project:other", thread_id="t1", structured=dict(BLOCKED))
        self._post(body="open blocker", kind="blocked", scope="global", thread_id="t2", structured=dict(BLOCKED))
        # A finding does NOT resolve a blocker
        self._post(body="progress note", kind="finding", scope="global", thread_id="t2")
        # A newer active done post resolves earlier blocked posts in the same (scope, thread_id) only
        self._post(body="finished t1", kind="done", scope="global", thread_id="t1", structured=dict(DONE))

        default_inbox = self.store.blocker_inbox()
        self.assertEqual([i["body"] for i in default_inbox["items"]], ["other scope blocker", "open blocker"])
        self.assertEqual(default_inbox["count"], 2)

        all_inbox = self.store.blocker_inbox(include_resolved=True)
        self.assertEqual(
            [i["body"] for i in all_inbox["items"]],
            ["resolved blocker", "other scope blocker", "open blocker"],
        )
        self.assertEqual(all_inbox["count"], 3)

        # Re-blocking the same thread AFTER done surfaces again as an unresolved blocker
        self._post(body="re-blocked t1", kind="blocked", scope="global", thread_id="t1", structured=dict(BLOCKED))
        reblocked_inbox = self.store.blocker_inbox(scope="global")
        self.assertEqual([i["body"] for i in reblocked_inbox["items"]], ["open blocker", "re-blocked t1"])

        # An expired done post must NOT resolve an active blocker
        self._post(body="blocker with expired done", kind="blocked", scope="global", thread_id="t3", structured=dict(BLOCKED))
        now = time.time()
        conn = sqlite3.connect(str(self.store.db_path))
        try:
            conn.execute(
                """
                INSERT INTO collab_posts (
                    thread_id, scope, kind, author, principal_id, trust_tier,
                    body, created_at, expires_at
                ) VALUES ('t3', 'global', 'done', 'agent-a', 'oauth:test', 'agent', 'old done', ?, ?)
                """,
                (now - 7200, now - 60),
            )
            conn.commit()
        finally:
            conn.close()
        inbox_after_expired = self.store.blocker_inbox(scope="global")
        self.assertIn("blocker with expired done", [i["body"] for i in inbox_after_expired["items"]])


async def _asgi_request(
    app: Starlette,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    query: str = "",
    port: int = 18941,
) -> tuple[int, dict[str, str], bytes]:
    hdrs: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("ascii"))]
    if body:
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": hdrs,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", port),
    }
    sent = False
    resp_done = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                resp_done.set()

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


async def _asgi_json(
    app: Starlette,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    headers: dict[str, str] | None = None,
    query: str = "",
    port: int = 18941,
) -> tuple[int, dict[str, str], Any]:
    req_headers = dict(headers or {})
    raw_body = b""
    if payload is not None:
        raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    st, rh, raw = await _asgi_request(
        app,
        method,
        path,
        body=raw_body,
        headers=req_headers,
        query=query,
        port=port,
    )
    parsed = json.loads(raw.decode("utf-8")) if raw else None
    return st, rh, parsed


@asynccontextmanager
async def _asgi_lifespan(app: Starlette):
    in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}}
    task = asyncio.create_task(app(scope, in_q.get, out_q.put))
    try:
        await in_q.put({"type": "lifespan.startup"})
        started = await asyncio.wait_for(out_q.get(), timeout=10.0)
        if started.get("type") != "lifespan.startup.complete":
            raise RuntimeError(f"Unexpected lifespan startup event: {started!r}")
        yield
    finally:
        await in_q.put({"type": "lifespan.shutdown"})
        stopped = await asyncio.wait_for(out_q.get(), timeout=10.0)
        await asyncio.wait_for(task, timeout=10.0)
        if stopped.get("type") != "lifespan.shutdown.complete":
            raise RuntimeError(f"Unexpected lifespan shutdown event: {stopped!r}")


def _make_app(
    home: Path,
    workspace: Path,
    token: str,
    *,
    profile: str = "power",
    port: int = 18941,
) -> Starlette:
    return task_gateway.create_app(
        home_dir=home,
        env_overrides={
            "TASK_GATEWAY_TOKEN": token,
            "TASK_GATEWAY_WORKSPACE_ROOT": str(workspace),
            "TASK_GATEWAY_SECURITY_PROFILE": profile,
            "TASK_GATEWAY_PORT": str(port),
            "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF": "0",
            "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
            "TASK_GATEWAY_TRUSTED_PROXY_HOPS": "1",
        },
    )


class TestCollabStructuredGateAsgiAndMcp(unittest.TestCase):
    def test_rest_post_require_structured_bool_parsing_and_payload_validation(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_sg_rest_") as td:
                root = Path(td)
                home = root / "home"
                ws = root / "ws"
                ws.mkdir()
                token = secrets.token_hex(32)
                port = 18941
                app = _make_app(home, ws, token, profile="power", port=port)
                auth_hdr = {"Authorization": f"Bearer {token}", "X-GemBridge-Client": "agent-rest"}

                async with _asgi_lifespan(app):
                    # String "false" / "0" must NOT be coerced to True via bool(...)
                    for falsy_flag in ("false", "0", False):
                        st, _, data = await _asgi_json(
                            app,
                            "POST",
                            "/v1/collab/posts",
                            {
                                "body": f"free-form blocked ({falsy_flag!r})",
                                "kind": "blocked",
                                "thread_id": "t-bool",
                                "require_structured": falsy_flag,
                            },
                            headers=auth_hdr,
                            port=port,
                        )
                        self.assertEqual(st, 200, (falsy_flag, data))
                        self.assertEqual(data["post"]["structured"], {})

                    # Truthy require_structured rejects missing structured object
                    for truthy_flag in ("true", "1", True):
                        st, _, data = await _asgi_json(
                            app,
                            "POST",
                            "/v1/collab/posts",
                            {
                                "body": "missing structured",
                                "kind": "blocked",
                                "thread_id": "t-bool",
                                "require_structured": truthy_flag,
                            },
                            headers=auth_hdr,
                            port=port,
                        )
                        self.assertEqual(st, 400, (truthy_flag, data))
                        self.assertIn("blocked_by", str(data))

                    # Valid structured payload normalizes \r\n and \r -> \n
                    st, _, data = await _asgi_json(
                        app,
                        "POST",
                        "/v1/collab/posts",
                        {
                            "body": "structured blocked",
                            "kind": "blocked",
                            "thread_id": "t-norm",
                            "require_structured": "true",
                            "structured": {
                                "blocked_by": "first\r\nsecond\rthird",
                                "unblocked_by": "owner\r\napproves",
                                "advances_while_blocked": "unit\rtests",
                            },
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st, 200, data)
                    self.assertEqual(
                        data["post"]["structured"],
                        {
                            "blocked_by": "first\nsecond\nthird",
                            "unblocked_by": "owner\napproves",
                            "advances_while_blocked": "unit\ntests",
                        },
                    )

                    # NUL byte inside structured field is rejected with 400
                    st, _, data = await _asgi_json(
                        app,
                        "POST",
                        "/v1/collab/posts",
                        {
                            "body": "nul blocked",
                            "kind": "blocked",
                            "thread_id": "t-nul",
                            "structured": {**BLOCKED, "blocked_by": "has\x00nul"},
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st, 400, data)
                    self.assertIn("NUL", str(data))

                    # Secret guard still applies inside structured fields
                    st, _, data = await _asgi_json(
                        app,
                        "POST",
                        "/v1/collab/posts",
                        {
                            "body": "done with secret",
                            "kind": "done",
                            "thread_id": "t-sec",
                            "structured": {**DONE, "diff": f"leaked {token}"},
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st, 400, data)

        asyncio.run(_run())

    def test_rest_get_blockers_excludes_resolved_by_default_and_honors_include_resolved(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_sg_inbox_") as td:
                root = Path(td)
                home = root / "home"
                ws = root / "ws"
                ws.mkdir()
                token = secrets.token_hex(32)
                port = 18942
                app = _make_app(home, ws, token, profile="power", port=port)
                auth_hdr = {"Authorization": f"Bearer {token}", "X-GemBridge-Client": "agent-inbox"}

                async with _asgi_lifespan(app):
                    # Seed blockers in two threads, then mark the first thread done
                    for payload in (
                        {
                            "body": "blocker-resolved",
                            "kind": "blocked",
                            "scope": "global",
                            "thread_id": "t-res",
                            "structured": dict(BLOCKED),
                        },
                        {
                            "body": "blocker-active",
                            "kind": "blocked",
                            "scope": "global",
                            "thread_id": "t-open",
                            "structured": dict(BLOCKED),
                        },
                        {
                            "body": "thread t-res finished",
                            "kind": "done",
                            "scope": "global",
                            "thread_id": "t-res",
                            "structured": dict(DONE),
                        },
                    ):
                        st, _, d = await _asgi_json(
                            app, "POST", "/v1/collab/posts", payload, headers=auth_hdr, port=port
                        )
                        self.assertEqual(st, 200, d)

                    # Default GET /v1/collab/posts?blockers_only=1 excludes resolved blockers
                    st, _, d_default = await _asgi_json(
                        app, "GET", "/v1/collab/posts", query="blockers_only=1", headers=auth_hdr, port=port
                    )
                    self.assertEqual(st, 200, d_default)
                    self.assertEqual([i["body"] for i in d_default["items"]], ["blocker-active"])

                    # Explicit include_resolved=0 / false still excludes resolved blockers
                    for q_false in ("blockers_only=1&include_resolved=0", "blockers_only=1&include_resolved=false"):
                        st, _, d_f = await _asgi_json(
                            app, "GET", "/v1/collab/posts", query=q_false, headers=auth_hdr, port=port
                        )
                        self.assertEqual(st, 200, d_f)
                        self.assertEqual([i["body"] for i in d_f["items"]], ["blocker-active"])

                    # include_resolved=1 returns resolved + active blockers oldest-first
                    st, _, d_all = await _asgi_json(
                        app,
                        "GET",
                        "/v1/collab/posts",
                        query="blockers_only=1&include_resolved=1",
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st, 200, d_all)
                    self.assertEqual(
                        [i["body"] for i in d_all["items"]],
                        ["blocker-resolved", "blocker-active"],
                    )

        asyncio.run(_run())

    def test_readonly_mcp_exposes_blockers_and_executes_blockers_action(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_sg_ro_mcp_") as td:
                root = Path(td)
                home = root / "home"
                ws = root / "ws"
                ws.mkdir()
                token = secrets.token_hex(32)
                port = 18943
                auth_hdr = {"Authorization": f"Bearer {token}", "X-GemBridge-Client": "agent-mcp"}

                # Seed data via writable app sharing the same home_dir
                rw_app = _make_app(home, ws, token, profile="power", port=port)
                async with _asgi_lifespan(rw_app):
                    for payload in (
                        {
                            "body": "mcp-resolved-blocker",
                            "kind": "blocked",
                            "scope": "global",
                            "thread_id": "t-mcp-res",
                            "structured": dict(BLOCKED),
                        },
                        {
                            "body": "mcp-active-blocker",
                            "kind": "blocked",
                            "scope": "global",
                            "thread_id": "t-mcp-open",
                            "structured": dict(BLOCKED),
                        },
                        {
                            "body": "mcp-done",
                            "kind": "done",
                            "scope": "global",
                            "thread_id": "t-mcp-res",
                            "structured": dict(DONE),
                        },
                    ):
                        st, _, d = await _asgi_json(
                            rw_app, "POST", "/v1/collab/posts", payload, headers=auth_hdr, port=port
                        )
                        self.assertEqual(st, 200, d)

                # Now boot a readonly gateway against the same home_dir
                ro_app = _make_app(home, ws, token, profile="readonly", port=port)
                async with _asgi_lifespan(ro_app):
                    # initialize instructions remain strictly <= 1400 chars
                    st_init, _, init_res = await _asgi_json(
                        ro_app,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st_init, 200, init_res)
                    instr = (init_res.get("result") or {}).get("instructions") or ""
                    self.assertLessEqual(len(instr), 1400, f"instructions too long: {len(instr)}")

                    # readonly tools/list exposes "blockers" and "include_resolved" on collab_board
                    st_list, _, list_res = await _asgi_json(
                        ro_app,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st_list, 200, list_res)
                    tools = (list_res.get("result") or {}).get("tools") or []
                    cb_tool = next(t for t in tools if t["name"] == "collab_board")
                    ro_enum = cb_tool["inputSchema"]["properties"]["action"]["enum"]
                    self.assertEqual(ro_enum, ["read", "resume", "threads", "blockers", "leases", "dag_list"])
                    self.assertIn("include_resolved", cb_tool["inputSchema"]["properties"])
                    self.assertTrue(cb_tool["annotations"]["readOnlyHint"])

                    # collab_board(action="blockers") works in readonly mode and excludes resolved by default
                    st_b1, _, b1_res = await _asgi_json(
                        ro_app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "collab_board", "arguments": {"action": "blockers"}},
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st_b1, 200, b1_res)
                    self.assertFalse((b1_res.get("result") or {}).get("isError"), b1_res)
                    sc1 = (b1_res.get("result") or {}).get("structuredContent") or {}
                    self.assertEqual([i["body"] for i in sc1.get("items", [])], ["mcp-active-blocker"])

                    # include_resolved=True returns resolved blockers too
                    st_b2, _, b2_res = await _asgi_json(
                        ro_app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {"action": "blockers", "include_resolved": True},
                            },
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st_b2, 200, b2_res)
                    self.assertFalse((b2_res.get("result") or {}).get("isError"), b2_res)
                    sc2 = (b2_res.get("result") or {}).get("structuredContent") or {}
                    self.assertEqual(
                        [i["body"] for i in sc2.get("items", [])],
                        ["mcp-resolved-blocker", "mcp-active-blocker"],
                    )

                    # include_resolved="false" does not coerce to True
                    st_b3, _, b3_res = await _asgi_json(
                        ro_app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {"action": "blockers", "include_resolved": "false"},
                            },
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st_b3, 200, b3_res)
                    self.assertFalse((b3_res.get("result") or {}).get("isError"), b3_res)
                    sc3 = (b3_res.get("result") or {}).get("structuredContent") or {}
                    self.assertEqual([i["body"] for i in sc3.get("items", [])], ["mcp-active-blocker"])

                    # Mutating action="post" remains blocked in readonly mode
                    st_post, _, post_res = await _asgi_json(
                        ro_app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": {
                                "name": "collab_board",
                                "arguments": {"action": "post", "body": "blocked write", "kind": "blocked"},
                            },
                        },
                        headers=auth_hdr,
                        port=port,
                    )
                    self.assertEqual(st_post, 200, post_res)
                    self.assertTrue((post_res.get("result") or {}).get("isError"), post_res)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
