"""Tests for zero-disk-blocking MCP handshake, OAuth fast token cache, beacon cache, and debounced metrics."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from starlette.applications import Starlette

from gateway import mcp_server, task_gateway


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(40)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


async def _asgi_mcp_post(
    app: Starlette,
    payload: dict,
    bearer_token: str,
    *,
    client_host: str = "198.51.100.42",
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    body = json.dumps(payload).encode("utf-8")
    raw_headers = [
        (b"host", b"gw.example.ts.net"),
        (b"authorization", f"Bearer {bearer_token}".encode("ascii")),
        (b"content-type", b"application/json"),
        (b"accept", b"application/json, text/event-stream"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    for k, v in (extra_headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/mcp",
        "raw_path": b"/mcp",
        "query_string": b"",
        "headers": raw_headers,
        "client": (client_host, 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    resp_done = asyncio.Event()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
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
    raw = b"".join(chunks).decode("utf-8")
    return status, resp_headers, json.loads(raw) if raw else {}


def _mint_oauth_pair(store: mcp_server.OAuthStore, client_id: str, cb_uri: str) -> dict:
    verifier, challenge = _pkce_pair()
    code = store.create_code(
        client_id=client_id,
        redirect_uri=cb_uri,
        code_challenge=challenge,
        resource="https://gw.example.ts.net/mcp",
        scope="mcp:tools",
    )
    tok = store.exchange_code(
        code=code,
        client_id=client_id,
        redirect_uri=cb_uri,
        code_verifier=verifier,
    )
    assert tok is not None
    return tok


class TestZeroIoHandshake(unittest.TestCase):
    def test_oauth_fast_cache_zero_sqlite_and_throttled_async_touch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_zero_io_") as td:
            db_path = Path(td) / "oauth.db"
            store = mcp_server.OAuthStore(db_path, secrets.token_hex(32), refresh_grace_sec=30.0)
            try:
                cb_uri = "https://client.example/oauth/callback"
                cid = store.register_client("FastClient", [cb_uri])["client_id"]
                tok = _mint_oauth_pair(store, cid, cb_uri)
                at = tok["access_token"]

                # Cold resolution populates positive cache
                info1 = store.resolve_access_token(at)
                self.assertIsNotNone(info1)
                fid = info1["family_id"]
                self.assertTrue(fid)

                # Warm lookup must hit zero SQLite connections
                with patch.object(store, "_connect", side_effect=AssertionError("unexpected SQLite read")):
                    handled_bad, res_bad = store.resolve_access_token_fast("not_an_oauth_token")
                    self.assertTrue(handled_bad)
                    self.assertIsNone(res_bad)
                    handled_ok, res_ok = store.resolve_access_token_fast(at)
                    self.assertTrue(handled_ok)
                    self.assertEqual(res_ok["family_id"], fid)
                    self.assertEqual(store.resolve_access_token(at)["principal_id"], f"oauth:{fid}")

                # Advance >60s within cache TTL? Note cache TTL is 60s; test touch within 60s when last_seen_touch is older
                t0 = time.time()
                with store._lock:
                    store._last_seen_touch[fid] = t0 - 120.0
                # Trigger fast path with async touch disabled from auto-starting thread so we inspect deterministically
                with patch.object(store, "_schedule_last_seen_flush_locked", wraps=store._schedule_last_seen_flush_locked) as sched_mock:
                    handled2, res2 = store.resolve_access_token_fast(at)
                    self.assertTrue(handled2)
                    self.assertIsNotNone(res2)
                    self.assertEqual(sched_mock.call_count, 1)

                # list_grants immediately reflects in-memory touch timestamp and background flush writes to SQLite
                grants = store.list_grants()
                self.assertEqual(len(grants), 1)
                self.assertGreaterEqual(grants[0]["last_seen_at"], t0 - 1.0)
                store.flush_pending_last_seen()
                conn = sqlite3.connect(str(db_path))
                try:
                    db_seen = float(conn.execute("SELECT last_seen_at FROM oauth_grants WHERE family_id=?", (fid,)).fetchone()[0])
                finally:
                    conn.close()
                self.assertGreaterEqual(db_seen, t0 - 1.0)
            finally:
                store.close()

    def test_oauth_cache_instant_invalidation_all_lifecycle_events(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_zero_inv_") as td:
            db_path = Path(td) / "oauth.db"
            store = mcp_server.OAuthStore(db_path, secrets.token_hex(32), refresh_grace_sec=0.5)
            try:
                cb_uri = "https://client.example/oauth/callback"
                cid = store.register_client("LifecycleClient", [cb_uri])["client_id"]

                # 1. Alias & max_profile updates invalidate cached grant metadata immediately
                t1 = _mint_oauth_pair(store, cid, cb_uri)
                info = store.resolve_access_token(t1["access_token"])
                fid = info["family_id"]
                store.set_grant_alias(fid, "MyDesktopSession")
                self.assertEqual(store.resolve_access_token(t1["access_token"])["alias"], "MyDesktopSession")
                # Warm cache then downgrade max_profile -> must immediately evict cached entry
                self.assertEqual(store.resolve_access_token_fast(t1["access_token"])[0], True)
                self.assertTrue(store.set_grant_max_profile(fid, "readonly"))
                self.assertEqual(store.resolve_access_token_fast(t1["access_token"]), (False, None))
                self.assertEqual(store.resolve_access_token(t1["access_token"])["max_profile"], "readonly")

                # 2. Zero-grace OAuthStore refresh immediately invalidates cached old access token
                zg_store = mcp_server.OAuthStore(Path(td) / "oauth_zg.db", secrets.token_hex(32), refresh_grace_sec=0.0)
                try:
                    zg_cid = zg_store.register_client("ZeroGraceClient", [cb_uri])["client_id"]
                    zg_t1 = _mint_oauth_pair(zg_store, zg_cid, cb_uri)
                    self.assertIsNotNone(zg_store.resolve_access_token(zg_t1["access_token"]))
                    zg_t2 = zg_store.refresh(refresh_token=zg_t1["refresh_token"], client_id=zg_cid)
                    self.assertIsNotNone(zg_t2)
                    self.assertIsNone(zg_store.resolve_access_token(zg_t1["access_token"]))
                    self.assertIsNotNone(zg_store.resolve_access_token(zg_t2["access_token"]))
                finally:
                    zg_store.close()

                t2 = store.refresh(refresh_token=t1["refresh_token"], client_id=cid)
                self.assertIsNotNone(t2)

                # 3. Grace refresh clamps old access token to grace window, and post-grace replay wipes family cache
                t3 = store.refresh(refresh_token=t2["refresh_token"], client_id=cid, grace_sec=1.2)
                self.assertIsNotNone(t3)
                self.assertIsNotNone(store.resolve_access_token(t2["access_token"]))
                self.assertIsNotNone(store.resolve_access_token(t3["access_token"]))
                time.sleep(1.45)
                self.assertIsNone(store.resolve_access_token(t2["access_token"]))
                # Replay old refresh token after grace -> family wipe must immediately evict t3 from memory cache
                replay = store.refresh(refresh_token=t2["refresh_token"], client_id=cid, grace_sec=1.2)
                self.assertIsNone(replay)
                self.assertIsNone(store.resolve_access_token(t3["access_token"]))

                # 4. revoke_grant, revoke_all_tokens, and set_api_token immediately invalidate cached tokens
                t4 = _mint_oauth_pair(store, cid, cb_uri)
                fid4 = store.resolve_access_token(t4["access_token"])["family_id"]
                store.revoke_grant(fid4)
                self.assertIsNone(store.resolve_access_token(t4["access_token"]))

                t5 = _mint_oauth_pair(store, cid, cb_uri)
                self.assertIsNotNone(store.resolve_access_token(t5["access_token"]))
                store.revoke_all_tokens()
                self.assertIsNone(store.resolve_access_token(t5["access_token"]))

                t6 = _mint_oauth_pair(store, cid, cb_uri)
                self.assertIsNotNone(store.resolve_access_token(t6["access_token"]))
                store.set_api_token(secrets.token_hex(32))
                self.assertIsNone(store.resolve_access_token(t6["access_token"]))
            finally:
                store.close()

    def test_mcp_handshake_non_blocking_under_exclusive_sqlite_locks_and_debounced_metrics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_zero_asgi_") as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            api_tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=Path(td) / "home",
                env_overrides={"TASK_GATEWAY_TOKEN": api_tok, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            ctx = app.state.ctx
            try:
                cb_uri = "https://client.example/oauth/callback"
                cid = ctx.oauth_store.register_client("RemoteConnector", [cb_uri])["client_id"]
                tok_pair = _mint_oauth_pair(ctx.oauth_store, cid, cb_uri)
                oauth_at = tok_pair["access_token"]

                init_req = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25"},
                }
                list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}

                async def _run():
                    # Warm OAuth bearer cache + beacon cache + tools/list snapshot
                    st1, hdrs1, body1 = await _asgi_mcp_post(app, init_req, oauth_at)
                    self.assertEqual(st1, 200, body1)
                    sess_id = hdrs1.get("mcp-session-id", "")
                    self.assertTrue(sess_id.startswith("lagk_mcp_"))
                    st2, _, body2 = await _asgi_mcp_post(
                        app, list_req, oauth_at, extra_headers={"Mcp-Session-Id": sess_id}
                    )
                    self.assertEqual(st2, 200)
                    self.assertGreater(len(body2["result"]["tools"]), 10)

                    # Hold EXCLUSIVE write locks on BOTH oauth.db and collab.db simultaneously
                    oauth_lock_conn = sqlite3.connect(str(ctx.oauth_db), timeout=5.0, isolation_level=None)
                    collab_lock_conn = sqlite3.connect(str(ctx.collab_db), timeout=5.0, isolation_level=None)
                    try:
                        oauth_lock_conn.execute("BEGIN EXCLUSIVE;")
                        collab_lock_conn.execute("BEGIN EXCLUSIVE;")

                        t_start = time.perf_counter()
                        st_init, hdrs_init, _ = await _asgi_mcp_post(app, init_req, oauth_at)
                        sess2 = hdrs_init.get("mcp-session-id", "")
                        st_list, _, body_list = await _asgi_mcp_post(
                            app, list_req, oauth_at, extra_headers={"Mcp-Session-Id": sess2}
                        )
                        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                        self.assertEqual(st_init, 200)
                        self.assertEqual(st_list, 200)
                        self.assertGreater(len(body_list["result"]["tools"]), 10)
                        # Without fast cache, SQLite busy_timeout=5000ms would stall or 500; must complete <500ms
                        self.assertLess(elapsed_ms, 500.0, f"Handshake blocked under DB lock: {elapsed_ms:.1f}ms")
                    finally:
                        oauth_lock_conn.execute("ROLLBACK;")
                        collab_lock_conn.execute("ROLLBACK;")
                        oauth_lock_conn.close()
                        collab_lock_conn.close()

                    # Verify beacon cache invalidates immediately on post_message and record_activity
                    self.assertIsNone(ctx.collab.get_hot_handoff_beacon())
                    ctx.collab.record_activity(author="agent-a", principal_id="oauth:test", action="files_patch", scope="src/app.py", ok=True)
                    beacon1 = ctx.collab.get_hot_handoff_beacon()
                    self.assertIsNotNone(beacon1)
                    self.assertFalse(beacon1["has_handoff"])
                    self.assertEqual(beacon1["recent_activity_count"], 1)

                    ctx.collab.post_message(
                        author="agent-a",
                        principal_id="oauth:test",
                        kind="handoff",
                        scope="src/app.py",
                        body="Completed step 1; step 2 ready.",
                    )
                    beacon2 = ctx.collab.get_hot_handoff_beacon()
                    self.assertIsNotNone(beacon2)
                    self.assertTrue(beacon2["has_handoff"])

                asyncio.run(_run())

                # Verify debounced non-blocking metrics updates & clean flush on close_loggers
                before_calls = ctx.get_mcp_metrics_snapshot()["session_tool_calls"]
                with patch.object(ctx, "_save_metrics_locked", wraps=ctx._save_metrics_locked) as save_mock:
                    for _ in range(6):
                        ctx.record_mcp_tool_call(200, 50, 20)
                    snap = ctx.get_mcp_metrics_snapshot()
                    self.assertEqual(snap["session_tool_calls"], before_calls + 6)
                    ctx.flush_mcp_metrics(stop=False)
                    self.assertLessEqual(save_mock.call_count, 2)
                stats_file = json.loads((ctx.state_dir / "token_stats.json").read_text(encoding="utf-8"))
                self.assertEqual(stats_file["tool_calls"], before_calls + 6)
            finally:
                ctx.collab.close()
                ctx.close_loggers()


if __name__ == "__main__":
    unittest.main()
