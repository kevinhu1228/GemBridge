"""First-principles regression tests for Issue #62 & Cloud Web-AI MCP Streamable HTTP UX.

Covers:
1. Gemini Web (`oauth-redirect.googleusercontent.com` & `vertexaisearch.cloud.google.com`)
   end-to-end tool execution across all reported Issue #62 tools (`files_read`, `files_write`,
   `files_patch`, `shell_exec`, `job_submit`) plus `files_read_image` (Issue #1) and `tools/list`:
   - `structuredContent` is emitted out-of-the-box (`TASK_GATEWAY_MCP_STRUCTURED_CONTENT` unset or `auto`),
     restoring v0.11.3 `CallToolResult` parity for Gemini Web's `FunctionResponse` (`google.protobuf.Struct`)
     and Boq `BardChatUi` post-tool `<message-content>` turn persistence.
   - `SafeGZipMiddleware` strictly bypasses `/mcp` and `/mcp/ro` even when the tunnel/connector sends
     `Accept-Encoding: gzip, deflate, br`, preventing bimodal (`>=1024 B`) `Content-Encoding: gzip`
     middlebox/connector framing bugs and loopback event-loop blocking.
2. Stateless cloud worker-pool resilience:
   - Negotiated `MCP-Protocol-Version` (`2025-06-18`, `2025-11-25`, or fallback from future `2026-07-28`)
     stays consistent across `POST /mcp` (single, batch, SSE progress), `GET /mcp`, and `HEAD /mcp`.
   - Ephemeral `Mcp-Session-Id` rotation, post-`DELETE /mcp` stale session calls, unissued session IDs,
     and sessionless `tools/call` all succeed cleanly (`200 OK` + `structuredContent`, never `404`).
   - Web-AI clients receive `structuredContent` under `auto` even if an ephemeral worker negotiates `2025-03-26`.
3. JS/JSPB/SSE line-terminator (`U+2028` / `U+2029`) & lone UTF-16 surrogate wire safety:
   - Raw `U+2028` / `U+2029` bytes (`\\xe2\\x80\\xa8` / `\\xe2\\x80\\xa9`) never appear unescaped on `/mcp`
     JSON-RPC or Streamable HTTP SSE `data:` lines, while `json.loads` losslessly restores both characters.
   - Lone UTF-16 surrogates (`U+D800..U+DFFF`) and empty bridged `content: []` lists degrade gracefully
     (`200 OK` with `U+FFFD` / fallback `TextContent`) instead of crashing with HTTP 500.
4. `files_read_image` `structuredContent` metadata (without `data_base64` bloat) + telemetry emission,
   and `vertexaisearch.cloud.google.com` Origin/Referer multi-text coalescing.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from gateway import brand, mcp_server, oauth_server, security, task_gateway
from gateway.mcp import schemas as mcp_schemas


def _pkce_pair() -> tuple[str, str]:
    verifier = "v_" + secrets.token_urlsafe(36)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def _mint_oauth_token(
    store: oauth_server.OAuthStore,
    *,
    client_name: str,
    redirect_uri: str,
    resource: str = "",
) -> str:
    reg = store.register_client(client_name, [redirect_uri])
    client_id = str(reg["client_id"])
    verifier, challenge = _pkce_pair()
    code = store.create_code(
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=challenge,
        resource=resource,
        scope="mcp:tools",
    )
    tok = store.exchange_code(
        code=code,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_verifier=verifier,
    )
    assert tok is not None
    return str(tok["access_token"])


async def _asgi_raw(
    app: Starlette,
    method: str,
    path: str,
    *,
    payload: Any = None,
    headers: dict[str, str] | None = None,
    stop_after_first_chunk: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if payload is not None:
        raw_headers.append((b"content-type", b"application/json"))
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    disconnect_ev = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await disconnect_ev.wait()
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
            chunk = bytes(msg.get("body") or b"")
            if chunk:
                chunks.append(chunk)
            if stop_after_first_chunk and chunks:
                disconnect_ev.set()
            if not msg.get("more_body", False):
                disconnect_ev.set()

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


def _close_ctx(app: Starlette) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is None:
        return
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if getattr(ctx, "memory", None) is not None:
        ctx.memory.close()
    if getattr(ctx, "collab", None) is not None:
        ctx.collab.close()
    if getattr(ctx, "oauth_store", None) is not None and callable(getattr(ctx.oauth_store, "close", None)):
        ctx.oauth_store.close()
    ctx.flush_and_close_log_handles()


class TestMcpWebUxIssue62(unittest.TestCase):
    def test_01_issue62_gemini_web_all_reported_tools_preserve_structured_content_and_identity_encoding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_issue62_e2e_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()

            big_lines = "\n".join(f"def helper_{i:03d}(x: int) -> int: return x + {i}" for i in range(1, 180)) + "\n"
            (ws / "module.py").write_text(big_lines, encoding="utf-8")
            (ws / "icon.png").write_bytes(brand.get_favicon_png_bytes())

            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            ctx = app.state.ctx
            try:
                gemini_web_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="Gemini Web",
                    redirect_uri="https://oauth-redirect.googleusercontent.com/r/issue62",
                )
                gemini_ent_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="Gemini Enterprise",
                    redirect_uri="https://vertexaisearch.cloud.google.com/oauth-redirect",
                )

                async def _run() -> None:
                    # Out-of-the-box default: TASK_GATEWAY_MCP_STRUCTURED_CONTENT is completely unset!
                    env_clean = {k: v for k, v in os.environ.items() if k != "TASK_GATEWAY_MCP_STRUCTURED_CONTENT"}
                    with mock.patch.dict(os.environ, env_clean, clear=True):
                        for label, access_tok in (("gemini_web", gemini_web_tok), ("gemini_enterprise", gemini_ent_tok)):
                            tunnel_hdrs = {
                                "Authorization": f"Bearer {access_tok}",
                                "Accept-Encoding": "gzip, deflate, br",
                                "X-Forwarded-Proto": "https",
                                "X-Forwarded-Host": "demo-tunnel.trycloudflare.com",
                            }

                            # 1) initialize (>1.4 KB) & tools/list (~20 KB): never gzipped on /mcp
                            st_i, h_i, raw_i = await _asgi_raw(
                                app,
                                "POST",
                                "/mcp",
                                payload={
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "initialize",
                                    "params": {
                                        "protocolVersion": "2025-11-25",
                                        "clientInfo": {"name": "Gemini", "version": "1.0"},
                                    },
                                },
                                headers=tunnel_hdrs,
                            )
                            self.assertEqual(st_i, 200, label)
                            self.assertNotIn("content-encoding", h_i, label)
                            self.assertEqual(int(h_i["content-length"]), len(raw_i), label)
                            sid = h_i["mcp-session-id"]

                            sess_hdrs = {**tunnel_hdrs, "Mcp-Session-Id": sid}
                            st_tl, h_tl, raw_tl = await _asgi_raw(
                                app,
                                "POST",
                                "/mcp",
                                payload={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                                headers=sess_hdrs,
                            )
                            self.assertEqual(st_tl, 200, label)
                            self.assertNotIn("content-encoding", h_tl, label)
                            self.assertGreater(len(raw_tl), 10000, label)
                            self.assertEqual(int(h_tl["content-length"]), len(raw_tl), label)

                            # 2) Exercise EVERY tool named in Issue #62 + files_read_image (Issue #1)
                            target_file = f"written_{label}.py"
                            tool_calls: list[tuple[str, dict[str, Any]]] = [
                                ("files_read", {"path": "module.py", "start_line": 1, "end_line": 150}),
                                ("files_write", {"path": target_file, "content": "val = 1\n", "overwrite": True}),
                                (
                                    "files_patch",
                                    {
                                        "path": target_file,
                                        "edits": [{"target": "val = 1", "replacement": "val = 2"}],
                                    },
                                ),
                                ("shell_exec", {"command": "echo 42"}),
                                (
                                    "job_submit",
                                    {
                                        "tool": "shell",
                                        "args": ["echo 99"],
                                        "wait_sec": 5,
                                    },
                                ),
                                ("files_read_image", {"path": "icon.png"}),
                            ]

                            for idx, (tname, targs) in enumerate(tool_calls, start=10):
                                st_c, h_c, raw_c = await _asgi_raw(
                                    app,
                                    "POST",
                                    "/mcp",
                                    payload={
                                        "jsonrpc": "2.0",
                                        "id": idx,
                                        "method": "tools/call",
                                        "params": {"name": tname, "arguments": targs},
                                    },
                                    headers=sess_hdrs,
                                )
                                msg_ctx = f"{label}:{tname}"
                                self.assertEqual(st_c, 200, msg_ctx)
                                self.assertNotIn("content-encoding", h_c, msg_ctx)
                                self.assertEqual(int(h_c["content-length"]), len(raw_c), msg_ctx)
                                rpc = json.loads(raw_c.decode("utf-8"))
                                res = rpc["result"]
                                self.assertIs(res.get("isError"), False, f"{msg_ctx} -> {res}")
                                self.assertIn("structuredContent", res, msg_ctx)
                                sc = res["structuredContent"]
                                self.assertIsInstance(sc, dict, msg_ctx)
                                self.assertTrue(sc.get("ok"), msg_ctx)
                                txt_parsed = json.loads(res["content"][0]["text"])
                                self.assertEqual(sc, txt_parsed, msg_ctx)
                                if tname == "files_read_image":
                                    self.assertNotIn("data_base64", sc, msg_ctx)
                                    self.assertEqual(sc.get("width"), 64, msg_ctx)
                                    self.assertEqual(res["content"][1]["type"], "image", msg_ctx)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_02_stateless_worker_pool_session_rotation_delete_and_protocol_version_stickiness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_issue62_stateless_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "note.txt").write_text("hello stateless cloud worker\n", encoding="utf-8")
            tok = "tok_" + secrets.token_hex(24)

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            try:
                gemini_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="Gemini Web",
                    redirect_uri="https://oauth-redirect.googleusercontent.com/r/stateless",
                )

                async def _run() -> None:
                    # 1) Session negotiating 2025-06-18 keeps MCP-Protocol-Version: 2025-06-18 on follow-up POST/HEAD/GET
                    st_i, h_i, raw_i = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "Gemini", "version": "1"}},
                        },
                        headers={"Authorization": f"Bearer {gemini_tok}"},
                    )
                    self.assertEqual(st_i, 200)
                    self.assertEqual(h_i.get("mcp-protocol-version"), "2025-06-18")
                    sid_0618 = h_i["mcp-session-id"]
                    self.assertEqual(json.loads(raw_i.decode("utf-8"))["result"]["protocolVersion"], "2025-06-18")

                    st_h, h_h, _ = await _asgi_raw(
                        app,
                        "HEAD",
                        "/mcp",
                        headers={"Authorization": f"Bearer {gemini_tok}", "Mcp-Session-Id": sid_0618},
                    )
                    self.assertEqual(st_h, 200)
                    self.assertEqual(h_h.get("mcp-protocol-version"), "2025-06-18")

                    st_sse, h_sse, _ = await _asgi_raw(
                        app,
                        "GET",
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {gemini_tok}",
                            "Mcp-Session-Id": sid_0618,
                            "Accept": "text/event-stream",
                        },
                        stop_after_first_chunk=True,
                    )
                    self.assertEqual(st_sse, 200)
                    self.assertEqual(h_sse.get("mcp-protocol-version"), "2025-06-18")

                    # Batch POST without MCP-Protocol-Version request header also honors negotiated 2025-06-18
                    st_b, h_b, raw_b = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload=[{"jsonrpc": "2.0", "id": 2, "method": "ping"}],
                        headers={"Authorization": f"Bearer {gemini_tok}", "Mcp-Session-Id": sid_0618},
                    )
                    self.assertEqual(st_b, 200)
                    self.assertEqual(h_b.get("mcp-protocol-version"), "2025-06-18")
                    self.assertEqual(json.loads(raw_b.decode("utf-8"))[0]["result"], {})

                    # 2) Future protocolVersion (e.g. 2026-07-28) falls back cleanly to 2025-11-25
                    st_f, h_f, raw_f = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "initialize",
                            "params": {"protocolVersion": "2026-07-28", "clientInfo": {"name": "GeminiNext"}},
                        },
                        headers={"Authorization": f"Bearer {gemini_tok}"},
                    )
                    self.assertEqual(st_f, 200)
                    self.assertEqual(h_f.get("mcp-protocol-version"), "2025-11-25")
                    self.assertEqual(json.loads(raw_f.decode("utf-8"))["result"]["protocolVersion"], "2025-11-25")

                    # 3) Worker A tears down sid_0618 via DELETE /mcp; Worker B calls tools/call with:
                    #    (a) deleted sid_0618, (b) rotated unissued sid, (c) no Mcp-Session-Id, (d) legacy 2025-03-26
                    st_del, _, _ = await _asgi_raw(
                        app,
                        "DELETE",
                        "/mcp",
                        headers={"Authorization": f"Bearer {gemini_tok}", "Mcp-Session-Id": sid_0618},
                    )
                    self.assertEqual(st_del, 200)

                    read_call = {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "note.txt"}},
                    }
                    for case_lbl, extra in (
                        ("deleted_sid", {"Mcp-Session-Id": sid_0618}),
                        ("rotated_unissued_sid", {"Mcp-Session-Id": "ephemeral-worker-sid-99"}),
                        ("no_sid", {}),
                        ("web_ai_legacy_proto_hdr", {"MCP-Protocol-Version": "2025-03-26"}),
                    ):
                        st_c, _, raw_c = await _asgi_raw(
                            app,
                            "POST",
                            "/mcp",
                            payload=read_call,
                            headers={"Authorization": f"Bearer {gemini_tok}", **extra},
                        )
                        self.assertEqual(st_c, 200, case_lbl)
                        res_c = json.loads(raw_c.decode("utf-8"))["result"]
                        self.assertIn("structuredContent", res_c, case_lbl)
                        self.assertIn("stateless cloud worker", res_c["structuredContent"]["content"], case_lbl)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_03_js_line_separators_u2028_u2029_and_lone_surrogate_wire_safety(self) -> None:
        # Direct unit check on _compact_json
        tricky = {"line": f"alpha{chr(0x2028)}beta{chr(0x2029)}gamma", "bad_surrogate": f"pre-{chr(0xD83D)}-post"}
        encoded_str = mcp_schemas._compact_json(tricky)
        self.assertNotIn(chr(0x2028), encoded_str)
        self.assertNotIn(chr(0x2029), encoded_str)
        self.assertIn("\\u2028", encoded_str)
        self.assertIn("\\u2029", encoded_str)
        raw_utf8 = encoded_str.encode("utf-8")
        self.assertNotIn(b"\xe2\x80\xa8", raw_utf8)
        self.assertNotIn(b"\xe2\x80\xa9", raw_utf8)
        decoded_obj = json.loads(raw_utf8.decode("utf-8"))
        self.assertEqual(decoded_obj["line"], f"alpha{chr(0x2028)}beta{chr(0x2029)}gamma")
        self.assertEqual(decoded_obj["bad_surrogate"], "pre-\ufffd-post")

        with tempfile.TemporaryDirectory(prefix="gb_issue62_unicode_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "separators.txt").write_text("before_ls\u2028middle_ps\u2029after_all\n", encoding="utf-8")
            tok = "tok_" + secrets.token_hex(24)

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            try:
                async def _run() -> None:
                    # 1) Plain JSON-RPC POST /mcp escapes U+2028/U+2029 in BOTH content[0].text AND structuredContent
                    req_payload = {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "separators.txt"}},
                    }
                    st_j, _, raw_j = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload=req_payload,
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(st_j, 200)
                    self.assertNotIn(b"\xe2\x80\xa8", raw_j)
                    self.assertNotIn(b"\xe2\x80\xa9", raw_j)
                    parsed_j = json.loads(raw_j.decode("utf-8"))["result"]
                    self.assertIn("before_ls\u2028middle_ps\u2029after_all", parsed_j["structuredContent"]["content"])
                    inner_txt = json.loads(parsed_j["content"][0]["text"])
                    self.assertIn("before_ls\u2028middle_ps\u2029after_all", inner_txt["content"])

                    # 2) Streamable HTTP SSE (progressToken): .splitlines() must NOT split data: JSON frames!
                    sse_payload = {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "files_read",
                            "arguments": {"path": "separators.txt"},
                            "_meta": {"progressToken": "pt_u2028"},
                        },
                    }
                    st_s, _, raw_s = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload=sse_payload,
                        headers={
                            "Authorization": f"Bearer {tok}",
                            "Accept": "application/json, text/event-stream",
                        },
                    )
                    self.assertEqual(st_s, 200)
                    self.assertNotIn(b"\xe2\x80\xa8", raw_s)
                    self.assertNotIn(b"\xe2\x80\xa9", raw_s)
                    data_frames = [
                        json.loads(line[len("data: ") :])
                        for line in raw_s.decode("utf-8").splitlines()
                        if line.startswith("data: ")
                    ]
                    self.assertTrue(any(f.get("id") == 2 for f in data_frames))
                    final_frame = next(f for f in data_frames if f.get("id") == 2)
                    self.assertIn(
                        "before_ls\u2028middle_ps\u2029after_all",
                        final_frame["result"]["structuredContent"]["content"],
                    )

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_04_bridged_empty_content_lone_surrogate_image_metrics_and_vertex_coalesce(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_issue62_hub_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            ws.mkdir()
            tok = "tok_" + secrets.token_hex(24)
            store = oauth_server.OAuthStore(root / "oauth.db", tok)

            class _EdgeHub:
                def is_bridged_tool_readonly(self, name: str, args: dict[str, Any] | None = None) -> bool:
                    return True

                def handle_meta_or_bridged_call(
                    self,
                    name: str,
                    args: dict[str, Any],
                    *,
                    read_only: bool = False,
                    writes_paused: bool = False,
                    include_structured_content: bool = True,
                ) -> tuple[bool, dict[str, Any]]:
                    if name == "hub__empty_content":
                        return True, {"content": [], "structuredContent": {"recovered": 7}, "isError": False}
                    if name == "hub__surrogate":
                        return True, {
                            "content": [{"type": "text", "text": f"bad-{chr(0xD800)}-char"}],
                            "structuredContent": {"val": f"sur-{chr(0xDFFF)}-end"},
                            "isError": False,
                        }
                    if name == "hub__multi_text":
                        return True, {
                            "content": [{"type": "text", "text": "Part A"}, {"type": "text", "text": "Part B"}],
                            "isError": False,
                        }
                    return False, {}

            metrics_seen: list[tuple[str, int]] = []

            async def _img_handler(_req: Request) -> JSONResponse:
                png_b64 = base64.b64encode(brand.get_favicon_png_bytes()).decode("ascii")
                return JSONResponse(
                    {
                        "ok": True,
                        "path": "logo.png",
                        "mime_type": "image/png",
                        "bytes": 512,
                        "width": 64,
                        "height": 64,
                        "ocr_text": "GemBridge",
                        "data_base64": png_b64,
                    }
                )

            def _check_auth(req: Request) -> tuple[bool, JSONResponse | None]:
                auth = (req.headers.get("authorization") or "").strip()
                if auth == f"Bearer {tok}":
                    req.state.caller_identity = security._build_static_bearer_identity(req, "127.0.0.1")
                    return True, None
                return False, JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)

            routes = mcp_server.build_mcp_and_oauth_routes(
                oauth_store=store,
                workspace_root=ws,
                public_url_configured="https://gw.example",
                bind_port=8787,
                trusted_proxy_hops=1,
                api_token=tok,
                check_auth=_check_auth,
                record_auth_failure=lambda _ip: None,
                is_ip_rate_limited=lambda _ip: False,
                client_ip=lambda _r: "127.0.0.1",
                audit_event=lambda *_a, **_kw: None,
                max_body_bytes=1024 * 1024,
                handlers={"files_read_image": _img_handler},
                mcp_hub=_EdgeHub(),
                on_tool_result=lambda n, out_c, *_rest: metrics_seen.append((n, out_c)),
            )
            app = Starlette(routes=routes)
            try:
                async def _run() -> None:
                    # 1) Empty bridged content: [] synthesizes non-empty fallback TextContent
                    st_e, _, raw_e = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "hub__empty_content", "arguments": {}}},
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(st_e, 200)
                    res_e = json.loads(raw_e.decode("utf-8"))["result"]
                    self.assertEqual(len(res_e["content"]), 1)
                    self.assertEqual(json.loads(res_e["content"][0]["text"]), {"recovered": 7})

                    # 2) Lone UTF-16 surrogates in bridged result return 200 OK instead of HTTP 500
                    st_s, _, raw_s = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hub__surrogate", "arguments": {}}},
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(st_s, 200)
                    res_s = json.loads(raw_s.decode("utf-8"))["result"]
                    self.assertEqual(res_s["content"][0]["text"], "bad-\ufffd-char")
                    self.assertEqual(res_s["structuredContent"]["val"], "sur-\ufffd-end")

                    # 3) Origin: https://vertexaisearch.cloud.google.com coalesces multi-text blocks under auto
                    st_v, _, raw_v = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hub__multi_text", "arguments": {}}},
                        headers={"Authorization": f"Bearer {tok}", "Origin": "https://vertexaisearch.cloud.google.com"},
                    )
                    self.assertEqual(st_v, 200)
                    res_v = json.loads(raw_v.decode("utf-8"))["result"]
                    self.assertEqual(res_v["content"], [{"type": "text", "text": "Part A\n\nPart B"}])

                    # 4) files_read_image records telemetry and emits structuredContent without data_base64
                    metrics_seen.clear()
                    st_img, _, raw_img = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": "logo.png"}}},
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    self.assertEqual(st_img, 200)
                    res_img = json.loads(raw_img.decode("utf-8"))["result"]
                    self.assertEqual(res_img["structuredContent"]["ocr_text"], "GemBridge")
                    self.assertNotIn("data_base64", res_img["structuredContent"])
                    self.assertEqual(len(metrics_seen), 1)
                    self.assertEqual(metrics_seen[0][0], "files_read_image")
                    self.assertGreater(metrics_seen[0][1], 50)

                asyncio.run(_run())
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
