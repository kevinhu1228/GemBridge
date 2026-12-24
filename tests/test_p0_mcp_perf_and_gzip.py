"""P0/P1 MCP protocol, schema/instruction budgets, structuredContent=auto, SafeGZip, prewarm, and CLI tests."""

from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from typing import Any
from unittest import mock

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from gateway import cli, exec_policy, file_ops, mcp_server, oauth_server, security, task_gateway
from gateway.mcp import dispatch as mcp_dispatch
from gateway.mcp import instructions as mcp_instructions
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
    alias: str = "",
) -> dict[str, Any]:
    reg = store.register_client(client_name, [redirect_uri])
    client_id = str(reg["client_id"])
    verifier, challenge = _pkce_pair()
    code = store.create_code(
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=challenge,
        resource="",
        scope="mcp:tools",
        alias=alias,
    )
    tok = store.exchange_code(
        code=code,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_verifier=verifier,
    )
    assert tok is not None
    return tok


async def _asgi_raw(
    app: Starlette,
    method: str,
    path: str,
    *,
    payload: Any = None,
    headers: dict[str, str] | None = None,
    query: str = "",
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
        "query_string": query.encode("ascii"),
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


async def _asgi_json(
    app: Starlette,
    method: str,
    path: str,
    *,
    payload: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    st, hdrs, raw = await _asgi_raw(app, method, path, payload=payload, headers=headers)
    if hdrs.get("content-encoding", "").lower() == "gzip":
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8", errors="replace")
    return st, hdrs, (json.loads(text) if text.strip() else {})


@asynccontextmanager
async def _asgi_lifespan(app: Starlette):
    in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}}
    task = asyncio.create_task(app(scope, in_q.get, out_q.put))
    try:
        await in_q.put({"type": "lifespan.startup"})
        started = await asyncio.wait_for(out_q.get(), timeout=10.0)
        assert started.get("type") == "lifespan.startup.complete", started
        yield
    finally:
        await in_q.put({"type": "lifespan.shutdown"})
        stopped = await asyncio.wait_for(out_q.get(), timeout=10.0)
        await asyncio.wait_for(task, timeout=10.0)
        assert stopped.get("type") == "lifespan.shutdown.complete", stopped


def _close_ctx(app: Starlette) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is not None:
        if getattr(ctx, "memory", None) is not None:
            ctx.memory.close()
        if getattr(ctx, "collab", None) is not None:
            ctx.collab.close()
        ctx.close_loggers()


class TestP0McpPerfAndGzip(unittest.TestCase):
    def test_01_schema_budgets_p1_fields_and_gemini_schema_safety(self) -> None:
        core_power_24 = [
            *mcp_server.MCP_TOOL_DEFINITIONS,
            mcp_server.MCP_SHELL_TOOL_DEFINITION,
            mcp_server.MCP_PROC_TOOL_DEFINITION,
        ]
        chars_full, _ = mcp_server.estimate_schema_tokens(core_power_24)
        self.assertLessEqual(chars_full, 21000)
        self.assertLessEqual(chars_full, 20500)

        lite_defs = mcp_server.list_effective_native_tool_defs(
            allow_shell=True,
            read_only=False,
            disabled_toolsets=mcp_server.LITE_DISABLED_TOOLSETS,
        )
        chars_lite, _ = mcp_server.estimate_schema_tokens(lite_defs)
        self.assertLessEqual(chars_lite, 14500)
        self.assertLessEqual(chars_lite, 14300)

        by_name = {t["name"]: t for t in mcp_schemas.MCP_TOOL_DEFINITIONS}

        # files_search_batch P1 heterogeneous read ops
        fsb_props = by_name["files_search_batch"]["inputSchema"]["properties"]["queries"]["items"]["properties"]
        self.assertEqual(fsb_props["type"]["enum"], ["search", "glob", "outline", "list", "read", "git"])
        for opt_k in ("depth", "start_line", "end_line", "symbol", "known_etag", "line_numbers", "args", "max_symbols"):
            self.assertIn(opt_k, fsb_props)
        self.assertNotIn("default", fsb_props["start_line"])
        self.assertNotIn("default", fsb_props["end_line"])

        # files_patch P1 create_if_missing + content + verify array description
        fp_props = by_name["files_patch"]["inputSchema"]["properties"]
        self.assertEqual(fp_props["create_if_missing"]["type"], "boolean")
        self.assertEqual(fp_props["content"]["type"], "string")
        fp_item = fp_props["files"]["items"]
        self.assertEqual(fp_item["properties"]["create_if_missing"]["type"], "boolean")
        self.assertEqual(fp_item["properties"]["content"]["type"], "string")
        self.assertEqual(fp_item["required"], ["path"])
        self.assertIn("array", fp_props["verify"]["description"].lower())

        # workspace_spec P1 docs section
        ws_inc = by_name["workspace_spec"]["inputSchema"]["properties"]["include"]
        self.assertIn("docs", ws_inc["items"]["enum"])
        self.assertIn("docs", ws_inc["description"])

        # Recursive check: additionalProperties=False on every object schema & zero invalid union keywords
        def _walk_schema(node: Any, path: str, *, is_props_map: bool = False) -> None:
            if isinstance(node, dict):
                if not is_props_map:
                    for bad in ("oneOf", "anyOf", "allOf", "not"):
                        self.assertNotIn(bad, node, f"Unsupported keyword {bad} at {path}")
                    if "type" in node:
                        self.assertIsInstance(node["type"], str, f"Union type list at {path}: {node['type']!r}")
                    if node.get("type") == "object" and "properties" in node:
                        self.assertIs(node.get("additionalProperties"), False, f"Missing additionalProperties:False at {path}")
                for k, v in node.items():
                    _walk_schema(v, f"{path}.{k}", is_props_map=(not is_props_map and k == "properties"))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _walk_schema(item, f"{path}[{idx}]", is_props_map=False)

        for tdef in (
            *core_power_24,
            mcp_server.MCP_DESKTOP_HANDOFF_TOOL_DEFINITION,
            mcp_server.MCP_OFFICE_READ_TOOL_DEFINITION,
            mcp_server.MCP_OFFICE_WRITE_TOOL_DEFINITION,
        ):
            _walk_schema(tdef["inputSchema"], tdef["name"])

    def test_02_instructions_priority_keeps_mounts_and_hub_under_1400(self) -> None:
        fake_rt = type("FakeRT", (), {"mcp_hub": None})()
        modes = {
            "minimal": {"workspace_root": Path("/ws"), "allow_shell": False, "read_only": False},
            "realistic": {
                "workspace_root": Path("D:/projects/demo"),
                "allow_shell": True,
                "read_only": False,
                "mount_aliases": [{"alias": "docs", "mode": "ro"}, {"alias": "lib", "mode": "rw"}],
                "hub_summary": "MCP Hub: context7(direct, 2t), chrome-devtools(catalog, 26t).",
            },
            "heavy_power": {
                "workspace_root": Path("/Users/dev/VeryLongBroadWorkspaceDirectory"),
                "allow_shell": True,
                "read_only": False,
                "allow_desktop_handoff": True,
                "builtin_memory_enabled": True,
                "is_broad_workspace": True,
                "shell_dialect": "Windows PowerShell 5.1 (chain commands with ';', NOT '&&')",
                "mount_aliases": [{"alias": f"mount_{i}", "mode": "rw"} for i in range(6)],
                "hub_summary": "MCP Hub: s1(catalog, 20t), s2(direct, 5t), s3(catalog, 30t).",
                "external_memory_servers": ["magpie-memory"],
                "handoff_beacon": {
                    "has_handoff": True,
                    "handoff_seq": 42,
                    "handoff_author": "web-architect",
                    "handoff_scope": "project:GemBridge",
                    "handoff_age_min": 3,
                    "recent_activity_count": 19,
                },
                "desktop_clis": ["agent-desktop"],
            },
            "solo_lite": {
                "workspace_root": Path("/ws"),
                "allow_shell": True,
                "read_only": False,
                "builtin_memory_enabled": False,
                "disabled_toolsets": list(mcp_server.LITE_DISABLED_TOOLSETS),
            },
            "readonly": {"workspace_root": Path("/ws"), "allow_shell": False, "read_only": True},
        }
        for name, st in modes.items():
            instr = mcp_instructions.build_initialize_instructions(fake_rt, st)  # type: ignore[arg-type]
            self.assertLessEqual(len(instr), 1400, f"{name} exceeded 1400 chars ({len(instr)}): {instr}")
            if name in ("realistic", "heavy_power"):
                self.assertIn("Active mounts:", instr, f"{name} truncated Active mounts: {instr}")
                self.assertIn("MCP Hub:", instr, f"{name} truncated MCP Hub: {instr}")
            if name == "realistic":
                self.assertIn("include=['tree','git','runtime','hub','memory','docs','skills']", instr)
                self.assertNotIn("'ports'", instr)
                self.assertIn("files_search_batch", instr)
                self.assertIn("create_if_missing", instr)
                self.assertIn("wait_sec=15", instr)

    def test_03_structured_content_auto_client_matrix_hub_invariant_and_metrics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_sc_auto_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "sample.py").write_text("\n".join(f"line_{i} = {i}" for i in range(1, 120)) + "\n", encoding="utf-8")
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
                gemini_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="Gemini Web",
                    redirect_uri="https://oauth-redirect.googleusercontent.com/r/sc_test",
                )["access_token"]
                claude_web_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="Claude Web",
                    redirect_uri="https://claude.ai/api/mcp/auth_callback",
                )["access_token"]
                chatgpt_web_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="ChatGPT",
                    redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
                )["access_token"]
                cli_tok = _mint_oauth_token(
                    ctx.oauth_store,
                    client_name="gemini-cli",
                    redirect_uri="http://127.0.0.1:42100/oauth/cb",
                )["access_token"]

                read_req = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "files_read", "arguments": {"path": "sample.py", "start_line": 1, "end_line": 120}},
                }

                async def _run() -> None:
                    with mock.patch.dict(os.environ, {"TASK_GATEWAY_MCP_STRUCTURED_CONTENT": "auto"}):
                        # 1. Local SDK/CLI/Bearer callers keep structuredContent
                        for label, bearer in (("static_bearer", tok), ("gemini_cli", cli_tok)):
                            st, _, raw = await _asgi_raw(
                                app, "POST", "/mcp", payload=read_req, headers={"Authorization": f"Bearer {bearer}"}
                            )
                            self.assertEqual(st, 200)
                            body = json.loads(raw.decode("utf-8"))
                            self.assertIn("structuredContent", body["result"], label)
                            self.assertEqual(body["result"]["structuredContent"]["path"], "sample.py")

                        # 2. Gemini Web / Claude Web / ChatGPT Web ALSO preserve structuredContent under auto (Issue #62 fix)
                        for label, bearer in (
                            ("gemini_web", gemini_tok),
                            ("claude_web", claude_web_tok),
                            ("chatgpt_web", chatgpt_web_tok),
                        ):
                            st, _, raw = await _asgi_raw(
                                app, "POST", "/mcp", payload=read_req, headers={"Authorization": f"Bearer {bearer}"}
                            )
                            self.assertEqual(st, 200)
                            body = json.loads(raw.decode("utf-8"))
                            self.assertIn("structuredContent", body["result"], label)
                            self.assertEqual(body["result"]["structuredContent"]["path"], "sample.py")
                            parsed_txt = json.loads(body["result"]["content"][0]["text"])
                            self.assertEqual(parsed_txt["path"], "sample.py")

                        # 3. Perplexity / Meta Muse Origin keep structuredContent; legacy non-Web-AI protocol versions omit it
                        for web_hdr in (
                            {"Origin": "https://www.perplexity.ai"},
                            {"Referer": "https://muse.meta.com/session/1"},
                        ):
                            hdrs = {"Authorization": f"Bearer {tok}", **web_hdr}
                            st, _, body = await _asgi_json(app, "POST", "/mcp", payload=read_req, headers=hdrs)
                            self.assertEqual(st, 200)
                            self.assertIn("structuredContent", body["result"], web_hdr)

                        for legacy_hdr in (
                            {"MCP-Protocol-Version": "2024-11-05"},
                            {"MCP-Protocol-Version": "2025-03-26"},
                        ):
                            hdrs = {"Authorization": f"Bearer {tok}", **legacy_hdr}
                            st, _, body = await _asgi_json(app, "POST", "/mcp", payload=read_req, headers=hdrs)
                            self.assertEqual(st, 200)
                            self.assertNotIn("structuredContent", body["result"], legacy_hdr)

                        # 4. Negotiated legacy protocolVersion in initialize carries over via Mcp-Session-Id
                        st_i, h_i, _ = await _asgi_json(
                            app,
                            "POST",
                            "/mcp",
                            payload={
                                "jsonrpc": "2.0",
                                "id": 9,
                                "method": "initialize",
                                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "legacy-sdk"}},
                            },
                            headers={"Authorization": f"Bearer {tok}"},
                        )
                        self.assertEqual(st_i, 200)
                        sid_leg = h_i["mcp-session-id"]
                        st_l, h_l, body_l = await _asgi_json(
                            app,
                            "POST",
                            "/mcp",
                            payload=read_req,
                            headers={"Authorization": f"Bearer {tok}", "Mcp-Session-Id": sid_leg},
                        )
                        self.assertEqual(st_l, 200)
                        self.assertEqual(h_l.get("mcp-protocol-version"), "2025-03-26")
                        self.assertNotIn("structuredContent", body_l["result"])

                    # 5. Env overrides: always & never
                    with mock.patch.dict(os.environ, {"TASK_GATEWAY_MCP_STRUCTURED_CONTENT": "always"}):
                        st_a, _, body_a = await _asgi_json(
                            app,
                            "POST",
                            "/mcp",
                            payload=read_req,
                            headers={"Authorization": f"Bearer {tok}", "MCP-Protocol-Version": "2025-03-26"},
                        )
                        self.assertEqual(st_a, 200)
                        self.assertIn("structuredContent", body_a["result"])
                    with mock.patch.dict(os.environ, {"TASK_GATEWAY_MCP_STRUCTURED_CONTENT": "never"}):
                        st_n, _, body_n = await _asgi_json(
                            app, "POST", "/mcp", payload=read_req, headers={"Authorization": f"Bearer {tok}"}
                        )
                        self.assertEqual(st_n, 200)
                        self.assertNotIn("structuredContent", body_n["result"])

                    # 6. HARD INVARIANT: upstream bridged Hub structuredContent is NEVER stripped!
                    upstream_sc = {"upstream_only": True, "items": [1, 2, 3]}
                    seen_include_sc: list[bool] = []

                    class _UpstreamHub:
                        def is_bridged_tool_readonly(self, name: str, args: dict[str, Any] | None = None) -> bool:
                            return name in ("hub__upstream", "mcp_hub_call_ro", "mcp_hub_search")

                        def handle_meta_or_bridged_call(
                            self,
                            name: str,
                            args: dict[str, Any],
                            *,
                            read_only: bool = False,
                            writes_paused: bool = False,
                            include_structured_content: bool = True,
                        ) -> tuple[bool, dict[str, Any]]:
                            seen_include_sc.append(include_structured_content)
                            if name == "hub__upstream":
                                return True, {
                                    "content": [{"type": "text", "text": "ok"}],
                                    "structuredContent": upstream_sc,
                                    "isError": False,
                                }
                            if name == "mcp_hub_call_ro":
                                return True, {"content": [{"type": "text", "text": "ro-ok"}], "isError": False}
                            return False, {}

                    metrics_log: list[tuple[str, int]] = []
                    observed_pre_auth: list[bool] = []

                    async def _spec_probe(req: Request) -> JSONResponse:
                        observed_pre_auth.append(bool(getattr(req.state, "_gembridge_pre_authenticated", False)))
                        return JSONResponse({"ok": True, "payload": "x" * 200})

                    routes = mcp_server.build_mcp_and_oauth_routes(
                        oauth_store=ctx.oauth_store,
                        workspace_root=ws,
                        public_url_configured="https://gw.example",
                        bind_port=8787,
                        trusted_proxy_hops=1,
                        api_token=tok,
                        check_auth=lambda r: security._check_auth(ctx, r),
                        record_auth_failure=lambda _ip: None,
                        is_ip_rate_limited=lambda _ip: False,
                        client_ip=lambda _r: "127.0.0.1",
                        audit_event=lambda *_a, **_kw: None,
                        max_body_bytes=1024 * 1024,
                        handlers={"spec": _spec_probe},
                        mcp_hub=_UpstreamHub(),
                        on_tool_result=lambda n, out_c, *_rest: metrics_log.append((n, out_c)),
                    )
                    hub_app = Starlette(routes=routes)
                    with mock.patch.dict(os.environ, {"TASK_GATEWAY_MCP_STRUCTURED_CONTENT": "never"}):
                        st_u, _, body_u = await _asgi_json(
                            hub_app,
                            "POST",
                            "/mcp",
                            payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "hub__upstream", "arguments": {}}},
                            headers={"Authorization": f"Bearer {gemini_tok}"},
                        )
                        self.assertEqual(st_u, 200)
                        self.assertEqual(body_u["result"]["structuredContent"], upstream_sc)
                        self.assertEqual(seen_include_sc[-1], False)

                    with mock.patch.dict(os.environ, {"TASK_GATEWAY_MCP_STRUCTURED_CONTENT": "auto"}):
                        st_u2, _, body_u2 = await _asgi_json(
                            hub_app,
                            "POST",
                            "/mcp",
                            payload={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hub__upstream", "arguments": {}}},
                            headers={"Authorization": f"Bearer {gemini_tok}"},
                        )
                        self.assertEqual(st_u2, 200)
                        self.assertEqual(body_u2["result"]["structuredContent"], upstream_sc)
                        self.assertEqual(seen_include_sc[-1], True)

                        # Authorize mcp_hub_call_ro on /mcp/ro
                        st_ro, _, body_ro = await _asgi_json(
                            hub_app,
                            "POST",
                            "/mcp/ro",
                            payload={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "mcp_hub_call_ro", "arguments": {}}},
                            headers={"Authorization": f"Bearer {tok}"},
                        )
                        self.assertEqual(st_ro, 200)
                        self.assertFalse(body_ro["result"]["isError"])

                        # emit_tool_metrics accounts for structuredContent wire chars when present vs omitted on legacy proto
                        metrics_log.clear()
                        await _asgi_json(
                            hub_app,
                            "POST",
                            "/mcp",
                            payload={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "workspace_spec", "arguments": {}}},
                            headers={"Authorization": f"Bearer {gemini_tok}"},
                        )
                        sc_on_chars = metrics_log[-1][1]
                        await _asgi_json(
                            hub_app,
                            "POST",
                            "/mcp",
                            payload={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "workspace_spec", "arguments": {}}},
                            headers={"Authorization": f"Bearer {tok}", "MCP-Protocol-Version": "2025-03-26"},
                        )
                        sc_off_chars = metrics_log[-1][1]
                        self.assertGreaterEqual(sc_on_chars, sc_off_chars * 2 - 5)
                        self.assertTrue(observed_pre_auth and all(observed_pre_auth))

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_04_safe_gzip_compresses_mcp_json_and_bypasses_sse_oauth_ui(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_gzip_mcp_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "big.py").write_text(
                "\n".join(f"def fn_{i:03d}(x: int) -> int: return x + {i}  # repeatable payload text" for i in range(1, 350)) + "\n",
                encoding="utf-8",
            )
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            try:
                self.assertTrue(hasattr(security, "SafeGZipMiddleware"), "SafeGZipMiddleware must exist on gateway.security")

                async def _run() -> None:
                    # 1. REST JSON (/v1/files/read) compressed by >70% with headers preserved
                    rest_read = {"path": "big.py", "start_line": 1, "end_line": 350}
                    st_raw, _, raw_rest = await _asgi_raw(
                        app, "POST", "/v1/files/read", payload=rest_read, headers={"Authorization": f"Bearer {tok}"}
                    )
                    st_gz, hdrs_gz, gz_rest = await _asgi_raw(
                        app,
                        "POST",
                        "/v1/files/read",
                        payload=rest_read,
                        headers={"Authorization": f"Bearer {tok}", "Accept-Encoding": "gzip, deflate"},
                    )
                    self.assertEqual(st_raw, 200)
                    self.assertEqual(st_gz, 200)
                    self.assertEqual(hdrs_gz.get("content-encoding"), "gzip")
                    self.assertIn("accept-encoding", hdrs_gz.get("vary", "").lower())
                    self.assertLess(
                        len(gz_rest),
                        int(len(raw_rest) * 0.30),
                        f"Expected >70% gzip savings: {len(gz_rest)} vs {len(raw_rest)}",
                    )
                    self.assertEqual(json.loads(gzip.decompress(gz_rest).decode("utf-8")), json.loads(raw_rest.decode("utf-8")))

                    # 2. /mcp and /mcp/ro Streamable HTTP JSON-RPC strictly bypass SafeGZipMiddleware (Issue #62 fix)
                    for ep_path in ("/mcp", "/mcp/ro"):
                        tl_payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                        st_tl, hdrs_tl, raw_tl = await _asgi_raw(
                            app,
                            "POST",
                            ep_path,
                            payload=tl_payload,
                            headers={"Authorization": f"Bearer {tok}", "Accept-Encoding": "gzip, deflate"},
                        )
                        self.assertEqual(st_tl, 200)
                        self.assertNotIn("content-encoding", hdrs_tl, f"{ep_path} must not be gzipped on loopback")
                        self.assertIn("mcp-protocol-version", hdrs_tl)
                        self.assertIn("tools", json.loads(raw_tl.decode("utf-8"))["result"])

                    fr_payload = {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "big.py", "start_line": 1, "end_line": 350}},
                    }
                    st_fr, hdrs_fr, raw_fr = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload=fr_payload,
                        headers={"Authorization": f"Bearer {tok}", "Accept-Encoding": "gzip"},
                    )
                    self.assertEqual(st_fr, 200)
                    self.assertNotIn("content-encoding", hdrs_fr)
                    self.assertEqual(json.loads(raw_fr.decode("utf-8"))["result"]["structuredContent"]["path"], "big.py")

                    # 3. GET /mcp SSE bypasses gzip completely
                    st_sse, hdrs_sse, body_sse = await _asgi_raw(
                        app,
                        "GET",
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {tok}",
                            "Accept": "text/event-stream",
                            "Accept-Encoding": "gzip",
                        },
                        stop_after_first_chunk=True,
                    )
                    self.assertEqual(st_sse, 200)
                    self.assertNotIn("content-encoding", hdrs_sse)
                    self.assertIn("text/event-stream", hdrs_sse.get("content-type", ""))
                    self.assertIn(b": connected", body_sse)

                    # 4. POST /mcp progressToken SSE StreamingResponse bypasses gzip completely
                    pt_payload = {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "files_read",
                            "arguments": {"path": "big.py", "start_line": 1, "end_line": 350},
                            "_meta": {"progressToken": "pt_gzip_1"},
                        },
                    }
                    st_pt, hdrs_pt, body_pt = await _asgi_raw(
                        app,
                        "POST",
                        "/mcp",
                        payload=pt_payload,
                        headers={
                            "Authorization": f"Bearer {tok}",
                            "Accept": "application/json, text/event-stream",
                            "Accept-Encoding": "gzip",
                        },
                    )
                    self.assertEqual(st_pt, 200)
                    self.assertNotIn("content-encoding", hdrs_pt)
                    self.assertIn("text/event-stream", hdrs_pt.get("content-type", ""))
                    self.assertIn(b"event: message", body_pt)

                    # 5. BREACH denylist: /ui HTML and /oauth/* bypass gzip completely
                    st_ui, hdrs_ui, body_ui = await _asgi_raw(
                        app, "GET", "/ui", headers={"Accept-Encoding": "gzip"}
                    )
                    self.assertEqual(st_ui, 200)
                    self.assertNotIn("content-encoding", hdrs_ui)
                    self.assertIn(b"<!DOCTYPE html", body_ui[:128])

                    reg = app.state.ctx.oauth_store.register_client("TestClient", ["https://client.example/cb"])
                    _, challenge = _pkce_pair()
                    qs = (
                        f"response_type=code&client_id={reg['client_id']}"
                        f"&redirect_uri=https://client.example/cb"
                        f"&code_challenge={challenge}&code_challenge_method=S256&state=abc123"
                    )
                    st_oa, hdrs_oa, body_oa = await _asgi_raw(
                        app, "GET", "/oauth/authorize", query=qs, headers={"Accept-Encoding": "gzip"}
                    )
                    self.assertEqual(st_oa, 200)
                    self.assertNotIn("content-encoding", hdrs_oa)
                    self.assertIn(b"form", body_oa.lower())

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_05_lifespan_prewarms_shell_dialect_and_cli_tunnel_protocol(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_prewarm_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            tok = "tok_" + secrets.token_hex(24)

            dialect_calls: list[Path] = []
            rg_calls: list[Path] = []

            def _fake_probe_dialect(ws_arg: Path) -> str:
                dialect_calls.append(ws_arg)
                return "Windows PowerShell 5.1 (prewarmed)"

            def _fake_rg(ctx_arg: Any) -> str | None:
                rg_calls.append(ctx_arg.get_workspace_root())
                return None

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            with file_ops._SHELL_DIALECT_CACHE_LOCK:
                saved_cache = dict(file_ops._SHELL_DIALECT_CACHE)
                file_ops._SHELL_DIALECT_CACHE.clear()
            try:
                async def _run() -> None:
                    with (
                        mock.patch.object(file_ops, "_probe_shell_dialect", side_effect=_fake_probe_dialect),
                        mock.patch.object(exec_policy, "_find_rg_exec", side_effect=_fake_rg),
                    ):
                        async with _asgi_lifespan(app):
                            # Wait briefly for non-blocking background prewarm task to populate cache
                            for _ in range(40):
                                if dialect_calls and rg_calls:
                                    break
                                await asyncio.sleep(0.02)
                            self.assertEqual(len(dialect_calls), 1)
                            self.assertEqual(len(rg_calls), 1)
                            st_i, _, body_i = await _asgi_json(
                                app,
                                "POST",
                                "/mcp",
                                payload={
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "initialize",
                                    "params": {"protocolVersion": "2025-11-25"},
                                },
                                headers={"Authorization": f"Bearer {tok}"},
                            )
                            self.assertEqual(st_i, 200)
                            self.assertIn("prewarmed", body_i["result"]["instructions"])
                            # Cold initialize hit the warm shell dialect cache with 0 extra probes!
                            self.assertEqual(len(dialect_calls), 1)

                asyncio.run(_run())
            finally:
                with file_ops._SHELL_DIALECT_CACHE_LOCK:
                    file_ops._SHELL_DIALECT_CACHE.clear()
                    file_ops._SHELL_DIALECT_CACHE.update(saved_cache)
                _close_ctx(app)

        # Verify CLI --tunnel-protocol flag parsing & cloudflared command construction
        parser = cli._build_parser()
        args_def = parser.parse_args(["up"])
        self.assertEqual(args_def.tunnel_protocol, "http2")
        args_auto = parser.parse_args(["up", "--tunnel-protocol", "auto"])
        self.assertEqual(args_auto.tunnel_protocol, "auto")
        args_quic = parser.parse_args(["up", "--tunnel-protocol", "quic"])
        self.assertEqual(args_quic.tunnel_protocol, "quic")

        launched_cmds: list[list[str]] = []

        class _FakeProc:
            def __init__(self, cmd: list[str]) -> None:
                launched_cmds.append(list(cmd))
                self.stdout = iter([b"https://demo-tunnel.trycloudflare.com\n"])
                self.pid = 12345

            def poll(self) -> None:
                return None

        with (
            mock.patch.object(cli.shutil, "which", return_value="/usr/bin/cloudflared"),
            mock.patch.object(cli.subprocess, "Popen", side_effect=lambda cmd, **_kw: _FakeProc(cmd)),
        ):
            u1, _ = cli._start_tunnel("quick", 8787)
            self.assertEqual(u1, "https://demo-tunnel.trycloudflare.com")
            self.assertEqual(launched_cmds[-1], ["/usr/bin/cloudflared", "tunnel", "--url", "http://127.0.0.1:8787", "--protocol", "http2"])

            u2, _ = cli._start_tunnel("quick", 8787, tunnel_protocol="quic")
            self.assertEqual(u2, "https://demo-tunnel.trycloudflare.com")
            self.assertEqual(launched_cmds[-1], ["/usr/bin/cloudflared", "tunnel", "--url", "http://127.0.0.1:8787", "--protocol", "quic"])

            u3, _ = cli._start_tunnel("quick", 8787, tunnel_protocol="auto")
            self.assertEqual(u3, "https://demo-tunnel.trycloudflare.com")
            self.assertEqual(launched_cmds[-1], ["/usr/bin/cloudflared", "tunnel", "--url", "http://127.0.0.1:8787"])


if __name__ == "__main__":
    unittest.main()
