"""JSON-RPC 2.0 request dispatch, internal handler invocation, and tool metrics."""

from __future__ import annotations

import asyncio
import collections
import inspect
import json
import math
import os
import secrets
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlparse

from starlette.requests import Request

from .. import __version__ as _PKG_VERSION
from .. import office_ops
from ..brand import build_mcp_server_info
from ..oauth_server import PROFILE_RANK, _resolve_public_base_url, compute_effective_profile
from .instructions import build_initialize_instructions
from .schemas import (
    HUB_ONLY_NATIVE_TOOLS,
    TOOL_REGISTRY,
    _TOOL_TO_OPTIONAL_TOOLSET,
    _compact_json,
    _read_mcp_state,
    build_effective_tool_defs,
    compute_cached_native_schema_saved_chars,
    compute_schema_saved_chars,
    estimate_schema_tokens,
    list_effective_native_tool_defs,
    normalize_disabled_toolsets,
)

if TYPE_CHECKING:
    from . import MCPServerRuntime


SUPPORTED_MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_MCP_VERSION = SUPPORTED_MCP_VERSIONS[0]
MCP_SERVER_NAME = "gembridge"
MCP_SERVER_VERSION = str(_PKG_VERSION or "0.13.1")
MAX_NON_STREAM_JOB_WAIT_SEC = 15.0
MAX_PIPELINE_RETURN_IMAGES = 4


def _format_image_read_meta_and_block(data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    b64 = data["data_base64"]
    mime = str(data.get("mime_type") or "image/png")
    meta: dict[str, Any] = {
        "ok": True,
        "path": data.get("path"),
        "mime_type": mime,
        "bytes": data.get("bytes"),
    }
    w = data.get("width")
    h = data.get("height")
    if (
        isinstance(w, int)
        and not isinstance(w, bool)
        and w > 0
        and isinstance(h, int)
        and not isinstance(h, bool)
        and h > 0
    ):
        meta["width"] = w
        meta["height"] = h
    for extra_k in (
        "vision_provider",
        "vision_model",
        "vision_description",
        "ocr_engine",
        "ocr_text",
        "ocr_language",
        "ocr_available_languages",
        "ocr_warning",
        "ocr_preprocessed",
        "vision_error",
    ):
        if extra_k in data and data[extra_k] is not None:
            if extra_k in ("ocr_language", "ocr_warning") and not str(data[extra_k]).strip():
                continue
            meta[extra_k] = data[extra_k]
    if isinstance(meta.get("vision_description"), str) and meta["vision_description"]:
        meta["note"] = (
            "Image attached as MCP ImageContent with server-side vision_description "
            "fallback for text-only MCP hosts."
        )
    elif "ocr_text" in meta:
        meta["note"] = (
            "Image attached as MCP ImageContent with local offline ocr_text "
            "(visible text only; colors and layout are not analyzed)."
        )
    else:
        meta["note"] = (
            "Image attached as MCP ImageContent. If your client drops image blocks "
            "(e.g. Gemini Web), do not guess visual details - call again with ocr=true "
            "for offline text extraction, configure Vision Fallback in /ui, or ask the "
            "user to paste the image directly."
        )
    return meta, {"type": "image", "data": b64, "mimeType": mime}


def _extract_pipeline_hooks(
    arguments: dict[str, Any],
) -> tuple[dict[str, Any], list[str], bool, str | None]:
    has_hooks = any(k in arguments for k in ("return_images", "image_ocr"))
    if not has_hooks:
        return arguments, [], False, None
    clean_args = {k: v for k, v in arguments.items() if k not in ("return_images", "image_ocr")}
    raw_imgs = arguments.get("return_images")
    return_images: list[str] = []
    if raw_imgs is not None:
        if not isinstance(raw_imgs, list) or not (1 <= len(raw_imgs) <= MAX_PIPELINE_RETURN_IMAGES):
            return (
                clean_args,
                [],
                False,
                f"'return_images' must be a list of 1..{MAX_PIPELINE_RETURN_IMAGES} workspace image paths",
            )
        for item in raw_imgs:
            if not isinstance(item, str) or not item.strip():
                return clean_args, [], False, "'return_images' entries must be non-empty path strings"
            return_images.append(item.strip())
    raw_ocr = arguments.get("image_ocr")
    image_ocr = False
    if raw_ocr is not None:
        if not isinstance(raw_ocr, bool):
            return clean_args, [], False, "'image_ocr' must be a boolean"
        image_ocr = raw_ocr
    return clean_args, return_images, image_ocr, None


async def _run_pipeline_post_hooks(
    rt: MCPServerRuntime,
    orig_request: Request,
    data: dict[str, Any],
    *,
    return_images: list[str],
    image_ocr: bool,
) -> list[dict[str, Any]]:
    image_blocks: list[dict[str, Any]] = []
    if not return_images:
        return image_blocks
    handlers = rt.handlers
    returned_meta: list[dict[str, Any]] = []
    if "files_read_image" not in handlers:
        for p in return_images:
            returned_meta.append({"ok": False, "path": p, "error": "files_read_image handler not registered"})
    else:
        for img_path in return_images:
            req_img: dict[str, Any] = {"path": img_path}
            if image_ocr:
                req_img["ocr"] = True
            ist, idata = await dispatch_internal(
                rt, orig_request, "files_read_image", "POST", "/v1/files/read_image", json_body=req_img
            )
            if ist < 400 and idata.get("ok") is not False and isinstance(idata.get("data_base64"), str):
                meta_i, img_blk = _format_image_read_meta_and_block(idata)
                returned_meta.append(meta_i)
                image_blocks.append(img_blk)
            else:
                returned_meta.append(
                    {
                        "ok": False,
                        "path": img_path,
                        "status": ist,
                        "error": str(idata.get("error") or "Failed to read image"),
                    }
                )
    data["returned_images"] = returned_meta
    return image_blocks

_GEMINI_WEB_REDIRECT_HOSTS = frozenset(
    {
        "oauth-redirect.googleusercontent.com",
        "gemini.google.com",
        "vertexaisearch.cloud.google.com",
    }
)
_GEMINI_CLI_MARKERS = ("gemini-cli", "gemini cli", "gemini_cli")
_LEGACY_STRUCTURED_CONTENT_VERSIONS = frozenset({"2024-11-05", "2025-03-26"})
_MAX_SESSION_PROTO_VERSIONS = 256
_WEB_AI_EXACT_HOSTS = frozenset(
    {
        "claude.ai",
        "claude.com",
        "chatgpt.com",
        "chat.openai.com",
        "platform.openai.com",
        "perplexity.ai",
        "muse.meta.com",
        "meta.ai",
    }
)
_WEB_AI_SUFFIX_HOSTS = (
    ".claude.ai",
    ".claude.com",
    ".chatgpt.com",
    ".perplexity.ai",
    ".muse.meta.com",
    ".meta.ai",
)
_LOCAL_NON_WEB_CLIENT_MARKERS = (
    "claude desktop",
    "claude-desktop",
    "claude_desktop",
    "claude-code",
    "claude code",
    "claude_code",
    "claude-cli",
    "claude cli",
    "claude_cli",
    "chatgpt-cli",
    "chatgpt cli",
    "perplexity-cli",
    "perplexity cli",
)


def _get_coalesce_text_blocks_mode() -> str:
    raw = str(os.environ.get("TASK_GATEWAY_MCP_COALESCE_TEXT_BLOCKS", "auto") or "auto").strip().lower()
    if raw in ("always", "1", "true", "on"):
        return "always"
    if raw in ("never", "0", "false", "off"):
        return "never"
    return "auto"


def _get_structured_content_mode() -> str:
    raw = str(os.environ.get("TASK_GATEWAY_MCP_STRUCTURED_CONTENT", "auto") or "auto").strip().lower()
    if raw in ("always", "1", "true", "on"):
        return "always"
    if raw in ("never", "0", "false", "off"):
        return "never"
    return "auto"


def _normalize_host(raw_host: str) -> str:
    h = (raw_host or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        h = h[1:end] if end != -1 else h
    elif h.count(":") == 1:
        h = h.rsplit(":", 1)[0]
    return h.rstrip(".")


def _is_gemini_web_host(raw_host: str) -> bool:
    h = _normalize_host(raw_host)
    if not h:
        return False
    return h in _GEMINI_WEB_REDIRECT_HOSTS or h.endswith(".gemini.google.com")


def _is_gemini_web_name(raw_name: str) -> bool:
    low = (raw_name or "").strip().lower()
    if not low or "gemini" not in low:
        return False
    return not any(marker in low for marker in _GEMINI_CLI_MARKERS)


def _is_web_ai_host(raw_host: str) -> bool:
    if _is_gemini_web_host(raw_host):
        return True
    h = _normalize_host(raw_host)
    if not h:
        return False
    return h in _WEB_AI_EXACT_HOSTS or h.endswith(_WEB_AI_SUFFIX_HOSTS)


def _is_web_ai_name(raw_name: str) -> bool:
    if _is_gemini_web_name(raw_name):
        return True
    low = (raw_name or "").strip().lower()
    if not low:
        return False
    if any(marker in low for marker in _LOCAL_NON_WEB_CLIENT_MARKERS):
        return False
    if "claude" in low and any(tok in low for tok in ("web", "claude.ai", "claude-ai", "claude.com")):
        return True
    if "chatgpt" in low:
        return True
    if "perplexity" in low:
        return True
    if any(tok in low for tok in ("meta muse", "meta-muse", "meta_muse", "metamuse", "meta.ai", "meta ai")):
        return True
    return False


def _remember_session_protocol_version(
    rt: MCPServerRuntime,
    request: Request,
    session_id: str,
    neg_ver: str,
) -> None:
    if hasattr(request, "state"):
        request.state.mcp_protocol_version = neg_ver
    if not session_id or not neg_ver:
        return
    pk = rt._session_client_principal_key(request)
    if not pk:
        return
    key = (pk, session_id)
    lock = getattr(rt, "_session_clients_lock", None)
    if lock is not None:
        with lock:
            store = getattr(rt, "_session_proto_versions", None)
            if store is None:
                store = collections.OrderedDict()
                setattr(rt, "_session_proto_versions", store)
            store[key] = neg_ver
            store.move_to_end(key)
            while len(store) > _MAX_SESSION_PROTO_VERSIONS:
                store.popitem(last=False)
    else:
        store = getattr(rt, "_session_proto_versions", None)
        if store is None:
            store = collections.OrderedDict()
            setattr(rt, "_session_proto_versions", store)
        store[key] = neg_ver
        store.move_to_end(key)
        while len(store) > _MAX_SESSION_PROTO_VERSIONS:
            store.popitem(last=False)


def forget_session_protocol_version(
    rt: MCPServerRuntime,
    session_id: str,
    *,
    principal_key: str | None = None,
) -> None:
    if not session_id:
        return
    lock = getattr(rt, "_session_clients_lock", None)
    if lock is not None:
        with lock:
            store = getattr(rt, "_session_proto_versions", None)
            if not store:
                return
            for k in [
                k
                for k in store
                if k[1] == session_id and (principal_key is None or k[0] == principal_key)
            ]:
                store.pop(k, None)
    else:
        store = getattr(rt, "_session_proto_versions", None)
        if not store:
            return
        for k in [
            k
            for k in store
            if k[1] == session_id and (principal_key is None or k[0] == principal_key)
        ]:
            store.pop(k, None)


def _lookup_session_protocol_version(rt: MCPServerRuntime | None, request: Request) -> str:
    hdrs = getattr(request, "headers", None)
    req_hdr = (hdrs.get("mcp-protocol-version") or "").strip() if hdrs is not None else ""
    if req_hdr:
        return req_hdr
    req_state = getattr(request, "state", None)
    state_ver = str(getattr(req_state, "mcp_protocol_version", "") or "").strip() if req_state is not None else ""
    if state_ver:
        return state_ver
    if rt is not None and hdrs is not None:
        raw_sid = (hdrs.get("mcp-session-id") or "").strip()
        if raw_sid:
            pk = rt._session_client_principal_key(request)
            if pk:
                key = (pk, raw_sid)
                lock = getattr(rt, "_session_clients_lock", None)
                if lock is not None:
                    with lock:
                        store = getattr(rt, "_session_proto_versions", None)
                        if store and key in store:
                            store.move_to_end(key)
                            return str(store[key])
                else:
                    store = getattr(rt, "_session_proto_versions", None)
                    if store and key in store:
                        store.move_to_end(key)
                        return str(store[key])
    return ""


def _classify_mcp_client(request: Request) -> str:
    """Return `'web_ai'` for known cloud Web-AI MCP clients, else `'local'`."""
    req_state = getattr(request, "state", None)
    caller = getattr(req_state, "caller_identity", None) if req_state is not None else None
    if caller is not None:
        if _is_web_ai_host(str(getattr(caller, "redirect_host", "") or "")):
            return "web_ai"
        if _is_web_ai_name(str(getattr(caller, "client_name", "") or "")):
            return "web_ai"
    if req_state is not None:
        for attr in ("mcp_session_client_info_name", "mcp_session_client_name"):
            if _is_web_ai_name(str(getattr(req_state, attr, "") or "")):
                return "web_ai"
    hdrs = getattr(request, "headers", None)
    if hdrs is not None:
        for hdr_name in ("origin", "referer"):
            raw_hdr = (hdrs.get(hdr_name) or "").strip()
            if raw_hdr:
                try:
                    host = (urlparse(raw_hdr).hostname or "").strip().lower().rstrip(".")
                except Exception:
                    host = ""
                if _is_web_ai_host(host):
                    return "web_ai"
    return "local"


def _should_emit_native_structured_content(
    request: Request,
    *,
    rt: MCPServerRuntime | None = None,
) -> bool:
    """Decide whether native MCP tools emit `structuredContent` alongside `content[0].text`.

    - `always`: always emit `structuredContent`.
    - `never`: never emit `structuredContent` on native tools.
    - `auto` (default): emit `structuredContent` for all Web-AI clients (Gemini Web,
      Claude Web, ChatGPT Web, Perplexity, Meta Muse) and modern MCP sessions (`>= 2025-06-18`
      or stateless calls), omitting it only for non-Web-AI sessions explicitly pinned to
      pre-structuredContent protocol versions (`2024-11-05`, `2025-03-26`).
    """
    mode = _get_structured_content_mode()
    if mode == "always":
        return True
    if mode == "never":
        return False

    if _classify_mcp_client(request) == "web_ai":
        return True

    proto_ver = _lookup_session_protocol_version(rt, request)
    if proto_ver in _LEGACY_STRUCTURED_CONTENT_VERSIONS:
        return False

    return True


def _should_coalesce_text_blocks(request: Request) -> bool:
    """Decide whether to coalesce multiple `type=='text'` content blocks on bridged Hub results.

    Gemini Web's MCP client keeps only the last text block in `content[]` and silently drops
    earlier blocks. Under `auto` (default), coalescing activates only for Gemini Web sessions
    (detected via durable OAuth `redirect_host`/`client_name`, session `clientInfo.name`, or
    Origin/Referer) so compliant MCP clients and peer federation stay completely untouched.
    """
    mode = _get_coalesce_text_blocks_mode()
    if mode == "always":
        return True
    if mode == "never":
        return False
    req_state = getattr(request, "state", None)
    caller = getattr(req_state, "caller_identity", None) if req_state is not None else None
    if caller is not None:
        if _is_gemini_web_host(str(getattr(caller, "redirect_host", "") or "")):
            return True
        if _is_gemini_web_name(str(getattr(caller, "client_name", "") or "")):
            return True
    if req_state is not None:
        for attr in ("mcp_session_client_info_name", "mcp_session_client_name"):
            if _is_gemini_web_name(str(getattr(req_state, attr, "") or "")):
                return True
    hdrs = getattr(request, "headers", None)
    if hdrs is not None:
        for hdr_name in ("origin", "referer"):
            raw_hdr = (hdrs.get(hdr_name) or "").strip()
            if raw_hdr:
                try:
                    host = (urlparse(raw_hdr).hostname or "").strip().lower().rstrip(".")
                except Exception:
                    host = ""
                if _is_gemini_web_host(host):
                    return True
    return False


def _coalesce_result_text_blocks(res: dict[str, Any]) -> dict[str, Any]:
    """Fold all `type=='text'` blocks into one block at the first text block's index.

    Preserves non-text blocks (`image`, `audio`, `resource`) in relative order, leaves
    `structuredContent` and `isError` untouched, preserves identical per-block `annotations`
    / `_meta` (dropping conflicting metadata), and preserves the full 64 KB total hub budget.
    """
    content = res.get("content")
    if not isinstance(content, list):
        return res
    text_indices: list[int] = [
        idx
        for idx, blk in enumerate(content)
        if isinstance(blk, dict)
        and str(blk.get("type") or "").strip().lower() == "text"
        and isinstance(blk.get("text"), str)
    ]
    if len(text_indices) <= 1:
        return res

    non_empty_texts = [content[idx]["text"] for idx in text_indices if content[idx]["text"]]
    merged_text = "\n\n".join(non_empty_texts)
    merged_block: dict[str, Any] = {"type": "text", "text": merged_text}

    for meta_key in ("annotations", "_meta"):
        vals = [content[idx].get(meta_key) for idx in text_indices]
        if vals[0] is not None and all(v == vals[0] for v in vals[1:]):
            merged_block[meta_key] = vals[0]

    first_idx = text_indices[0]
    text_idx_set = set(text_indices)
    new_content: list[Any] = []
    for idx, blk in enumerate(content):
        if idx == first_idx:
            new_content.append(merged_block)
        elif idx not in text_idx_set:
            new_content.append(blk)

    out = dict(res)
    out["content"] = new_content
    return out


async def dispatch_internal(
    rt: MCPServerRuntime,
    orig_request: Request,
    handler_key: str,
    method: str,
    path: str,
    *,
    query_params: dict[str, Any] | None = None,
    path_params: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8") if json_body is not None else b""
    sent = False

    async def _recv() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    headers: list[tuple[bytes, bytes]] = []
    for k in (
        "authorization",
        "x-forwarded-for",
        "host",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-gembridge-client",
        "mcp-session-id",
        "origin",
        "referer",
    ):
        v = orig_request.headers.get(k)
        if v is not None:
            headers.append((k.encode("latin-1"), v.encode("latin-1", errors="ignore")))
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

    qs = urlencode({k: str(v) for k, v in (query_params or {}).items()}).encode("ascii")
    scope: dict[str, Any] = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": qs,
        "headers": headers,
        "client": orig_request.scope.get("client") or ("127.0.0.1", 0),
        "server": orig_request.scope.get("server") or ("127.0.0.1", rt.bind_port),
        "scheme": orig_request.scope.get("scheme", "http"),
        "path_params": path_params or {},
        "_orig_request": orig_request,
    }
    sub_req = Request(scope, _recv)
    sub_req.state.mcp_client_class = _classify_mcp_client(orig_request)
    sub_req.state.mcp_principal_key = rt._session_client_principal_key(orig_request)
    raw_sid = (orig_request.headers.get("mcp-session-id") or "").strip()[:128]
    if raw_sid:
        sub_req.state.mcp_session_id = raw_sid
    orig_state = getattr(orig_request, "state", None)
    if orig_state is not None:
        sess_cname = getattr(orig_state, "mcp_session_client_name", None)
        if sess_cname:
            sub_req.state.mcp_session_client_name = sess_cname
        sess_cinfo = getattr(orig_state, "mcp_session_client_info_name", None)
        if sess_cinfo:
            sub_req.state.mcp_session_client_info_name = sess_cinfo
        caller_ident = getattr(orig_state, "caller_identity", None)
        if caller_ident is not None:
            sub_req.state.caller_identity = caller_ident
            sub_req.state._gembridge_pre_authenticated = True
        ep_cap = getattr(orig_state, "endpoint_profile_cap", None)
        if ep_cap is not None:
            sub_req.state.endpoint_profile_cap = ep_cap
        ep_path = getattr(orig_state, "mcp_endpoint_path", None)
        if ep_path is not None:
            sub_req.state.mcp_endpoint_path = ep_path
    resp = await rt.handlers[handler_key](sub_req)
    raw = bytes(resp.body)
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            parsed = {"value": parsed}
    except Exception:
        parsed = {"raw": raw.decode("utf-8", errors="replace")}
    return resp.status_code, parsed


def tool_err(payload: dict[str, Any]) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": _compact_json(payload)}], "isError": True}


def emit_tool_metrics(
    rt: MCPServerRuntime,
    name: str,
    result: dict[str, Any],
    raw_data: dict[str, Any] | None = None,
) -> None:
    if rt.on_tool_result is None:
        return
    try:
        out_chars = 0
        for blk in (result.get("content") or ()):
            if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                out_chars += len(blk["text"])
        sc_obj = result.get("structuredContent")
        if sc_obj is not None:
            out_chars += len(_compact_json(sc_obj))
        output_saved_chars = 0
        if isinstance(raw_data, dict):
            if raw_data.get("compacted"):
                orig_c = int(raw_data.get("original_chars") or 0)
                cur_c = len(str(raw_data.get("stdout") or "")) + len(str(raw_data.get("stderr") or ""))
                if orig_c > cur_c:
                    output_saved_chars += orig_c - cur_c
            sym_saved = int(raw_data.get("symbol_saved_chars") or 0)
            if sym_saved > 0:
                output_saved_chars += sym_saved
            if raw_data.get("unchanged"):
                cond_saved = int(raw_data.get("saved_chars") or 0)
                if cond_saved > 0:
                    output_saved_chars += cond_saved
            batch_res = raw_data.get("results")
            if isinstance(batch_res, list):
                for item in batch_res:
                    if isinstance(item, dict):
                        isav = int(item.get("symbol_saved_chars") or 0)
                        if isav > 0:
                            output_saved_chars += isav

        st = _read_mcp_state(rt, True)
        eff_ro = bool(st.get("read_only", False))
        eff_shell = bool(st.get("allow_shell", False)) and not eff_ro
        eff_desktop = bool(st.get("allow_desktop_handoff", False)) and not eff_ro
        eff_mem = bool(st.get("builtin_memory_enabled", True))
        eff_dis = normalize_disabled_toolsets(st.get("disabled_toolsets"))
        eff_hub_only = bool(st.get("hub_only", False))
        schema_saved_chars = compute_cached_native_schema_saved_chars(
            rt._schema_saved_cache_lock,
            rt._schema_saved_cache,
            allow_shell=eff_shell,
            read_only=eff_ro,
            allow_desktop_handoff=eff_desktop,
            builtin_memory=eff_mem,
            disabled_toolsets=eff_dis,
            hub_only=eff_hub_only,
        )
        try:
            rt.on_tool_result(name, out_chars, output_saved_chars, schema_saved_chars)
        except TypeError:
            rt.on_tool_result(name, out_chars, output_saved_chars + schema_saved_chars)
    except Exception:
        pass


def resolve_mcp_effective_profile(
    rt: MCPServerRuntime,
    request: Request | None,
    state: dict[str, Any],
) -> str:
    """Compute caller-effective profile for an MCP request via min(global, grant, endpoint, resource)."""
    _ = rt
    raw_gp = state.get("security_profile")
    if isinstance(raw_gp, str) and raw_gp.strip().lower() in PROFILE_RANK:
        global_profile = raw_gp.strip().lower()
    elif bool(state.get("read_only")):
        global_profile = "readonly"
    elif bool(state.get("allow_shell")):
        global_profile = "power"
    else:
        global_profile = "standard"

    req_state = getattr(request, "state", None) if request is not None else None
    identity = getattr(req_state, "caller_identity", None) if req_state is not None else None
    grant_max = getattr(identity, "max_profile", "inherit") if identity is not None else "inherit"
    token_res = getattr(identity, "resource", "") if identity is not None else ""
    raw_ep = getattr(req_state, "endpoint_profile_cap", "power") if req_state is not None else "power"
    endpoint_cap = str(raw_ep or "power")
    return compute_effective_profile(global_profile, grant_max, endpoint_cap, token_res)


def authorize_capability(
    rt: MCPServerRuntime,
    request: Request,
    name: str,
    arguments: Any,
    eff_profile: str,
    writes_paused: bool,
    *,
    hub_only: bool = False,
) -> tuple[bool, int, str]:
    """Central fail-closed capability gate for all native and bridged MCP tool calls."""
    _ = request
    spec = TOOL_REGISTRY.get(name)
    if spec is not None:
        if hub_only and name not in HUB_ONLY_NATIVE_TOOLS:
            return (
                False,
                403,
                f"Tool '{name}' is disabled in hub-only mode (TASK_GATEWAY_HUB_ONLY=1)",
            )
        if spec.access == "read":
            return True, 200, ""
        if spec.access == "write":
            if eff_profile == "readonly":
                return False, 403, f"Tool '{name}' is blocked in read-only mode (effective_profile=readonly)"
            if spec.requires_shell and eff_profile != "power":
                return False, 403, f"Tool '{name}' requires Power mode (effective_profile={eff_profile})"
            if (
                name == "job_submit"
                and eff_profile != "power"
                and isinstance(arguments, dict)
                and str(arguments.get("tool") or "").strip().lower() == "shell"
            ):
                return False, 403, f"job_submit(tool='shell') requires Power mode (effective_profile={eff_profile})"
            if writes_paused:
                return False, 423, f"Writes are currently paused from the local console (/ui); tool '{name}' blocked"
            return True, 200, ""
        # spec.access == "mixed"
        is_ro_call = (
            bool(spec.readonly_validator(arguments))
            if (spec.readonly_validator is not None and isinstance(arguments, dict))
            else False
        )
        if not is_ro_call:
            if eff_profile == "readonly":
                return (
                    False,
                    403,
                    f"Non-readonly call to '{name}' is blocked in read-only mode (effective_profile=readonly)",
                )
            if (
                name == "exec_tool"
                and eff_profile != "power"
                and isinstance(arguments, dict)
                and str(arguments.get("tool") or "").strip().lower() == "shell"
            ):
                return False, 403, f"exec_tool(tool='shell') requires Power mode (effective_profile={eff_profile})"
            if writes_paused:
                return False, 423, f"Writes are currently paused from the local console (/ui); mutating '{name}' blocked"
        return True, 200, ""

    if rt.mcp_hub is not None:
        if hub_only and eff_profile == "readonly" and name == "mcp_hub_call":
            return (
                False,
                403,
                "Tool 'mcp_hub_call' is disabled in read-only hub-only mode; use 'mcp_hub_call_ro'",
            )
        is_ro_fn = getattr(rt.mcp_hub, "is_bridged_tool_readonly", None)
        is_hub_candidate = name in ("mcp_hub_search", "mcp_hub_call", "mcp_hub_call_ro") or "__" in name
        if not is_hub_candidate:
            list_fn = getattr(rt.mcp_hub, "list_exposed_tools", None)
            if callable(list_fn):
                try:
                    exposed = list_fn(read_only=False)
                    if isinstance(exposed, list) and any(
                        isinstance(t, dict) and t.get("name") == name for t in exposed
                    ):
                        is_hub_candidate = True
                except Exception:
                    pass
            elif callable(is_ro_fn):
                is_hub_candidate = True
        if is_hub_candidate:
            is_ro_bridged = (
                bool(is_ro_fn(name, arguments if isinstance(arguments, dict) else None))
                if callable(is_ro_fn)
                else False
            )
            if not is_ro_bridged:
                if eff_profile == "readonly":
                    return (
                        False,
                        403,
                        f"Bridged MCP tool '{name}' is not confirmed read-only (blocked in read-only mode)",
                    )
                if writes_paused:
                    return (
                        False,
                        423,
                        f"Writes are currently paused from the local console (/ui); bridged MCP tool '{name}' blocked",
                    )
    return True, 200, ""


async def call_mcp_tool(
    rt: MCPServerRuntime,
    orig_request: Request,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    handlers = rt.handlers
    state = _read_mcp_state(rt, True)
    eff_profile = resolve_mcp_effective_profile(rt, orig_request, state)
    eff_ro = eff_profile == "readonly"
    eff_shell = (eff_profile == "power") and bool(state.get("allow_shell", False))
    eff_desktop = (not eff_ro) and bool(state.get("allow_desktop_handoff", False))
    eff_paused = bool(state.get("writes_paused", False))
    eff_builtin_memory = bool(state.get("builtin_memory_enabled", True))
    eff_disabled_toolsets = normalize_disabled_toolsets(state.get("disabled_toolsets"))
    eff_hub_only = bool(state.get("hub_only", False))

    allowed, deny_status, deny_reason = authorize_capability(
        rt, orig_request, name, arguments, eff_profile, eff_paused, hub_only=eff_hub_only
    )
    if not allowed:
        ep_path = str(getattr(getattr(orig_request, "state", None), "mcp_endpoint_path", "/mcp") or "/mcp")
        rt.audit_event(
            rt.client_ip(orig_request),
            "POST",
            ep_path,
            deny_status,
            {
                "tool": name,
                "reason": "writes_paused_ui" if deny_status == 423 else "capability_denied",
                "effective_profile": eff_profile,
            },
        )
        return tool_err(
            {
                "ok": False,
                "status": deny_status,
                "code": "writes_paused" if deny_status == 423 else "capability_denied",
                "error": f"{deny_status}: {deny_reason}",
                "effective_profile": eff_profile,
            }
        )

    opt_ts = _TOOL_TO_OPTIONAL_TOOLSET.get(name)
    if opt_ts and opt_ts != "memory" and opt_ts in eff_disabled_toolsets:
        return tool_err(
            {
                "ok": False,
                "code": "toolset_disabled",
                "error": f"Optional toolset '{opt_ts}' ({name}) is disabled in Local Control Center (/ui) or TASK_GATEWAY_DISABLED_TOOLSETS.",
            }
        )

    extra_content_blocks: list[dict[str, Any]] = []
    if name == "workspace_spec":
        qp_spec: dict[str, Any] = {"caller": "mcp"}
        raw_inc = arguments.get("include")
        if isinstance(raw_inc, list):
            inc_clean = [str(x).strip() for x in raw_inc if str(x).strip()]
            if inc_clean:
                qp_spec["include"] = ",".join(inc_clean)
        elif isinstance(raw_inc, str) and raw_inc.strip():
            qp_spec["include"] = raw_inc.strip()
        if "tree_max_entries" in arguments and arguments["tree_max_entries"] is not None:
            qp_spec["tree_max_entries"] = arguments["tree_max_entries"]
        if "path" in arguments and arguments["path"] is not None:
            path_val = str(arguments["path"]).strip()
            if path_val:
                qp_spec["path"] = path_val
        if "project" in arguments and arguments["project"] is not None:
            proj_val = str(arguments["project"]).strip()
            if proj_val:
                qp_spec["project"] = proj_val
        st, data = await dispatch_internal(rt, orig_request, "spec", "GET", "/v1/spec", query_params=qp_spec or None)
    elif name == "files_list":
        qp: dict[str, Any] = {}
        if "path" in arguments:
            qp["path"] = arguments["path"]
        if "depth" in arguments:
            qp["depth"] = arguments["depth"]
        st, data = await dispatch_internal(rt, orig_request, "files_list", "GET", "/v1/files/list", query_params=qp)
    elif name == "files_glob":
        if "files_glob" not in handlers:
            return tool_err({"ok": False, "error": "files_glob handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_glob", "POST", "/v1/files/glob", json_body=arguments)
    elif name == "files_search":
        st, data = await dispatch_internal(rt, orig_request, "files_search", "POST", "/v1/files/search", json_body=arguments)
    elif name == "files_search_batch":
        if "files_search_batch" not in handlers:
            return tool_err({"ok": False, "error": "files_search_batch handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_search_batch", "POST", "/v1/files/search_batch", json_body=arguments)
    elif name == "files_outline":
        if "files_outline" not in handlers:
            return tool_err({"ok": False, "error": "files_outline handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_outline", "POST", "/v1/files/outline", json_body=arguments)
    elif name == "files_read":
        st, data = await dispatch_internal(rt, orig_request, "files_read", "POST", "/v1/files/read", json_body=arguments)
    elif name == "files_read_batch":
        if "files_read_batch" not in handlers:
            return tool_err({"ok": False, "error": "files_read_batch handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_read_batch", "POST", "/v1/files/read_batch", json_body=arguments)
    elif name == "files_read_image":
        if "files_read_image" not in handlers:
            return tool_err({"ok": False, "error": "files_read_image handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_read_image", "POST", "/v1/files/read_image", json_body=arguments)
        is_err = st >= 400 or (data.get("ok") is False)
        if not is_err and isinstance(data.get("data_base64"), str):
            meta, img_block = _format_image_read_meta_and_block(data)
            img_res: dict[str, Any] = {
                "content": [
                    {"type": "text", "text": _compact_json(meta)},
                    img_block,
                ],
                "isError": False,
            }
            if _should_emit_native_structured_content(orig_request, rt=rt):
                img_res["structuredContent"] = meta
            emit_tool_metrics(rt, name, img_res, meta)
            return img_res
    elif name == "files_patch":
        if "cleanup_paths" in arguments:
            return tool_err({"ok": False, "status": 400, "error": "'cleanup_paths' is not supported on files_patch"})
        fwd_args, ret_imgs, img_ocr, hook_err = _extract_pipeline_hooks(arguments)
        if hook_err is not None:
            return tool_err({"ok": False, "status": 400, "error": hook_err})
        if "files" in fwd_args and "files_patch_multi" in handlers:
            st, data = await dispatch_internal(rt, orig_request, "files_patch_multi", "POST", "/v1/files/patch_multi", json_body=fwd_args)
        else:
            st, data = await dispatch_internal(rt, orig_request, "files_patch", "POST", "/v1/files/patch", json_body=fwd_args)
        if st < 400 and data.get("ok") is True and ret_imgs:
            extra_content_blocks = await _run_pipeline_post_hooks(
                rt,
                orig_request,
                data,
                return_images=ret_imgs,
                image_ocr=img_ocr,
            )
    elif name == "files_write":
        st, data = await dispatch_internal(rt, orig_request, "files_write", "POST", "/v1/files/write", json_body=arguments)
    elif name == "files_move":
        if "files_move" not in handlers:
            return tool_err({"ok": False, "error": "files_move handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_move", "POST", "/v1/files/move", json_body=arguments)
    elif name == "files_delete":
        if "files_delete" not in handlers:
            return tool_err({"ok": False, "error": "files_delete handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "files_delete", "POST", "/v1/files/delete", json_body=arguments)
    elif name == "local_http_check":
        if "local_http" not in handlers:
            return tool_err({"ok": False, "error": "local_http handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "local_http", "POST", "/v1/net/local_http", json_body=arguments)
    elif name == "shell_exec":
        if eff_ro or not eff_shell or "shell" not in handlers:
            return tool_err(
                {
                    "ok": False,
                    "error": "Shell execution is disabled (read-only mode or TASK_GATEWAY_ALLOW_SHELL=0)",
                    "hint": "Switch to Power mode in /ui or set TASK_GATEWAY_ALLOW_SHELL=1 (and TASK_GATEWAY_READ_ONLY=0) in gateway.env.",
                }
            )
        if "cleanup_paths" in arguments:
            return tool_err({"ok": False, "status": 400, "error": "'cleanup_paths' is not supported on shell_exec"})
        fwd_sh_args, ret_sh_imgs, sh_img_ocr, sh_hook_err = _extract_pipeline_hooks(arguments)
        if sh_hook_err is not None:
            return tool_err({"ok": False, "status": 400, "error": sh_hook_err})
        st, data = await dispatch_internal(rt, orig_request, "shell", "POST", "/v1/shell", json_body=fwd_sh_args)
        if st < 400 and data.get("ok") is True and data.get("exit_code", 0) == 0 and ret_sh_imgs:
            extra_content_blocks = await _run_pipeline_post_hooks(
                rt,
                orig_request,
                data,
                return_images=ret_sh_imgs,
                image_ocr=sh_img_ocr,
            )
    elif name == "proc_manage":
        if eff_ro or not eff_shell:
            return tool_err(
                {
                    "ok": False,
                    "error": "Persistent process management is disabled (requires Power mode)",
                    "hint": "Switch to Power mode in /ui or set TASK_GATEWAY_ALLOW_SHELL=1 (and TASK_GATEWAY_READ_ONLY=0) in gateway.env.",
                }
            )
        action = str(arguments.get("action") or "").strip().lower()
        pid = str(arguments.get("proc_id") or "").strip()
        pid_params = {"proc_id": pid} if pid else None
        if "procs_manage" in handlers:
            st, data = await dispatch_internal(rt, orig_request, "procs_manage", "POST", "/v1/procs/manage", json_body=arguments)
        elif action == "start" and "procs_start" in handlers:
            st, data = await dispatch_internal(rt, orig_request, "procs_start", "POST", "/v1/procs/start", json_body=arguments)
        elif action == "read" and "procs_read" in handlers:
            read_path = f"/v1/procs/{pid}/read" if pid else "/v1/procs/read"
            st, data = await dispatch_internal(rt, orig_request, "procs_read", "POST", read_path, path_params=pid_params, json_body=arguments)
        elif action == "write" and "procs_write" in handlers:
            write_path = f"/v1/procs/{pid}/write" if pid else "/v1/procs/write"
            st, data = await dispatch_internal(rt, orig_request, "procs_write", "POST", write_path, path_params=pid_params, json_body=arguments)
        elif action == "list" and "procs_list" in handlers:
            st, data = await dispatch_internal(rt, orig_request, "procs_list", "GET", "/v1/procs/list")
        elif action == "stop" and "procs_stop" in handlers:
            st, data = await dispatch_internal(rt, orig_request, "procs_stop", "POST", "/v1/procs/stop", path_params=pid_params, json_body=arguments)
        elif action not in ("start", "read", "write", "list", "stop"):
            return tool_err({"ok": False, "error": f"Invalid proc_manage action: {action!r}"})
        else:
            return tool_err({"ok": False, "error": f"proc_manage handler for action={action!r} not registered"})
    elif name == "desktop_handoff":
        if eff_ro or not eff_desktop:
            return tool_err(
                {
                    "ok": False,
                    "error": "Desktop handoff is disabled (read-only mode or TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=0)",
                    "hint": "Enable Desktop Handoff in /ui or set TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1 (and TASK_GATEWAY_READ_ONLY=0) in gateway.env.",
                }
            )
        if "desktop_handoff" not in handlers:
            return tool_err({"ok": False, "error": "desktop_handoff handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "desktop_handoff", "POST", "/v1/desktop/handoff", json_body=arguments)
    elif name == "office_read":
        if not office_ops.has_office_read_support():
            return tool_err(
                {
                    "ok": False,
                    "error": "Optional Office/PDF dependencies are not installed",
                    "hint": office_ops.office_install_hint(),
                }
            )
        if "office_read" not in handlers:
            return tool_err({"ok": False, "error": "office_read handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "office_read", "POST", "/v1/office/read", json_body=arguments)
    elif name == "office_write":
        if eff_ro:
            return tool_err({"ok": False, "error": "Gateway is in read-only mode (office_write disabled)"})
        if not office_ops.has_office_write_support():
            return tool_err(
                {
                    "ok": False,
                    "error": "Optional Office write dependencies (openpyxl / python-docx) are not installed",
                    "hint": office_ops.office_install_hint(),
                }
            )
        if "office_write" not in handlers:
            return tool_err({"ok": False, "error": "office_write handler not registered"})
        st, data = await dispatch_internal(rt, orig_request, "office_write", "POST", "/v1/office/write", json_body=arguments)
    elif name == "exec_tool":
        st, data = await dispatch_internal(rt, orig_request, "exec", "POST", "/v1/exec", json_body=arguments)
    elif name == "job_submit":
        st, data = await dispatch_internal(rt, orig_request, "jobs_create", "POST", "/jobs", json_body=arguments)
    elif name == "job_status":
        jid = str(arguments.get("job_id", "")).strip()
        if not jid:
            st, data = 400, {"ok": False, "error": "job_id is required"}
        else:
            qp = {}
            if "tail_chars" in arguments:
                qp["tail_chars"] = arguments["tail_chars"]
            if "wait_sec" in arguments:
                raw_ws = arguments["wait_sec"]
                has_sse_prog = bool(getattr(getattr(orig_request, "state", None), "mcp_sse_progress", False))
                if not has_sse_prog and not isinstance(raw_ws, bool):
                    try:
                        ws_val = float(raw_ws)
                        if ws_val == ws_val and ws_val > MAX_NON_STREAM_JOB_WAIT_SEC:
                            raw_ws = MAX_NON_STREAM_JOB_WAIT_SEC
                    except (TypeError, ValueError):
                        pass
                qp["wait_sec"] = raw_ws
            if "stdout_offset" in arguments:
                qp["stdout_offset"] = arguments["stdout_offset"]
            if "stderr_offset" in arguments:
                qp["stderr_offset"] = arguments["stderr_offset"]
            if "compact" in arguments:
                qp["compact"] = "1" if arguments["compact"] else "0"
            if "max_compact_chars" in arguments:
                qp["max_compact_chars"] = arguments["max_compact_chars"]
            st, data = await dispatch_internal(rt, orig_request, "jobs_get", "GET", f"/jobs/{jid}", path_params={"job_id": jid}, query_params=qp)
    elif name == "job_list":
        qp = {"limit": arguments["limit"]} if "limit" in arguments else {}
        st, data = await dispatch_internal(rt, orig_request, "jobs_list", "GET", "/jobs", query_params=qp)
    elif name == "job_cancel":
        jid = str(arguments.get("job_id", "")).strip()
        if not jid:
            st, data = 400, {"ok": False, "error": "job_id is required"}
        else:
            st, data = await dispatch_internal(rt, orig_request, "jobs_cancel", "POST", f"/jobs/{jid}/cancel", path_params={"job_id": jid})
    elif name == "checkpoints_manage":
        if eff_ro:
            return tool_err({"ok": False, "error": "Gateway is in read-only mode (checkpoints_manage disabled)"})
        act = str(arguments.get("action", "")).strip().lower()
        if act == "list":
            if "checkpoints_list" not in handlers:
                return tool_err({"ok": False, "error": "checkpoints_list handler not registered"})
            lim = max(1, min(100, int(arguments.get("limit", 20) or 20)))
            st, data = await dispatch_internal(rt, orig_request, "checkpoints_list", "GET", "/v1/checkpoints", query_params={"limit": lim})
        elif act == "diff":
            if "checkpoints_diff" not in handlers:
                return tool_err({"ok": False, "error": "checkpoints_diff handler not registered"})
            cp_id = str(arguments.get("cp_id", "")).strip()
            if not cp_id:
                return tool_err({"ok": False, "error": "cp_id is required for action='diff'"})
            st, data = await dispatch_internal(
                rt, orig_request, "checkpoints_diff", "GET", f"/v1/checkpoints/{cp_id}/diff", path_params={"cp_id": cp_id}
            )
        elif act == "restore":
            if eff_paused:
                return tool_err({"ok": False, "error": "Gateway writes are paused via Local Control UI"})
            if "checkpoints_restore" not in handlers:
                return tool_err({"ok": False, "error": "checkpoints_restore handler not registered"})
            cp_id = str(arguments.get("cp_id", "")).strip()
            if not cp_id:
                return tool_err({"ok": False, "error": "cp_id is required for action='restore'"})
            st, data = await dispatch_internal(
                rt, orig_request, "checkpoints_restore", "POST", f"/v1/checkpoints/{cp_id}/restore", path_params={"cp_id": cp_id}
            )
        else:
            return tool_err({"ok": False, "error": f"Invalid checkpoints_manage action: {act!r} (expected list, diff, or restore)"})
    elif name == "memory_manage":
        if not eff_builtin_memory:
            return tool_err(
                {
                    "ok": False,
                    "error": "Built-in memory is disabled (TASK_GATEWAY_BUILTIN_MEMORY=0)",
                    "hint": "Enable Built-in Memory in /ui -> Memory & Board or set TASK_GATEWAY_BUILTIN_MEMORY=1 in gateway.env.",
                }
            )
        act = str(arguments.get("action") or "").strip().lower()
        if act == "search":
            if "memory_list" not in handlers:
                return tool_err({"ok": False, "error": "memory_list handler not registered"})
            qp_mem: dict[str, Any] = {}
            q_val = arguments.get("query") if "query" in arguments else arguments.get("q")
            if q_val is not None and str(q_val).strip():
                qp_mem["q"] = str(q_val).strip()
            for k in ("scope", "kind", "tag", "author", "status"):
                if k in arguments and arguments[k] is not None and str(arguments[k]).strip():
                    qp_mem[k] = str(arguments[k]).strip()
            if "pinned" in arguments and arguments["pinned"] is not None:
                qp_mem["pinned"] = "1" if arguments["pinned"] else "0"
            if "since_seq" in arguments and arguments["since_seq"] is not None:
                qp_mem["since_seq"] = arguments["since_seq"]
            if "limit" in arguments and arguments["limit"] is not None:
                qp_mem["limit"] = arguments["limit"]
            if "include_content" in arguments and arguments["include_content"] is not None:
                qp_mem["include_content"] = "1" if arguments["include_content"] else "0"
            st, data = await dispatch_internal(rt, orig_request, "memory_list", "GET", "/v1/memory", query_params=qp_mem)
        elif act == "stats":
            if "memory_list" not in handlers:
                return tool_err({"ok": False, "error": "memory_list handler not registered"})
            st, data = await dispatch_internal(rt, orig_request, "memory_list", "GET", "/v1/memory", query_params={"stats": "1"})
        elif act == "get":
            if "memory_get" not in handlers:
                return tool_err({"ok": False, "error": "memory_get handler not registered"})
            raw_ids = arguments.get("ids")
            if raw_ids is None and arguments.get("id"):
                raw_ids = [str(arguments["id"])]
            body_get: dict[str, Any] = {"ids": raw_ids}
            if "max_total_chars" in arguments and arguments["max_total_chars"] is not None:
                body_get["max_total_chars"] = arguments["max_total_chars"]
            st, data = await dispatch_internal(rt, orig_request, "memory_get", "POST", "/v1/memory/get", json_body=body_get)
        elif act == "save":
            if eff_ro:
                return tool_err({"ok": False, "error": "Gateway is in read-only mode (memory_manage action='save' disabled)"})
            if "memory_save" not in handlers:
                return tool_err({"ok": False, "error": "memory_save handler not registered"})
            body_save = {
                k: arguments[k]
                for k in ("title", "content", "summary", "scope", "kind", "tags", "id", "supersede_id", "ttl_hours", "pinned")
                if k in arguments and arguments[k] is not None
            }
            st, data = await dispatch_internal(rt, orig_request, "memory_save", "POST", "/v1/memory", json_body=body_save)
        elif act == "delete":
            if eff_ro:
                return tool_err({"ok": False, "error": "Gateway is in read-only mode (memory_manage action='delete' disabled)"})
            if "memory_delete" not in handlers:
                return tool_err({"ok": False, "error": "memory_delete handler not registered"})
            mid = str(arguments.get("id") or "").strip()
            if not mid:
                return tool_err({"ok": False, "error": "'id' is required for action='delete'"})
            qp_del = {"hard": "1"} if arguments.get("hard") else {}
            st, data = await dispatch_internal(
                rt,
                orig_request,
                "memory_delete",
                "DELETE",
                f"/v1/memory/{mid}",
                path_params={"mem_id": mid},
                query_params=qp_del or None,
            )
        else:
            return tool_err({"ok": False, "error": f"Invalid memory_manage action: {act!r} (expected search, get, save, delete, or stats)"})
    elif name == "collab_board":
        act = str(arguments.get("action") or "").strip().lower()
        if act == "read":
            if "collab_posts_list" not in handlers:
                return tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
            qp_c: dict[str, Any] = {}
            for k in ("scope", "thread_id", "kind"):
                if k in arguments and arguments[k] is not None and str(arguments[k]).strip():
                    qp_c[k] = str(arguments[k]).strip()
            if "since_seq" in arguments and arguments["since_seq"] is not None:
                qp_c["since_seq"] = arguments["since_seq"]
            if "limit" in arguments and arguments["limit"] is not None:
                qp_c["limit"] = arguments["limit"]
            st, data = await dispatch_internal(rt, orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_c)
        elif act == "threads":
            if "collab_posts_list" not in handlers:
                return tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
            qp_t: dict[str, Any] = {"threads_only": "1"}
            if arguments.get("scope"):
                qp_t["scope"] = str(arguments["scope"]).strip()
            if arguments.get("limit") is not None:
                qp_t["limit"] = arguments["limit"]
            st, data = await dispatch_internal(rt, orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_t)
        elif act == "blockers":
            if "collab_posts_list" not in handlers:
                return tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
            qp_b: dict[str, Any] = {"blockers_only": "1"}
            if arguments.get("scope"):
                qp_b["scope"] = str(arguments["scope"]).strip()
            if arguments.get("limit") is not None:
                qp_b["limit"] = arguments["limit"]
            if "include_resolved" in arguments and arguments["include_resolved"] is not None:
                raw_ir = arguments["include_resolved"]
                if isinstance(raw_ir, bool):
                    if raw_ir:
                        qp_b["include_resolved"] = "1"
                elif str(raw_ir).strip():
                    qp_b["include_resolved"] = str(raw_ir).strip()
            st, data = await dispatch_internal(rt, orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_b)
        elif act == "resume":
            if "collab_resume" not in handlers:
                return tool_err({"ok": False, "error": "collab_resume handler not registered"})
            qp_r: dict[str, Any] = {}
            if arguments.get("scope"):
                qp_r["scope"] = str(arguments["scope"]).strip()
            if arguments.get("thread_id"):
                qp_r["thread_id"] = str(arguments["thread_id"]).strip()
            if "stale_after_sec" in arguments and arguments["stale_after_sec"] is not None:
                raw_stale = arguments["stale_after_sec"]
                if (
                    isinstance(raw_stale, bool)
                    or not isinstance(raw_stale, (int, float))
                    or not math.isfinite(raw_stale)
                    or float(raw_stale) < 0.0
                    or float(raw_stale) > 7776000.0
                    or math.copysign(1.0, float(raw_stale)) < 0.0
                ):
                    return tool_err(
                        {
                            "ok": False,
                            "error": "Invalid 'stale_after_sec' (must be a finite number between 0 and 7776000; 0=off)",
                        }
                    )
                qp_r["stale_after_sec"] = str(float(raw_stale))
            st, data = await dispatch_internal(rt, orig_request, "collab_resume", "GET", "/v1/collab/resume", query_params=qp_r)
        elif act == "leases":
            if "collab_leases_list" not in handlers:
                return tool_err({"ok": False, "error": "collab_leases_list handler not registered"})
            qp_l = {"include_expired": "1"} if arguments.get("include_expired") else {}
            st, data = await dispatch_internal(rt, orig_request, "collab_leases_list", "GET", "/v1/collab/leases", query_params=qp_l or None)
        elif act == "post":
            if eff_ro:
                return tool_err({"ok": False, "error": "Gateway is in read-only mode (collab_board action='post' disabled)"})
            if "collab_posts_create" not in handlers:
                return tool_err({"ok": False, "error": "collab_posts_create handler not registered"})
            body_p = {
                k: arguments[k]
                for k in ("body", "scope", "thread_id", "kind", "to_author", "refs", "worktree_path", "branch", "ttl_hours", "structured", "require_structured")
                if k in arguments and arguments[k] is not None
            }
            st, data = await dispatch_internal(rt, orig_request, "collab_posts_create", "POST", "/v1/collab/posts", json_body=body_p)
        elif act == "claim_lease":
            if eff_ro:
                return tool_err({"ok": False, "error": "Gateway is in read-only mode (collab_board action='claim_lease' disabled)"})
            if "collab_leases_claim" not in handlers:
                return tool_err({"ok": False, "error": "collab_leases_claim handler not registered"})
            body_cl = {
                k: arguments[k]
                for k in ("paths", "ttl_sec", "thread_id", "worktree_path", "note", "takeover")
                if k in arguments and arguments[k] is not None
            }
            st, data = await dispatch_internal(rt, orig_request, "collab_leases_claim", "POST", "/v1/collab/leases", json_body=body_cl)
        elif act == "release_lease":
            if eff_ro:
                return tool_err({"ok": False, "error": "Gateway is in read-only mode (collab_board action='release_lease' disabled)"})
            if "collab_leases_release" not in handlers:
                return tool_err({"ok": False, "error": "collab_leases_release handler not registered"})
            body_rl = {
                k: arguments[k]
                for k in ("lease_id", "paths", "all_mine")
                if k in arguments and arguments[k] is not None
            }
            st, data = await dispatch_internal(rt, orig_request, "collab_leases_release", "POST", "/v1/collab/leases/release", json_body=body_rl)
        elif act == "dag_list":
            if "collab_posts_list" not in handlers:
                return tool_err({"ok": False, "error": "collab_posts_list handler not registered"})
            qp_dl: dict[str, Any] = {"dag_only": "1"}
            for k in ("batch_id", "task_id", "scope"):
                if arguments.get(k):
                    qp_dl[k] = str(arguments[k]).strip()
            st, data = await dispatch_internal(rt, orig_request, "collab_posts_list", "GET", "/v1/collab/posts", query_params=qp_dl)
        elif act in ("dag_plan", "dag_claim", "dag_submit", "dag_ask"):
            if eff_ro:
                return tool_err({"ok": False, "error": f"Gateway is in read-only mode (collab_board action={act!r} disabled)"})
            if "collab_posts_create" not in handlers:
                return tool_err({"ok": False, "error": "collab_posts_create handler not registered"})
            body_dag: dict[str, Any] = {"dag_op": act}
            for k in ("title", "body", "scope", "batch_id", "task_id", "repo_hint", "tasks", "changes", "to_author", "refs"):
                if k in arguments and arguments[k] is not None:
                    body_dag[k] = arguments[k]
            st, data = await dispatch_internal(rt, orig_request, "collab_posts_create", "POST", "/v1/collab/posts", json_body=body_dag)
        else:
            return tool_err(
                {
                    "ok": False,
                    "error": (
                        f"Invalid collab_board action: {act!r} "
                        "(expected read, post, resume, threads, blockers, claim_lease, release_lease, leases, "
                        "dag_list, dag_plan, dag_claim, dag_submit, or dag_ask)"
                    ),
                }
            )
    else:
        if rt.mcp_hub is not None:
            call_args = dict(arguments)
            if name == "mcp_hub_search" and "include_schema" in call_args:
                if call_args["include_schema"] is not None:
                    call_args["include_schema"] = bool(call_args["include_schema"])
            emit_sc = _should_emit_native_structured_content(orig_request, rt=rt)
            bridge_fn = getattr(rt.mcp_hub, "handle_meta_or_bridged_call", None)
            if callable(bridge_fn):
                bridge_kwargs: dict[str, Any] = {"read_only": eff_ro, "writes_paused": eff_paused}
                try:
                    sig = inspect.signature(bridge_fn)
                    if "include_structured_content" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        bridge_kwargs["include_structured_content"] = emit_sc
                except (TypeError, ValueError):
                    pass
                res = bridge_fn(name, call_args, **bridge_kwargs)
                if inspect.isawaitable(res):
                    res = await res
                if isinstance(res, tuple) and len(res) == 2:
                    handled, bridged_res = res
                    if handled:
                        if isinstance(bridged_res, dict):
                            out_res = dict(bridged_res)
                            raw_blocks = out_res.get("content")
                            if not isinstance(raw_blocks, list):
                                out_res["content"] = [{"type": "text", "text": _compact_json(out_res)}]
                            elif not raw_blocks:
                                fallback_obj = (
                                    out_res["structuredContent"]
                                    if "structuredContent" in out_res
                                    else {"ok": not bool(out_res.get("isError"))}
                                )
                                out_res["content"] = [{"type": "text", "text": _compact_json(fallback_obj)}]
                            out_res.setdefault("isError", False)
                            if _should_coalesce_text_blocks(orig_request):
                                out_res = _coalesce_result_text_blocks(out_res)
                            emit_tool_metrics(rt, name, out_res, None)
                            return out_res
                        return tool_err({"ok": False, "error": f"Invalid bridged result for tool: {name}"})
            elif name == "mcp_hub_search":
                search_fn = getattr(rt.mcp_hub, "search_tools", None)
                if callable(search_fn):
                    sres = search_fn(
                        query=str(call_args.get("query") or ""),
                        server=str(call_args.get("server") or ""),
                        limit=int(call_args.get("limit", 25) or 25),
                        read_only=eff_ro,
                        include_schema=bool(call_args.get("include_schema", False)),
                    )
                    if inspect.isawaitable(sres):
                        sres = await sres
                    if isinstance(sres, dict):
                        if isinstance(sres.get("content"), list):
                            out_res = dict(sres)
                            out_res.setdefault("isError", False)
                            if _should_coalesce_text_blocks(orig_request):
                                out_res = _coalesce_result_text_blocks(out_res)
                            emit_tool_metrics(rt, name, out_res, None)
                            return out_res
                        out_res = {
                            "content": [{"type": "text", "text": _compact_json(sres)}],
                            "isError": False,
                        }
                        if emit_sc:
                            out_res["structuredContent"] = sres
                        emit_tool_metrics(rt, name, out_res, None)
                        return out_res
        return tool_err({"ok": False, "error": f"Unknown tool: {name}"})

    is_err = st >= 400 or (data.get("ok") is False)
    text = _compact_json(data)
    content_blocks: list[dict[str, Any]] = [{"type": "text", "text": text}]
    if extra_content_blocks:
        content_blocks.extend(extra_content_blocks)
    res_out: dict[str, Any] = {
        "content": content_blocks,
        "isError": is_err,
    }
    if not is_err and _should_emit_native_structured_content(orig_request, rt=rt):
        res_out["structuredContent"] = data
    emit_tool_metrics(rt, name, res_out, data)
    return res_out


async def handle_jsonrpc_message(
    rt: MCPServerRuntime,
    orig_request: Request,
    msg: Any,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        req_id = msg.get("id") if isinstance(msg, dict) else None
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}}, None, None

    method = msg["method"]
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    has_id = "id" in msg
    req_id = msg.get("id")

    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None, None, None

    if method == "ping":
        return ({"jsonrpc": "2.0", "id": req_id, "result": {}} if has_id else None), None, None

    if method == "initialize":
        req_ver = str(params.get("protocolVersion") or "").strip()
        neg_ver = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else SUPPORTED_MCP_VERSIONS[0]
        session_id = f"lagk_mcp_{secrets.token_hex(16)}"
        rt.remember_issued_session(session_id)
        rt.remember_session_client_name(orig_request, session_id, params)
        _remember_session_protocol_version(rt, orig_request, session_id, neg_ver)
        st = await rt.run_in_fast_executor(_read_mcp_state, rt, False)
        eff_profile = resolve_mcp_effective_profile(rt, orig_request, st)
        ep_path = str(getattr(getattr(orig_request, "state", None), "mcp_endpoint_path", "/mcp") or "/mcp")
        resolved_base = _resolve_public_base_url(
            orig_request,
            public_url=str(st.get("public_url") or ""),
            bind_port=rt.bind_port,
            trusted_proxy_hops=rt.trusted_proxy_hops,
        )
        server_info = build_mcp_server_info(
            name=MCP_SERVER_NAME,
            version=MCP_SERVER_VERSION,
            protocol_version=neg_ver,
            public_origin=resolved_base,
        )
        result = {
            "protocolVersion": neg_ver,
            "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": server_info,
            "instructions": build_initialize_instructions(
                rt, st, effective_profile=eff_profile, endpoint_path=ep_path
            ),
        }
        return ({"jsonrpc": "2.0", "id": req_id, "result": result} if has_id else None), session_id, neg_ver

    if method == "tools/list":
        st = _read_mcp_state(rt, True)
        eff_profile = resolve_mcp_effective_profile(rt, orig_request, st)
        eff_defs = build_effective_tool_defs(rt, st, effective_profile=eff_profile)
        return ({"jsonrpc": "2.0", "id": req_id, "result": {"tools": eff_defs}} if has_id else None), None, None

    if method == "tools/call":
        tname = str(params.get("name") or "").strip()
        targs = params.get("arguments")
        if targs is None:
            targs = {}
        if not tname or not isinstance(targs, dict):
            err = {"code": -32602, "message": "tools/call requires string 'name' and object 'arguments'"}
            return ({"jsonrpc": "2.0", "id": req_id, "error": err} if has_id else None), None, None
        tool_res = await call_mcp_tool(rt, orig_request, tname, targs)
        return ({"jsonrpc": "2.0", "id": req_id, "result": tool_res} if has_id else None), None, None

    return (
        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        if has_id
        else None
    ), None, None
