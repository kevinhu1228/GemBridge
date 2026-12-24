# Pairing GemBridge with xAI Grok & OpenAI-Compatible MCP Clients

This guide documents verified ways to pair **GemBridge** with **xAI Grok** (via xAI's Responses API remote MCP tools, Grok Build, or local coding agents configured with xAI models) without exposing unchecked host access or modifying your main Git branch directly.

Before connecting any cloud or autonomous client, review [`SECURITY-AND-LIMITS.md`](SECURITY-AND-LIMITS.md) and [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md).

## 1. Streamable HTTP `/mcp` and `/mcp/ro` Compatibility

GemBridge exposes two standard MCP Streamable HTTP endpoints (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) with deterministic UTF-8 `identity` framing (both `/mcp` and `/mcp/ro` are excluded from gzip buffering behind Tailscale Funnel, `cloudflared`, and custom HTTPS proxies):

| Endpoint | Effective Profile | Recommended Use |
| :--- | :--- | :--- |
| `https://<YOUR-HOST>/mcp/ro` | Hard-clamped `readonly` (15 tools) | Start here for architecture audits, live `git diff` review, log inspection, and `collab_board` read/resume checks regardless of your global `/ui` profile. |
| `https://<YOUR-HOST>/mcp` | Follows live `/ui` profile (`power`, `standard`, or `readonly`) | Workspace edits (`files_patch` with pre-mutation snapshots), allowlisted dev runners, and `collab_board(action="dag_plan")` task submission. |

Start GemBridge over HTTPS (Tailscale Funnel, `cloudflared`, or `--public-url`):

```bash
# Least-privilege read-only audit start
uvx gembridge up --workspace /path/to/your/repo --read-only

# Standard mode (workspace edits + 10 allowlisted dev runners, no arbitrary shell)
uvx gembridge up --workspace /path/to/your/repo --standard
```

### Authentication Modes

GemBridge accepts two authentication paths on `/mcp` and `/mcp/ro`:

1. **OAuth 2.1 (PKCE S256 + RFC 7591 Dynamic Client Registration)**: For browser/web/IDE MCP clients that support OAuth discovery (`/.well-known/oauth-protected-resource`), generate a 2-minute single-use pairing code in `http://127.0.0.1:8787/ui` or via CLI:
   ```bash
   gembridge pair --read-only       # Cap this client grant to readonly
   gembridge pair --profile standard # Cap this client grant to standard
   ```
2. **Bearer Token (`Authorization: Bearer <TASK_GATEWAY_TOKEN>`)**: For programmatic clients such as xAI's OpenAI-compatible Responses API remote MCP tool configuration or local CLI/IDE configs. Keep `TASK_GATEWAY_TOKEN` strictly in local environment variables (`gembridge token` copies it to your clipboard without printing it) and never embed it in prompts, source files, or committed configs.

### Connecting from xAI Responses API (Remote MCP) or OpenAI-Compatible Agents

Any client supporting remote Streamable HTTP MCP servers with Bearer auth can attach `/mcp/ro` (read-only) or `/mcp`:

```python
import os
from openai import OpenAI

client = OpenAI(
    api_key=os.environ["XAI_API_KEY"],
    base_url="https://api.x.ai/v1",
)

response = client.responses.create(
    model="grok-4",
    input="Inspect the workspace layout and summarize uncommitted git changes.",
    tools=[
        {
            "type": "mcp",
            "server_label": "gembridge_ro",
            "server_url": "https://YOUR-HOST/mcp/ro",
            "authorization": os.environ["TASK_GATEWAY_TOKEN"],
        }
    ],
)
print(response.output_text)
```

For local coding agents running Grok models (such as **OpenCode**, **Cursor**, or **VS Code**), use the standard Streamable HTTP MCP snippets in [`README.md`](../README.md) pointing at `https://YOUR-HOST/mcp` (or `http://127.0.0.1:8787/mcp` on loopback).

## 2. Isolated Git Worktree Collaboration & Human-Gated Merge

Instead of letting a remote model mutate your main checkout directly, pair Grok's planning and review pass with GemBridge's **Collaboration Cockpit** (`gateway/collab_dag.py` and `gateway/collab_runner.py`):

1. **Plan & Submit from Grok over `/mcp`**:
   - Grok inspects the live workspace (`workspace_spec`, `files_search_batch`, `files_read_batch`, `exec_tool(tool="git", args=["diff"])`) and submits a structured DAG plan via `collab_board(action="dag_plan", title="...", repo_hint=".", tasks=[...])`, or checks active progress via `collab_board(action="resume")` and `collab_board(action="dag_list")` (both available even over `/mcp/ro`).
2. **Zero-Trust Approval Gate in Loopback `/ui`**:
   - Remote non-human DAG plans enter `pending_approval` and cannot create local worktrees or merge into your repository until you explicitly approve them in the loopback-only console at `http://127.0.0.1:8787/ui` (which returns `404` on any proxy/tunnel request).
3. **Isolated Worktree Execution (`gembridge/<task_id>`)**:
   - Approved tasks execute inside isolated Git worktrees (`gembridge/<task_id>`). If your main repo has uncommitted changes, GemBridge snapshots a baseline mirror so workers edit against live state while objective diffs isolate only the worker's net changes.
   - Built-in local headless CLI runners cover `codex`, `claude-code`, `gemini-cli`, `antigravity` (`agy`), and `opencode`, alongside zero-CLI inline patches (`changes`).
   - **Optional Custom Stdio MCP Patch Worker (`<LAGK_HOME>/collab_workers.json`)**: If you wrap an xAI/Grok code-patch tool as a local stdio MCP server, register it in `<LAGK_HOME>/collab_workers.json` to run inside isolated worktrees with GemBridge's 1-turn local `verify_cmd` self-healing loop:
     ```json
     {
       "workers": [
         {
           "id": "grok-mcp-worker",
           "label": "Grok MCP Patch Worker",
           "quota_tag": "xAI API",
           "command": "python",
           "args": ["/path/to/your_grok_stdio_mcp.py"],
           "tool": "generate_patch",
           "prompt_arg": "prompt",
           "reply_field": "reply"
         }
       ]
     }
     ```
4. **Independent Cross-Review, 3-Way Merge & Rollback**:
   - GemBridge runs objective verification and independent peer review against the isolated worktree diff before you click **Merge** (3-way `git merge-file` preserving `CRLF`/`LF` and pausing cleanly on conflicts) or **Discard**.
   - Every direct workspace edit also records pre-mutation snapshots with 1-click diff rollback, and toggling **Pause writes** in `/ui` immediately rejects remote mutations with `423 Locked`.

## 3. Optional OpenAI-Compatible Vision Fallback with xAI

`files_read_image` and 1-RTT `return_images` return standard MCP `ImageContent` blocks. If you connect a text-only MCP host that drops `ImageContent`, GemBridge's zero-dependency vision bridge (`gateway/vision_bridge.py`) supports any OpenAI-compatible multimodal `/chat/completions` endpoint, including `https://api.x.ai/v1`.

Configure it in `/ui -> Workspace -> Image vision fallback` or `<LAGK_HOME>/gateway.env`:

```dotenv
TASK_GATEWAY_VISION_PROVIDER=openai
TASK_GATEWAY_VISION_BASE_URL=https://api.x.ai/v1
TASK_GATEWAY_VISION_MODEL=<YOUR_XAI_VISION_MODEL>
TASK_GATEWAY_VISION_API_KEY=<YOUR_XAI_API_KEY>
TASK_GATEWAY_VISION_AUTO=1
```

Details verified in `gateway/vision_bridge.py`:

- Disabled by default (`TASK_GATEWAY_VISION_PROVIDER=off`, zero outbound network calls).
- Sends `Authorization: Bearer <key>` with HTTP redirects disabled (`_NoRedirectHandler`) so credentials cannot be forwarded across hosts.
- Keeps API keys strictly in local `gateway.env` and redacts them from logs and tool outputs.
- For zero-API-key text extraction, use `TASK_GATEWAY_VISION_PROVIDER=ocr` (or pass `ocr=true` / `image_ocr=true`) to run offline OS OCR (`Windows.Media.Ocr`, macOS Apple `Vision`, or Linux `tesseract`).

## 4. Security Boundaries

Connecting xAI Grok or any remote client preserves all server-side guardrails documented in [`SECURITY-AND-LIMITS.md`](SECURITY-AND-LIMITS.md):

- **PathJail**: Blocks `.env`, `.ssh`, private keys, OS core directories, protected local control ports, and `~/.local-agent-gateway`.
- **Positive CLI Flag Allowlists**: Enforces exact full-spelling per-subcommand flag allowlists on `git` and dev runners in `readonly` and `standard` profiles.
- **32-Pattern Secret Redaction**: Scrubs tokens, API keys, cookies, and `Authorization` headers across tool outputs and logs.
- **Instant Kill Switch**: Toggle **Pause writes** (`423 Locked`) in `/ui` or run `gembridge rotate-token` at any time.
