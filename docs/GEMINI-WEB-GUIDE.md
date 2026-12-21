# Gemini Web & Gemini Apps Guide

This guide covers connecting **Gemini Web** (`gemini.google.com`) to GemBridge, activating your connector reliably, running the **Gemini Web <-> Local Coding Agent** handoff workflow, using 1-RTT tool speedups, reducing confirmation cards, and handling `ImageContent` stripping.

Before running scheduled, unattended, or high-frequency workloads, read [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md) and [`SECURITY-AND-LIMITS.md`](SECURITY-AND-LIMITS.md).

## 1. Activating the Connector (`@Gembridge` Pitfall)

Seeing `Live schema N / N tools` in Gemini Developer Mode means OAuth 2.1 and `/mcp` are already connected, **but Gemini Web does not automatically attach custom MCP connectors to existing chats or plain prompts**.

1. Open a **new chat** in Gemini Web.
2. Explicitly invoke **`@Gembridge`** (matching the exact connector name you configured) in the prompt box, or enable the connector inside a custom Gem. Example:
   ```text
   @Gembridge call workspace_spec and files_list to inspect my local workspace
   ```
3. Verify tool calls reach your machine by comparing Gemini Developer Mode's **Event log** tab against your local `http://127.0.0.1:8787/ui` activity log.

**If reads succeed while writes fail**: check `http://127.0.0.1:8787/ui` to confirm:

- Your security profile is **Power** or **Standard** (not **Read-Only**), you are not in **Pure MCP Hub Router** (`hub_only`) mode for local file calls, and you did not connect to `/mcp/ro` or authorize with a `--read-only` pairing code.
- **Pause writes** in the top bar is OFF.

## 2. Gemini Web <-> Local Coding Agent Zero-Loss Handoff

GemBridge turns **Gemini Web** (or Claude Web) and a local coding agent (**Claude Code**, **Codex CLI**, **OpenCode**, **Cursor**, or **Antigravity**) into a coordinated two-stage engineering workflow over one shared SQLite WAL state board (`collab_board`):

1. **Architect & Plan in Gemini Web**: Start a `@Gembridge` chat to inspect live repository structure (`workspace_spec`, `files_search_batch`, `files_read_batch`), explore trade-offs, and record a structured handoff item (`kind="handoff"`, including goal, decisions, target files, and verification commands) on `collab_board` (or post a human overseer directive directly in `http://127.0.0.1:8787/ui` -> **Memory & Board**).
2. **Execute in Your Local Coding Agent**: Connect Claude Code, Codex CLI, OpenCode, Cursor, or Antigravity to the same gateway (or workspace): the local agent calls `collab_board(action="resume")` (and claims advisory file leases as needed), edits across multiple files, runs full local test/build suites, and posts completion evidence back to `collab_board`.
3. **Independent Live-Diff Verification in Gemini Web**: Ask `@Gembridge` in Gemini Web to review the latest `collab_board` update. Instead of relying solely on the coding agent's summary text, Gemini Web inspects your live uncommitted working tree directly via `collab_board`, `exec_tool(tool="git", args=["status", "--short"])`, and `exec_tool(tool="git", args=["diff"])` (even over `/mcp/ro` read-only access) to verify edge cases before you commit.

## 3. 1-RTT Speedups for Cloud Web Latency

Every browser-to-local MCP roundtrip pays cloud reasoning and HTTPS tunnel latency. GemBridge eliminates redundant turns with two built-in 1-RTT primitives:

### Sequential MCP Hub Batching (`mcp_hub_call(calls=[...])`)

When orchestrating multi-step bridged workflows (for example, navigating, waiting, and snapshotting in `playwright` or `chrome-devtools`, or querying multiple remote MCP Hub servers), pass `calls=[...]` to `mcp_hub_call` (or `mcp_hub_call_ro`):

- **1 to 8 sequential steps in 1 roundtrip**: `calls=[{"server": "playwright", "tool": "browser_navigate", "arguments": {...}}, {"server": "playwright", "tool": "browser_snapshot", "arguments": {}}]` (`stop_on_error=true` by default).
- **Fail-closed pre-validation**: Every step in `calls` is validated against `readonly`, `/mcp/ro`, and **Pause writes** (`423 Locked`) *before* step 0 starts any cold server.
- **Shared `<= 45s` cumulative budget**: The entire batch shares a hard `45.0s` wall-clock ceiling (passing remaining budget down to each step) so multi-step calls never stall for minutes or trigger Cloudflare `524` gateway timeouts.
- **Auto-stop on async job promotion**: If step `i` exceeds the synchronous Hub grace window and auto-promotes to a background `hub_*` job (`promoted_to_async: true`), GemBridge immediately halts subsequent steps (`stopped_early: true`) and returns the `job_id` so the model can poll `job_status` cleanly before continuing.

### 1-RTT Visual Readback (`return_images` & `image_ocr`)

`files_patch` and `shell_exec` accept optional `return_images` (`1..4` workspace image paths, up to `4 MiB` each) and `image_ocr` (`true`/`false`):

- After a patch/verify command or local render script (such as a chart, diagram, or headless browser screenshot) exits `0`, GemBridge reads and attaches the requested images in the **same tool response**, saving an extra `files_read_image` turn.
- If the primary patch, `verify` check, or shell command fails (non-zero exit), visual readback is skipped automatically so stale screenshots are never mistaken for fresh output.
- All PathJail checks, `4 MiB` size caps, and configured **Vision fallback / offline OS OCR** descriptions apply identically to `return_images`.
- **No auto-delete footgun**: GemBridge intentionally omits any `cleanup_paths` file-deletion parameter on visual readback so model hallucinations cannot delete workspace files as a side effect.

## 4. Reducing Repeated "Allow" Confirmation Cards (2 Steps)

### Step 1: Set `Read only` to `Always allow` (Recommended)

1. Open [https://gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors).
2. Select your **GemBridge** connector and open **Available actions**.
3. Change **Read only** from the default **Always ask** to **Always allow**.

### Chat Mode vs Task Mode

- **Task mode**: Preferred for multi-step coding runs because it avoids most inline confirmation pauses across sequential tool calls.
- **Chat mode**: Preferred when you want manual control over `Low / Medium / High` thinking depth.

### Step 2: Optional Read-Only Tool Hints (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=1`)

By default (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=0`), write and shell tools advertise mutating MCP annotations so Gemini Web asks for approval before edits or shell commands.

If you explicitly want write and shell tools grouped under **Read only** as well:

- Enable **Read-only tool hints** under `/ui -> Workspace`, or set `TASK_GATEWAY_MCP_READONLY_HINTS_ALL=1` in `gateway.env`.
- All server-side guardrails (workspace path jail, pre-mutation snapshots/rollback, security profile enforcement, secret redaction, and `Pause writes`) remain 100% enforced.
- Review [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md) before enabling, as suppressing client-side confirmation prompts changes your prompt-injection and provider-policy risk trade-off. Note also that Google-side dynamic security checks may still prompt in some Chat sessions.
- For guaranteed client-controlled auto-approval, connect via a local IDE/CLI client (Claude Code, Codex CLI, OpenCode, Cursor, VS Code, or Gemini CLI) to the same `/mcp` endpoint.

## 5. Multimodal `ImageContent` Note & Built-In Vision Fallback

`files_read_image` (and `return_images` on `files_patch` / `shell_exec`, plus bridged MCP Hub screenshot tools) returns standard MCP `ImageContent` blocks, which work natively in Claude Web, Cursor, Claude Code, and Antigravity.

**Gemini Web (`gemini.google.com`) currently strips non-text `ImageContent` blocks from custom MCP tool results before passing them to the model.** GemBridge keeps standard `ImageContent` intact (so it works automatically once Google enables image forwarding) and provides four practical options with zero extra Python dependencies:

1. **Built-in zero-dependency vision fallback (recommended for automated UI vision)**: Default **OFF** (`TASK_GATEWAY_VISION_PROVIDER=off`, zero outbound calls). Open `http://127.0.0.1:8787/ui` -> **Workspace** -> **Image vision fallback** -> **Configure...** (or set `TASK_GATEWAY_VISION_*` in `gateway.env`; see [`CONFIGURATION.md`](CONFIGURATION.md)) to attach either a local **Ollama / LM Studio** vision model (`openai`-compatible) or the **Gemini REST API** (`gemini-2.5-flash`). Once enabled, `files_read_image` and `return_images` automatically append a structured `vision_description` inside the text block so Gemini Web can inspect UI layouts, shapes, colors, and text directly. API keys stay strictly in local `gateway.env` and are redacted from all logs and outputs.
2. **Built-in zero-API-key offline OS OCR**: Pass `ocr=true` to `files_read_image` or `image_ocr=true` alongside `return_images` (or set the vision backend to **Built-in OS offline OCR** in `/ui`) to extract visible text locally using `Windows.Media.Ocr` (Windows 10/11), Apple `Vision` (macOS), or `tesseract` (Linux) with no API key and zero outbound network traffic.
3. **Interactive debugging (zero setup)**: Paste or drag local screenshots directly into the Gemini Web chat input (native multimodal attachment), while letting GemBridge handle repository search, edits, and tests.
4. **External vision MCP via Local MCP Hub**: Attach a standalone vision bridge such as [`mcp-vision-bridge`](https://github.com/KuaaMU/mcp-vision-bridge) in `/ui` -> **MCP Hub** -> **+ Add manually** -> **Paste JSON / JSONC** (`VISION_NO_SYNC: "1"`).

## 6. Long Chats, Compaction & Context Deduplication

### Mid-Chat Connector Drop After Context Compaction

In long Gemini Web threads, sending one or more plain-text turns without `@Gembridge` (or tool calls) right after context compaction can cause Gemini Web to detach the custom MCP connector for the remainder of that chat. Re-mentioning `@Gembridge` in the same thread will not trigger a new `/mcp` handshake.

- **Workaround**: Open a **new chat** and invoke `@Gembridge` to reconnect immediately (calling `collab_board(action="resume")` to carry shared context forward), avoid back-to-back plain-text turns right after compaction, and keep multi-step sessions scoped to focused chats.

### Ephemeral Sessions & Opt-In Ambient Context Deduplication

Gemini Web rotates ephemeral `mcp-session-id` values across turns and parallel tool bursts without sending a stable conversation/chat ID.

- **Default (`TASK_GATEWAY_AUTO_LOAD_CONTEXT=off`)**: Explicit `workspace_spec(include=["docs", "skills"])` works cleanly on demand with zero redundant ambient re-injection.
- **When opt-in auto-load is enabled (`auto` or `on`, Experimental)**: GemBridge deduplicates unchanged `AGENTS.md` / rule deliveries across ephemeral Web-AI sessions within a principal + profile TTL window (`TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC`, default `600` seconds; see [`CONFIGURATION.md`](CONFIGURATION.md)). Rule file edits (`etag` change) re-deliver immediately; within the TTL window, a second concurrent chat on the same repo or a post-compaction turn skips automatic re-injection unless you call `workspace_spec(include=["docs", "skills"])`, pass `include_rules=true` (when auto-load is enabled), or lower/disable the TTL (`0`).

## 7. FAQ: Official Gemini Desktop App vs. GemBridge

**If Google offers an official Gemini Windows / macOS desktop app (or GitHub web integration), why use GemBridge?**

They solve complementary problems:

- **Live uncommitted working tree & real local runners**: Cloud GitHub integrations only see committed remote branches, and consumer desktop chat overlays focus on screen/file attachments. GemBridge operates directly on your dirty local working tree (`git diff`), runs real local test and build suites (`pytest`, `npm_test`, `cargo_check`, persistent dev servers), and creates automatic pre-mutation file snapshots with 1-click diff rollback.
- **Cross-vendor Web-AI <-> Local Coding Agent handoff**: GemBridge is vendor-neutral. Gemini Web, Claude Web, Meta Muse, Claude Code, Codex CLI, OpenCode, Cursor, and Antigravity can all share the same local `/mcp` endpoint, SQLite `memory_manage` store, and `collab_board` handoff cards.
- **Multi-machine MCP Hub & Pure Hub Router mode**: GemBridge aggregates local `stdio` MCPs and remote HTTPS/Tailscale MCP servers (such as a Linux GPU workstation, NAS, or VPS) behind one OAuth 2.1 endpoint, and can run in 1-click folderless **Pure MCP Hub Router** mode when you do not want to expose any local directory.
- **Defense-in-depth & universal account/OS support**: GemBridge runs anywhere Python 3.11+ runs (Windows, macOS, headless Linux/WSL) and works in any browser across consumer and Google Workspace accounts, while enforcing PathJail secret exclusions, positive CLI flag allowlists, 32-pattern secret redaction, `/mcp/ro` read-only clamping, and an instant `423 Locked` **Pause writes** switch.

## 8. Plain-HTTP Gemini Scheduled Tasks (`local-architect` Skill) & macOS Local MCP

- **Plain-HTTP Scheduled Tasks (`local-architect`)**: Generating `~/.local-agent-gateway/generated/local-architect-skill.md` via `python init.py --workspace /path/to/your/code` is a source-checkout workflow (the PyPI wheel does not write `generated/`). You can also copy [`templates/local-architect-skill.tmpl.md`](../templates/local-architect-skill.tmpl.md) directly, import it as a skill named `local-architect`, and provide your gateway token privately in chat (never inside the skill body). Keep scheduled tasks rare, short, and read-only whenever possible; see [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md).
- **Gemini macOS App (Local MCP)**: For the **Gemini macOS app** with a **Local MCP** connector, follow [`examples/gemini-macos/README.md`](../examples/gemini-macos/README.md) to bridge over loopback without a public HTTPS tunnel.
