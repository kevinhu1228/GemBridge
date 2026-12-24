# GemBridge Configuration Reference

GemBridge loads settings with strict precedence:

1. Process environment variables
2. `<LAGK_HOME>/gateway.env` (default `~/.local-agent-gateway/gateway.env`, or `LAGK_ENV_FILE`)
3. Repository `gateway.env` (source checkouts)
4. Built-in safe defaults

Changes made in `/ui` update live `RuntimeConfig` immediately without restarting and persist allowed keys to `gateway.env` with owner-only permissions. Never commit `gateway.env` or paste `TASK_GATEWAY_TOKEN` into reusable prompt or skill files. For hard architectural caps and security invariants, see [`SECURITY-AND-LIMITS.md`](SECURITY-AND-LIMITS.md).

## Home & File Overrides

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LAGK_HOME` | `~/.local-agent-gateway` | Control-plane directory for `gateway.env`, SQLite state, checkpoints, and logs. |
| `LAGK_ENV_FILE` | `<LAGK_HOME>/gateway.env` | Explicit path to the environment file. |

## Core Gateway, Network & `/ui`

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TASK_GATEWAY_TOKEN` | *(auto-generated)* | Master Bearer secret (64-hex generated on first run; minimum 32 chars and 12 distinct chars; rejects placeholders). Rotate with `gembridge rotate-token`. |
| `TASK_GATEWAY_WORKSPACE_ROOT` | Current working directory | Primary local repository directory exposed to MCP/REST tools (`LSM_WORKSPACE_ROOT` supported as fallback). Preserved in `gateway.env` when toggling Pure MCP Hub Router mode (`TASK_GATEWAY_HUB_ONLY=1`) so switching back restores it seamlessly. |
| `TASK_GATEWAY_HUB_ONLY` | `0` | Pure MCP Hub Router mode (`0` / `1`; also selectable in 1 click via **"Skip folder (use as MCP Hub router only)"** in `/ui` Setup Wizard, `/ui -> Workspace`, or `--hub-only` / `--no-hub-only`). When `1`, isolates runtime `workspace_root` to an auto-created empty `0700` directory (`<LAGK_HOME>/hub_empty_workspace`, never `<LAGK_HOME>`), exposes configured MCP Hub servers plus `job_status`/`job_list`/`job_cancel` (read-only clamped on `/mcp/ro` and `readonly`), and disables local workspace `/v1/*` and `POST /jobs` endpoints post-auth (`403`, `code: "hub_only"`). Reversible anytime by attaching or restoring a folder in `/ui`. |
| `TASK_GATEWAY_EXTRA_ROOTS` | *(empty)* | Semicolon-separated named mounts (`docs:ro=/path/to/docs;libs:rw=/path/to/libs`), accessible as `@docs/...` and `@libs/...` with per-mount `ro`/`rw` controls. |
| `TASK_GATEWAY_PORT` | `8787` | Local bind port (`1024..65535`). |
| `TASK_GATEWAY_BIND_HOST` | `127.0.0.1` | Bind host (`0.0.0.0` automatically when `TASK_GATEWAY_UI_ALLOW_LAN=1`). |
| `TASK_GATEWAY_PUBLIC_URL` | *(empty)* | Custom HTTPS root origin behind your own reverse proxy (e.g. `https://mcp.example.com`, no subpath). See [`custom-reverse-proxy.md`](custom-reverse-proxy.md). |
| `TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC` | `45` | Automatic multi-ingress warm keepalive interval in seconds (`15..600`; `0` disables) when exposing a Tailscale Funnel `https://<node>.<tailnet>.ts.net` origin. Resolves public Funnel ingress IPs via DoH (bypassing local MagicDNS `100.64.0.0/10`) and sends unauthenticated SNI `HEAD /health` probes so WireGuard sessions and symmetric-NAT UDP mappings never go cold. |
| `TASK_GATEWAY_TRUSTED_PROXY_HOPS` | `1` | Number of trusted reverse-proxy hops (`0..10`) for client IP extraction. |
| `TASK_GATEWAY_UI_ALLOW_LAN` | `0` | Opt-in (`1`) token-authenticated `/ui` mode for headless Linux / private LAN / Tailscale (`--ui-lan`). Public proxy/tunnel headers still return `404`. |
| `TASK_GATEWAY_UI_ALLOWED_CIDRS` | *(RFC1918 + Tailscale)* | Comma-separated private LAN/Tailscale CIDRs allowed when `TASK_GATEWAY_UI_ALLOW_LAN=1`. |
| `TASK_GATEWAY_UI_ALLOWED_HOSTS` | *(auto)* | Comma-separated allowed `Host` headers for `--ui-lan` DNS-rebinding defense. |
| `TASK_GATEWAY_ALLOW_SETUP_UI` | `0` | Internal flag enabling loopback-only First-Run Setup Wizard at `/ui`. |
| `TASK_GATEWAY_SETUP_REQUIRED` | `0` | Marks first-run onboarding incomplete until workspace (or Hub-Only) and token setup finishes in `/ui`. |

## Security Profiles & Opt-In Guardrails

All high-privilege extensions are disabled by default until you explicitly enable them in `/ui` or `gateway.env`.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TASK_GATEWAY_SECURITY_PROFILE` | `power` | Active profile: `power` (24 tools), `standard` (22 tools, 10 allowlisted dev runners, no arbitrary shell), or `readonly` (15 read-only tools). Hot-switchable in `/ui`. |
| `TASK_GATEWAY_ALLOW_SHELL` | *(follows profile)* | Explicit shell execution override (`1`/`0`). |
| `TASK_GATEWAY_READ_ONLY` | *(follows profile)* | Explicit read-only mode override (`1`/`0`). |
| `TASK_GATEWAY_ALLOW_BROAD_ROOTS` | `0` | Opt-in (`1`) to allow mounting whole local drives or drive roots. The control directory (`~/.local-agent-gateway`), credentials (`.env`, `.ssh`, private keys), OS core folders (`C:\Windows`, `Program Files`, `/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/System`, `/Library`), and `$HOME/{.claude,.codex,.gemini,.cursor,.agents}` remain isolated. |
| `TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF` | `0` | Opt-in (`1`) exposing 1 extra tool (`desktop_handoff`, in `power`/`standard` only) to open safe `http(s)` URLs, open non-executable workspace files in the default viewer, send rate-limited notifications, and write to the clipboard. |
| `TASK_GATEWAY_ALLOW_CLIPBOARD_READ` | `0` | Separate opt-in (`1`) enabling redacted `clipboard_read` (16 KiB cap) when Desktop Handoff is enabled. |
| `TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE` | `0` | Opt-in (`1`) to apply extra write protection to nested governance/agent instruction files inside subdirectories. |
| `TASK_GATEWAY_LOCAL_HTTP_ALLOW_PORTS` | *(empty)* | Comma-separated local ports explicitly allowed for `local_http_check` (overriding default blocks on protected browser/CDP/proxy/GUI ports). |
| `TASK_GATEWAY_LOCAL_HTTP_BLOCK_PORTS` | *(empty)* | Comma-separated additional local ports to block from `local_http_check`. |

Emergency pause: toggling **Pause writes** in `/ui` immediately rejects all remote mutations with `423 Locked` without editing `gateway.env`.

## Ambient Project Rules, Trust Gate & Virtual Skills (`@skill:<id>`)

Cloud web AI clients (Gemini Web, Claude Web, ChatGPT) do not natively read nested `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` files, path-scoped `.claude/rules/` / `.cursor/rules/` / `.gemini/rules/` / `.github/instructions/` rules, or local `SKILL.md` directories. GemBridge's unified stdlib **Context Substrate** (`gateway/context_substrate.py`) bridges this with zero new MCP tools and zero `$HOME` mounting:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TASK_GATEWAY_AUTO_LOAD_CONTEXT` | `off` | Controls progressive JSON `workspace_context` delivery: `off` (default, experimental opt-in), `auto`, or `on`. When `off`, both automatic ambient `workspace_context` and `include_rules=true` are disabled (`operator_off > include_rules`), while explicit `workspace_spec(include=["docs", "skills"])` continues working on demand. Under `auto`, Web AI MCP sessions receive L0 skills index + compact root rule once per session/scope, L1 path-matched rule deltas on `files_read` / `files_read_batch` / `files_search_batch` (ETag deduplicated, auto-refreshed on edit), and L2 on-demand `SKILL.md` reads with `skill_resources` sibling discovery. Local CLI clients (Claude Code, Codex, OpenCode, Cursor, Gemini CLI) are skipped automatically in `auto` mode, and `/mcp/ro` / `readonly` stays OFF by default. |
| `TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC` | `600` | Principal + profile scoped TTL window (seconds, `0..86400`; `0` disables) for deduplicating unchanged `workspace_context` L0/L1 deliveries across ephemeral Web-AI `mcp-session-id` handshakes (such as Gemini Web rotating sessions between turns or parallel tool calls). Content edits (`etag` change) immediately re-deliver, explicit `include_rules=true` forces re-delivery when auto-load is enabled, and stateful local MCP clients continue using strict `mcp-session-id` keying. Because Web AI clients do not send a chat ID, a second concurrent chat or post-compaction turn within the TTL window skips automatic re-injection unless `workspace_spec(include=["docs", "skills"])` or `include_rules=true` is called. |
| `TASK_GATEWAY_TRUSTED_RULE_ROOTS` | *(auto single-repo)* | Smart-Default Trust Gate allowlist of trusted rule roots. A single-project workspace is trusted automatically; multi-repo parent folders, `@mounts`, and newly cloned sub-repos emit safe path-only metadata (`trust_required: true`) until you click **Trust current workspace** (or add a folder) in `/ui -> Workspace`, preventing zero-click indirect prompt injection. |
| `TASK_GATEWAY_SKILL_ROOTS` | *(off / empty)* | Read-only virtual skill namespace exposed as `@skill:<id>/SKILL.md` on `files_read` / `files_list` / `files_outline`. Enable detected workstation presets (`agents`, `codex`, `claude`, `gemini`, `gemini_config`, `cursor`) or custom directories in `/ui -> Workspace` without mounting `$HOME` or exposing `~/.claude` / `~/.gemini` credentials. Repository skills never overwrite workstation skills. |

## Vision Fallback & Offline OS OCR

`files_read_image` (and 1-RTT `return_images` on `files_patch` / `shell_exec`) returns standard MCP `ImageContent` blocks by default. For clients that strip `ImageContent` (such as Gemini Web; see [`GEMINI-WEB-GUIDE.md`](GEMINI-WEB-GUIDE.md)), GemBridge provides zero-dependency opt-in vision description and offline OS OCR:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TASK_GATEWAY_VISION_PROVIDER` | `off` | Vision fallback backend: `off` (zero outbound calls), `openai` (local Ollama / LM Studio or OpenAI-compatible endpoint), `gemini` (Gemini REST API), or `ocr` (offline OS OCR via `Windows.Media.Ocr`, macOS Apple `Vision`, or Linux `tesseract`). |
| `TASK_GATEWAY_VISION_BASE_URL` | *(provider default)* | API base URL (`http://127.0.0.1:11434/v1` for `openai`, `https://generativelanguage.googleapis.com/v1beta` for `gemini`). |
| `TASK_GATEWAY_VISION_MODEL` | *(provider default)* | Vision model name (e.g. `gemini-2.5-flash` for `gemini`, or your local Ollama/LM Studio vision model ID). |
| `TASK_GATEWAY_VISION_API_KEY` | *(empty)* | API key for cloud vision providers. Stored strictly in local `gateway.env`, sent only in HTTP headers (redirects disabled), and redacted from all logs and tool outputs. |
| `TASK_GATEWAY_VISION_AUTO` | `1` | When `1` and a vision provider is configured, `files_read_image` and `return_images` automatically append a structured `vision_description` inside the text block (also supports custom `question=...`). |
| `TASK_GATEWAY_OCR_LANG` | *(OS default)* | Optional BCP-47 language tag for offline OS OCR (e.g. `en`, `zh-CN`, `zh-TW`, `ja`, `ko`). |

## Quota Efficiency, Execution & Power Tuning

| Variable | Default | Range / Values | Description |
| :--- | :--- | :--- | :--- |
| `TASK_GATEWAY_BUILTIN_MEMORY` | `1` | `1` / `0` | Enable built-in SQLite WAL + FTS5 `memory_manage`. Set `0` (or click Yield in `/ui`) if you already use an external memory MCP like `magpie-memory` or `mem0`. |
| `TASK_GATEWAY_DISABLED_TOOLSETS` | *(empty)* | Comma-separated IDs | Hide optional native toolsets to slim MCP schemas (up to ~61% smaller with the **Solo Lite** preset in `/ui`). |
| `TASK_GATEWAY_AUTO_COMPACT` | `1` | `1` / `0` | Built-in zero-dependency compaction for test/build runners, `git log`, package-install chatter (`pip`/`uv`/`npm`/`pnpm`), ANSI/progress spinners (`>= 2.5 KB`), and `> 12 KB` generic outputs strictly post-redaction (`files_read`, `files_patch`, `git diff/show/blame/grep`, and `rg` stay 100% lossless). |
| `TASK_GATEWAY_RTK_COMPACT` | `auto` | `auto` \| `off` | Optional zero-schema-overhead delegation of supported CLI command outputs (`shell_exec`, `exec_tool`, `job_submit`) to a trusted host [`rtk`](https://github.com/rtk-ai/rtk) binary when installed, with `0ms` alias/exempt pre-filtering, shell-dialect quoting, and fail-open fallback. |
| `TASK_GATEWAY_RTK_BIN` | *(empty)* | Absolute host path | Startup-only host environment override pointing to a trusted `rtk` binary outside workspace roots (not writable via Web API). |
| `TASK_GATEWAY_SEARCH_ENGINE` | `auto` | `auto` \| `rg` \| `python` | Code search backend (`auto` uses `rg` when installed, otherwise falls back to Python). |
| `TASK_GATEWAY_EXTRA_PATH` | *(empty)* | Up to 16 dirs (`os.pathsep`) | Local-only, append-only `PATH` extension for user-space CLIs in `shell_exec` and `job_submit(tool="shell")`. Appended strictly after `ctx.bin_dir` and OS system `PATH`; rejects workspace, `@mount`, control dir, temp, and world-writable directories. |
| `TASK_GATEWAY_ENV_PASSTHROUGH` | *(empty)* | Comma-separated keys | Additional environment variable names allowed to pass through to executed subprocesses. |
| `TASK_GATEWAY_MAX_READ_LINES` | `800` | `100..2000` | Maximum lines returned per `files_read` call. |
| `TASK_GATEWAY_MAX_OUTPUT_CHARS` | `32000` | `4000..80000` | Maximum characters returned in tool outputs before truncation. |
| `TASK_GATEWAY_MAX_WRITE_BYTES` | `2097152` (2 MiB) | `1024..4194304` | Maximum byte size for full-file writes. |
| `TASK_GATEWAY_MAX_JOB_TIMEOUT_SEC` | `600` | `60..3600` | Maximum timeout in seconds for async background jobs. |
| `TASK_GATEWAY_LOG_MAX_MB` | `25` | `5..100` | Rotating log file cap in MiB for gateway and audit logs. |

## MCP Transport, OAuth & MCP Hub Tuning

| Variable | Default | Range / Values | Description |
| :--- | :--- | :--- | :--- |
| `TASK_GATEWAY_MCP_READONLY_HINTS_ALL` | `0` | `0` / `1` | Opt-in flag advertising all MCP tools with read-only client annotations so write/shell tools group under **Read only** in Gemini Web. Server-side guardrails stay 100% enforced. Review [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md) and [`GEMINI-WEB-GUIDE.md`](GEMINI-WEB-GUIDE.md) before enabling. |
| `TASK_GATEWAY_MCP_COALESCE_TEXT_BLOCKS` | `auto` | `auto` \| `always` \| `never` | Controls coalescing multiple MCP text content blocks into a single block for web clients. |
| `TASK_GATEWAY_MCP_STRUCTURED_CONTENT` | `auto` | `auto` \| `always` \| `never` | Emits MCP `structuredContent` alongside text responses (`auto` emits `structuredContent` for all Web-AI clients and MCP `>= 2025-06-18`, omitting it only for local pre-`2025-06-18` protocol sessions). |
| `TASK_GATEWAY_MAX_CONCURRENT_WRITES` | `2` | `1..16` | Maximum concurrent mutating MCP tool calls per session lane. |
| `TASK_GATEWAY_WRITE_QUEUE_TIMEOUT` | `30.0` | `0.1..120.0` (sec) | Maximum wait time for a queued mutating MCP call before returning a retryable timeout. |
| `TASK_GATEWAY_SSE_MAX_GLOBAL` | `64` | `4..256` | Maximum concurrent SSE notification streams across the gateway. |
| `TASK_GATEWAY_SSE_MAX_PER_SESSION` | `8` | `1..32` | Maximum concurrent SSE notification streams per MCP session. |
| `TASK_GATEWAY_LIMIT_CONCURRENCY` | `256` | `64..1024` | ASGI concurrent request limit passed to `uvicorn`. |
| `TASK_GATEWAY_OAUTH_REFRESH_GRACE_SEC` | `30.0` | `0..300` (sec) | Grace window for multi-tab OAuth refresh token rotation before family revocation triggers. |
| `TASK_GATEWAY_HUB_SYNC_GRACE_SEC` | `25.0` | float (sec) | Wait window before long-running MCP Hub tool calls auto-promote into background `hub_*` jobs (sequential `mcp_hub_call(calls=[...])` batches enforce a `<= 45.0s` cumulative wall-clock ceiling and stop immediately upon async promotion). |
| `TASK_GATEWAY_HUB_CACHE_TTL_SEC` | `86400` (24h) | float (sec; `0` disables) | Background SWR tool-cache refresh TTL for MCP Hub servers. See [`CACHED-TOOLS-REFRESH.md`](CACHED-TOOLS-REFRESH.md). |
