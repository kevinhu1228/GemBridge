# Security Architecture & Hard Runtime Limits

This document is the authoritative engineering reference for GemBridge's defense-in-depth enforcement boundaries and hard resource bounds. For vulnerability reporting and emergency token rotation, see [`../SECURITY.md`](../SECURITY.md). For cloud AI provider acceptable-use rules, see [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md).

> **Scope & Threat Model**: GemBridge is a personal local developer gateway designed to contain accidental agent drift, prompt-injection side effects, and credential leaks inside a trusted user's workspace. It is **not** a multi-tenant OS/VM hypervisor; run untrusted third-party repositories inside a dedicated container, VM, or low-privilege OS account.

## 1. Three Profiles, `/mcp/ro` Clamping & `423` Pause Writes

Every authenticated request resolves an effective capability profile as `min(global_runtime_profile, oauth_grant_max_profile, endpoint_cap)`:

| Surface / Profile | Native MCP Tools | Enforced Capability Contract |
| :--- | :--- | :--- |
| `power` *(default)* | 24 (`+2` with `[office]`) | Workspace file mutations (with pre-mutation checkpoints), 10 allowlisted dev runners, `memory_manage`, `collab_board`, workspace-jailed `shell_exec`, persistent `proc_manage`, and guarded `git push` (blocks force-push, `--mirror`, remote deletions, and protected branches). |
| `standard` | 22 (`+2` with `[office]`) | Workspace file mutations (checkpoints active), `memory_manage`, `collab_board`, and 10 allowlisted dev runners (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`). Blocks `shell_exec`, `proc_manage`, `git push`, and root governance file overwrites (`AGENTS.md`, `CLAUDE.md`, `ACTIVE_SESSIONS.md`). |
| `readonly` | 15 (`+1` with `[office]`) | Strictly read/list/glob/search/outline/image inspection, `workspace_spec`, read-only `memory_manage` & `collab_board`, read-only `git` subcommands, and loopback `GET`/`HEAD` checks. Zero writes, zero shell. |
| `/mcp/ro` endpoint | 15 (`+1` with `[office]`) | Hard-clamps `endpoint_cap = readonly` regardless of global `/ui` profile or master Bearer token, backed by dedicated RFC 9728 resource metadata (`/.well-known/oauth-protected-resource/mcp/ro`) and RFC 8707 audience checks rejecting `/mcp/ro`-scoped tokens replayed against `/mcp`. |
| **Pause Writes** (`/ui`) | Live toggle | Immediately rejects all remote mutating REST, native MCP, and mutating MCP Hub calls with HTTP `423 Locked` (and pre-flights multi-step `mcp_hub_call(calls=[...])` batches fail-closed before step 0 starts). |

Individual OAuth 2.1 clients can also be capped at authorization time via 2-minute single-use pairing codes (`gembridge pair --read-only` or `--profile standard`) or downgraded live in `/ui` with immediate token-cache eviction and SSE stream notification.

## 2. PathJail & Positive CLI Option Allowlists

### Filesystem Confinement (`gateway/security.py`, `gateway/config.py`)

- **Workspace & `@mount` jail**: Every path is resolved against `TASK_GATEWAY_WORKSPACE_ROOT` or an explicit `@alias` mount (`ro` or `rw`). PathJail rejects NUL/control characters, Windows trailing dots/spaces, NTFS Alternate Data Streams (`file.txt:stream`), POSIX/Windows symlinks, NTFS junctions, WSL name-surrogate reparse points (`IsReparseTagNameSurrogate`), hardlinks (`st_nlink > 1`), and `.git` internals.
- **Unconditional secret & control-plane exclusions**: `<LAGK_HOME>` (`~/.local-agent-gateway`), `.git`, `.ssh`, `.aws`, `.kube`, `.docker`, `.gnupg`, `.cloudflared`, `$HOME/{.claude,.codex,.gemini,.cursor,.agents}`, OS system directories (`C:\Windows`, `Program Files`, `/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/System`, `/Library`, `/private`), and credential globs (`.env*`, `*.env`, `*.pem`, `*.key`, `*.ppk`, `*.p12`, `*.pfx`, `*.kdbx`, `id_rsa*`, `id_ed25519*`, `.npmrc`, `.pypirc`, `.netrc`, `config.local.json`, and secret-named `.txt` files) are blocked across read, list, glob, search, patch, write, move, delete, and checkpoint capture, even when `TASK_GATEWAY_ALLOW_BROAD_ROOTS=1` is enabled.
- **No auto-delete side-effect hooks**: Visual readback (`return_images` on `files_patch` / `shell_exec`) strictly reads `1..4` PathJailed images (`<= 4 MiB`) after exit `0` and intentionally exposes no `cleanup_paths` file-deletion hook.

### Positive CLI Flag Allowlists (`gateway/exec_policy.py`, `gateway/wt.py`)

Many developer CLIs accept unambiguous long-option prefix abbreviations (such as Git `parse-options` matching `--open-files-in-pag=` to `--open-files-in-pager=` or `--upload-pac=` to `--upload-pack=`, and Python `argparse(allow_abbrev=True)` matching `--override-in=` or `--start=`) as well as bundled short flags (`-qp<mod>`, `-vs/outside`, `-o/outside`). GemBridge neutralizes option-smuggling vectors across all allowlisted runners:

- **Git per-subcommand exact positive allowlists**: `_build_git_argv` and `_is_tool_call_readonly` validate every Git flag against a per-subcommand exact full-spelling positive allowlist (plus an expanded `GIT_FORBIDDEN_LONG_FLAGS` prefix-collision defense covering `--open-files-in-pager`, `--upload-pack`, `--receive-pack`, `--exec`, `--output`, `--contents`, `--ignore-revs-file`, `--exclude-from`, `--mirror`, `--strategy`, `--ext-diff`, `--textconv`, `-c`, `--config-env`). `--no-ext-diff` and `--no-textconv` are injected unconditionally on `diff`/`show`/`log`/`blame` and cannot be overridden, `git branch` in `readonly` is restricted to explicit read-only display flags, and rejected abbreviations return an actionable `hint` naming the valid full spelling.
- **Python `unittest` (`python_check`), `pytest`, `mypy`, `ruff`, `bun_test`, `cargo_check`, `wt`**:
  - `python_check(unittest)` enforces an exact positive flag allowlist and splits short-flag clusters (`-vs...`) so every discovery directory argument is PathJailed.
  - `pytest`, `mypy`, `ruff`, `bun_test`, and `cargo_check` reject any prefix collision with forbidden flags, require exact full spelling for PathJailed/valued long flags, scan bundled/attached short-flag clusters (`-qp...`, `-qo...`, `-qc...`, `-o...`, `-ur`, `-qZ...`), block `cargo_check -C`, block unrewritten `@response_file` arguments in `pytest`/`mypy`, and set `allow_abbrev=False` on every `ArgumentParser` in `wt.py`.

## 3. 32-Pattern Secret Redaction

All tool outputs, audit logs, subprocess `stdout`/`stderr` streams, bridged MCP Hub responses, `local_http_check` headers, and `clipboard_read` payloads pass through `gateway/config.py:redact_secrets` before leaving the gateway (and strictly *before* optional `> 8 KB` log compaction):

- **32 literal-anchored redaction patterns**: 31 compiled `_SECRET_PATTERN_SPECS` entries plus `URI_SECRET_RE` (`scheme://user:secret@host`), covering PEM private key blocks, `Bearer` tokens, JWTs (`eyJ...`), Google `AIza*` keys, GitHub (`gh[pousr]_*`, `github_pat_*`), OpenAI/Anthropic (`sk-*`), Stripe (`[sr]k_live_*`), AWS (`AKIA*`/`ASIA*`, `AWS_SECRET_ACCESS_KEY`), Slack (`xox*` tokens & `hooks.slack.com` webhooks), GemBridge OAuth (`lagk_*`), `TASK_GATEWAY_TOKEN=` / `LOCAL_SHELL_MCP_*=`, HTTP `Cookie` / `Set-Cookie` / `__Secure-*PSID*` / `Authorization: Basic` / `x-api-key`, Cloudflare, Tailscale (`tskey-*`), Hugging Face (`hf_*`), GitLab (`glpat-*`), Groq (`gsk_*`), Webhook signing secrets (`whsec_*`), PyPI (`pypi-AgEI*`), npm (`npm_*`), Discord/Telegram bot webhooks, sensitive URL query parameters (`?token=`, `api_key=`, `sig=`), and generic `*_API_KEY` / `*_SECRET` / `*_PASSWORD` / `*_TOKEN` assignments.
- **Exact live-secret & boundary scrubbing**: Live `TASK_GATEWAY_TOKEN` and `TASK_GATEWAY_VISION_API_KEY` values are scrubbed by exact substring match (`[REDACTED_GATEWAY_TOKEN]`), and streaming truncation boundaries apply `_PARTIAL_SECRET_TAIL_RE` so a secret split across a chunk or truncation cut cannot leak in partial form.

## 4. Two-Tier DNS-Pinned SSRF Guard & Validated Multi-IP Fallback

Outbound MCP Hub Streamable HTTP and OAuth 2.1 client requests (`gateway/hub/net_guard.py`, `http_transport.py`, `oauth_client.py`) enforce a zero-rebinding network contract:

1. **Unconditional IP denylist**: Unwraps IPv4-mapped IPv6 (`::ffff:x.x.x.x`) and blocks link-local (`169.254.0.0/16`, `fe80::/10`), cloud IMDS (`169.254.169.254`, Alibaba `100.100.100.200/32`, AWS IPv6 `fd00:ec2::254`), unspecified/multicast/reserved/`0.0.0.0/8`, TUN FakeIP gateway addresses (`198.18.0.0`, `198.18.0.1`), and self-loops targeting GemBridge's own bind port or `TASK_GATEWAY_PUBLIC_URL` origin.
2. **Two-tier trust policy**:
   - *Primary server URLs*: Public `https://` FQDNs must resolve strictly to public global IPs unless `allow_private_network` is explicitly enabled; `http://` is permitted only for loopback (excluding self-port) and WireGuard-encrypted Tailscale (`100.64.0.0/10` minus `100.100.100.200`, `fd7a:115c:a1e0::/48`, `*.ts.net`), while plaintext RFC1918 LAN `http://` requires explicit `allow_private_http=true` and public `http://` is always rejected.
   - *Remote OAuth metadata & redirects*: Public primary servers may only use public `https://` endpoints; private/tailnet servers may only use same-origin or a public `https://` IdP (preventing lateral pivot across LAN/loopback ports) and strip credentials across cross-origin redirects. Federation hops enforce `X-GemBridge-Via` / `X-GemBridge-Hop <= 2`.
3. **All-IP fail-closed DNS pinning with multi-IP TCP fallback**: `resolve_and_pin_hosts` resolves DNS once via `getaddrinfo` and validates **every** returned `A`/`AAAA` record against the two-tier SSRF policy before any socket opens (if *any* candidate IP fails policy, the call aborts immediately). `open_pinned_connection_with_fallback` dials validated literal IPs while preserving the original `Host` header and TLS `server_hostname` (SNI + certificate verification):
   - Retries the next validated IP **only** on TCP connect/reachability errors (`ECONNREFUSED`, `ETIMEDOUT`, `ENETUNREACH`, `EHOSTUNREACH`, `EADDRNOTAVAIL`) using a bounded per-IP connect timeout `min(5.0s, max(0.5s, remaining / 2))` before restoring the full remaining request timeout.
   - **Fails closed immediately on `ssl.SSLError`** (certificate or TLS handshake failures never fall back to another IP).

## 5. Loopback `/ui` `404` Proxy Kill-Switch

- **Default loopback binding**: GemBridge binds to `127.0.0.1:8787` by default so `/ui` and `/_local/*` are unreachable from external interfaces.
- **Unconditional proxy/tunnel header `404`**: `UiAccessGuard` (`gateway/local_ui.py`) inspects every `/ui`, `/_local/api/*`, and `/_local/oauth/callback` request *first*: if **any** reverse-proxy or tunnel header is present (`X-Forwarded-*`, `CF-*`, `Tailscale-*`, `Forwarded`, `Via`, `X-Real-IP`, `True-Client-IP`, `CDN-Loop`), the gateway immediately returns **`404 Not Found`**. Even if a tunnel is misconfigured to point at `/ui` or `--ui-lan` is enabled, public proxy traffic can never reach the console.
- **Opt-in `--ui-lan` (`TASK_GATEWAY_UI_ALLOW_LAN=1`)**: Host-bootstrap-only (cannot be toggled via REST/UI APIs). Enforces private/Tailscale CIDR peer filtering, `Host`/`Origin`/`Referer` + `Sec-Fetch-Site` DNS-rebinding checks, master-token login rate-limited to `8` failures per `300s` per IP, `HttpOnly; SameSite=Strict` session cookies, per-session CSRF tokens, and strict nonce CSP with zero external assets.

## 6. Isolated `hub_empty_workspace` in Pure Hub-Only Mode

When running in Pure MCP Hub Router mode (`/ui` **"Skip folder (use as MCP Hub router only)"**, `--hub-only`, or `TASK_GATEWAY_HUB_ONLY=1`):

- **Dedicated empty `0700` sandbox root**: Runtime `workspace_root` is isolated to `<LAGK_HOME>/hub_empty_workspace` with owner-only `0700`/Windows SID ACLs (never `<LAGK_HOME>` itself, keeping `gateway.env`, `oauth.db`, and logs outside any `stdio` child server's default `cwd`).
- **Post-auth capability gating (zero pre-auth oracle)**: Unauthenticated requests to `/v1/*` and `/jobs` still fail authentication first with `401 Unauthorized` and IP rate-limit accounting; only authenticated callers receive `403` (`code: "hub_only"`) on disabled local workspace endpoints, while `/health`, `/v1/spec` (`hub_only: true`), `GET /jobs*`, `POST /jobs/{id}/cancel`, `/mcp`, and `/mcp/ro` remain active.
- **Read-only consistency**: Native MCP tools prune to `job_status`, `job_list`, and `job_cancel` (`job_status` and `job_list` under `/mcp/ro` or `readonly`), while bridged MCP Hub tools strictly honor `/mcp/ro` and `readonly` (`mcp_hub_call_ro` and read-only direct tools only; mutating Hub tools hidden and rejected).

## 7. Hard Payload, Timeout, Concurrency & LRU Bounds

| Subsystem | Bound / Constant | Enforced Value |
| :--- | :--- | :--- |
| **HTTP & Files** | Streaming JSON request body (`MAX_REQUEST_BODY_BYTES`) | `4 MiB` (`32 KiB` on OAuth form POSTs) |
| | `files_read` pre-check size / lines per call | `10 MiB` file cap / `800` lines default (`100..2000` ceiling) |
| | `files_read_batch` / `files_search_batch` | Up to `10` slices & `2,000` total lines / `1..8` queries (`120,000` chars max) |
| | `files_write` / `files_patch` / `files_patch_multi` | `2 MiB` default (`4 MiB` max) / `4 MiB` patched file / up to `20` files atomic |
| | `files_read_image` & 1-RTT `return_images` | `4 MiB` per image; `1..4` images per `files_patch` or `shell_exec` |
| | `files_outline` / `files_glob` / recursive `files_delete` | `2 MiB` file cap / `500` results / `5,000` entries max |
| | Tool text output (`TASK_GATEWAY_MAX_OUTPUT_CHARS`) | `32,000` chars default (`4,000..80,000` ceiling) |
| **Exec & Jobs** | Synchronous `exec_tool` & `shell_exec` timeout / command length | `<= 30s` (`256 KiB` sync stream buffer) / `8,192` chars max |
| | Async `/jobs` timeout / concurrency / queue cap | `600s` default (`60..3600s`) / `3` running + `20` queued (`128 KiB` live ring, `500` retained rows / `7` days) |
| | Synchronous concurrency / ASGI `uvicorn` concurrency / MCP write lane | `6` sync procs / `256` default (`64..1024`) / `2` concurrent writes (`30s` queue timeout) |
| | SSE notification streams | `64` global (`4..256`), `8` per MCP session (`1..32`) |
| **MCP Hub** | Bridged HTTP response / URL / custom headers (`net_guard.py`) | `16 MiB` (bounded gzip) / `2,048` chars / `50` headers; federation hops `<= 2` |
| | Bridged tool text output / `stdio` stderr ring / `tools/list` pages | `48 KB` per block (`64 KB` total) / `32 KiB` redacted ring / `10` pages |
| | Single Hub call sync grace / hard timeout / `calls=[...]` batch | `25.0s` sync grace -> async `hub_*` job (`600s` max) / `1..8` steps sharing **`<= 45.0s`** wall-clock budget |
| **Auth & OAuth** | Master Bearer / OAuth failure rate limit (`GatewayContext`) | `10` failures per `300s` window across `1,024`-IP LRU (`8 / 300s` on `--ui-lan` login) |
| | Pairing codes / DCR / stored OAuth clients & tokens | `120s` TTL, max `5` active codes; `20` DCR / `5m` / IP; `200` clients, `500` tokens, `256`-token cache, `512` last-seen LRU |
| **Context & State** | Turn-0 `initialize.instructions` / Context Substrate L0 & L1 budgets | `<= 1,400` chars / L0 `<= 5,000` chars (`15` skills), L1 `<= 8,000` chars (`6` files/call) |
| | Context Substrate in-memory LRU ledgers | `64` cached projects (`128` rules, `256` skills/dir); `64` principals, `16` sessions/principal (`256` total), `256` docs & `32` scopes/session |
| | Cross-principal write-tracker / repo merge locks / SQLite busy retry | `256`-entry write LRU / `256` repo locks / `10s` SQLite busy timeout + `4`-attempt transient-lock backoff |
