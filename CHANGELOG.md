# Changelog

All notable changes to **GemBridge** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.13.1] - 2026-12-24

### Fixed
- **Gemini Web Post-Tool Blank Reply Regression & MCP Wire Framing (`gateway/mcp/{dispatch,schemas,transport}.py`, `gateway/security.py`, fixes [#62](https://github.com/mingzi206-gh/GemBridge/issues/62), thanks `@RedPanda-Craft`)**:
  - Restored out-of-the-box `CallToolResult.structuredContent` emission under `TASK_GATEWAY_MCP_STRUCTURED_CONTENT=auto` for all cloud Web-AI clients (`Gemini Web`, `Claude Web`, `ChatGPT Web`, `Perplexity`, `Meta Muse`) and MCP `>= 2025-06-18` sessions (plus base64-free metadata `structuredContent` on `files_read_image`), eliminating intermittent empty `<message-content>` (`Finished thinking` only) drops on Gemini Web tool-calling turns.
  - Excluded `/mcp` and `/mcp/ro` from loopback `SafeGZipMiddleware` so Streamable HTTP JSON-RPC and SSE responses always use deterministic UTF-8 `identity` framing behind Tailscale Funnel and Cloudflare Tunnel, escaped `U+2028`/`U+2029` JS line separators and lone UTF-16 surrogates across JSON-RPC and SSE payloads, and pinned negotiated `MCP-Protocol-Version` headers across `POST`/`GET`/`HEAD`.

### Added
- **Hardened Host RTK Output Compaction Takeover & Built-In Compactor v2 (`gateway/rtk_adapter.py`, `gateway/verify_and_compact.py`, `gateway/routes/exec_jobs.py`, `gateway/jobs_store.py`, `gateway/config.py`, `gateway/context.py`, closes [#61](https://github.com/mingzi206-gh/GemBridge/pull/61), thanks `@JingYao152`)**:
  - Added optional zero-schema-overhead host [`rtk`](https://github.com/rtk-ai/rtk) output compaction (`TASK_GATEWAY_RTK_COMPACT=auto|off`) across `shell_exec`, `exec_tool`, and `job_submit`/`job_status` (`rtk_used` SQLite persistence, skipping double built-in compaction, `RTK_TEE=0` / `RTK_RECALL=disabled` / `RTK_TELEMETRY_DISABLED=1`, post-run secret redaction, and `compact=false` bypass).
  - Hardened RTK takeover with `0ms` in-memory CLI prefix pre-filtering, shell-dialect-exact quoting (`powershell` / `cmd` / `posix`), Windows PowerShell built-in alias protection (`ls`, `cat`, `find`, `curl`, etc.), `gh --comments`/`--json`/`api` and `git diff/show/blame/grep/status --porcelain/log -p` lossless exemptions, startup-only `TASK_GATEWAY_RTK_BIN` trust verification across broad `workspace_root`/`extra_roots` and cross-directory package-manager symlinks (`WinGet Links -> Packages`, `Scoop`, `Homebrew`), and transparent runtime fail-open re-execution if `rtk` fails to spawn a subcommand.
  - Upgraded built-in zero-dependency `verify_and_compact.py` for hosts without `rtk`, adding lossless-commit `git log` compaction, `pip`/`uv`/`npm`/`pnpm` install-noise filtering (preserving 100% of warnings and tracebacks), and `2.5 KB..12 KB` ANSI/progress-bar/spinner stripping.
- **Dirty-Workspace Safe Worktree Sync, 3-Way Merge, Live Runner Phases & Scope UX (`gateway/worktree_ops.py`, `gateway/collab_dag.py`, `gateway/collab_runner.py`, `gateway/collab_store.py`, `gateway/doctor.py`, `gateway/memory_store.py`, `gateway/project_identity.py`, `gateway/ui_assets/`)**:
  - Added uncommitted dirty-repo detection (`active_repo_dirty` topbar pill) and automatic baseline snapshot mirroring on `create_task_worktree` so background workers edit against live uncommitted files while objective Judge diffs show only the AI worker's net changes, paired with an all-or-nothing 3-way `git merge-file` working-tree merge on dirty repos (`CRLF`/`LF`-preserving) and plain-language `409 merge_conflict` recovery cards.
  - Added granular live runner phase tracking (`worktree_prep` -> `worker_running` -> `verifying` -> `self_healing` -> `judging`) with a 4-stage drawer pipeline card and `1s` elapsed ticker, honest 0/1/2+ CLI Judge mode badges (`cross_model` vs `clean_room_same_engine` vs `chat-direct`), `dag_summary` in `collab_board(action='resume')`, `collab.readiness` checks in `gembridge doctor`, and automatic whitespace-to-`_` normalization for project scopes with spaces across all 6 UI locales.

## [0.13.0] - 2026-12-23

### Added
- **Interactive `/ui` Collaboration Cockpit, Isolated Git Worktrees & Multi-Engine Auto-Runner (`gateway/worktree_ops.py`, `gateway/collab_dag.py`, `gateway/collab_runner.py`, `gateway/routes/state.py`, `gateway/ui_bridge.py`, `gateway/ui_assets/`)**:
  - Added a 6-language **Collab** workbench in `/ui` (Unified Task Inbox + topological SVG DAG graph + interactive sandbox walkthrough) backed by real isolated Git worktrees (`gembridge/<task_id>`) so main working trees remain untouched until 1-click merge or discard.
  - Added `CollabAutoRunner` supporting headless local CLIs (`codex`, `claude-code`, `gemini-cli`, `antigravity` / `agy`, `opencode`), zero-CLI cloud direct safe-copy patching (`changes` on `dag_plan` and `dag_submit`), arbitrary authorized Git repository resolution with recent-repo memory, conversational 1-sentence steering (`steer`), and provider-neutral custom stdio MCP patch workers (`<LAGK_HOME>/collab_workers.json`) with 4-backtick ```` ````text ```` lossless framing, DOM-mangled fence/`<<>>` recovery, and lane-pinned 1-turn `verify_cmd` self-healing.
- **Zero-Code-Reading Independent AI Cross-Review Judge (`gateway/collab_runner.py`, `gateway/collab_dag.py`, `gateway/routes/state.py`, `gateway/ui_assets/`)**:
  - Collapsed raw file diffs into a bottom `<details>` drawer by default and added `select_independent_reviewer` + `run_ai_review` / `schedule_ai_review_async` (`auto_ai_review`) so a distinct peer engine (`judge != worker`) audits the objective Git diff and verification exit code in read-only mode, returning plain-language `safe` / `caution` / `reject` verdict cards with a 1-click **Auto-fix** (`cw-apply-judge-fix`) action across both background runner completions and inline MCP submissions.
- **Collab Lite Toolset Preset & Turn-0 Agent Discoverability (`gateway/mcp/{schemas,dispatch,instructions}.py`, `gateway/routes/state.py`, `gateway/ui_bridge.py`, `gateway/ui_assets/`)**:
  - Added a 1-click **Collab Lite** quota-saver preset (hiding `memory`, `procs`, `checkpoints`, `net`, and `office` while keeping `collab_board` active), automatic `collab` unblocking when **Auto-run from chat** is toggled on, and an inline warning banner when Solo Lite hides `collab_board`.
  - Unified `action='dag_plan'` guidance across all 4 memory/external-memory branches in `initialize.instructions` (`<= 1,400` chars), added `title` plus self-documenting descriptions for `body`, `repo_hint`, `tasks`, and `changes` on `collab_board` within the `<= 20,500` schema budget (and `<= 14,300` Solo Lite / 46 REST routes), and exposed authorized `repos` and sanitized `runners` in `collab_board(action='dag_list')`.

## [0.12.5] - 2026-12-21

### Security
- **Positive Per-Tool CLI Flag Allowlisting & Long-Option Abbreviation Hardening (`gateway/exec_policy.py`, `gateway/wt.py`, `gateway/session_sync.py`, `docs/SECURITY-AND-LIMITS.md`, fixes [`GHSA-4x66-75p8-cfrc`](https://github.com/mingzi206-gh/GemBridge/security/advisories/GHSA-4x66-75p8-cfrc), thanks `@HexMystic`)**:
  - Replaced denylist-only Git option checks with exact full-spelling per-subcommand positive flag allowlists (`GIT_POSITIVE_FLAGS_BY_SUBCMD`, blocking `git` `parse-options` prefix-abbreviation RCE in `readonly` and `standard` profiles) and closed 6 sibling CLI option-parsing bypass classes across `rg`, `pytest` (`@argfile` and short-flag clusters), `python_check` (`unittest` `-s`/`-t`/`-p` path confinement), `go_test`, `cargo_check`, `npm_test`/`bun_test`, `wt`, and `session_sync`.
  - Added [`docs/SECURITY-AND-LIMITS.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/SECURITY-AND-LIMITS.md) documenting security profiles, PathJail, positive CLI allowlists, multi-IP SSRF guards, and runtime payload/LRU bounds.

### Added
- **Zero-Friction Pure MCP Hub Router Mode (`--hub-only` / `TASK_GATEWAY_HUB_ONLY=1`, `gateway/config.py`, `gateway/context.py`, `gateway/cli.py`, `gateway/doctor.py`, `gateway/routes/state.py`, `gateway/mcp/`, `gateway/ui_bridge.py`, `gateway/ui_assets/`, closes [#54](https://github.com/mingzi206-gh/GemBridge/pull/54), thanks `@zhanghuiyunj-commits`)**:
  - Added 1-click folderless Pure MCP Hub Router mode selectable from the `/ui` First-Run Setup Wizard (**Skip folder (use as MCP Hub router only)**), live `/ui -> Workspace` toggle (preserving saved workspace path for 1-click restore), or `gembridge up --hub-only` / `--no-hub-only`.
  - Isolates runtime `workspace_root` to an auto-created empty `0700` sandbox (`<LAGK_HOME>/hub_empty_workspace`, never `<LAGK_HOME>`), enforces post-auth `403` (`code: "hub_only"`) gating across workspace REST/MCP endpoints (`401` before `403`), and clamps `/mcp/ro` and `readonly` to read-only Hub tools.
- **1-RTT Sequential MCP Hub Batching, Visual Readback & Turn-0 Instructions Priority (`gateway/hub/manager.py`, `gateway/mcp/{schemas,dispatch,instructions}.py`, closes [#56](https://github.com/mingzi206-gh/GemBridge/pull/56), thanks `@cnYui`)**:
  - Added `calls=[...]` (`1..8` sequential steps) on `mcp_hub_call` and `mcp_hub_call_ro` with fail-closed pre-step capability validation, shared `<= 45.0s` cumulative wall-clock budget, and automatic early stop on async `hub_*` job promotion.
  - Added `return_images` (`1..4` workspace images) and `image_ocr` 1-RTT visual readback on `files_patch` and `shell_exec` strictly on `exit 0` (without `cleanup_paths` auto-deletion), promoted `Edit with files_patch` to Priority 2 in `initialize.instructions` (`<= 1,400` chars), and added **Codex CLI** and **OpenCode** quick-connect tabs across `/ui` (all 6 locales) and `README*.md`.

### Fixed
- **Multi-IP DNS-Pinned Connect Fallback & Tailscale Funnel Multi-Ingress Warm Keepalive (`gateway/hub/{net_guard,http_transport,oauth_client}.py`, `gateway/task_gateway.py`, fixes [#57](https://github.com/mingzi206-gh/GemBridge/issues/57), thanks `@ossphil`)**:
  - Added `validate_and_resolve_candidates` and `open_pinned_connection_with_fallback` across MCP Hub HTTP pooling (`checkout_idle_any`) and OAuth discovery so multi-record hosts fall back cleanly across SSRF-validated candidate IPs on pre-request TCP connect errors while failing closed immediately on `ssl.SSLError`.
  - Added automatic Tailscale Funnel multi-ingress warm keepalive (`TASK_GATEWAY_FUNNEL_KEEPALIVE_SEC`, default `45`s) resolving public Funnel ingress IPs via DoH (bypassing local MagicDNS) and probing each ingress with unauthenticated SNI `HEAD /health` so WireGuard sessions and symmetric-NAT mappings stay warm.
- **SQLite `PRAGMA` Connect Lock Self-Healing Across All 5 Stores (`gateway/{oauth_server,jobs_store,collab_store,memory_store,session_sync}.py`, fixes [#58](https://github.com/mingzi206-gh/GemBridge/issues/58), thanks `@ossphil`)**:
  - Added bounded retry-with-backoff and connection cleanup on transient `database is locked` / `busy` errors during `_connect()` `PRAGMA` initialization across all 5 SQLite WAL stores (`busy_timeout=10000`), and serialized `OAuthStore.flush_pending_last_seen` under `self._db_lock`.

## [0.12.4] - 2026-12-17

### Fixed
- **Web-AI Cross-Session Context Deduplication, Atomic Turn-1 Claim & Multi-Repo Safety (`gateway/context_substrate.py`, `gateway/config.py`, `gateway/context.py`, fixes [#51](https://github.com/mingzi206-gh/GemBridge/issues/51) via [#52](https://github.com/mingzi206-gh/GemBridge/pull/52), thanks `@YounesRahimi`)**:
  - Added a bounded, principal+profile-scoped TTL fallback ledger (`TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC`, default `600`s, `0..86400`, `0` disables) for ephemeral Web-AI clients (such as Gemini Web rotating `mcp-session-id` across turns and parallel tool bursts), preserving immediate `etag` invalidation on rule edits, `include_rules=true` re-delivery, `purge_principal`/`invalidate_all(clear_sessions=True)` cleanup, hashed `sid_hash` debug logging, and strict per-session isolation for stateful local MCP CLIs.
  - Hardened `build_workspace_context` with lock-scoped atomic `_try_claim_l0` / `_try_claim_doc` (zero disk I/O under lock) to eliminate parallel Turn-1 TOCTOU duplicate bursts, preserved Web-AI TTL deduplication across sequential `DELETE /mcp` teardown, keyed internal `delivered_l0_scopes` by canonical project/root path to prevent same-basename multi-repo trust-metadata collisions, and skipped idle ledger writes when auto-load is `off` or `readonly`.

### Changed
- **Opt-In Default `off` for Ambient Context Auto-Load & Experimental `/ui` Polish (`gateway/config.py`, `gateway/context.py`, `gateway/ui_bridge.py`, `gateway/ui_assets/`, `docs/`)**:
  - Changed the default `TASK_GATEWAY_AUTO_LOAD_CONTEXT` mode from `auto` to `off` (explicit `workspace_spec(include=["docs", "skills"])` continues working on demand) and added a localized **Experimental** badge across all 6 UI locales (`en`, `zh`, `zh-TW`, `ja`, `es`, `ko`).
  - Gated Tab 2 `#ws-acc-context` auto-expand and amber `Trust required` summary badge on `autoCtxMode !== "off"`, added `flex-wrap: wrap` to `.row-title`, and documented Gemini Web mid-chat compaction reconnect tips and Web-AI TTL deduplication behavior in `docs/GEMINI-WEB-GUIDE.md` and `docs/CONFIGURATION.md` while keeping 126-line 1:1 `README.md` / `README_zh.md` parity.

## [0.12.3] - 2026-12-16

### Added
- **First-Run Onboarding Auto-Open, Live Tunnel Status & Next-Step Guidance (`gateway/cli.py`, `gateway/ui_bridge.py`)**:
  - Updated `gembridge up` first-run Setup Wizard to automatically open `/ui` in the browser by default, adding `--no-open` opt-out (`BooleanOptionalAction`) with automatic guards for `--exit-after-ready`, CI, SSH, headless Linux, test runners, and non-TTY sessions.
  - Added `tunnel_status` (`starting`, `ready`, `local_only`, `error`) and redacted `tunnel_detail` to `GET /_local/api/overview` (synced across normal and post-onboarding tunnel startup via existing `POST /_local/api/runtime-url` with 0 new REST routes and safe standalone defaults), eliminating the silent `127.0.0.1` localhost trap and post-onboarding tunnel boot race.
  - Added a 2-line post-start next-step footer (`Open /ui -> Generate 2-Min Pairing Code -> open a new chat and mention @Gembridge`) on both normal and post-onboarding startup.

### Changed
- **Console `/ui` Overview Polish, Tab 2 Progressive Disclosure & 6-Locale Alignment (`gateway/ui_assets/`)**:
  - Added an HTTPS tunnel progress and localhost warning banner (`#ov-tunnel-banner`) on Overview with a 1-click shortcut to `#pub-url-editor`, collapsed optional pairing alias/profile inputs behind an `Options` toggle (`#btn-pairing-options`), hid `#hero-ro-hints-pill` when Read-Only Hints is off while keeping DOM compatibility, removed the duplicate hero `Copy token` button (keeping `#btn-copy-tok-oauth`), added Snapshots/Undo and 1-click Workspace Change shortcuts to `#ov-glance`, and removed raw `TASK_GATEWAY_*` names from Overview copy.
  - Refactored Tab 2 (`#view-workspace`) so Primary Workspace and Extra Mounts stay open at the top while folding the 4 expert sections into `<details>` accordions, auto-expanding Trust Gate whenever `!workspace_context_trusted`, auto-opening parent `<details>` on `jump-ro-hints`, and adding `Browse...` folder pickers for `#ws-trust-input` and `#ws-skill-custom-input`.
  - Updated Power mode badge wording across all 6 locales (`en`, `zh`, `zh-TW`, `ja`, `es`, `ko`) and `gateway/ui_assets/i18n.js` to honest full workspace + shell copy with full 6-locale key/placeholder parity and zero em-dashes.
- **Two-Zone README Restructuring & Reference Docs Extraction (`README.md`, `README_zh.md`, `docs/`)**:
  - Streamlined `README.md` and `README_zh.md` from 283 lines to 126 lines across a jargon-free quickstart zone (L1-55, zero `TASK_GATEWAY_*`, keeping `@Gembridge` activation and the Gemini Web `Read only -> Always allow` tip) and a concise developer/security zone using PyPI-safe absolute GitHub URLs.
  - Extracted detailed reference guides into `docs/CLI-REFERENCE.md`, `docs/CONFIGURATION.md`, `docs/GEMINI-WEB-GUIDE.md`, and `docs/ARCHITECTURE.md`.

## [0.12.2] - 2026-12-16

### Fixed
- **RFC 7591 Confidential Client DCR (`client_secret_post` / `client_secret_basic`) & Token Endpoint Authentication (`gateway/oauth_server.py`, `gateway/config.py`, `gateway/cli.py`, fixes [#50](https://github.com/mingzi206-gh/GemBridge/issues/50), thanks `@ossphil`)**:
  - Updated `POST /oauth/register` to honor `token_endpoint_auth_method` (`client_secret_post`, `client_secret_basic`, and `none`) instead of always downgrading confidential DCR requests (such as Google `OpenAuth`'s `token_endpoint_auth_method: "client_secret_post"`) to public `"none"`. Confidential registrations now generate a 256-bit `lagk_cs_...` `client_secret` (returned with `client_secret_expires_at: 0`, persisted strictly as SHA-256 `client_secret_hash` via automatic SQLite migration, and auto-redacted by `redact_secrets`).
  - Enforced strict RFC 6749 §2.3 client authentication on `POST /oauth/token` for both `authorization_code` and `refresh_token` grants (including URL-decoded HTTP Basic credentials, method matching, dual-auth rejection, and preventing secretless refresh bypass when `client_id` is omitted) while keeping mandatory PKCE `S256` and backward-compatible public `"none"` flows.
  - Added a one-line `--public-url` hint to `gembridge pair` when running behind manual Tailscale Funnel or reverse proxies with `--tunnel none`.

## [0.12.1] - 2026-12-16

### Added
- **Unified Context, Ambient Rules & Read-Only Virtual Skills Substrate (`gateway/context_substrate.py`, `gateway/security.py`, `gateway/file_ops.py`, `gateway/exec_policy.py`, `gateway/routes/{state,files}.py`, `gateway/mcp/`, `gateway/ui_bridge.py`, `gateway/ui_assets/`, closes [#46](https://github.com/mingzi206-gh/GemBridge/issues/46) and [#48](https://github.com/mingzi206-gh/GemBridge/issues/48), thanks `@YounesRahimi` for the proposals in [#49](https://github.com/mingzi206-gh/GemBridge/pull/49))**:
  - Added single pure-stdlib `ContextSubstrate` (`ctx.context_engine`) with unified YAML frontmatter parsing, provably polynomial O(N*M) ReDoS-free glob matching (iterative bounded brace expansion + `!negation`), Unicode bidi/zero-width/tag smuggling scrubbing, CJK-weighted token + char ceilings, 2s TTL + generation + write-hook caching, and a 2-level bounded LRU ledger keyed by `(principal_key, effective_profile, session_id)`.
  - Added read-only virtual skill namespace `@skill:<id>/<subpath>` (`TASK_GATEWAY_SKILL_ROOTS`, default OFF) with opt-in workstation preset detection (`agents`, `codex`, `claude`, `gemini`, `gemini_config`, `cursor`, plus custom paths) restricted strictly to read-only file inspection (`files_read*`, `files_list`, `files_outline`) without mounting `$HOME` or exposing parent credential folders, plus anti-shadowing and `skill_resources` sibling discovery.
  - Added Smart-Default Trust Gate (`TASK_GATEWAY_AUTO_LOAD_CONTEXT=auto|on|off`, `TASK_GATEWAY_TRUSTED_RULE_ROOTS`) with strict precedence (`operator_off > writes_paused > readonly > repo_trust > client_class > include_rules`), broad-mount `$HOME` agent-config shield, `workspace_spec(include=["skills"])`, and `GEMINI.md` support in `workspace_spec(include=["docs"])` with ETag handoff while adding only +87 schema chars and 0 new native tools or REST routes.
  - Added 6-locale `/ui` Workspace controls for auto-load context mode, 1-click trusted workspace folders, and workstation skill presets.
- **Single-Source Brand Assets, Favicons & MCP 2025-11-25 `serverInfo.icons` (`gateway/brand.py`, `gateway/local_ui.py`, `gateway/mcp/dispatch.py`, `gateway/ui_assets/`)**:
  - Added zero-dependency stdlib `gateway/brand.py` generating deterministic 64x64 / 180x180 PNG & 22B ICO favicons served on `/favicon.{svg,png,ico}` and `/apple-touch-icon.png` with SVG sandbox CSP (`default-src 'none'; sandbox`), `ETag`/`304 Not Modified`, and protocol-gated MCP `2025-11-25` `serverInfo.icons`.
- **Contextual Gemini Web Connector Permissions Guide & Multilingual Docs (`gateway/ui_assets/`, `README*.md`, includes [#45](https://github.com/mingzi206-gh/GemBridge/pull/45))**:
  - Added contextual `/ui` setup guide for Gemini Web's 2-step zero-popup configuration (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=1` + `Read only -> Always allow` on Gemini Connectors, or Task mode) across all 6 UI locales, plus updated Spanish README guidance.

### Fixed
- **Single-Seam Governance Write-Protection, Windows Handle-Safe Reads & MCP Session Isolation (`gateway/security.py`, `gateway/file_ops.py`, `gateway/exec_policy.py`, `gateway/routes/files.py`, `gateway/mcp/{__init__,dispatch,transport}.py`)**:
  - Unified write-protection across `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, and protected rule/skill directories via `classify_governance_write_policy` and bounded `validate_mutable_subtree` (covering `files_write`, `files_patch`, `files_move` directory planting, recursive `files_delete`, checkpoints, and `git mv`/`rm`/`checkout`/`restore` with `-C`/nesting/normalized-profile guards).
  - Added `safe_read_regular_in_root` using POSIX `dir_fd` + `O_NOFOLLOW` and Windows `lstat` + `fstat(dev,ino)` + `GetFinalPathNameByHandleW` verification.
  - Hardened authenticated `DELETE /mcp` session teardown (server-issued 96-bit capability tokens clear across rotated tokens while caller-supplied IDs stay strictly principal-scoped, wired to `on_session_end`/`on_principal_revoke` context ledger cleanup) and `dispatch_internal` propagation of `mcp_session_client_info_name` / `Origin` / `Referer` / `mcp_client_class`.

## [0.12.0] - 2026-12-13

### Performance
- **End-to-End Transport, Event-Loop & Kernel Performance Overhaul (`gateway/config.py`, `gateway/security.py`, `gateway/file_ops.py`, `gateway/mcp/`, `gateway/routes/`, `gateway/exec_policy.py`, `gateway/jobs_store.py`, `gateway/collab_store.py`, `gateway/task_gateway.py`)**:
  - Added BREACH-proof, SSE-safe `SafeGZipMiddleware` (excluding `/oauth/*`, `/_local/api/auth/*`, and `text/event-stream`) plus smart `TASK_GATEWAY_MCP_STRUCTURED_CONTENT=auto|always|never` (default `auto` omits redundant native `structuredContent` duplication for cloud web clients while preserving upstream Hub `structuredContent`), cutting wire payload bytes by **78%–85%** (`tools/list`, `files_read`, `files_read_batch`).
  - Prewarmed workspace & runtime caches during FastAPI/Starlette lifespan (`cold initialize` **38.3x faster**: `519ms -> 13.6ms`), raised Uvicorn `timeout_keep_alive=120`, enabled `TASK_GATEWAY_AUTO_COMPACT=1` by default, and added `--tunnel-protocol auto|http2|quic` CLI flag.
  - Replaced `Path.rglob`/multi-stat loops with `os.scandir` + single-`lstat` Windows reparse-tag link detection (`is_stat_link_or_junction`, OneDrive-safe) and offloaded path validation + secret redaction off the asyncio event loop (`files_list` **14.7x faster**, `files_glob` **5.4x faster**, pure-Python `files_search` **7.6x faster**, concurrent 64KB `files_read` max event-loop lag `240ms -> 4.8ms`).
  - Added 32/32 per-pattern anchor-gated prefiltering in `redact_secrets` (**31x–54x faster** on clean source), 60s `find_executable_safe` + 15s `find_real_rg` negative caching (`exec_tool` gateway overhead **4.0x lower**), zero-thread `asyncio.Event` job waits, `PRAGMA data_version` cross-process lease fast-path, and `CheckpointStore` `scandir+mtime_ns` cache.
- **MCP Hub Warm-Pool, Read-Only Meta-Tool & Zero-Jank SSE `/ui` (`gateway/hub/`, `gateway/local_ui.py`, `gateway/ui_bridge.py`, `gateway/ui_assets/`)**:
  - Upgraded MCP Hub with demand-driven LRU stdio warm-pool (`max_warm=2`, launch-fingerprint invalidation on workspace change), Windows Job Object (`KILL_ON_JOB_CLOSE`) / Linux `PR_SET_PDEATHSIG` child cleanup, dedicated `ThreadPoolExecutor(16)` for remote HTTP transports, zip-bomb-safe gzip decoding in `net_guard`, raised `DEFAULT_SYNC_GRACE_SEC=25.0`, static `cached_tools_updated_at` timestamps, `mcp_hub_search` auto-inlining schemas when `<=6` matches, fail-closed `mcp_hub_call_ro` read-only Hub bridge, and raised `optimize_smart` thresholds (`12/20`, `<=8192c`).
  - Added weak `ETag` + `If-None-Match` -> `304 Not Modified` on `GET /_local/api/overview`, `GET /_local/api/events` SSE incremental push (`UiEventBroadcaster`), active-tab-only DOM rendering, zero-jank open-drawer Hub updates, clickable 3-way Hub capability cards, and 6-locale Zero-Popup Speed Mode UI guidance.

### Added
- **In-Place Macro-Intent Batching & Workspace Docs Grounding (`gateway/routes/{files,state}.py`, `gateway/mcp/schemas.py`, `gateway/file_ops.py`)**:
  - Upgraded `files_search_batch` in place to support heterogeneous `list`, `glob`, `search`, `read`, and read-only `git` ops in 1 RTT, `files_patch` to support atomic `create_if_missing + content` (256 KiB cap, rollback-safe `unlink`) and `verify[]` arrays (1..3 commands), and `workspace_spec(include="docs")` to return bounded `AGENTS.md`/`CLAUDE.md` excerpts (`<=2500` chars) while keeping native schema budgets strictly under ceiling (`core_power_24 = 19,841 <= 20,120`, `solo_lite = 13,751 <= 14,014`).
  - Added Priority-1 `Active mounts:` and `MCP Hub:` summaries into `initialize.instructions` (`<=1,400` chars) and live RTT metrics to `gembridge doctor --live`.
- **Optional `ocr_lang` & Zero-Dependency Dark-UI Windows OCR Enhancement (`gateway/vision_bridge.py`, `gateway/routes/files.py`, `gateway/mcp/{schemas,dispatch}.py`)**:
  - Added strict BCP-47 `ocr_lang` parameter (plus `TASK_GATEWAY_OCR_LANG` env default) with graceful fallback and install hint (`ocr_warning`) across Windows WinRT, macOS Vision, and Tesseract.
  - Added alpha-safe `.NET System.Drawing` dark-UI auto-enhancement (white-background compositing, `<85` luma trigger, 16MP decompression-bomb cap, 1.5x upscale) so dark UI screenshots read accurately even on Chinese Windows hosts without an installed `en-US` OCR pack.
- **Zero-Schema-Cost Missing-Runner Failure Hints (`gateway/verify_and_compact.py`, `gateway/routes/{exec_jobs,_common}.py`)**:
  - Added shared `infer_exec_failure_hint()` surfacing actionable recovery hints (e.g., `No module named pytest` -> stdlib `python_check(args=['unittest', ...])`, missing `ruff`/`mypy`) strictly on `exit_code != 0` across `exec_tool`, `shell_exec`, `job_status`, and inline `verify` without mutating `stdout`/`stderr`.

### Fixed
- **Tiered Secret Redaction Boundaries & Single-Line Truncation Safety (`gateway/config.py`, `gateway/exec_policy.py`, `gateway/runtime_extras.py`)**:
  - Eliminated glued-token (`AAAAsk-proj-...`, `%3Dghp_...`, `\nsk-...`), suffix-glued (`AKIA...ZZZZ`, `lagk_...ZZZZ`), and JSON-escaped (`\"MY_API_KEY\": \"...\"`) redaction blind spots using anti-slug dual lookaheads (0 false positives on dated kebab/snake identifiers), widened `_format_proc_output` boundary redaction (`pad=2048` + raw-offset mapping), and synced 14 missing prefixes into `_PARTIAL_SECRET_TAIL_RE`.
- **Virtual Post-Write Overlay for Inline `verify`, Symlink Hardening & Empty-Dir Rollback (`gateway/routes/_common.py`, `gateway/verify_and_compact.py`, `gateway/exec_policy.py`, `gateway/security.py`, `gateway/file_ops.py`, `gateway/runtime_extras.py`)**:
  - Separated pre-write security confinement ($S_0$) from post-write physical existence ($S_1$) using canonical `(planned_files, planned_dirs)` across `verify_cwd` and all 10+ runner path arguments, enforced `reject_links=True` on `verify_cwd`, closed a `nonexistent/../existing_symlink` pre-resolve bypass in `security.py`, rejected intra-batch file/dir collisions, and added safe bottom-up `os.rmdir` empty-parent cleanup on rollback/checkpoint restore.
- **Max-Min Fair Batch Budgeting & Unified Head+Tail Bounded Compactor (`gateway/routes/{files,state}.py`, `gateway/verify_and_compact.py`)**:
  - Replaced greedy FIFO drains in `files_search_batch` and `files_read_batch` with exact Max-Min Fair Water-Filling preserving original index order (`0..N-1`), preventing early large reads from starving trailing lightweight ops, and updated trimmed `read` `end_line`/`next_start_line`/`etag` cleanly (dropping `etag` on single-line cuts to prevent `known_etag` poisoning).
  - Unified all command compactors onto `_cap_line` + `_split_single_line_bounded` + `_join_head_tail_bounded`, guaranteeing `len(out) <= max_chars`, preserving omission markers, trailing summaries, and `stderr` behind heavy `stdout`, and never slicing `[REDACTED_SECRET]` markers mid-token.
- **Windows OCR Shell-Bypass (`%SystemDrive%` Fix), CLIXML Elimination & Cross-Platform LF Hygiene (`gateway/vision_bridge.py`, `gateway/config.py`, `gateway/hub/stdio_transport.py`, `gateway/service.py`, `.gitattributes`)**:
  - Bypassed `Windows.Storage.StorageFile` via `FileStream -> AsRandomAccessStream` and unified canonical `WINDOWS_CORE_ENV_KEYS` across `exec_policy`, `vision_bridge`, and `stdio_transport`, permanently preventing literal `%SystemDrive%\ProgramData\Microsoft\Windows\Caches` pollution in CWD.
  - Eliminated PowerShell `-EncodedCommand` `#< CLIXML` stderr flooding via top-level `try/catch` `InnerException` unwrapping + UTF-8 output + `clean_terminal_output` defense-in-depth, and added root `.gitattributes` enforcing clean LF line endings across OSes.

## [0.11.3] - 2026-12-13

### Added
- **Custom Domain & Self-Managed Reverse Proxy Support (`--public-url`, `docs/custom-reverse-proxy.md`, closes [#39](https://github.com/mingzi206-gh/GemBridge/issues/39), thanks `@PterX`)**:
  - Added canonical `normalize_public_url()` and `is_custom_public_url()` in `gateway/config.py` (enforcing root origins without `/mcp` or subpaths for RFC 9728 / RFC 8414 OAuth 2.1 discovery) and added `--public-url` to `gembridge up` (automatically skipping managed Tailscale Funnel / `cloudflared` under `--tunnel auto` without overwriting `gateway.env`).
  - Fixed Uvicorn proxy double-processing (`proxy_headers=False` in `gateway/task_gateway.py`), inverted `_resolve_public_base_url()` precedence so explicit `TASK_GATEWAY_PUBLIC_URL` always wins over proxy headers, expanded `_PROXY_HEADERS` in `gateway/local_ui.py`, and upgraded `gembridge doctor --live` with a 4-point ingress & security check asserting public `GET /ui` and `GET /_local/api/overview` both return `HTTP 404`.
  - Added a compact 6-locale inline **Custom domain** editor right next to the `MCP` endpoint in `/ui` Overview (zero new tabs or dialogs) plus hardened Caddy / Nginx / frp templates in `docs/custom-reverse-proxy.md`.
- **Stateless Project Grounding, Scoped `workspace_spec(path=...)` & Read/Search Precision (`gateway/project_identity.py`, `gateway/file_ops.py`, `gateway/exec_policy.py`, `gateway/routes/{files,state}.py`, `gateway/memory_store.py`, [#41](https://github.com/mingzi206-gh/GemBridge/pull/41), closes [#38](https://github.com/mingzi206-gh/GemBridge/issues/38), thanks `@JingYao152`)**:
  - Unified project root/scope resolution across single-repo workspaces, multi-repo parent directories, broad roots, and `@mount/...` paths (`workspace_spec(path=...)`, `_derive_activity_scope`, and `handle_collab_resume(?path=...)`) with metadata-only `entry_docs` discovery (`{path, lines}` via `os.stat`/`os.fstat` + `O_NOFOLLOW`/`O_NONBLOCK`, avoiding Windows `DirEntry.stat().st_nlink == 0`) and zero-extra-I/O filename echo in `files_list`.
  - Hardened all read-only Git invocations (`build_readonly_git_prefix`: `--no-optional-locks`, `-c core.fsmonitor=false`, `-c core.hooksPath=<os.devnull>`, `-c protocol.ext.allow=never`, `--no-ext-diff --no-textconv`, `GIT_TERMINAL_PROMPT=0`), blocked nested symlink/junction `.git` traversal, validated regular `.git` `gitdir:`/`commondir` targets & rejected hardlinked `.git` files (preserving valid standalone worktrees and in-workspace submodules), and blocked `git status -v/--verbose` and `git reflog write`.
  - Improved truncation/timeout clarity and slice defaults: precision `read_warning` on real truncation/timeouts (`files_read(symbol=...)` governed by `sym_end > actual_end` with no JSON Schema `start_line`/`end_line` defaults clipping late symbols; `files_read` default `200 -> 350`, `files_read_batch` `120 -> 200`), `rg --max-count 21` exact probing with middle `trunc_marker` torn-line safety and sensitive-file context hardening, and `_python_search_files` `timed_out=True`.
  - Added stateless small-result `content` auto-inline in `memory_manage(action="search")` (when `include_content` is omitted, `not has_more`, `1..5` items, `<= 4,000` chars) with full read-path redaction, and tightened `initialize.instructions` while keeping schema budgets lean (`19,995 / 21,000` full, `13,905 / 14,500` lite).

### Fixed
- **Multi-Text MCP Hub Output Coalescing for Gemini Web & OAuth Client Identity Propagation (`gateway/oauth_server.py`, `gateway/security.py`, `gateway/mcp/{__init__,transport,dispatch}.py`, closes [#40](https://github.com/mingzi206-gh/GemBridge/issues/40), thanks `@miles2542`)**:
  - Fixed a pre-existing timing bug where `attach_session_client_name` ran before OAuth authentication and dropped spaces in `clientInfo.name`; propagated SQLite-backed `oauth_grants.redirect_host` and `client_name` onto `CallerIdentity` (with additive legacy DB migration) so Gemini Web stays recognized across token rotation, alias renames, and restarts.
  - Added `TASK_GATEWAY_MCP_COALESCE_TEXT_BLOCKS=auto|always|never` (default `auto`, zero `/ui` toggles) on bridged MCP Hub results to coalesce multiple `type: "text"` blocks (including interleaved `[text1, image, text2]`, trailing empty strings, and `>4 MiB` media omission notices) with `"\n\n"` for Gemini Web while preserving non-text block order, the full 64 KB total text budget, `structuredContent`, and compliant multi-block clients.
- **Lossless Incremental Polling Cursors & WAL Read Snapshots (`gateway/collab_store.py`, `gateway/memory_store.py`, `gateway/ui_bridge.py`, `gateway/mcp/schemas.py`, `gateway/routes/state.py`, [#37](https://github.com/mingzi206-gh/GemBridge/pull/37), thanks `@iglm`)**:
  - Added `next_since_seq` and `has_more` (`eff_limit + 1` probe) to `CollabStore.read_posts` and aligned sibling `MemoryStore.search_memories(since_seq=...)` to lossless ascending incremental pagination when `query` is empty, wrapped multi-query reads in `BEGIN DEFERRED` WAL snapshots, clamped `since_seq` to signed 64-bit SQLite bounds, forwarded cursors via `/_local/api/collab` and `/_local/api/memory`, and documented cursor usage in MCP schemas & `/v1/spec`.
- **Refreshed v0.11 Visual Assets (`assets/console-*.png`, `assets/demo.gif`, `assets/architecture*.svg`)**:
  - Recaptured 8 Retina `/ui` screenshots, an 18.5s `599 KB` `demo.gif`, and redesigned light/dark showcase architecture SVGs matching the current architecture.

## [0.11.2] - 2026-12-12

### Added
- **English-First 6-Locale `/ui` & Modular JSON i18n Engine (`gateway/ui_assets/i18n.js`, `gateway/ui_assets/locales/{en,zh,zh-TW,ja,es,ko}.json`, `gateway/local_ui.py`)**:
  - Refactored `i18n.js` into a pure-data `{var}` template runtime (converting all 44 legacy JS formatters and 53 inline CJK lines in `app.js` into 6 modular JSON bundles with 651 leaf keys each, 100% deep key and `{placeholder}` parity, and zero em-dashes).
  - Flipped `console.html` static defaults to English with automatic `navigator.languages` detection (`zh-TW`/`zh-HK`/`zh-MO` -> `zh-TW`, `zh*` -> `zh`, `ja*`, `es*`, `ko*`, fallback `en`), hid `#app-shell` server-side on unauthenticated `--ui-lan` loads to eliminate dashboard flash, fixed script-specific `:lang(...)` font stacks, and replaced the 2-button toggle with synced 6-language `<select>` controls on both login gate and rail.
  - Bundled all locale JSONs once inside `local_ui._get_assembled_template()` with script-safe escaping (zero new unauthenticated HTTP routes, 100% offline language switching), added machine `error_code` on LAN login/guard errors while preserving English `error` text, and updated `pyproject.toml` `package-data` to bundle `ui_assets/locales/*.json` cleanly in PyPI wheels.
- **6-Locale Zero-JS OAuth Consent & Callback Pages (`gateway/oauth_i18n.py`, `gateway/oauth_server.py`, `gateway/hub/oauth_client.py`)**:
  - Added hardened RFC 9110 `parse_accept_language()` and pure-HTML `?lang=` switcher + POST hidden-field persistence across `/oauth/authorize`, `/_local/oauth/callback`, and ephemeral MCP Hub OAuth callbacks with `Vary: Accept-Language` and strict zero-JS CSP preserved.
- **Globalized Documentation, Client Config Snippets & Wheel-Packaging Tests (`README*.md`, `docs/tailscale-only.md`, `SECURITY.md`, `CONTRIBUTING.md`, `assets/architecture*.svg`, `tests/test_i18n_and_packaging.py`)**:
  - Converted all relative links in `README.md` to absolute GitHub URLs (zero PyPI 404s), synced PR #36 policy warning to `README_zh.md`, added copy-paste client config snippets (Claude Code, Cursor, VS Code, Gemini CLI), translated `docs/tailscale-only.md` to English, refreshed stale `SECURITY.md`, `CONTRIBUTING.md`, `examples/gemini-macos/README.md`, and versionless architecture SVGs, and added 4 concise 32-line landing cards (`README_zh-TW.md`, `README_ja.md`, `README_es.md`, `README_ko.md`).

### Fixed
- **Unicode Input Validation Across OAuth, Collab & Memory (`gateway/oauth_server.py`, `gateway/collab_store.py`, `gateway/memory_store.py`)**:
  - Expanded OAuth client alias, collab thread, and memory project validators to accept Japanese Kana, Korean Hangul, Spanish accented Latin letters, and CJK Ext-A while continuing to strictly reject control characters, path traversal (`..`, `/`, `\`), whitespace, and HTML metacharacters.

## [0.11.1] - 2026-12-11

### Performance & Resilience
- **Eliminated Asyncio Event-Loop Stalls (`gateway/oauth_server.py`, `gateway/hub/manager.py`, `gateway/context.py`)**:
  - Split `OAuthStore._lock` into memory-only `_cache_lock` and SQLite `_db_lock` (strict `_db_lock -> _cache_lock` ordering) so `resolve_access_token_fast()` never stalls the Uvicorn event loop behind OAuth SQLite writes; added guarded `ctx.oauth_store.close()` during `_lifespan` shutdown.
  - Moved `McpHub` config persistence (`_atomic_write_json` / `os.fsync` / Windows `icacls`) and source `mtime` checks off `_config_lock` and off the event loop via monotonic async snapshots (`_persist_lock` + `_persist_seq`), and added lightweight `McpHub.get_init_summary()` skipping `RemoteOAuthStore._lock` and masked tool lists during handshake.
  - Upgraded `audit_event` logging (`_AsyncBufferedRotatingFileHandler`) to a bounded single-writer background queue with deterministic drain on `flush_audit_log()`, `flush_and_close_log_handles()`, and `close_loggers()`.
- **Coroutine-Level OAuth Single-Flight & Control-Plane Isolation (`gateway/security.py`, `gateway/oauth_server.py`, `gateway/mcp/`, inspired by [#33](https://github.com/mingzi206-gh/GemBridge/pull/33))**:
  - Added `asyncio.Future` single-flight coalescing in `_authenticate_bearer_async` (0 executor threads consumed by followers, strict exception propagation preventing false `401`/`429` lockouts, and `_mutation_seq` binding preventing broadcast of revoked/downgraded identities).
  - Added a shared lazy control-plane `ThreadPoolExecutor` (`max_workers=4`, `atexit` cleanup, zero import-time threads) isolating cold OAuth DB lookups, `/oauth/*` endpoints, and MCP handshake from data-plane saturation.
  - Hardened OAuth token coherency: bumped positive cache TTL to 300s, clamped rotated `access_expires_at` inside `_db_lock` after `BEGIN IMMEDIATE` (handling `grace_sec=0.0` safely on coarse Windows clocks), invalidated cache synchronously on `max_profile` updates and `_prune_tokens_locked` evictions, and cleared cache on `close()`.
- **O(1) Handshake Runtime Probes & Bounded Memory-Ring Beacon (`gateway/collab_store.py`, `gateway/file_ops.py`, `gateway/ui_bridge.py`, `gateway/office_ops.py`, `gateway/routes/state.py`)**:
  - Replaced blocking SQLite reads in `CollabStore.get_hot_handoff_beacon()` with a committed bounded memory ring (`<=200` activities / `<=32` handoffs) plus atomic `_act_pending -> _act_inflight -> _ring_activities` read-your-writes overlay (0ms wait, zero race, exact window decay); added `flush_pending_activity()` to `get_spec_summary()` and offloaded `GET /v1/spec` `_get_shell_dialect` off the event loop.
  - Upgraded `_get_shell_dialect` (3600s, preserving `(ws, PATH)` key) and `_detect_desktop_clis_cached` (600s) to single-flight non-blocking SWR; cached `is_broad_workspace` and `office_ops` `find_spec` safely; eliminated redundant `copy.deepcopy` on read-only `tools/list` hits.
- **Disconnect `499` Aborts & Per-Principal SSE Storm Protection (`gateway/mcp/transport.py`, `gateway/routes/exec_jobs.py`, inspired by [#33](https://github.com/mingzi206-gh/GemBridge/pull/33))**:
  - Added race-free `499` client-disconnect handling on body read (`ClientDisconnect`), post-parse, JSON-RPC batch items, write-gate semaphore waits, and `sync_semaphore` waits while preserving v0.11.0 federation context (`with _fed_ctx():`).
  - Added `_prune_closed_locked()` and per-principal (`family_id`) caps to `MCPNotificationHub` so a looping client minting fresh sessions cannot globally FIFO-evict other healthy clients' SSE streams; upgraded all 15 non-compliant `_asgi_*` test stubs to ASGI 3.0.

### Added
- **Refined Resume-Bundle Freshness Contract (`gateway/collab_store.py`, `gateway/routes/state.py`, `gateway/mcp/dispatch.py`, `gateway/mcp/schemas.py`, inspired by [#34](https://github.com/mingzi206-gh/GemBridge/pull/34))**:
  - Added `generated_at`, `latest_handoff_age_sec`, `latest_activity_age_sec`, `stale_after_sec` (`0` disables, default `86400s`), `handoff_status` (`"fresh" | "stale" | "none"`), `handoff_stale`, and `leases_expiring_soon_count` (`LEASE_EXPIRING_SOON_SEC = 120.0s`, strictly below the `300s` auto-renew floor to avoid false alarms), with strict HTTP/MCP validation and compact schema footprint.
- **Provider Policy & Safe-Use Guide (`docs/PROVIDER-POLICY.md`, `README.md`, `templates/local-architect-skill.tmpl.md`, [#36](https://github.com/mingzi206-gh/GemBridge/pull/36))**:
  - Documented official provider terms boundaries across Gemini Apps MCP, Gemini API, and Scheduled Tasks, safe-use guardrails, and exact Pause Writes / Revoke Sessions / official verification steps on provider restrictions (thanks `@iglm`).

## [0.11.0] - 2026-12-11

### Added
- **Remote Streamable HTTP MCP, OAuth 2.1 PKCE & Lightweight Multi-Device Federation (`gateway/hub/`, `gateway/mcp/transport.py`, `docs/MULTI-DEVICE-FEDERATION.md`, supersedes [#29](https://github.com/mingzi206-gh/GemBridge/pull/29), lightweight federation path for [#13](https://github.com/mingzi206-gh/GemBridge/issues/13))**:
  - Added full Remote Streamable HTTP MCP support (`transport: "http"`) inside MCP Hub alongside local `stdio`, supporting both static Bearer/custom headers and browser-based OAuth 2.1 Authorization Code + PKCE (with RFC 9728 Protected Resource Metadata, RFC 8414/OIDC discovery, RFC 7591 Dynamic Client Registration, single-use state, and `GET /_local/oauth/callback`).
  - Built DNS-pinned two-tier SSRF protection (`gateway/hub/net_guard.py`) that blocks link-local/cloud IMDS (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`), raw fake-IP literals, mixed-record DNS rebinding, and self-loop port/origin targets, while cleanly allowing public `https://` FQDNs (including Clash/Mihomo/Sing-box TUN fake-IP `198.18.0.2+`), WireGuard-encrypted Tailscale (`100.64.0.0/10`, `*.ts.net`), and opt-in trusted LAN `http://` (`allow_private_http=true`).
  - Added federated loop protection (`X-GemBridge-Via` / `X-GemBridge-Hop <= 2`, HTTP `508 Loop Detected`) so a primary GemBridge can federate another machine's `/mcp` or read-only `/mcp/ro` directly inside MCP Hub Catalog mode without a separate mesh daemon.
  - Preserved v0.10.1 SWR cached-tools diagnostics on HTTP servers, bounded streaming/SSE response parsing (`>64 KiB` safe), non-retryable mutating call semantics, and zero-clutter `/ui` Remote URL / Edit / OAuth management with plain-language 3-way capability cards.
- **Opt-In Token-Authenticated LAN `/ui` Console (`--ui-lan`, `--host`, `--ui-cidrs`, `TASK_GATEWAY_UI_ALLOW_LAN`, closes [#32](https://github.com/mingzi206-gh/GemBridge/issues/32))**:
  - Unified all `/ui` and `/_local/api/*` routes under per-instance `UiAccessGuard` (`gateway/local_ui.py`): loopback (`127.0.0.1` / `::1`) remains zero-login by default, while `--ui-lan` unlocks private LAN / Tailscale CIDR access behind gateway token login (`POST /_local/api/auth/login`, `HttpOnly; SameSite=Strict` session cookie with `Secure` strictly on `https`, instant token-rotation invalidation, dedicated `8/300s` rate limiter, DNS-rebinding `Host`/`Origin`/`Sec-Fetch-Site` enforcement, and proxy-header `404` kill-switch first).
  - Updated CLI LAN IP detection (`_detect_primary_lan_ip`) to skip RFC 2544 TUN fake-IP adapters (`198.18.0.0/15`) and link-local interfaces so startup banners show the real reachable LAN IP.
- **Hardened Opt-In Client Confirmation Prompt Override (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL`, `/ui -> Workspace`, supersedes [#31](https://github.com/mingzi206-gh/GemBridge/pull/31))**:
  - Added a live hot-reloadable toggle (default OFF) to emit `readOnlyHint: true` on MCP `tools/list` annotations for web AI clients that prompt on every write call, strictly preserving all server-side enforcement (security profiles, `/mcp/ro`, Pause Writes, workspace jails, and checkpoints) and fixing strict boolean env parsing (`_parse_config_bool`).

### Architecture & UX
- **Modular `gateway/hub/` Decomposition (`gateway/hub/{__init__,net_guard,oauth_client,transport,stdio_transport,http_transport,jobs,manager}.py`)**: Split the 3,590-line `gateway/mcp_hub.py` into focused transport, security, OAuth, job, and control-plane modules with a thin backward-compatible facade and CI-enforced AST import-boundary guards.
- **Plain-Language `/ui` & Discoverability Overhaul**: Rewrote new Workspace, MCP Hub, Add/Edit modal, OAuth login, and LAN login copy into clear human-first Chinese and English, added a 3-way capability guide strip on MCP Hub and contextual usage tips inside the Add modal, and updated `README.md`, `README_zh.md`, `SECURITY.md`, `docs/tailscale-only.md`, and `docs/MULTI-DEVICE-FEDERATION.md`.

## [0.10.1] - 2026-12-11

### Added
- **Zero-Config SWR Cached-Tools Refresh in MCP Hub (`gateway/mcp_hub.py`, `gateway/mcp_discovery.py`, `docs/CACHED-TOOLS-REFRESH.md`, inspired by [#28](https://github.com/mingzi206-gh/GemBridge/pull/28))**:
  - Automatic Stale-While-Revalidate (SWR) tool cache refresh across three zero-config triggers: local executable/script `mtime` drift (`cached_tools_source_mtime`), 24h background TTL expiration (`TASK_GATEWAY_HUB_CACHE_TTL_SEC`, `0` disables), and opportunistic debounced `tools/list` reconcile on first live `call_tool` start.
  - Preserves per-server opt-in `refresh_cached_tools_on_start` escape hatch (including `/_local/api/mcp_hub/{name}/toggle` pass-through), atomic replacement with rollback on persistence errors, zero-churn equality check (no `_tools_generation` bump or notification when tools are unchanged), and summary diagnostics (`cached_tool_count`, `live_tool_count`, `cached_tools_updated_at`, `cached_tools_age_sec`, `cached_tools_stale`, `last_live_tools_at`).
- **Declarative Write-Concurrency Gate & Non-Blocking Async Activity Writer (`gateway/mcp/schemas.py`, `gateway/mcp/transport.py`, `gateway/collab_store.py`, closes [#26](https://github.com/mingzi206-gh/GemBridge/issues/26), inspired by [#27](https://github.com/mingzi206-gh/GemBridge/pull/27))**:
  - Declared `ToolSpec.write_lane="fs"` in `TOOL_REGISTRY` covering `files_patch`, `files_write`, `files_move`, `files_delete`, and `office_write`, paired with a concise anti-fan-out hint on `files_write` within the schema token budget gate.
  - Per-`(principal, session, lane)` bounded write gate (`TASK_GATEWAY_MAX_CONCURRENT_WRITES`, default `2`; `TASK_GATEWAY_WRITE_QUEUE_TIMEOUT`, default `30s`) across single, batch, and SSE-progress `tools/call` paths, returning retryable JSON-RPC `-32002` (notification-safe when `"id"` is absent) while read tools bypass completely.
  - Single-writer batched `CollabStore.record_activity_async()` with O(1) idle-check read-your-writes flush and deterministic teardown in `GatewayContext`, removing SQLite write-lock contention from hot write paths.
- **Full Windows Unit-Test Gate in CI (`.github/workflows/ci.yml`)**: Enabled `python -m unittest discover -s tests -v` on `windows-latest` alongside existing Linux/macOS/Windows E2E checks (158 unit tests + 40 E2E checks).

### Fixed
- **Auth, Session Isolation & Instance-Scoped Caches (inspired by [#30](https://github.com/mingzi206-gh/GemBridge/pull/30))**:
  - Dual-bucket auth rate limiting (`auth_fails` vs `oauth_auth_fails`) prevents stale `/mcp` Bearer/refresh retry storms from locking out interactive `/oauth/authorize` while preserving strict 429 pairing-code brute-force protection and clearing prior `/mcp` IP lockouts on genuine user consent.
  - Scoped OAuth revocation (`on_oauth_revoke(family_id)`) closes only the revoked family's SSE streams, session client entries, and write semaphores instead of kicking all connected clients; added configurable `TASK_GATEWAY_OAUTH_REFRESH_GRACE_SEC` (default `30s`) and JSON `null`-to-empty coercion on `/oauth/token`.
  - Moved `/_local/api/overview` native schema metrics and 30s `rg` detection caches onto `GatewayContext` keyed by `RuntimeConfig.get_generation()` + `office_ops` capability flags, moved schema-savings caching onto `MCPServerRuntime`, and reused `oauth_summary["grants"]` to eliminate duplicate SQLite queries.
- **Streaming, Lossless Patching, Windows & UI Hardening (inspired by [#30](https://github.com/mingzi206-gh/GemBridge/pull/30))**:
  - Unified UTF-8-boundary-safe `trim_bounded_utf8` and line-by-line mixed UTF-8/GB18030 decoding in `gateway/runtime_extras.py`; enforced strict UTF-8 -> GB18030 decode on `files_patch` to prevent lossy corruption of undecodable files; preserved declared `destructiveHint` in non-readonly mode.
  - Added monotonic `stdout_total_chars` / `stderr_total_chars` job offsets past 32 KB, cancellable `job_semaphore` wait on shutdown, and configurable `TASK_GATEWAY_MAX_JOB_TIMEOUT_SEC`.
  - Added 64-bit `ctypes` `argtypes`/`restype` and `STILL_ACTIVE` check in `task_gateway_ctl._pid_alive`, `Stop-ScheduledTask` and PowerShell single-quote escaping in `service.py`, active-config verification for `tailscale funnel status`, WinRT OCR timeout fallback (`gateway/vision_bridge.py`), and UI polling mutex/backoff, modal toasts, and `toolsets` diff tracking.

## [0.10.0] - 2026-12-10

### Added
- **Declarative R/W `ToolSpec` Registry & Per-Client Read-Only Isolation ([#17](https://github.com/mingzi206-gh/GemBridge/issues/17), [#22](https://github.com/mingzi206-gh/GemBridge/pull/22))**:
  - Centralized `TOOL_REGISTRY` (`gateway/mcp/schemas.py`) declaring access modes (`read`, `write`, `mixed` with mandatory fail-closed parameter validators on `exec_tool`, `local_http_check`, `memory_manage`, `collab_board`) for all 27 native/optional tools while keeping the core tool surface unchanged (`24 / 22 / 15`; `26 / 24 / 16` with `[office]`), deriving `_MUTATING_MCP_TOOLS` and MCP `annotations` (`readOnlyHint` / `destructiveHint`) from a single source of truth.
  - Monotonic fail-closed capability intersection `effective_profile = min(global_profile, grant_max_profile, endpoint_cap, token_resource)` enforced centrally before native handlers, `mcp_hub` bridged tools (`McpHub.is_bridged_tool_readonly`), and all 46 Starlette REST routes (`ROUTE_ACCESS_MAP`), preventing `standard` grants on a `power` gateway from escalating to shell, `proc_manage`, `git push`, or root governance files (`AGENTS.md`, `CLAUDE.md`, `ACTIVE_SESSIONS.md`).
  - Per-grant `max_profile` column (`oauth_grants`, `oauth_codes`, `pairing_codes`) with `gembridge pair --read-only` / `--profile`, live `/ui` grant profile selector, instant OAuth cache eviction, and per-family SSE `notifications/tools/list_changed` teardown.
  - Dedicated read-only endpoint `/mcp/ro` with RFC 9728 discovery (`/.well-known/oauth-protected-resource/mcp/ro`) and post-auth RFC 8707 `403` anti-replay enforcement when `/mcp/ro`-scoped tokens are replayed against `/mcp`.
- **Conditional `files_read` with `known_etag` ([#21](https://github.com/mingzi206-gh/GemBridge/pull/21))**: Opt-in `If-None-Match`-style conditional reading over the exact redacted, formatted slice; unchanged re-reads omit `content` and return a compact receipt (`unchanged: true`, fresh pagination metadata, `etag`, `saved_chars`) counted honestly in token telemetry.
- **Per-tool schema quota ledger (`token_budget.top_schema_tools`) ([#20](https://github.com/mingzi206-gh/GemBridge/pull/20))**: Local `/ui` overview exposes the top-8 priciest native tool schemas (`name`, `chars`, `est_tokens`, optional `toolset`) with zero wire overhead.
- **Optional `structured.report` on `collab_board` done posts ([#18](https://github.com/mingzi206-gh/GemBridge/pull/18))**: Validated workspace-relative deliverable report path (`./` normalized before scheme/traversal checks; absolute paths, drive letters, URLs, and `..` segments rejected).
- **Contributor guide & Tailscale-only docs (`CONTRIBUTING.md`, `docs/tailscale-only.md`) ([#15](https://github.com/mingzi206-gh/GemBridge/pull/15), [#24](https://github.com/mingzi206-gh/GemBridge/pull/24))**: Added contributor module map and import-boundary guide, macOS Gemini CLI local MCP setup example, and Tailscale Serve tailnet-only guide.

### Architecture & Packaging
- **Modular `gateway/routes/` & `gateway/mcp/` Decomposition ([#16](https://github.com/mingzi206-gh/GemBridge/issues/16), [#19](https://github.com/mingzi206-gh/GemBridge/pull/19))**: Split `gateway/rest_routes.py` (3,613 lines) into `gateway/routes/{_common,files,exec_jobs,state,extras,__init__}.py` and `gateway/mcp_server.py` (2,801 lines) into `gateway/mcp/{schemas,instructions,dispatch,transport,__init__}.py` with per-app `MCPServerRuntime` isolation and thin backward-compatible facades.
- **Automatic package discovery & CI AST layer guard**: Switched `pyproject.toml` to `[tool.setuptools.packages.find]` (`include = ["gateway*"]`) and added zero-dependency AST import-boundary assertions in `tests/test_modularization_smoke.py`.

### Performance & Reliability
- **Zero-disk-blocking MCP handshake, OAuth fast cache & debounced metrics ([#23](https://github.com/mingzi206-gh/GemBridge/pull/23))**:
  - Linearizable (`_mutation_seq`) bounded OAuth Bearer memory cache (`_access_cache`, 60s TTL, max 256 entries) with synchronous invalidation across rotation, alias, profile downgrade (`set_grant_max_profile`), grant revocation, and master token rotation, plus background throttled `last_seen_at` flushing.
  - Generation-invalidated 30s bounded cache on `CollabStore.get_hot_handoff_beacon()` and off-loop `await asyncio.to_thread(rt.runtime_state)` during MCP `initialize`.
  - 150ms debounced background `token_stats.json` flushing with atomic worker handoff and deterministic teardown in `flush_mcp_metrics()` / `close_loggers()`.

## [0.9.7] - 2026-12-10

### Added
- **Zero-degradation Quota & Token Saver (`gateway/mcp_server.py`, `gateway/code_tools.py`, `gateway/rest_routes.py`, `gateway/context.py`, `/ui`)**:
  - **Lossless native tool schema slimming (~45% cut in `Power` mode)**: Trimmed repetitive boilerplate in MCP `tools/list` definitions while preserving every parameter, enum, guardrail, and behavior — cutting the 24-tool `Power` schema from `34,914` chars (`~8.73kt/turn`) down to `19,282` chars (`~4.82kt/turn`) with an enforced CI regression budget gate.
  - **Hot-reloadable Optional Toolsets & Solo Lite preset (`TASK_GATEWAY_DISABLED_TOOLSETS`, `/ui -> Workspace`)**: Hide rarely used optional modules (`collab`, `memory`, `procs`, `checkpoints`, `net`, `office`) once in `/ui` to drop native `Power` schema to `~3.39kt/turn` (~61% cut vs v0.9.6) while keeping automatic pre-mutation file snapshots and `/ui` rollback running unconditionally and syncing cleanly with `builtin_memory_enabled`.
  - **Zero-dependency Symbol Slicing on `files_read` & `files_read_batch` (`symbol=...`)**: Read an exact Python function/class (decorator-aware via stdlib AST), brace-delimited TS/JS/Go/Rust/Java/C block, or Markdown heading section in 1 round-trip without pulling a whole 2,000-line file, returning actionable `symbol_ambiguous` / `symbol_not_found` suggestions on mismatch.
  - **Opt-in oversized command log auto-compaction (`TASK_GATEWAY_AUTO_COMPACT`, default OFF)**: Automatically distills `shell_exec` / `exec_tool` outputs exceeding `8,000` chars strictly *after* `ctx.redact()`, exempting `rg` and `git diff/show/log/blame/grep/status/ls-files`, keeping head+tail context on exit-0, and preserving `files_read`/`files_patch` 100% lossless.
  - **Persistent, honest token telemetry (`state/token_stats.json`, `t` / `kt` / `Mt`)**: Live per-turn Schema footprint, cumulative calls/output, and sober cumulative savings (strictly counting real native schema savings vs v0.9.6 with 2s parallel-call turn dedup plus `symbol`/compaction output savings; Hub `catalog`-folded tools are reported separately in hover tooltips so totals are never inflated).
- **Clearer MCP Hub Direct vs Catalog UX & tighter smart defaults (`gateway/mcp_hub.py`, `gateway/ui_bridge.py`, `/ui -> MCP Hub`)**:
  - Tightened `optimize_modes(strategy="smart")` and `auto_catalog` defaults to `threshold=5, max_direct_total=10` (keeping tiny 1–5 tool servers in `direct` and auto-folding larger 6+ tool servers into `catalog`).
  - Added a clean `?` popover explaining `Direct` vs `Catalog` without cluttering the view, per-server `Catalog rec.` badges when `direct` servers exceed 5 tools, live Hub `~kt/turn` cost and earlier warning threshold (`>10` direct tools or `>2.5kt`), simplified server row controls (removing the misleading row-level `RO` toggle button while retaining quiet read-only tags and Add-dialog opt-in), and `catalog`-first safe defaults on manual add.
- **Expanded regression tests (`tests/test_quota_saver_and_toolsets.py`)**: Added 5 test groups covering the CI schema budget gate, toolsets hot-reload & checkpoint safety, post-redaction auto-compact & `git diff` exemption, Python/TS/Markdown symbol slicing, tightened Hub smart-optimize defaults, parallel-turn dedup, and persistent `token_stats.json` (126 unit tests + 40 E2E checks).

## [0.9.6] - 2026-12-10

### Added
- **Optional `[office]` pack (`office_read` / `office_write`) ([#2](https://github.com/mingzi206-gh/GemBridge/issues/2), [#6](https://github.com/mingzi206-gh/GemBridge/pull/6), [#9](https://github.com/mingzi206-gh/GemBridge/pull/9))**: Opt-in `pip install "gembridge[office]"` support for `.xlsx`, `.docx`, and `.pdf` (read-only) while keeping core dependencies strictly `starlette` + `uvicorn`.
  - Deep OOXML/Excel hardening: zip-bomb streaming caps (`2 MiB` meta-XML cap), `[Content_Types].xml` & `.rels` DOM inspection (preserving benign `http://`/`https://`/`mailto:` hyperlinks while blocking external templates/macros/char-ref bypasses/duplicate-attribute shadowing/internal `externallink`/`macrosheet`/`attachedtemplate`), `vbaData.xml` & `externallinks/` blocking, strengthened Excel formula/DDE guard (control chars, BOM/NBSP/NFKC fullwidth), sparse `XFD` bounded `ws.iter_rows`, per-cell `char_limit` truncation, cumulative `append_table` (`<=10,000` cells) and `append_rows` empty-row/max-row/sheet-title bounds, `os.fchmod` atomic permission preservation, and `desktop_bridge` blocking of macro/DDE extensions (`.xlsm`, `.docm`, `.pptm`, `.xlam`, `.xlsb`, `.xltm`, `.dotm`, `.iqy`, `.slk`).
- **Optional structured blocker inbox / verification gate on `collab_board` ([#4](https://github.com/mingzi206-gh/GemBridge/issues/4), [#5](https://github.com/mingzi206-gh/GemBridge/pull/5))**: Additive `blocked` post kind with strictly validated optional `structured` objects (`require_structured=true` per-post opt-in, NUL rejection & CRLF normalization), `collab_board(action="blockers")` / `GET /v1/collab/posts?blockers_only=1` oldest-first inbox excluding resolved threads by default (`include_resolved=1` override), exposed in `readonly` profile schema.
- **Optional `shell_exec` compact output, guarded `TASK_GATEWAY_EXTRA_PATH`, and tunable read/output limits ([#10](https://github.com/mingzi206-gh/GemBridge/issues/10))**:
  - `shell_exec(compact=True, max_compact_chars=...)` reuses GemBridge's built-in compactor strictly *after* `ctx.redact()` (lossless by default; `files_read`/`files_read_batch`/`files_patch` stay strictly lossless).
  - Local-only, append-only `TASK_GATEWAY_EXTRA_PATH` (strictly after `ctx.bin_dir` and OS system `PATH`, live re-validated against workspace/`@mount`/home/temp/world-writable dirs, capped at 16 entries) for `shell_exec` and `job_submit(tool="shell")`.
  - Local `gateway.env` tuning via `TASK_GATEWAY_MAX_READ_LINES` (`100..2000`, batch scaling `<=4000`) and `TASK_GATEWAY_MAX_OUTPUT_CHARS` (`4000..80000`), reflected dynamically in `/v1/spec` and MCP `tools/list`.

### Performance & Reliability
- **Cached `tools/list`, lifespan Hub prewarm, `rg` fallback/early-cap, SQLite WAL retries & O(1) log tailing ([#11](https://github.com/mingzi206-gh/GemBridge/pull/11))**:
  - Pure O(1) `_get_mcp_capability_state` + generation-keyed `tools/list` cache (returning defensive copies while keeping `initialize` `handoff_beacon` always fresh), lifespan-only tracked/cancellable Hub prewarm with per-server cooldown, and `15s` non-streaming `job_status` `wait_sec` clamp.
  - Trusted non-wildcard `rg` fallback discovery (rejecting symlinks/junctions + checking POSIX `X_OK`), per-search path cache + early-cap break preserving fail-closed sensitive filtering, bounded SQLite WAL lock retries with explicit rollback, Windows lock-safe log rollover with 30s `PermissionError` cooldown (`TASK_GATEWAY_LOG_MAX_MB`), and O(1) reverse-chunk UTF-8 audit log tailing.
- **MCP Streamable HTTP (`2025-11-25`) hardening ([#7](https://github.com/mingzi206-gh/GemBridge/issues/7), [#8](https://github.com/mingzi206-gh/GemBridge/pull/8))**: Per-session/global SSE stream caps with clean 429 eviction, anti-oracle unauthenticated `DELETE /mcp` handling (`<60s` uptime safe), and authenticated session teardown.

## [0.9.5] - 2026-12-09

### Added
- **Zero-dependency opt-in Vision Fallback & local offline OS OCR (`gateway/vision_bridge.py`, `files_read_image`, `/ui`)**: Addresses [#1](https://github.com/mingzi206-gh/GemBridge/issues/1) for text-only MCP hosts (such as Gemini Web) that strip standard MCP `ImageContent` blocks before model inference while keeping GemBridge strictly limited to `starlette` + `uvicorn` and zero API keys by default (`TASK_GATEWAY_VISION_PROVIDER=off`).
  - **Opt-in Vision API fallback (`gemini` / `openai`)**: Pure Python `stdlib` HTTP client (`urllib.request`, redirects blocked so credentials never cross origins, API keys sent strictly in headers and auto-redacted globally via `GatewayContext.redact`). Supports Gemini REST API (`gemini-2.5-flash`, skipping `thought` parts) and any OpenAI-compatible vision endpoint (local Ollama / LM Studio without an API key, or cloud OpenAI-compatible APIs).
  - **Zero-API-key offline OS OCR (`ocr=true` or `TASK_GATEWAY_VISION_PROVIDER=ocr`)**: Runs native `Windows.Media.Ocr` (Windows 10/11), Apple `Vision` `VNRecognizeTextRequest` (macOS), or `tesseract` (Linux) with `shell=False` and strict fail-open error handling.
  - **Local Console `/ui` hot-reload controls**: Added an **Image vision fallback** panel and configuration dialog in `/ui` -> **Workspace** with quick templates (Ollama, LM Studio, Gemini API, OS offline OCR); API keys stay strictly in local `gateway.env` and are never echoed to `/ui`, `/_local/api/overview`, or audit logs.
- **Stdlib pixel dimensions & anti-hallucination metadata (`file_ops.py`, `rest_routes.py`, `mcp_server.py`)**: Added fail-open `_parse_image_dimensions` for PNG, GIF (87a/89a), JPEG (SOF0–SOF15), and WebP (`VP8 `/`VP8L`/`VP8X`), returning `width`/`height` and a concise compatibility `note` alongside standard MCP `ImageContent` without touching Turn-0 `initialize.instructions`.
- **Local MCP Hub media-only text summary fallback (`mcp_hub.py`)**: When a bridged `stdio` MCP tool (e.g., `chrome-devtools` or `playwright` screenshots) returns only `image`/`audio` blocks with no `text` block, `_sanitize_tool_result` prepends a compact `[GemBridge Hub]` text summary so text-only hosts never receive an empty result.
- **Documentation & regression tests (`README.md`, `README_zh.md`, `tests/test_image_and_hub_media.py`)**: Documented Gemini Web's `ImageContent` limitation and all four workflows in English and Chinese; added 7 new unit/ASGI tests covering all image formats, malformed fail-open parsing, vision/OCR protocol behavior, redirect blocking, secret redaction, `/ui` hot-reload isolation, and Hub media fallback (82 unit tests + 39 E2E checks).

## [0.9.4] - 2026-12-09

### Fixed
- **Fix `git diff` `exit_code=128` on dirty repositories (`exec_policy.py`)**: Removed broken `-c diff.external=` (which caused Git to attempt spawning an empty-string binary whenever files had diffs) and replaced it with native `--no-ext-diff --no-textconv` injected directly on `git diff`, `git show`, and `git log`.
- **Restore `rg --no-ignore` / `--no-ignore-vcs` for build-artifact debugging (`exec_policy.py`)**: Re-allowed `--no-ignore` and `--no-ignore-vcs` so developers can search gitignored `dist/` / `build/` / `.next/` outputs while `-u`/`--unrestricted`, high-precedence `--iglob !` secret exclusions, dynamic `home_dir`/OS exclusions, and fail-closed `filter_rg_sensitive_output` remain enforced.
- **Template exemptions & expanded modern source extensions (`security.py`)**: Exempted safe template files (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `*.example`/`*.sample`/`*.template`) and expanded `SAFE_SOURCE_CODE_EXTS` with modern languages/templates (`.dart`, `.astro`, `.zig`, `.lua`, `.ex`, `.exs`, `.sol`, `.tf`, `.hcl`, `.prisma`, `.mdx`, `.gd`, `.wgsl`, `.glsl`, etc.) while keeping real secrets and config stores strictly blocked.
- **Zero-lag interactive REPL prompts & `wait_pattern` matching (`runtime_extras.py`)**: Added `:` to interactive prompt endings and enabled immediate flush when `wait_pattern` / `ready_pattern` matches non-secret `pending_tail` content.
- **Priority-preserving `initialize.instructions` truncation (`mcp_server.py`)**: When a workspace has many mounts or Hub servers exceeding the `1,400`-char Turn-0 ceiling, low-priority verbose segments are trimmed first so `Power mode`, `NEVER run sleep`, `broad drive root`, handoff beacons, and external memory notices are never dropped.

## [0.9.3] - 2026-12-09

### Security
- **Block `git grep -O` / `--open-files-in-pager` execution (`exec_policy.py`)**: Added `--open-files-in-pager` to `GIT_FORBIDDEN_LONG_FLAGS` and blocked any short flag containing `O` (`-O`, `-Oprog`, `-nOprog`) on `git grep`, preventing external program invocation in `readonly` and `standard` profiles.
- **Fail-closed `rg` output filtering & format lock (`exec_policy.py`)**: Removed `-I`, `-0`, `--no-filename`, `--heading`, and `--json` from the `rg` flag allowlist, placed mandatory `--with-filename --no-heading --line-number --color=never` flags AFTER user flags, excluded custom `home_dir` relative to both `cwd` and `workspace_root`, and converted `filter_rg_sensitive_output` to strict fail-closed handling (including `-C`/`-A`/`-B` `path-lineno-text` context lines, NUL bytes, JSON paths, and parse errors).
- **Runner write & `:ro` mount jails (`exec_policy.py`)**: Blocked `pytest --debug` and write-jailed `--cov-report` `:` target paths; enforced `for_write=True` on mutating `ruff format` (without `--check`/`--diff`) and `--fix`/`--fix-only`/`--unsafe-fixes`; jailed `mypy --custom-typeshed-dir` (read) and 7 `*-report` / `--export-types` flags (write); changed `cargo --target-dir` validation to `for_write=True`.

### Fixed
- **Append-only monotonic cursor in `PersistentProcessManager` (`runtime_extras.py`)**: Replaced in-place tail re-redaction with an uncommitted `pending_tail` line buffer (`stage_raw_output_locked` / `flush_pending_locked`) so early polls never leak partial split tokens and committed ring-buffer offsets stay strictly monotonic without dropping subsequent log lines.
- **Safe `local_http_check` IPv6 fallback & bare timeout handling (`rest_routes.py`)**: Restricted `[::1]` fallback strictly to immediate connect-refused/unreachable errors (eliminating duplicate `POST`/`PUT`/`DELETE` replays on timeouts or connection resets) and mapped bare `(TimeoutError, socket.timeout)` to `502` instead of `400`.
- **Smart `.venv` module probing (`exec_policy.py`)**: Added zero-subprocess `_venv_has_module` checks to `_resolve_project_python` so `pytest` / `ruff` / `mypy` skip project `.venv` directories that lack those tools and cleanly fall back to an interpreter/PATH binary that has them.
- **CLI `--allow-broad-workspace` flag separation (`cli.py`)**: Split `--allow-broad-workspace` from `--allow-self-workspace` into an independent `dest` and propagated `TASK_GATEWAY_ALLOW_BROAD_ROOTS=1` into init, `gateway.env`, and gateway subprocesses.
- **Broad-root checkpoint scoping & `SECURITY.md` alignment (`rest_routes.py`, `SECURITY.md`)**: Filtered `collab_board(action="resume", scope="project:<name>")` `recent_checkpoints` by project path segment on broad drive roots, and updated `SECURITY.md` to `0.9.x` support and `24 / 22 / 15` native MCP tool counts.
- **Expanded regression tests**: Added 3 new regression groups (`test_16`, `test_17`, `test_18`) in `tests/test_v092_security_and_reliability_audit.py` (74 unit tests + 39 E2E checks).

## [0.9.2] - 2026-12-09

### Security
- **Cross-chunk secret redaction & live cursor stability (`runtime_extras.py`, `jobs_store.py`)**: Re-redacts an overlapping tail window (`max(2048, len(chunk)+512)`) in place inside `PersistentProcessManager` ring buffers and applies 256-char lookbehind redaction on `read(cursor)` so credentials split across flush boundaries never remain in plaintext or leak via mid-buffer cursors; aligns live `jobs_store` flushes to newline/whitespace boundaries to eliminate mid-token leaks and `stdout_next_offset` shrinkage.
- **Strict `session_sync` flag allowlist & `allow_abbrev=False` (`exec_policy.py`, `session_sync.py`)**: Disables `argparse` prefix abbreviation on root and all subparsers, enforces per-subcommand flag whitelists rejecting `--fi`/`--proj`/`--work` bypasses, and aligns `session_sync` sensitive-path isolation with `HOME_DIR` and OS protected directories.
- **Read-only guard for `git reflog expire/delete` (`exec_policy.py`)**: Classifies `git reflog expire` and `git reflog delete` as mutating operations so they are blocked in `readonly` mode, `writes_paused` (`423`), and `:ro` mounts.
- **Full `exec_tool(tool="rg")` parity with `files_search` (`exec_policy.py`, `rest_routes.py`, `jobs_store.py`)**: Removes `-u`, `--unrestricted`, `--no-ignore`, and `--no-ignore-vcs` from the `rg` flag allowlist, expands `_RG_DENY_IGLOBS` with dynamic `home_dir`/OS-dir exclusions, and post-filters `rg` output lines through `_is_sensitive_path`.
- **Tighter sensitive file filtering (`security.py`)**: Removes `.txt` from `SAFE_SOURCE_CODE_EXTS` (keeping explicit exemptions for safe engineering manifests like `requirements*.txt` and `CMakeLists.txt`) and unconditionally blocks `*.jks`, `*.keystore`, `*.kdbx`, `*.cred`, `*.secret`, and `*.secrets` so `passwords.txt`, `my_secret_notes.txt`, `tokens.txt`, and `api_keys.txt` cannot bypass sensitive-file isolation.
- **Expanded loopback control-port protection (`rest_routes.py`, `file_ops.py`)**: Blocks Node.js Inspector `9229`, `8765`, `8766`, and `19222`-`19229` in `local_http_check`, and removes `9222`/`9229` and all protected control ports from `workspace_spec(ports)` recommendations.

### Fixed
- **Broad-root activity scope & missing audit trails (`rest_routes.py`)**: Imported `memory_store` to fix silent `NameError` in `_derive_activity_scope`, resolved nested `.git` repo ancestors to `project:<repo>`, and wired `_record_auto_activity` into `files_move`, `files_delete`, and `checkpoints_restore`.
- **Inline `files_patch(verify=...)` parsing (`verify_and_compact.py`)**: Preserved `go test/vet/build` and `cargo check/test/clippy/build` subcommands and stopped swallowing Windows backslash paths (e.g. `pytest tests\test_foo.py`).
- **Windows process cleanup & ACL lock performance (`exec_policy.py`, `cli.py`, `task_gateway_ctl.py`, `config.py`, `mcp_discovery.py`)**: Added 5s timeout + fallback termination on all `taskkill` invocations and cached parent `(OI)(CI)(F)` owner-only directory inheritance to eliminate 10s+ `icacls` stalls under `McpHub._config_lock`.
- **MCP Turn-0 instructions budget & Schema alignment (`mcp_server.py`)**: Compressed `_build_initialize_instructions` under a hard `1,400`-char ceiling so clients with a 1,500-char limit never truncate Power mode or anti-sleep guidance; added `max_symbols` to `files_search_batch` and aligned `collab_board` `ttl_hours` (`>=1`) / `ttl_sec` (`>=60`) minimums.
- **Path hygiene, IPv6 loopback fallback & UI/CLI consistency (`security.py`, `rest_routes.py`, `runtime_extras.py`, `app.js`, `cli.py`)**: Blocked bare Windows drive `"D:"` and `@mount//foo`; enforced `reject_links=True` consistently on `files_read` and `files_read_batch`; added `TASK_GATEWAY_BUILTIN_MEMORY` to `ENV_UPSERT_ALLOWED_KEYS`; added automatic IPv6 `[::1]` fallback to `local_http_check` and `proc_manage(wait_port=...)`; updated `/ui` `buildHandoffPrompt()` when built-in memory is disabled and aligned CLI startup banner tool counts.
- **New regression suite**: Added `tests/test_v092_security_and_reliability_audit.py` (expanding automated unit coverage to 71 tests + 39 E2E checks).

## [0.9.1] - 2026-12-09

### Changed
- **Multi-client / multi-agent terminology alignment**: Updated MCP tool descriptions (`collab_board`), Turn-0 `initialize.instructions`, OAuth 2.1 consent labels/placeholders, `/ui` strings (`console.html`, `i18n.js`, `app.js`), and English/Chinese READMEs to consistently frame collaboration features around cross-client / multi-agent workflows (e.g. web architecture review to local CLI/IDE implementation) without changing any runtime behavior.
- **Open-source non-affiliation notice**: Added explicit independent open-source project notices to `README.md` and `README_zh.md`.

## [0.9.0] - 2026-12-09

### Added
- **Zero-dependency persistent local memory (`gateway/memory_store.py`, MCP `memory_manage`)**: Pure-stdlib SQLite WAL + FTS5 memory store (`state/memory.db`) with CJK/mixed-symbol shadow indexing, weighted BM25 ranking with `LIKE` fallback, 3-layer progressive disclosure (`search` compact index -> `get` full content -> pinned Turn-0 rules), 5 durable kinds (`rule`, `preference`, `decision`, `fact`, `pitfall`), strict `human`/`agent` trust-tier isolation (human-pinned entries are read-only for remote agents), 30-pattern secret write rejection (including live gateway token check), and paginated Markdown export. Toggleable via `TASK_GATEWAY_BUILTIN_MEMORY=0/1` or `/ui`.
- **External memory MCP conflict detection & 1-click auto-yield**: Automatically detects enabled external memory servers in MCP Hub (e.g. `magpie-memory`, `mem0`, `openmemory`, or tools like `memory_search`/`memory_save`), surfaces a 1-click yield banner in `/ui`, adapts MCP `initialize.instructions` across all 3 states without split-brain dual writes, and hides `memory_manage` cleanly while keeping `collab_board` active when disabled.
- **Multi-client / multi-agent collaboration board, advisory file leases & Auto Flight Recorder (`gateway/collab_store.py`, MCP `collab_board`)**: Append-only threaded blackboard (`handoff`, `finding`, `question`, `claim`, `done`, plus local `/ui`-only human overseer `directive`), advisory file/prefix leases with concurrent-edit warnings (never hard-blocking), server-stamped OAuth client aliases (`oauth_grants.family_id`) with single-grant revocation, and a silent 200-row 72h `activity_trail` Flight Recorder feeding metadata-only hot handoff beacons into MCP `initialize.instructions` and `workspace_spec`.
- **MCP Hub transparent 40s auto-async promotion (`hub_*` jobs) & `roots/list`**: Raised default bridged child timeout to `300s` (auto-extending up to `600s` via `timeout_sec`); any bridged tool (both `direct` and `mcp_hub_call`) running past `40s` (`TASK_GATEWAY_HUB_SYNC_GRACE_SEC`) seamlessly promotes to a background `hub_*` job without cancelling the child RPC and returns `200 OK` (`promoted_to_async: true`) for unified `job_status(wait_sec=25)` / `job_cancel` polling with zero new MCP tools and single-copy deduplicated output. Added `wait_sec` (`0..45`) to `mcp_hub_call` for instant async submission, plus MCP `roots/list` capability support for child stdio servers.
- **Local Console `/ui` 6th tab (Memory & Board) + OAuth Grant Aliases**: Lazy-loaded Memory & Board tab with Human Overseer quick-post bar, active lease force-release, Promote to Memory, Copy Handoff Prompt, external-memory conflict/delegated banners, and per-grant alias/revoke controls in Overview.
- **Comprehensive v0.9.0 test suites**: Added `tests/test_v090_memory_collab_identity.py` (10 tests) and `tests/test_v090_audit_hardening.py` (5 tests), expanding automated unit coverage to 63 tests + 39 cross-platform E2E checks.

### Changed & Hardened
- **Project `.venv` auto-detection & `wt` defaults**: `pytest` and `python_check` now walk upward from `cwd` to workspace root to auto-discover non-symlinked `.venv`/`venv` Python interpreters before falling back to `sys.executable`; `exec_tool(tool="wt", args=["list"])` now defaults to `cwd`, and `wt` supports `@mount:rw` repositories with repo-level merge locking and caller attribution.
- **Search, outline, compaction & token efficiency**: Preserved leading/trailing spaces in `files_search` / `files_search_batch` patterns; surfaced ripgrep exit-code 2 regex syntax errors as `400 / ok: false` instead of silent 0 matches; added `case_sensitive` to `files_search` MCP schema; excluded `.venv`, `__pycache__`, `.pytest_cache`, `*.egg-info`, and OS swap/hibernation files from `files_list`; added 1-level nested function expansion to Python AST `files_outline`; protected valid JSON and short outputs from generic log compaction while recognizing `-m pytest -q`; unified Power/Standard `files_patch(verify="python_check ...")`; omitted redundant REST `endpoints` on MCP `workspace_spec`; capped `mcp_hub_search` descriptions to 200 chars; normalized contradictory child Hub annotations (`readOnlyHint=True => destructiveHint=False`); rewrote dot-bearing first sentences in MCP tool descriptions; persisted original `display_command` in `proc_manage` instead of PowerShell `-EncodedCommand` wrappers.
- **Concurrency & security hardening**: Added 64-slot ordered path locks (preventing AB-BA deadlocks) and `sha256` concurrent-modification guards on `rollback_on_fail`; filtered non-dev desktop/proxy/AV processes from `workspace_spec(ports)`; blocked protected local browser/proxy/GUI control ports (`2375`, `7890`, `7897`, `8384`, `9097`, `9222`, `9223`, `19222`-`19224`, configurable via env) and forced `[REDACTED]` on sensitive response headers (`Set-Cookie`, `Authorization`, `Proxy-Authenticate`, etc.) in `local_http_check`; stripped cross-session `cwd` from `shell_exec` `sleep_rejected` responses; fixed CSS flexbox collapse in the `/ui` Scan Local MCPs modal.

## [0.8.0] - 2026-12-08

### Added
- **Atomic edit + inline verify + optional auto-rollback (`files_patch` / `files_patch_multi`)**: Added optional `verify` (string command or structured `{tool, args, cwd}`), `verify_cwd`, `verify_timeout_sec`, `rollback_on_fail`, `compact` (default `true`), and `max_verify_chars` parameters to `POST /v1/files/patch`, `POST /v1/files/patch_multi`, and MCP `files_patch`. Pre-validates `verify`, `verify_cwd` jail, `:ro` mount guard, and pure-sleep rejection before mutating any file; supports both Power mode shell commands and safe Standard mode allowlist mapping (`pytest`, `python -m py_compile|unittest|ruff|mypy`, `go test`, `cargo check`, `npm`/`bun`, `git`), and atomically restores the pre-patch checkpoint via `restore_checkpoint` when `rollback_on_fail=true` and verification fails or times out.
- **Framework-aware smart log compaction (`gateway/verify_and_compact.py`)**: Zero-dependency output compactor supporting `pytest`, `unittest`, `go test`, `cargo`, `tsc`/`npm`/`bun`, and generic CLI logs, stripping noisy progress boilerplate and third-party site-packages frames while retaining failure assertions and summaries. Enabled by default for inline `files_patch(verify=...)` and opt-in (`compact=true`, `max_compact_chars`) on `POST /v1/exec`, `POST /jobs` (`wait_sec > 0`), `GET /jobs/{job_id}`, and MCP `exec_tool` / `job_submit` / `job_status`.
- **MCP `2025-11-25` Streamable HTTP `notifications/progress` heartbeats**: `POST /mcp` streams periodic `notifications/progress` SSE keepalive frames (`X-Accel-Buffering: no`) when a single `tools/call` supplies `params._meta.progressToken` and `Accept` includes `text/event-stream`, preventing proxy/client timeouts during long tool runs while keeping plain JSON callers unchanged.
- **New test coverage**: Added `tests/test_v080_verify_compact_progress.py` covering multi-framework log compaction, single- and multi-file inline verification with atomic rollback, Standard-mode allowlist mapping and pre-validation safety (`403`/`400`), `exec`/`jobs` compaction flags, and Streamable HTTP `notifications/progress` SSE streaming.

## [0.7.1] - 2026-12-08

### Changed
- **Core gateway modular decoupling (`GatewayContext` + `create_app`)**: Broke the 7,395-line `gateway/task_gateway.py` monolith down to a 376-line factory/facade (`-94.9%`) with 7 cohesive internal modules (`context.py`, `security.py`, `exec_policy.py`, `jobs_store.py`, `file_ops.py`, `rest_routes.py`, `ui_bridge.py`) and zero import-time disk/SQLite side effects via `create_app(home_dir=..., env_overrides=...)` + PEP 562 lazy compatibility accessors.
- **OAuth & MCP Hub separation**: Extracted `gateway/oauth_server.py` (1,686 lines) from `gateway/mcp_server.py` (`3,237 -> 1,745 lines`) and `gateway/mcp_discovery.py` (1,356 lines) from `gateway/mcp_hub.py` (`3,973 -> 2,694 lines`), preserving full public symbol re-exports and strictly maintaining 2 pure-Python runtime dependencies (`starlette`, `uvicorn`).
- **Package-relative imports**: Eliminated bare `sys.path.insert(0, str(GATEWAY_DIR|SCRIPT_DIR))` import hacks across `gateway/cli.py`, `gateway/task_gateway.py`, `gateway/task_gateway_ctl.py`, `gateway/session_sync.py`, `gateway/wt.py`, `init.py`, and `verify.py`.

### Performance & Testing
- **33x faster `/mcp` hot path**: Added thread-safe 60s `PATH`-aware TTL caching around shell dialect and desktop CLI lookups (`_get_shell_dialect` and `_detect_desktop_clis_cached`), reducing in-process `/mcp ping` from ~68 ms to ~2.07 ms and `/mcp tools/list` from ~131 ms to ~4.04 ms.
- **In-process ASGI factory integration suite**: Added `tests/test_asgi_factory.py` (stdlib + Starlette only, zero `httpx`) verifying zero import-time side effects, dual-instance isolation (auth, profiles, `423` write pause, per-app CSRF, OAuth pairing codes, MCP + `checkpoints_manage` rollback, clean Windows handle teardown) at ~1.4 ms/req.

## [0.7.0] - 2026-12-08

### Added
- **Batched code exploration**: `files_search_batch` (`POST /v1/files/search_batch`, available across all profiles) executes 1 to 8 concurrent `search`, `glob`, or `outline` queries in a single roundtrip (unified default `max_results=30`), with `output_mode` (`content`, `files_with_matches`, `count`) and `context_lines` (`0..3`) on `files_search`, plus optional `line_numbers` on `files_read` and `files_read_batch`.
- **MCP atomic checkpoint rollback**: Exposed `checkpoints_manage` (`list`, `diff`, `restore`) directly to MCP agents in `power` and `standard` modes so accidental edits can be rolled back atomically in-conversation.
- **1-shot session orientation & Turn-0 instructions**: `workspace_spec(include=["tree", "git", "runtime", "ports", "hub"], tree_max_entries=60)` gathers BFS repository tree (auto depth-1 on broad drive roots with 1.5s deadline), git state, dynamically detected shell dialect (e.g. `PowerShell 7.x` vs `Windows PowerShell 5.1`), local loopback dev ports with process/service names (15ms Win32 Toolhelp32 on Windows, `lsof`/`ss` on Unix), and Hub summary concurrently with per-section timeout isolation; MCP `initialize.instructions` dynamically advertises shell dialect, `@mount` aliases, broad-root memory scoping guardrails, local `agent-desktop` CLI presence, and batching rules.
- **2-minute one-time OAuth pairing codes**: `gembridge pair` and `/ui` **Generate 2m Pairing Code** issue single-use 8-character Crockford base32 codes (`XXXX-XXXX`, SHA-256 hashed, 120s TTL, IP rate-limited) accepted by `/oauth/authorize` without copying the master token.
- **Opt-in local Desktop Handoff**: `gateway/desktop_bridge.py` (`POST /v1/desktop/handoff`, MCP `desktop_handoff`, default OFF via `TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=0`) supporting safe `open_url`, non-executable workspace `open_file`, rate-limited `notify`, `clipboard_write`, and separately gated redacted `clipboard_read` (`TASK_GATEWAY_ALLOW_CLIPBOARD_READ=0`).
- **Local MCP Hub 1-click presets & output budgets**: Added curated opt-in presets (`chrome-devtools` with automatic `127.0.0.1:9222` CDP detection, `playwright`, `context7`, `memory`, `sequential-thinking`), Windsurf and Codex CLI discovery, compact `mcp_hub_search` schema mode (`include_schema=False` default), and 48 KB/block (64 KB total) bridged output truncation.
- **Wheel-packaged CLI operations**: Added `gembridge doctor` (`--json`, `--live`), `gembridge service {install,uninstall,status,render}` (Windows Task Scheduler, Linux `systemd --user`, macOS `launchd`, with cross-platform ephemeral `uvx` cache detection), and `gembridge --version` / `-V`.
- **OSS governance, unit tests & CI modernization**: Added `SECURITY.md`, `CHANGELOG.md`, fast stdlib `unittest` suite under `tests/`, and a Python `3.11`/`3.12`/`3.13` `unit-and-lint` CI job with version-sync and `node --check` JS syntax verification on Node-24 GitHub Actions.

### Changed
- **Event-driven waiting & anti-sleep guardrail**: Async jobs use `threading.Event` wakeup with `wait_sec` raised from `20s` to `25s` and incremental `stdout_offset`/`stderr_offset` cursors; `proc_manage(read|write)` supports `wait_sec` and `wait_pattern`; pure no-op sleep commands in `shell_exec` fast-fail with `400` (`code: "sleep_rejected"`) and actionable hints.
- **Modular `/ui` assets, nonce CSP & silent CSRF recovery**: Split `/ui` frontend templates into `gateway/ui_assets/` with server-side single-HTML assembly, per-request nonce Content Security Policy, and transparent same-origin CSRF token refresh across gateway restarts.
- **Docs & schema alignment**: Synced `AGENTS.md`, `README.md`, `README_zh.md`, `templates/local-architect-skill.tmpl.md`, `templates/gateway.env.example`, and MCP tool schemas to match actual runtime limits (`800` read lines, `2000` batch lines, `2 MiB` write, `4 MiB` patch, `20` multi-patch files) and all 3 security profiles (`22` / `20` / `13` native MCP tools).

### Fixed & Security
- **Tunnel URL hot-sync & CLI lifecycle**: Added loopback `POST /_local/api/runtime-url` so live tunnel URLs sync immediately to `/ui` without writing ephemeral `*.trycloudflare.com` URLs into `gateway.env`; fixed `gembridge up` clobbering custom `TASK_GATEWAY_PORT`; wired PID file tracking so `gembridge stop` cleanly stops `gembridge up`; enforced wheel workspace/port guardrails and `.ripgreprc` creation.
- **OAuth 2.1 & SSE lifecycle hardening**: Guarded `consume_csrf` and `exchange_code` with atomic single-use locks; added refresh token family revocation on post-grace replay; blocked userinfo spoofing and dangerous schemes in `redirect_uri`; fixed SSE slot leaks and added immediate session teardown on `DELETE /mcp` and revocation.
- **MCP Hub concurrency & Windows `.cmd` hardening**: Made UI Hub upsert/toggle callbacks async to prevent cross-thread asyncio corruption; propagated child `notifications/tools/list_changed` to SSE; protected active RPCs from the idle reaper and `probe_server`; tree-killed orphan processes on stdout EOF; preserved trailing args and hardened quoting in Windows `.cmd` shims.
- **Filesystem, `git push` & process safety**: Added mid-write rollback atomicity to `files_patch_multi`; skipped symlinks/NTFS junctions cleanly in `files_list` and `workspace_spec(tree)` to prevent duplicate/mis-typed entries (e.g. `C:\Documents and Settings` -> `Users`); enforced recursive sensitive-subtree checks in `files_move`; hardened `CheckpointStore` symlink/ancestor confinement and sensitive filtering; preserved POSIX file mode + `fsync` on atomic writes; blocked `git push --mirror` and protected-branch deletion refspecs; pruned/blocked broad roots when disabling `allow_broad_roots` and expanded POSIX system-dir blocks; eliminated `proc_manage` stdin-full deadlocks on `stop()`.

## [0.6.2] - 2026-12-07

### Added
- `job_submit` initial `wait_sec` long-poll support and live Job log streaming viewer in `/ui`.
- Dynamic version verification in CI reading expected CLI banner version directly from `pyproject.toml`.

### Changed
- Polished CLI tunnel handoff output and OAuth 2.1 consent page UX.

## [0.6.1] - 2026-12-07

### Added
- PyPI packaging (`pyproject.toml`, `gembridge` console entry point), OIDC Trusted Publisher release workflow (`.github/workflows/publish-pypi.yml`), and 20s demo GIF.
- `job_status` `wait_sec` long-poll support and comprehensive audit logging across all `/mcp` paths.

### Changed
- Raised Uvicorn keep-alive timeout to 120s for more stable cloud-to-local tunnel sessions.
- Refreshed `README.md` and `README_zh.md` with Light/Dark Local Console screenshots and v0.6.0 architecture SVGs.

## [0.6.0] - 2026-12-07

### Added
- **Power-default gateway & live profile switching**: Defaulted to `power` profile (20 native MCP tools including `shell_exec` and `proc_manage`), with zero-restart switching to `standard` (18 tools) and `readonly` (12 tools).
- **Native Local Control Center (`/ui`)**: Loopback-only web console (`404` on any proxy header) with Light / Warm Paper / Dark themes, ZH/EN i18n, 2-step first-run onboarding, visual folder picker, `@mount` RO/RW directory manager, opt-in whole-drive access (`TASK_GATEWAY_ALLOW_BROAD_ROOTS`), and emergency **Pause writes** (`423 Locked`).
- **Local MCP Hub (`gateway/mcp_hub.py`)**: Stdlib `stdio` MCP aggregator with multi-editor discovery (Claude Desktop, Claude Code, Cursor, Antigravity, Gemini CLI, VS Code), `direct` and 2-tool `catalog` routing, and idle child reaping.
- **Code intelligence, checkpoints & unified CLI**: Multimodal image reading (`files_read_image`), file move/delete (including safe recursive delete), EOL/BOM-preserving multi-file patches, automatic pre-mutation file checkpoints with diff/rollback, persistent process manager (`proc_manage`), and unified `gembridge up` launcher.
- **Rebrand to GemBridge**: Expanded E2E suite in `verify.py` to 37 checks across Windows, Linux, and macOS CI.

### Fixed
- Hardened Windows headless PowerShell execution using `-InputFormat None -EncodedCommand` and UTF-8 `Console.OutputEncoding` to prevent stdin hangs.

## [0.3.2] - 2026-12-06

### Fixed
- Removed Chromium `form-action` CSP redirect block on the OAuth 2.1 consent page and polished live Gemini Web OAuth and `HEAD` metadata discovery compatibility.

## [0.3.1] - 2026-12-06

### Security
- Hardened OAuth 2.1 consent page against workspace path disclosure, added bounded Dynamic Client Registration (DCR) eviction, tightened CSRF binding, and hardened MCP session IDs.

## [0.3.0] - 2026-12-06

### Added
- **Native Remote MCP (`/mcp`)**: Streamable HTTP MCP server with built-in OAuth 2.1 (PKCE S256, Dynamic Client Registration, RFC metadata discovery) and Bearer auth.
- **Pure-Python search fallback**: Automatic fallback in `/v1/files/search` when `ripgrep` (`rg`) is not installed.
- **Zero-account Quick Tunnel & Agent setup guardrails**: Added Cloudflare Quick Tunnel (`cloudflared`) trial option, `--public-url`, `AGENTS.md` setup contract, and `init.py` workspace safety prompts.

## [0.2.0] - 2026-12-06

### Added
- Cross-platform supervisor (`gateway/task_gateway_ctl.py`) with Win32 Job Object / Unix process-group cleanup, singleton verification, rotated stderr logs, and atomic `rotate-token`.
- Optional Windows C shim (`native/rg_shim.c`) with constant `O(1)`-RAM streaming JSON line capping to prevent 64 KiB pipe stalls on minified files.
- Single-repo `.worktrees/<task>` support in `gateway/wt.py` with automatic `.git/info/exclude` management, plus `verify.py --spawn-temp` (29 checks) and 3-OS CI.

### Security
- Enforced strong non-placeholder token validation, rightmost trusted-proxy `X-Forwarded-For` LRU rate limiting, pre-resolve symlink/junction/ADS/hardlink path blocking, `.git` and root governance protection, allowlisted tool flag hardening, PATH-only binary resolution, clean subprocess env allowlists, and output secret redaction.

## [0.1.0] - 2026-12-06

### Added
- Initial public release of `local-agent-gateway-kit`: loopback Starlette/Uvicorn REST task gateway (`/v1/*`, `/jobs`), `session_sync.py` SQLite WAL handoff (`ACTIVE_SESSIONS.md`), `wt.py` worktree manager, `init.py` setup script, Windows/Linux CI, SVG architecture diagram, and English/Chinese READMEs.

[Unreleased]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.7...HEAD
[0.9.7]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.6...v0.9.7
[0.9.6]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.5...v0.9.6
[0.9.5]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.4...v0.9.5
[0.9.4]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/mingzi206-gh/GemBridge/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/mingzi206-gh/GemBridge/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/mingzi206-gh/GemBridge/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/mingzi206-gh/GemBridge/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/mingzi206-gh/GemBridge/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/mingzi206-gh/GemBridge/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/mingzi206-gh/GemBridge/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/mingzi206-gh/GemBridge/compare/v0.3.2...v0.6.0
[0.3.2]: https://github.com/mingzi206-gh/GemBridge/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/mingzi206-gh/GemBridge/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/mingzi206-gh/GemBridge/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mingzi206-gh/GemBridge/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mingzi206-gh/GemBridge/releases/tag/v0.1.0
