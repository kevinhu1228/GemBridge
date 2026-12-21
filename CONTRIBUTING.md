# Contributing to GemBridge

Thanks for contributing to GemBridge. This guide summarizes our design principles, modular codebase layout, architectural boundaries, and verification commands so human contributors and coding agents can collaborate cleanly without regressions.

## Design Principles & PR Guidelines

- **First-Principles UX (Zero Extra Human Knobs)**: Complexity should be absorbed by the gateway and the AI side rather than pushed onto users as new required CLI flags, manual config edits, or multi-step setup chores. Keep the default onboarding flow (`uvx gembridge up` -> loopback `/ui` -> 2-minute pairing code -> `@Gembridge`) effortless, progressive, and reversible in `/ui`.
- **Align Early on Core Changes (`> 150` LOC)**: Bug fixes, test improvements, locale refinements, and focused docs updates are welcome directly as PRs. Before writing a core `gateway/` feature or refactor exceeding ~150 lines of code, please open a brief GitHub issue outlining the user problem, security boundary impact, and why it belongs in core so we can align on design before you invest heavy implementation effort.
- **2 Runtime Dependencies & 6-Locale Parity**: Preserve strictly **2 core runtime dependencies** (`starlette`, `uvicorn`) on Python 3.11+ (optional integrations belong under `[project.optional-dependencies]`). Any `/ui` or OAuth user-facing string change must update all **6 built-in locales** (`en`, `zh`, `zh-TW`, `ja`, `es`, `ko`) with identical keys/placeholders and **zero em-dashes (`\u2014`)**.
- **Self-Contained Examples & Tests**: Keep all documentation snippets, presets, and tests self-contained using loopback addresses or neutral RFC 2606 placeholders (`https://YOUR-HOST/mcp`, `https://mcp.example.com/mcp`). Do not add live calls, links, or promotional presets pointing to third-party commercial endpoints.

## Module Map

Edit canonical submodules rather than backward-compatible facades:

| Path | Responsibility |
| :--- | :--- |
| `gateway/routes/_common.py` | Shared helpers across REST route domains (verify/compact helpers, activity scope derivation) |
| `gateway/routes/files.py` | File list/glob/search/batch_search, symbol outline, read/batch/image, patch/write/move/delete, checkpoints |
| `gateway/routes/exec_jobs.py` | Allowlisted `exec`, workspace-jailed `shell`, persistent `proc_manage`, async `jobs` |
| `gateway/routes/state.py` | `/health`, `/v1/spec`, `memory_*`, `collab_*` |
| `gateway/routes/extras.py` | Optional `[office]` read/write, loopback `local_http`, opt-in `desktop_handoff` |
| `gateway/routes/__init__.py` | `build_rest_routes(ctx)` assembling REST `Route`s and internal `mcp_handlers` |
| `gateway/mcp/schemas.py` | Native MCP tool definitions, optional toolsets, and schema token/quota-saver helpers |
| `gateway/mcp/instructions.py` | Priority-preserving Turn-0 `initialize.instructions` builder (`<= 1400` chars) |
| `gateway/mcp/dispatch.py` | JSON-RPC 2.0 dispatch, `call_mcp_tool`, internal routing, and metrics |
| `gateway/mcp/transport.py` | `MCPNotificationHub`, SSE streams, Streamable HTTP (`POST`/`GET`/`DELETE`/`OPTIONS`), OAuth challenge helpers |
| `gateway/mcp/__init__.py` | Per-app `MCPServerRuntime` container and `build_mcp_and_oauth_routes(...)` |
| `gateway/hub/` | Modular MCP Hub (`manager.py`, `stdio_transport.py`, `http_transport.py`, `transport.py`, `oauth_client.py`, `net_guard.py`, `jobs.py`) supporting local `stdio` and remote Streamable HTTP MCP servers, 1-RTT sequential batching, OAuth 2.1 PKCE, DNS-pinned multi-IP SSRF checks, SWR cache refresh, and multi-device federation |
| `gateway/rest_routes.py`, `gateway/mcp_server.py`, `gateway/mcp_hub.py` | **Thin compatibility facades only**: do not add new handler logic or new symbols here |
| `gateway/task_gateway.py` | ASGI `create_app(...)`, runtime config, and server startup |
| `gateway/security.py`, `exec_policy.py`, `file_ops.py` | Auth, PathJail/Hub-Only/secret guards, positive allowlisted command policy, atomic file ops, and checkpoints |
| `gateway/project_identity.py` | Stateless project-root/scope resolution and metadata-only `entry_docs` discovery |
| `gateway/oauth_server.py`, `gateway/oauth_i18n.py`, `gateway/local_ui.py` | OAuth 2.1 PKCE/DCR, localized OAuth consent/callback pages, and loopback/opt-in LAN `/ui` console (`gateway/ui_assets/`, `gateway/ui_assets/locales/*.json`) |
| `gateway/collab_store.py`, `memory_store.py`, `jobs_store.py` | SQLite WAL collaboration board, external memory, and async job persistence |

## Architectural Boundaries (CI-Enforced)

`tests/test_modularization_smoke.py` enforces these import boundaries and route invariants automatically on every CI run:

1. **One-way MCP boundary**: `gateway/mcp/*` must never import `gateway.context`, `gateway.routes`, or `gateway.rest_routes`.
2. **Strict MCP internal layering**: `schemas.py` -> `instructions.py` -> `dispatch.py` -> `transport.py` -> `__init__.py` (no upward imports).
3. **REST domain isolation**: Domain modules under `gateway/routes/` (`files.py`, `exec_jobs.py`, `state.py`, `extras.py`, and any future domain file) must not import each other laterally. Place shared route helpers in `gateway/routes/_common.py`.
4. **Automatic package discovery**: `pyproject.toml` uses `[tool.setuptools.packages.find]` (`include = ["gateway*"]`), so new subpackages under `gateway/` with `__init__.py` are packaged automatically and verified by unit tests.
5. **Testing & monkeypatching**: Write new tests against canonical submodules (or inject dependencies via `GatewayContext`) instead of adding new monkeypatch shims to `gateway/rest_routes.py` or `gateway/mcp_server.py`.

## Core Invariants

- **Dependencies**: Keep strictly 2 runtime dependencies (`starlette`, `uvicorn`) and Python 3.11+ compatibility. Optional heavy packages belong under `[project.optional-dependencies]`.
- **Neutral framing**: Describe coordination features neutrally as multi-client / multi-agent workflows. Never bundle browser-automation scripts targeting third-party web UIs.
- **Secret hygiene**: Never put literal token/webhook patterns (such as `ghp_` or real webhook URLs) in test files; construct synthetic test strings dynamically at runtime.
- **Cross-OS CI safety**: Unit tests calling `exec_policy._build_rg_argv` directly must mock `gateway.exec_policy._resolve_rg_exec` because Linux unit-test runners do not install `rg`.
- **PyPI single-page README parity**: Keep `README.md` and `README_zh.md` at exact 1:1 line parity, using 100% absolute `https://` links/images (`twine check --strict`), zero raw `TASK_GATEWAY_*` names in Lines 1..55, and zero em-dashes (`\u2014`) or en-dashes (`\u2013`).

## Adding or Improving a UI Language

All `/ui` strings live as pure-data `{var}` templates in single-file JSON bundles under `gateway/ui_assets/locales/<lang>.json` (`en`, `zh`, `zh-TW`, `ja`, `es`, `ko`), which are embedded by `gateway/local_ui.py` and packaged automatically via `pyproject.toml`.

- **Improve an existing language**: Edit `gateway/ui_assets/locales/<lang>.json` directly. Preserve all JSON keys, `{placeholder}` names, `modes[].id` values, CLI flags/env vars, and keep **zero em-dashes (`\u2014`)** anywhere under `gateway/ui_assets/`.
- **Add a new language**: Copy `gateway/ui_assets/locales/en.json` to `gateway/ui_assets/locales/<lang>.json`, translate the strings, register the locale in `LANG_ORDER` / `LANG_META` / `detectBrowserLang()` (`gateway/ui_assets/i18n.js`) and the `<select data-lang-select>` options (`gateway/ui_assets/console.html`), and optionally add matching consent strings in `gateway/oauth_i18n.py`.
- **Verify key parity & packaging**:

```bash
python -m unittest tests.test_i18n_and_packaging
```

## Local Verification

Run all applicable checks before opening a PR (see [`docs/SECURITY-AND-LIMITS.md`](docs/SECURITY-AND-LIMITS.md) for enforced runtime contracts):

```bash
# 1. Frontend JS syntax (when touching gateway/ui_assets/)
node --check gateway/ui_assets/app.js
node --check gateway/ui_assets/i18n.js

# 2. Fast unit suite (includes AST import-boundary & packaging checks)
python -m unittest discover -s tests -v

# 3. Full isolated E2E security suite
python -u verify.py --spawn-temp
```
