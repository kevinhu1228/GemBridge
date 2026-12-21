# GemBridge CLI Reference

GemBridge ships a single unified CLI (`gembridge`) with two core runtime dependencies (`starlette`, `uvicorn`) and Python 3.11+ support.

Run `gembridge --version` (`-V`) to inspect the installed version.

## Install & Run

```bash
# Run directly without installing (opens loopback /ui Setup Wizard on first run)
uvx gembridge up
uvx gembridge up --workspace /path/to/your/code

# Run as a folderless Pure MCP Hub Router (aggregates local stdio + remote HTTP MCPs only)
uvx gembridge up --hub-only

# Optional: include hardened .xlsx / .docx / .pdf support (office_read & office_write)
uvx "gembridge[office]" up --workspace /path/to/your/code

# Persistent install (recommended for daily use and OS background services)
pip install gembridge                 # core (2 deps: starlette + uvicorn)
pip install "gembridge[office]"       # optional: adds openpyxl, python-docx, pypdf
# Or with uv:
uv tool install gembridge
```

To run the latest commit directly from GitHub before a PyPI release:

```bash
uvx --from git+https://github.com/mingzi206-gh/GemBridge.git gembridge up --workspace /path/to/your/code
```

### Optional `[office]` Extra

Installing `gembridge[office]` adds `openpyxl`, `python-docx`, and `pypdf` for `office_read` and `office_write` (read/write `.xlsx` and `.docx`, read `.pdf`) with streaming zip-bomb caps, OOXML `.rels` and `[Content_Types].xml` inspection (preserving benign `http`/`https`/`mailto` links), Excel formula/DDE guards, and binary pre-mutation checkpoints. It adds 2 tools in `power`/`standard` (26 / 24 total) and 1 read-only tool in `readonly` (16 total) while keeping core strictly 2 dependencies.

### Pure MCP Hub Router Mode (Zero Local Folder)

If you want to bridge local `stdio` MCP servers (such as `playwright`, `chrome-devtools`, or `context7`) and remote/federated HTTP MCP servers to cloud AI clients **without exposing any local repository folder**:

- **1-click in `/ui` (no CLI flags needed)**: Run `uvx gembridge up` and click **"Skip folder (use as MCP Hub router only)"** in the First-Run Setup Wizard, or toggle Pure MCP Hub Router mode anytime under `/ui` -> **Workspace**.
- **CLI / Headless flags**: Pass `--hub-only` to `gembridge up` (or set `TASK_GATEWAY_HUB_ONLY=1` in `gateway.env`), and `--no-hub-only` to exit Hub-Only mode from the CLI.
- **Isolation & reversibility**: While Hub-Only mode is active, GemBridge binds its internal runtime root to an isolated empty `0700` directory (`<LAGK_HOME>/hub_empty_workspace`, never `<LAGK_HOME>` itself), exposes configured MCP Hub tools plus async `hub_*` job polling (`job_status`, `job_list`, `job_cancel`; clamped cleanly on `/mcp/ro` and `--read-only`), and rejects local workspace `/v1/*` and `POST /jobs` calls post-auth with `403` (`code: "hub_only"`). Any previously saved workspace path in `gateway.env` is preserved, and you can attach a folder or switch back live in `/ui` (**Attach Folder...**) without restarting.

### Installing via a Coding Agent

Paste the repository URL into Antigravity, Claude Code, Codex, OpenCode, or Cursor and ask it to install and verify `GemBridge`. The repository [`AGENTS.md`](../AGENTS.md) contract requires the agent to ask which workspace folder (or Hub-Only mode) and security profile you want before configuring anything.

## Subcommand Reference

| Command | Purpose |
| :--- | :--- |
| `gembridge up` | Initialize if needed, start the gateway and HTTPS tunnel (`--workspace`, `--hub-only`, `--no-hub-only`, `--port`, `--tunnel`, `--tunnel-protocol`, `--public-url`, `--setup`, `--standard`, `--read-only`, `--ui-lan`, `--host`, `--ui-cidrs`, `--extra-roots`, `--open`, `--no-open`, `--copy-token`) |
| `gembridge stop` | Stop a running GemBridge process tree cleanly |
| `gembridge restart` | Restart the managed GemBridge gateway |
| `gembridge status` | Check supervisor PID, local `/health` status, and recent stderr logs |
| `gembridge ui` | Open the loopback Local Control Center (`http://127.0.0.1:<port>/ui`) in your browser |
| `gembridge pair` | Generate a 2-minute single-use `XXXX-XXXX` OAuth pairing code (`--read-only`, `--profile`, `--json`, `--home`, `--port`) |
| `gembridge token` | Copy `TASK_GATEWAY_TOKEN` to the local clipboard without printing it (`--home`) |
| `gembridge rotate-token` | Atomically generate a fresh 64-hex `TASK_GATEWAY_TOKEN` with owner-only ACLs |
| `gembridge doctor` | Run built-in local health, ACL, workspace/Hub-Only, tunnel, and DB checks (`--json`, `--live`, `--home`) |
| `gembridge service` | Manage OS background services: `install`, `uninstall`, `status`, or `render` (Windows Task Scheduler, Linux `systemd --user`, macOS `launchd`; install requires persistent `pip install` or `uv tool install`, not an ephemeral `uvx` cache) |

Source checkouts also support passthrough wrappers `gembridge init` (runs `init.py`) and `gembridge verify` (runs `verify.py`).

## What `gembridge up` Does

On first launch, `gembridge up`:

1. Initializes `~/.local-agent-gateway` (or `--home`) and generates a 64-hex `TASK_GATEWAY_TOKEN` with owner-only file ACLs.
2. When neither a workspace nor `--hub-only` is configured yet (first-run Setup Wizard), opens `http://127.0.0.1:8787/ui` in your default browser automatically so you can pick a workspace (or click **"Skip folder (use as MCP Hub router only)"**) and a security profile (pass `--no-open` to suppress auto-opening; auto-open is also skipped automatically in headless, SSH, and CI environments).
3. Starts the local gateway and HTTPS tunnel (`--tunnel auto` respects any configured custom `--public-url`, otherwise prefers Tailscale Funnel over `cloudflared`), hot-syncs the live tunnel URL to `/ui` without writing ephemeral `trycloudflare.com` URLs into `gateway.env`, and prints your `/mcp` URL, `/ui` URL, and next-step connect hint.

### Common `gembridge up` Examples

```bash
gembridge up                                            # First run opens loopback /ui Setup Wizard
gembridge up --no-open                                  # Suppress browser auto-open on first run
gembridge up --hub-only                                 # Folderless Pure MCP Hub Router mode
gembridge up --workspace /path/to/your/code             # Power mode (default, 24 tools; 26 with [office])
gembridge up --workspace /path/to/your/code --standard  # Standard mode (22 allowlisted tools, no shell)
gembridge up --workspace /path/to/your/code --read-only # Read-only mode (15 read-only tools)
gembridge up --workspace /path/to/your/code --ui-lan    # Headless Linux / LAN /ui with token login
gembridge up --workspace /path/to/your/code --public-url https://mcp.example.com
gembridge up --workspace /path/to/your/code --tunnel none --read-only
```

### `gembridge up` Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--workspace <path>` | *(Setup Wizard)* | Code workspace folder to expose. Omit on first run to open `/ui` Setup Wizard (or combine with `--hub-only` for folderless routing). |
| `--hub-only` / `--no-hub-only` | `false` | Enable or exit Pure MCP Hub Router mode (`TASK_GATEWAY_HUB_ONLY=1`/`0`). Isolates runtime root to `<LAGK_HOME>/hub_empty_workspace` (`0700`) and exposes only MCP Hub + async `hub_*` job polling. If `--no-hub-only` is passed without `--workspace` and no saved workspace exists, launches the `/ui` Setup Wizard. |
| `--home <path>` | `~/.local-agent-gateway` | Control-plane home directory for `gateway.env`, state DBs, and logs. |
| `--port <int>` | `8787` | Local port (`1024..65535`; reads `TASK_GATEWAY_PORT` from `gateway.env` when omitted). |
| `--host <ip>` | `127.0.0.1` | Bind host override (`0.0.0.0` automatically when `--ui-lan` is enabled). |
| `--tunnel <mode>` | `auto` | `auto`, `quick` (`cloudflared`), `funnel` (Tailscale Funnel), or `none`. See [`tailscale-only.md`](tailscale-only.md). |
| `--tunnel-protocol <proto>` | `http2` | `cloudflared` quick-tunnel transport: `http2` (UDP-safe default), `quic`, or `auto`. |
| `--public-url <origin>` | *(none)* | Custom HTTPS root origin behind Nginx/Caddy/frp (implies `--tunnel none`). See [`custom-reverse-proxy.md`](custom-reverse-proxy.md). |
| `--setup` | `false` | Launch loopback-only First-Run Setup Wizard at `/ui` (disables public tunnels). |
| `--allow-shell` | `true` *(default)* | Explicitly run in `power` profile. |
| `--standard`, `--strict` | `false` | Run in `standard` profile (10 allowlisted dev runners, no arbitrary shell). |
| `--read-only` | `false` | Run in strict `readonly` audit profile (zero writes, zero shell). |
| `--extra-roots <spec>` | *(none)* | Extra named mounts, e.g. `'docs:ro=/path/to/docs;libs:rw=/path/to/libs'`. |
| `--ui-lan` / `--no-ui-lan` | `false` | Enable/disable token-authenticated `/ui` access from private LAN/Tailscale CIDRs. |
| `--ui-cidrs <cidrs>` | *(private default)* | Comma-separated private LAN/Tailscale CIDRs allowed for `--ui-lan`. |
| `--open` | `false` | Open `/ui` in the default browser once ready on regular (non-first-run) starts. |
| `--no-open` | `false` | Opt out of auto-opening `/ui` in the default browser (including during first-run Setup Wizard). |
| `--copy-token` | `false` | Copy `TASK_GATEWAY_TOKEN` to the local clipboard without printing it. |

## Pairing, Tokens & OS Services

### One-Time OAuth Pairing Codes (`gembridge pair`)

```bash
gembridge pair                      # 2-minute single-use code inheriting current profile
gembridge pair --read-only          # Cap that OAuth client grant to readonly
gembridge pair --profile standard   # Cap that OAuth client grant to standard
gembridge pair --json               # Machine-readable JSON output
```

### OS Background Services (`gembridge service`)

```bash
gembridge service render            # Preview Windows Task Scheduler / systemd / launchd definition
gembridge service install --dry-run # Preview installation without modifying OS services
gembridge service install           # Register background service (requires persistent pip/uv tool install)
gembridge service status            # Inspect installed service status
gembridge service uninstall         # Remove OS service registration
```

Pass `--task-name <name>` to customize the registered service name, and `--home <path>` to target a non-default control directory.

## Diagnostics & Verification

For PyPI installs, run built-in local diagnostics:

```bash
gembridge doctor
gembridge doctor --live
gembridge doctor --json
```

From a source checkout, run the fast unit suite and full isolated E2E security suite:

```bash
python -m unittest discover -s tests -v
python verify.py --spawn-temp
python verify.py --public-url https://YOUR-PUBLIC-URL
```
