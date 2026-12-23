# Security Policy

## Supported Versions

Security fixes are backported to the current minor release line only:

| Version | Supported |
| :--- | :--- |
| `0.13.x` | Yes |
| `0.12.x` | Security fixes only |
| `< 0.12.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for an unpatched security vulnerability, and never paste live `TASK_GATEWAY_TOKEN` values, OAuth tokens, or private tunnel URLs into public threads.

1. Use GitHub Private Vulnerability Reporting: [Report a vulnerability](https://github.com/mingzi206-gh/GemBridge/security/advisories/new).
2. Include the affected GemBridge version (`gembridge --version`), operating system, active security profile (`power`, `standard`, or `readonly`), minimal reproduction steps, and security impact.
3. Maintainers aim to acknowledge private reports within **72 hours** and coordinate a fix and release advisory before public disclosure.

## Trust Boundary Overview

Treat `TASK_GATEWAY_TOKEN` as local developer access inside the configured workspace and security profile. GemBridge enforces defense-in-depth guardrails designed to contain accidental agent drift during trusted personal sessions; it is **not** a multi-tenant OS/VM sandbox. If you run GemBridge against untrusted repositories or grant access to untrusted callers, isolate it inside a container, VM, or dedicated low-privilege OS user.

### 1. Three Security Profiles & Emergency Pause

Profiles can be switched live in `http://127.0.0.1:8787/ui` or via `TASK_GATEWAY_SECURITY_PROFILE`:

- **`power` *(default since v0.6.0)***: Full workspace file operations, 10 allowlisted dev tools, persistent local memory (`memory_manage`), cross-client collaboration board (`collab_board`), workspace-jailed `shell_exec`, persistent background processes (`proc_manage`), guarded `git push` (protected branches, force-push, `--mirror`, and remote branch deletions are blocked), and automatic pre-mutation file checkpoints (24 native MCP tools; 23 when built-in memory is disabled/delegated).
- **`standard`** (`--standard` / `TASK_GATEWAY_ALLOW_SHELL=0`): Workspace file edits, `memory_manage`, `collab_board`, and 10 allowlisted dev tools (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`) with no arbitrary shell, no `git push`, and write-protected root governance files (`AGENTS.md`, `CLAUDE.md`, `ACTIVE_SESSIONS.md`) (22 native MCP tools; 21 when built-in memory is disabled/delegated).
- **`readonly`** (`--read-only` / `TASK_GATEWAY_READ_ONLY=1`): Strictly read, glob, search, batch search, outline, image inspection, read-only `memory_manage`/`collab_board`, `workspace_spec`, read-only `git`, and loopback `GET`/`HEAD` probes; zero file writes and zero shell (15 native MCP tools; 14 when built-in memory is disabled/delegated).
- **Emergency Pause (`423 Locked`)**: Flipping **Pause writes** in `/ui` immediately rejects all remote mutations across REST and MCP without terminating running read sessions.

### 2. PathJail, Secret Exclusions & Checkpoints

- **Workspace & `@mount` confinement**: All file operations are jailed to `TASK_GATEWAY_WORKSPACE_ROOT` and explicit `@alias` mounts (`ro` or `rw`). Path validation rejects NUL bytes, Windows trailing dots/spaces, NTFS Alternate Data Streams (ADS), pre-resolve symlinks/junctions, hardlinks (`st_nlink > 1`), and `.git` internals.
- **Denied secret directories & globs**: The control directory (`~/.local-agent-gateway`), `.git`, `.ssh`, `.aws`, `.kube`, `.docker`, `.gnupg`, `.cloudflared`, and sensitive filename globs (`.env`, `.env.*`, `*.env`, `.envrc`, `*.pem`, `*.key`, `*.ppk`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.cred`, `*.secret`, `*.secrets`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `.npmrc`, `.pypirc`, `.netrc`, `_netrc`, `hosts.yml`, `config.local.json`, plus non-manifest `.txt` files containing `secret`/`credential`/`password`/`token`/`api_key`) are blocked from reading, listing, searching, moving, deleting, and checkpoint capture.
- **OS system folder & loopback control-port protection**: Even when opt-in `TASK_GATEWAY_ALLOW_BROAD_ROOTS=1` is enabled, the gateway control dir, secret globs, and OS core folders (`C:\Windows`, `Program Files`, `/proc`, `/sys`, `/dev`, `/etc`, `/boot`, `/root`, `/sbin`, `/bin`, `/lib`, `/lib64`, `/usr`, `/System`, `/Library`, `/private`) remain protected; `local_http_check` blocks protected local browser/debugger/proxy/GUI control ports (`2375`, `7890`, `7897`, `8384`, `8765`, `8766`, `9097`, `9222`, `9223`, `9229`, `19222`-`19229`) and redacts `Set-Cookie`/`Authorization` response headers.
- **Pre-mutation checkpoints & output redaction**: Writes, patches, moves, and deletes automatically create rollback snapshots with symlink/ancestor confinement checks, and tool outputs/logs are redacted for tokens, PEM keys, and common secret formats.

### 3. Local Console (`/ui`) & Opt-In LAN Authentication

- **Default loopback-only**: By default, the gateway binds strictly to `127.0.0.1:<port>` with zero-login local access.
- **Unified `UiAccessGuard` & proxy kill-switch**: All `/ui` and `/_local/api/*` routes (including `/_local/oauth/callback`) enforce proxy/tunnel header rejection first: any request carrying `X-Forwarded-*`, `CF-*`, `Tailscale-*`, `Forwarded`, `Via`, `X-Real-IP`, `True-Client-IP`, or `CDN-Loop` immediately receives **`404 Not Found`**, ensuring public tunnels can never reach `/ui`.
- **Opt-in LAN/Tailscale mode (`--ui-lan` / `TASK_GATEWAY_UI_ALLOW_LAN=1`)**: Host-bootstrap-only (never mutable from `/_local/api/config`). Restricts peer IPs to validated private/Tailscale/ULA CIDRs (rejecting `0.0.0.0/0` and public CIDRs, unwrapping IPv4-mapped IPv6), validates exact `Host`/`Origin`/`Referer` and blocks `Sec-Fetch-Site: cross-site` against DNS rebinding, requires the live master `TASK_GATEWAY_TOKEN` (rejecting empty tokens, OAuth tokens, and pairing codes) with a dedicated per-IP login rate limiter (`8 / 300s`), issues a per-instance `HttpOnly; SameSite=Strict` cookie (`Secure` on HTTPS) with per-session CSRF that invalidates instantly on token rotation, and logs the real peer IP.
- `/ui` serves zero external fonts, scripts, or CDNs, applies `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and strict nonce-based CSP (`form-action 'self'`).

### 4. Authentication & OAuth 2.1 Hardening

- **Master token**: 64-hex random `TASK_GATEWAY_TOKEN` stored in `~/.local-agent-gateway/gateway.env` with owner-only file ACLs (`0600` on POSIX, user-SID-only `icacls` on Windows). Placeholder and low-entropy tokens are rejected at startup.
- **Rate limiting & proxy hygiene**: Constant-time token comparison, rightmost trusted-proxy `X-Forwarded-For` IP extraction (`TASK_GATEWAY_TRUSTED_PROXY_HOPS`), and bounded 1024-key LRU auth rate limiting.
- **OAuth 2.1 + PKCE S256 + DCR**: Atomic single-use CSRF and authorization code exchange, strict `redirect_uri` validation (blocking userinfo spoofing and dangerous schemes such as `ms-msdt`, `file`, `javascript`, `smb`, `data`), and **refresh token family revocation** that invalidates the entire token family and closes active SSE streams upon post-grace replay.
- **2-minute one-time pairing codes & per-client read-only isolation (`v0.10.0`)**: `gembridge pair` (`--read-only` / `--profile`) and `/ui` issue short-lived 8-character Crockford base32 pairing codes (`XXXX-XXXX`, SHA-256 hashed in `oauth.db`, single-use, 120-second TTL, IP rate-limited) that can cap individual OAuth grants (`max_profile`) or be downgraded live in `/ui` with immediate cache eviction and SSE notification. For static Bearer clients or quick clamping, `/mcp/ro` enforces `endpoint_cap = readonly` with RFC 9728 discovery (`/.well-known/oauth-protected-resource/mcp/ro`) and post-auth RFC 8707 `403` rejection against `/mcp` replay.

### 5. Opt-In Local Capabilities (Default OFF)

- **Local Desktop Handoff (`TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=0`)**: Disabled by default. When explicitly enabled, exposes `desktop_handoff` for `http`/`https` URL opening (rejecting userinfo/non-HTTP schemes), workspace-jailed non-executable file opening (blocking `.exe`, `.bat`, `.ps1`, `.sh`, `.py`, `.js`, `.jar`, etc.), rate-limited notifications (5/min, zero shell interpolation), and `clipboard_write` (64 KiB cap).
- **Clipboard Read (`TASK_GATEWAY_ALLOW_CLIPBOARD_READ=0`)**: Disabled by default and requires both `TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1` and `TASK_GATEWAY_ALLOW_CLIPBOARD_READ=1`. Output is capped at 16 KiB and passed through secret redaction.
- **MCP Hub (`stdio` + Remote Streamable HTTP & OAuth 2.1 PKCE)**: Strictly opt-in via `/ui` discovery/import, presets, or manual HTTP URL configuration. Bridged outputs are redacted and bounded (48 KB per text block / 64 KB total text), and Windows `.cmd` shim resolution blocks shell metacharacters. Remote HTTP servers pass through a DNS-pinned two-tier SSRF guard (`gateway/hub/net_guard.py`) that unconditionally blocks cloud metadata (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`), link-local/unspecified ranges, self-loop ports, and cross-origin redirect credential leaks, while allowing WireGuard-encrypted Tailscale peers (`100.64.0.0/10` minus `.200`, `*.ts.net`) and explicit opt-in private HTTP (`allow_private_http`) with `X-GemBridge-Via` hop-loop protection (`<=2`).
- **Client Read-Only Hint Override (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=0`)**: Default OFF. When explicitly enabled in `/ui -> Workspace` or `gateway.env` to reduce repetitive confirmation prompts in trusted single-user clients, `tools/list` advertises `readOnlyHint=true, destructiveHint=false`. Use only in trusted single-user workspaces (be mindful of prompt-injection risk when suppressing client confirmations); all server-side gates (`/mcp/ro`, `writes_paused`, security profiles, and PathJail) remain strictly enforced.

## Emergency Token & Session Rotation

If you suspect `TASK_GATEWAY_TOKEN`, an OAuth session, or a tunnel URL was exposed:

1. **Freeze mutations immediately**: Open `http://127.0.0.1:8787/ui` and enable **Pause writes** (all remote write/exec calls immediately return `423 Locked`).
2. **Revoke all OAuth sessions**: Click **Revoke Sessions** in `/ui` to invalidate all active OAuth access and refresh tokens and close open MCP SSE streams.
3. **Rotate the master token**:
   ```bash
   gembridge rotate-token
   ```
   (Add `--home /path/to/home` if using a custom control directory. This atomically generates a fresh 64-hex token in `gateway.env` and re-hardens owner-only ACLs.)
4. **Restart the gateway**:
   ```bash
   gembridge restart
   ```
   (Or stop your foreground `gembridge up` terminal and start it again.)
5. **Audit & roll back if needed**: Review `~/.local-agent-gateway/logs/task_gateway_audit.jsonl` and inspect or restore pre-mutation snapshots in `/ui` under **Checkpoints**.
