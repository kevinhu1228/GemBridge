#!/usr/bin/env python3
"""
Wheel-packaged diagnostics for GemBridge (`gembridge doctor`).

Pure Python 3.11+ stdlib only. Never prints or leaks raw secrets.
Exit code: 0 when all checks pass or warn-only; 1 if any check fails.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import locale
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

try:
    from . import config as cfg
    from . import service as svc
    from . import __version__ as _PKG_VERSION
except ImportError:
    import config as cfg  # type: ignore[no-redef]
    import service as svc  # type: ignore[no-redef]
    try:
        from gateway import __version__ as _PKG_VERSION
    except ImportError:
        _PKG_VERSION = "0.13.1"

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_WIN_PERMISSIVE_ACL_TOKENS = (
    "everyone",
    "builtin\\users",
    "authenticated users",
    "s-1-1-0",
    "s-1-5-32-545",
    "s-1-5-11",
)
_PLACEHOLDER_HOSTS = ("your-host", "example.com", "your-tailnet")


def _mk_check(
    check_id: str,
    status: str,
    summary: str,
    *,
    detail: str = "",
    hint: str = "",
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": check_id,
        "status": status,
        "summary": summary,
    }
    if detail:
        item["detail"] = detail
    if hint:
        item["hint"] = hint
    if meta:
        item["meta"] = meta
    return item


def _is_ephemeral_url(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host == "trycloudflare.com" or host.endswith(".trycloudflare.com")


def _check_owner_only_acl(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return False, "path does not exist"
    if IS_WIN:
        try:
            proc = subprocess.run(
                ["icacls", str(path)],
                capture_output=True,
                text=True,
                encoding=locale.getpreferredencoding(False),
                errors="replace",
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception as exc:
            return False, f"icacls check failed: {exc}"
        if proc.returncode != 0:
            return False, f"icacls returned rc={proc.returncode}"
        low = (proc.stdout or "").lower()
        found_bad = [tok for tok in _WIN_PERMISSIVE_ACL_TOKENS if tok in low]
        if found_bad:
            return False, f"permissive Windows ACL entries detected ({', '.join(found_bad)})"
        return True, "owner-only Windows ACL verified"
    try:
        mode = path.stat().st_mode & 0o777
        if (mode & 0o077) != 0:
            return False, f"permissions {oct(mode)} expose group/other access"
        return True, f"permissions {oct(mode)} (owner-only)"
    except OSError as exc:
        return False, f"stat failed: {exc}"


def _probe_port_and_local_api(port: int, host: str = "127.0.0.1") -> tuple[str, dict[str, Any]]:
    meta: dict[str, Any] = {"host": host, "port": port, "state": "free"}
    url_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    try:
        t0 = time.perf_counter()
        with _LOOPBACK_OPENER.open(f"http://{url_host}:{port}/health", timeout=1.5) as resp:
            body = resp.read(1024).decode("utf-8", errors="replace")
            meta["health_http"] = resp.status
            meta["health_rtt_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
            if resp.status == 200 and ("task-gateway" in body.lower() or "gembridge" in body.lower()):
                meta["state"] = "gembridge"
                if host in ("127.0.0.1", "::1", "localhost"):
                    try:
                        with _LOOPBACK_OPENER.open(f"http://{url_host}:{port}/_local/api/overview", timeout=1.5) as ov_r:
                            if ov_r.status == 200:
                                ov = json.loads(ov_r.read().decode("utf-8", errors="replace"))
                                if isinstance(ov, dict):
                                    meta["overview"] = {
                                        "ok": bool(ov.get("ok")),
                                        "setup_required": bool(ov.get("setup_required")),
                                        "security_profile": ov.get("security_profile"),
                                        "hub_only": bool(ov.get("hub_only", False)),
                                        "mcp_tools_count": ov.get("mcp_tools_count"),
                                        "mcp_url": ov.get("mcp_url"),
                                        "public_url": ov.get("public_url"),
                                        "ui_allow_lan": bool(ov.get("ui_allow_lan", False)),
                                    }
                    except Exception:
                        pass
                return "gembridge", meta
            meta["state"] = "other"
            return "other", meta
    except Exception:
        pass
    try:
        sock_host = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
        fam = socket.AF_INET6 if ":" in sock_host else socket.AF_INET
        with socket.socket(fam, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            if sock.connect_ex((sock_host, port)) == 0:
                meta["state"] = "other"
                return "other", meta
    except OSError:
        pass
    return "free", meta


def _check_sqlite_db(path: Path) -> tuple[str, str]:
    if not path.exists():
        return "absent", "not yet created"
    try:
        uri = f"{path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        try:
            row = conn.execute("PRAGMA quick_check").fetchone()
            res = str(row[0]).strip().lower() if row else "unknown"
            if res == "ok":
                return "ok", f"SQLite quick_check ok ({path.stat().st_size} bytes)"
            return "fail", f"SQLite quick_check returned {res!r}"
        finally:
            conn.close()
    except Exception as exc:
        return "fail", f"SQLite unreadable/corrupted: {exc}"


def _detect_rg_details(home: Path) -> dict[str, Any]:
    bin_dir = home / "bin"
    native_shim = bin_dir / ("rg.exe" if IS_WIN else "rg")
    real_rg = cfg.find_real_rg(bin_dir, bypass_negative_cache=True)
    shim_kind = ""
    if real_rg:
        low = real_rg.replace("\\", "/").lower()
        if "/microsoft/winget/links/" in low:
            shim_kind = "winget_shim"
        elif "/scoop/shims/" in low:
            shim_kind = "scoop_shim"
        elif "/chocolatey/bin/" in low:
            shim_kind = "choco_shim"
    elif IS_WIN:
        # Check common Windows winget/scoop shim paths even if not in current PATH
        local_app = os.environ.get("LOCALAPPDATA", "")
        win_cands = [
            ("winget_shim", Path(local_app) / "Microsoft" / "WinGet" / "Links" / "rg.exe" if local_app else None),
            ("scoop_shim", Path.home() / "scoop" / "shims" / "rg.exe"),
        ]
        for kind, cand in win_cands:
            if cand is not None and cand.is_file():
                real_rg = str(cand)
                shim_kind = f"{kind}_off_path"
                break
    return {
        "real_rg": real_rg,
        "native_guard_shim": str(native_shim) if native_shim.is_file() else None,
        "windows_shim_kind": shim_kind or None,
    }


def _check_tunnels(configured_public_url: str = "") -> dict[str, Any]:
    norm_custom_pub = ""
    if cfg.is_custom_public_url(configured_public_url):
        norm_custom_pub = cfg.normalize_public_url(configured_public_url)
    ts_bin = shutil.which("tailscale")
    cf_bin = shutil.which("cloudflared")
    ts_state = "not_installed"
    ts_dns = ""
    funnel_ready = False
    if ts_bin:
        ts_state = "installed"
        try:
            st = subprocess.run(
                [ts_bin, "status", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            if st.returncode == 0 and st.stdout.strip():
                data = json.loads(st.stdout)
                ts_state = str(data.get("BackendState") or "unknown")
                dns = ((data.get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
                if dns.endswith(".ts.net"):
                    ts_dns = f"https://{dns}"
        except Exception:
            pass
        if ts_dns:
            try:
                fn = subprocess.run(
                    [ts_bin, "funnel", "status"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    creationflags=CREATE_NO_WINDOW,
                )
                comb = f"{fn.stdout}\n{fn.stderr}".lower()
                has_active_cfg = ("funnel on" in comb) or ("https://" in comb and "proxy" in comb)
                if (
                    fn.returncode == 0
                    and has_active_cfg
                    and "not enabled" not in comb
                    and "funnel is not" not in comb
                    and "no serve config" not in comb
                    and "no funnel" not in comb
                ):
                    funnel_ready = True
            except Exception:
                pass
    meta = {
        "custom_public_url": norm_custom_pub or None,
        "tailscale": {"binary": ts_bin, "state": ts_state, "dns_url": ts_dns or None, "funnel_ready": funnel_ready},
        "cloudflared": {"binary": cf_bin},
    }
    if norm_custom_pub:
        return _mk_check(
            "tunnel.readiness",
            "pass",
            f"Custom public URL configured ({norm_custom_pub}, BYO reverse proxy)",
            hint="Run 'gembridge doctor --live' to verify OAuth discovery and confirm /ui returns 404 publicly.",
            meta=meta,
        )
    if funnel_ready:
        return _mk_check("tunnel.readiness", "pass", f"Tailscale Funnel ready ({ts_dns})", meta=meta)
    if cf_bin and ts_bin:
        return _mk_check(
            "tunnel.readiness",
            "pass",
            f"cloudflared ready; tailscale installed (state={ts_state}, funnel not active)",
            meta=meta,
        )
    if cf_bin:
        return _mk_check("tunnel.readiness", "pass", f"cloudflared ready ({cf_bin})", meta=meta)
    if ts_bin:
        return _mk_check(
            "tunnel.readiness",
            "warn",
            f"tailscale installed (state={ts_state}) but Funnel not active; cloudflared not found",
            hint="Run 'tailscale up' & 'tailscale funnel --bg <port>', install cloudflared, or pass '--public-url https://mcp.yourdomain.com'.",
            meta=meta,
        )
    return _mk_check(
        "tunnel.readiness",
        "warn",
        "No HTTPS tunnel binary (tailscale / cloudflared) or custom public URL configured",
        hint="Install Tailscale / cloudflared, or run 'gembridge up --public-url https://mcp.yourdomain.com' behind your own reverse proxy.",
        meta=meta,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _http_probe_once(url: str, *, timeout: float = 6.0, follow_redirects: bool = True) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, headers={"User-Agent": f"gembridge-doctor/{_PKG_VERSION}"})
    opener = (
        urllib.request.build_opener()
        if follow_redirects
        else urllib.request.build_opener(_NoRedirectHandler())
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(65536).decode("utf-8", errors="replace")
            return int(resp.status), hdrs, body
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else ())}
        try:
            body = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return int(exc.code), hdrs, body


def _probe_live_public_url(pub_url: str, *, extra_tokens: list[str] | tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Run 4-point live ingress & security verification against TASK_GATEWAY_PUBLIC_URL."""
    raw = str(pub_url or "").strip().rstrip("/")
    low_pub = raw.lower()
    if not raw or any(ph in low_pub for ph in _PLACEHOLDER_HOSTS):
        return [
            _mk_check(
                "tunnel.live_probe",
                "warn",
                "No non-placeholder TASK_GATEWAY_PUBLIC_URL configured for --live probe",
                hint="Set a custom domain with 'gembridge up --public-url https://mcp.yourdomain.com' or run 'gembridge up --tunnel funnel'.",
            )
        ]
    if _is_ephemeral_url(raw):
        return [
            _mk_check(
                "tunnel.live_probe",
                "warn",
                f"Skipping --live probe for ephemeral Quick Tunnel URL ({raw})",
                hint="Ephemeral trycloudflare.com URLs expire when stopped; use Tailscale Funnel or a custom domain for permanent HTTPS.",
            )
        ]
    try:
        norm_pub = cfg.normalize_public_url(raw)
    except ValueError as exc:
        return [
            _mk_check(
                "tunnel.live_probe",
                "fail",
                f"Invalid TASK_GATEWAY_PUBLIC_URL ({raw}): {exc}",
                hint="Use an origin-only URL without /mcp or subpath, e.g. https://mcp.yourdomain.com.",
            )
        ]

    out: list[dict[str, Any]] = []
    health_url = f"{norm_pub}/health"
    try:
        t0 = time.perf_counter()
        code, _hdrs, _body = _http_probe_once(health_url, timeout=6.0, follow_redirects=False)
        health_rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if code == 200:
            out.append(
                _mk_check(
                    "tunnel.live_probe",
                    "pass",
                    f"GET {health_url} -> HTTP 200 ({health_rtt_ms:.1f} ms)",
                    meta={"url": health_url, "http_status": code, "rtt_ms": health_rtt_ms},
                )
            )
        else:
            out.append(
                _mk_check(
                    "tunnel.live_probe",
                    "fail",
                    f"GET {health_url} -> HTTP {code} ({health_rtt_ms:.1f} ms)",
                    hint="Verify GemBridge is running and your reverse proxy forwards /health to 127.0.0.1:<port>.",
                    meta={"url": health_url, "http_status": code, "rtt_ms": health_rtt_ms},
                )
            )
            return out
    except Exception as exc:
        out.append(
            _mk_check(
                "tunnel.live_probe",
                "fail",
                cfg.redact_secrets(f"GET {health_url} failed: {exc}", extra_tokens),
                hint="Verify GemBridge is running and your tunnel or reverse proxy is reachable.",
            )
        )
        return out

    oauth_issues: list[str] = []
    try:
        mcp_code, mcp_hdrs, _ = _http_probe_once(f"{norm_pub}/mcp", timeout=6.0, follow_redirects=False)
        www_auth = mcp_hdrs.get("www-authenticate", "")
        expected_prm = f"{norm_pub}/.well-known/oauth-protected-resource"
        if mcp_code != 401:
            oauth_issues.append(f"GET /mcp returned HTTP {mcp_code} (expected 401)")
        elif expected_prm not in www_auth:
            oauth_issues.append(f"WWW-Authenticate missing resource_metadata={expected_prm!r}")
    except Exception as exc:
        oauth_issues.append(cfg.redact_secrets(f"GET /mcp failed: {exc}", extra_tokens))

    try:
        prm_code, _, prm_body = _http_probe_once(f"{norm_pub}/.well-known/oauth-protected-resource", timeout=6.0, follow_redirects=False)
        if prm_code != 200:
            oauth_issues.append(f"GET /.well-known/oauth-protected-resource returned HTTP {prm_code}")
        else:
            prm = json.loads(prm_body)
            if str(prm.get("resource") or "").rstrip("/") != f"{norm_pub}/mcp":
                oauth_issues.append(f"protected-resource mismatch: {prm.get('resource')!r} != {norm_pub + '/mcp'!r}")
    except Exception as exc:
        oauth_issues.append(cfg.redact_secrets(f"protected-resource check failed: {exc}", extra_tokens))

    try:
        oas_code, _, oas_body = _http_probe_once(f"{norm_pub}/.well-known/oauth-authorization-server", timeout=6.0, follow_redirects=False)
        if oas_code != 200:
            oauth_issues.append(f"GET /.well-known/oauth-authorization-server returned HTTP {oas_code}")
        else:
            oas = json.loads(oas_body)
            if str(oas.get("issuer") or "").rstrip("/") != norm_pub:
                oauth_issues.append(f"authorization-server issuer mismatch: {oas.get('issuer')!r} != {norm_pub!r}")
    except Exception as exc:
        oauth_issues.append(cfg.redact_secrets(f"authorization-server check failed: {exc}", extra_tokens))

    if oauth_issues:
        out.append(
            _mk_check(
                "tunnel.live_oauth_metadata",
                "fail",
                "; ".join(oauth_issues),
                hint="Ensure TASK_GATEWAY_PUBLIC_URL matches your external origin and your proxy forwards /.well-known/*, /oauth/*, and /mcp.",
            )
        )
    else:
        out.append(
            _mk_check(
                "tunnel.live_oauth_metadata",
                "pass",
                f"OAuth 2.1 discovery & WWW-Authenticate match {norm_pub}",
            )
        )

    leaked: list[str] = []
    for admin_path in ("/ui", "/_local/api/overview"):
        try:
            acode, _, _ = _http_probe_once(f"{norm_pub}{admin_path}", timeout=6.0, follow_redirects=False)
            if acode != 404:
                leaked.append(f"GET {admin_path} -> HTTP {acode} (MUST be 404)")
        except Exception as exc:
            leaked.append(cfg.redact_secrets(f"GET {admin_path} probe error: {exc}", extra_tokens))
    if leaked:
        out.append(
            _mk_check(
                "security.public_ui_isolation",
                "fail",
                "CRITICAL: Local admin console is exposed or not returning 404 via public origin: " + "; ".join(leaked),
                hint=(
                    "Block /ui and /_local/ with 'return 404' in Nginx/Caddy, forward Host + X-Forwarded-For/X-Forwarded-Proto, "
                    "and NEVER expose GemBridge via raw L4 TCP forwarding (e.g. frp tcp / ssh -R) without L7 proxy headers."
                ),
            )
        )
    else:
        out.append(
            _mk_check(
                "security.public_ui_isolation",
                "pass",
                f"Admin isolation verified: {norm_pub}/ui and /_local/api/overview both return HTTP 404",
            )
        )
    return out


def collect_doctor_report(home_dir: Path | None = None, *, live: bool = False) -> dict[str, Any]:
    explicit_home = home_dir is not None
    home = home_dir.expanduser().resolve() if home_dir is not None else cfg.resolve_home()
    env_file = (home / "gateway.env") if explicit_home else cfg.resolve_env_file(home)
    env_exists = env_file.is_file()
    env_map = cfg.parse_env_file(env_file) if env_exists else {}

    def _setting(key: str, default: str = "") -> str:
        if not explicit_home:
            v = os.environ.get(key)
            if v is not None and v.strip() != "":
                return v.strip()
        if key in env_map and env_map[key].strip() != "":
            return env_map[key].strip()
        return default

    raw_token = _setting("TASK_GATEWAY_TOKEN", "")
    extra_tokens = (raw_token,) if raw_token else ()
    checks: list[dict[str, Any]] = []

    # 1. Python runtime
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    eph, eph_msg = svc.is_ephemeral_python()
    if sys.version_info < (3, 11):
        checks.append(_mk_check("runtime.python", "fail", f"Python {py_ver} is unsupported (requires >=3.11)"))
    elif eph:
        checks.append(
            _mk_check(
                "runtime.python",
                "warn",
                f"Python {py_ver} (ephemeral uvx cache interpreter)",
                detail=eph_msg,
                hint="For background OS services, install persistently with 'uv tool install gembridge' or 'pip install gembridge'.",
                meta={"version": py_ver, "executable": sys.executable, "ephemeral": True},
            )
        )
    else:
        checks.append(
            _mk_check(
                "runtime.python",
                "pass",
                f"Python {py_ver} ({sys.executable})",
                meta={"version": py_ver, "executable": sys.executable, "ephemeral": False},
            )
        )

    # 2. Runtime dependencies
    missing_deps: list[str] = []
    dep_versions: dict[str, str] = {}
    for pkg in ("starlette", "uvicorn"):
        if importlib.util.find_spec(pkg) is None:
            missing_deps.append(pkg)
        else:
            try:
                dep_versions[pkg] = importlib.metadata.version(pkg)
            except Exception:
                dep_versions[pkg] = "installed"
    if missing_deps:
        checks.append(
            _mk_check(
                "runtime.dependencies",
                "fail",
                f"Missing required runtime packages: {', '.join(missing_deps)}",
                hint="Reinstall with: pip install gembridge",
                meta={"versions": dep_versions, "missing": missing_deps},
            )
        )
    else:
        checks.append(
            _mk_check(
                "runtime.dependencies",
                "pass",
                ", ".join(f"{k} {v}" for k, v in dep_versions.items()),
                meta={"versions": dep_versions},
            )
        )

    # 3. Home dir & gateway.env existence + owner-only ACL
    if not env_exists:
        checks.append(
            _mk_check(
                "config.home_and_env",
                "warn",
                f"Control-plane env file not found ({env_file})",
                hint="Run 'gembridge up' (or 'gembridge up --workspace <dir>') to initialize.",
                meta={"home_dir": str(home), "env_file": str(env_file), "exists": False},
            )
        )
    else:
        ok_home_acl, home_acl_msg = _check_owner_only_acl(home)
        ok_env_acl, env_acl_msg = _check_owner_only_acl(env_file)
        if ok_home_acl and ok_env_acl:
            checks.append(
                _mk_check(
                    "config.home_and_env",
                    "pass",
                    f"Found {env_file} with owner-only ACL",
                    meta={"home_dir": str(home), "env_file": str(env_file), "home_acl": home_acl_msg, "env_acl": env_acl_msg},
                )
            )
        else:
            issues = []
            if not ok_home_acl:
                issues.append(f"home: {home_acl_msg}")
            if not ok_env_acl:
                issues.append(f"gateway.env: {env_acl_msg}")
            checks.append(
                _mk_check(
                    "config.home_and_env",
                    "warn",
                    f"ACL warning on {env_file}",
                    detail="; ".join(issues),
                    hint="Re-run 'gembridge up' or tighten file permissions to owner-only.",
                    meta={"home_dir": str(home), "env_file": str(env_file), "home_acl": home_acl_msg, "env_acl": env_acl_msg},
                )
            )

    # 4. Token validity (ZERO raw secret leaks)
    tok_meta = {
        "present": bool(raw_token),
        "length": len(raw_token),
        "distinct_chars": len(set(raw_token)) if raw_token else 0,
    }
    if not env_exists and not raw_token:
        checks.append(
            _mk_check(
                "config.token",
                "warn",
                "No TASK_GATEWAY_TOKEN configured yet",
                hint="A 64-hex token is generated automatically on first 'gembridge up'.",
                meta={**tok_meta, "valid": False},
            )
        )
    else:
        ok_tok, tok_err = cfg.validate_gateway_token(raw_token)
        tok_meta["valid"] = ok_tok
        if ok_tok:
            checks.append(
                _mk_check(
                    "config.token",
                    "pass",
                    f"TASK_GATEWAY_TOKEN valid (length={len(raw_token)}, distinct={tok_meta['distinct_chars']})",
                    meta=tok_meta,
                )
            )
        else:
            checks.append(
                _mk_check(
                    "config.token",
                    "fail",
                    cfg.redact_secrets(tok_err, extra_tokens),
                    hint="Run 'gembridge rotate-token' to generate a strong 64-hex secret.",
                    meta=tok_meta,
                )
            )

    # 5. Workspace & extra mounts safety (skipped in hub-only mode)
    hub_only = _setting("TASK_GATEWAY_HUB_ONLY", "0").lower() in ("1", "true", "yes", "on")
    allow_broad = _setting("TASK_GATEWAY_ALLOW_BROAD_ROOTS", "0").lower() in ("1", "true", "yes", "on")
    ws_raw = _setting("TASK_GATEWAY_WORKSPACE_ROOT", "") or _setting("LSM_WORKSPACE_ROOT", "")
    extra_raw = _setting("TASK_GATEWAY_EXTRA_ROOTS", "")
    if hub_only:
        checks.append(
            _mk_check(
                "config.workspace",
                "pass",
                "Hub-only mode active (no local workspace required)",
                meta={"hub_only": True},
            )
        )
    elif not env_exists and not ws_raw:
        checks.append(
            _mk_check(
                "config.workspace",
                "warn",
                "Workspace root not configured yet",
                hint="Pass --workspace <dir> or select a folder in /ui on first 'gembridge up'.",
            )
        )
    else:
        ws_err = ""
        ws_resolved = ""
        try:
            resolved_ws = cfg.validate_workspace_path(
                ws_raw,
                allow_broad_roots=allow_broad,
                forbidden_dirs=(home,),
                must_exist=True,
            )
            ws_resolved = str(resolved_ws)
        except ValueError as exc:
            ws_err = str(exc)

        mount_issues: list[str] = []
        valid_mounts: list[str] = []
        if extra_raw:
            for chunk in re.split(r"[;\r\n]+", extra_raw):
                item = chunk.strip()
                if not item:
                    continue
                if "=" not in item:
                    mount_issues.append(f"malformed mount entry: {item!r}")
                    continue
                lhs, p_raw = item.split("=", 1)
                alias = lhs.split(":", 1)[0].strip().lower()
                try:
                    m_path = cfg.validate_workspace_path(
                        p_raw.strip().strip("\"'"),
                        allow_broad_roots=allow_broad,
                        forbidden_dirs=(home,),
                        must_exist=True,
                    )
                    valid_mounts.append(f"{alias}={m_path}")
                except ValueError as exc:
                    mount_issues.append(f"mount '{alias}': {exc}")

        if ws_err:
            checks.append(
                _mk_check(
                    "config.workspace",
                    "fail",
                    f"Workspace validation failed: {ws_err}",
                    hint="Update TASK_GATEWAY_WORKSPACE_ROOT via /ui or 'gembridge up --workspace <dir>'.",
                    meta={"allow_broad_roots": allow_broad, "mount_issues": mount_issues},
                )
            )
        elif mount_issues:
            checks.append(
                _mk_check(
                    "config.workspace",
                    "warn",
                    f"Workspace OK ({ws_resolved}), but {len(mount_issues)} extra mount warning(s)",
                    detail="; ".join(mount_issues),
                    hint="Review TASK_GATEWAY_EXTRA_ROOTS in /ui or gateway.env.",
                    meta={"workspace": ws_resolved, "allow_broad_roots": allow_broad, "valid_mounts": valid_mounts, "mount_issues": mount_issues},
                )
            )
        else:
            suffix = f" (+{len(valid_mounts)} extra mount(s))" if valid_mounts else ""
            checks.append(
                _mk_check(
                    "config.workspace",
                    "pass",
                    f"Workspace valid: {ws_resolved}{suffix}",
                    meta={"workspace": ws_resolved, "allow_broad_roots": allow_broad, "valid_mounts": valid_mounts},
                )
            )

    # 6. Bind host, LAN /ui policy & live local API
    ui_allow_lan = _setting("TASK_GATEWAY_UI_ALLOW_LAN", "0").lower() in ("1", "true", "yes", "on")
    raw_bind_host = _setting("TASK_GATEWAY_BIND_HOST", "")
    raw_ui_cidrs = _setting("TASK_GATEWAY_UI_ALLOWED_CIDRS", "")
    raw_ui_hosts = _setting("TASK_GATEWAY_UI_ALLOWED_HOSTS", "")
    eff_bind_host = "127.0.0.1"
    probe_host = "127.0.0.1"
    ui_net_issues: list[str] = []
    try:
        eff_bind_host = cfg.validate_bind_host(raw_bind_host) if raw_bind_host else ("0.0.0.0" if ui_allow_lan else "127.0.0.1")
        probe_host = cfg.get_probe_host(home, env_map=env_map, bind_host=eff_bind_host)
    except ValueError as exc:
        ui_net_issues.append(str(exc))
    parsed_cidrs: tuple[Any, ...] = ()
    if ui_allow_lan or raw_ui_cidrs:
        try:
            parsed_cidrs = cfg.parse_ui_allowed_cidrs(raw_ui_cidrs)
        except ValueError as exc:
            ui_net_issues.append(str(exc))
    if ui_allow_lan or raw_ui_hosts:
        try:
            cfg.parse_ui_allowed_hosts(raw_ui_hosts)
        except ValueError as exc:
            ui_net_issues.append(str(exc))
    if ui_net_issues:
        checks.append(
            _mk_check(
                "network.ui_access",
                "fail",
                f"Invalid LAN /ui network configuration: {'; '.join(ui_net_issues)}",
                hint="Check TASK_GATEWAY_BIND_HOST, TASK_GATEWAY_UI_ALLOWED_CIDRS, and TASK_GATEWAY_UI_ALLOWED_HOSTS in gateway.env.",
            )
        )
    elif ui_allow_lan:
        cidr_list = ", ".join(str(n) for n in parsed_cidrs)
        if eff_bind_host in ("127.0.0.1", "::1"):
            checks.append(
                _mk_check(
                    "network.ui_access",
                    "warn",
                    f"TASK_GATEWAY_UI_ALLOW_LAN=1 but TASK_GATEWAY_BIND_HOST={eff_bind_host} (LAN peers cannot connect)",
                    hint="Unset TASK_GATEWAY_BIND_HOST (auto-binds 0.0.0.0) or set a private LAN IP.",
                    meta={"ui_allow_lan": True, "bind_host": eff_bind_host, "cidrs": [str(n) for n in parsed_cidrs]},
                )
            )
        else:
            checks.append(
                _mk_check(
                    "network.ui_access",
                    "pass",
                    f"LAN /ui enabled on {eff_bind_host} (token login + proxy-header 404 isolation; CIDRs: {cidr_list})",
                    meta={"ui_allow_lan": True, "bind_host": eff_bind_host, "cidrs": [str(n) for n in parsed_cidrs]},
                )
            )

    port_raw = _setting("TASK_GATEWAY_PORT", "8787")
    port_val: int | None = None
    try:
        port_val = cfg.validate_port(int(port_raw))
    except ValueError as exc:
        checks.append(
            _mk_check(
                "network.port_and_local_api",
                "fail",
                f"Invalid TASK_GATEWAY_PORT={port_raw!r}: {exc}",
                hint="Set TASK_GATEWAY_PORT to an unprivileged port in 1024..65535.",
            )
        )
    if port_val is not None:
        p_state, p_meta = _probe_port_and_local_api(port_val, host=probe_host)
        if p_state == "gembridge":
            ov = p_meta.get("overview") or {}
            prof = str(ov.get("security_profile") or "unknown").upper()
            tools = ov.get("mcp_tools_count")
            extra_s = f", profile={prof}" + (f", tools={tools}" if tools is not None else "")
            checks.append(
                _mk_check(
                    "network.port_and_local_api",
                    "pass",
                    f"GemBridge running on {probe_host}:{port_val} (/health 200{extra_s})",
                    meta=p_meta,
                )
            )
        elif p_state == "other":
            checks.append(
                _mk_check(
                    "network.port_and_local_api",
                    "fail",
                    f"Port {probe_host}:{port_val} is occupied by another process",
                    hint=f"Run with '--port {port_val + 1 if port_val < 65535 else 8788}' or stop the conflicting process.",
                    meta=p_meta,
                )
            )
        else:
            checks.append(
                _mk_check(
                    "network.port_and_local_api",
                    "warn",
                    f"Port {probe_host}:{port_val} is free (GemBridge is not currently running)",
                    hint="Start with 'gembridge up' or 'gembridge service install'.",
                    meta=p_meta,
                )
            )

    # 7. Tunnel / public origin readiness
    checks.append(_check_tunnels(_setting("TASK_GATEWAY_PUBLIC_URL", "")))

    # 8. Local toolchain readiness (skipped in hub-only mode)
    if hub_only:
        checks.append(
            _mk_check(
                "toolchain.local",
                "pass",
                "Skipped in hub-only mode (no local workspace tools)",
                meta={"hub_only": True},
            )
        )
    else:
        rg_info = _detect_rg_details(home)
        git_bin = shutil.which("git")
        optional_tools = {name: shutil.which(name) for name in ("node", "uv", "go", "cargo")}
        present_opt = [k for k, v in optional_tools.items() if v]
        tc_meta = {"rg": rg_info, "git": git_bin, "optional": optional_tools}
        rg_label = rg_info["real_rg"] or "missing (Python fallback active)"
        if rg_info["windows_shim_kind"]:
            rg_label += f" [{rg_info['windows_shim_kind']}]"
        if rg_info["real_rg"] and git_bin:
            checks.append(
                _mk_check(
                    "toolchain.local",
                    "pass",
                    f"git & rg available; optional: {', '.join(present_opt) or 'none'}",
                    detail=f"rg={rg_label}; git={git_bin}",
                    meta=tc_meta,
                )
            )
        else:
            missing_core = [name for name, found in (("rg", rg_info["real_rg"]), ("git", git_bin)) if not found]
            checks.append(
                _mk_check(
                    "toolchain.local",
                    "warn",
                    f"Missing {', '.join(missing_core)} (optional: {', '.join(present_opt) or 'none'})",
                    detail=f"rg={rg_label}; git={git_bin or 'missing'}",
                    hint="Install ripgrep (optional; Python fallback works) and git for full repository tooling.",
                    meta=tc_meta,
                )
            )

    # 8b. Multi-AI Collaboration & Independent AI Judge readiness
    if hub_only:
        checks.append(
            _mk_check(
                "collab.readiness",
                "pass",
                "Skipped in hub-only mode (no local git worktree runners)",
                meta={"hub_only": True},
            )
        )
    else:
        try:
            try:
                from . import collab_runner as _cr_mod
            except ImportError:
                import collab_runner as _cr_mod  # type: ignore[no-redef]
            discovered_runners = _cr_mod.discover_headless_runners(home)
        except Exception:
            discovered_runners = []
        installed_runners = [r for r in discovered_runners if r.get("installed")]
        installed_ids = [str(r.get("engine") or "") for r in installed_runners if r.get("engine")]
        distinct_ids = [eid for eid in installed_ids if not eid.endswith("-auto")]
        cross_review_ok = len(distinct_ids) >= 2
        collab_meta = {
            "installed_engines": installed_ids,
            "distinct_engine_count": len(distinct_ids),
            "cross_review_capable": cross_review_ok,
            "mode": "cross_model" if cross_review_ok else ("clean_room_single_cli" if distinct_ids else "chat_direct_only"),
        }
        if cross_review_ok:
            shown_engs = cfg.redact_secrets(", ".join(distinct_ids[:5]), extra_tokens)
            checks.append(
                _mk_check(
                    "collab.readiness",
                    "pass",
                    f"Multi-AI Collab ready: {len(distinct_ids)} engines ({shown_engs}); cross-model blind review available",
                    meta=collab_meta,
                )
            )
        elif len(distinct_ids) == 1:
            only_eng = cfg.redact_secrets(distinct_ids[0], extra_tokens)
            checks.append(
                _mk_check(
                    "collab.readiness",
                    "pass",
                    f"Single local AI engine ({only_eng}): safe-copy runner + clean-room read-only review ready",
                    hint="Install a second CLI (codex, claude, gemini, or agy) to unlock heterogeneous cross-model blind review.",
                    meta=collab_meta,
                )
            )
        else:
            checks.append(
                _mk_check(
                    "collab.readiness",
                    "pass",
                    "Chat-Direct safe-copy mode ready (0 local headless AI CLIs detected)",
                    hint="Install codex, claude, gemini, or agy anytime to enable local background auto-runner & one-click AI Judge.",
                    meta=collab_meta,
                )
            )

    # 9. State files readability & integrity
    state_dir = home / "state"
    oauth_st, oauth_msg = _check_sqlite_db(state_dir / "oauth.db")
    jobs_st, jobs_msg = _check_sqlite_db(state_dir / "task_jobs.db")
    collab_st, collab_msg = _check_sqlite_db(state_dir / "collab.db")
    hub_path = home / "mcp_hub.json"
    hub_st, hub_msg = "absent", "not yet created"
    hub_enabled_cnt = 0
    if hub_path.is_file():
        try:
            hub_data = json.loads(hub_path.read_text(encoding="utf-8"))
            if isinstance(hub_data, dict):
                servers = hub_data.get("servers")
                if isinstance(servers, dict):
                    cnt = len(servers)
                    hub_enabled_cnt = sum(
                        1 for v in servers.values() if isinstance(v, dict) and v.get("enabled", True)
                    )
                elif isinstance(servers, list):
                    cnt = len(servers)
                    hub_enabled_cnt = sum(
                        1 for v in servers if isinstance(v, dict) and v.get("enabled", True)
                    )
                else:
                    cnt = 0
                hub_st, hub_msg = "ok", f"valid JSON ({cnt} configured MCP Hub server(s), {hub_enabled_cnt} enabled)"
            else:
                hub_st, hub_msg = "fail", "mcp_hub.json root is not a JSON object"
        except Exception as exc:
            hub_st, hub_msg = "fail", f"invalid JSON: {exc}"

    if hub_only:
        if hub_st == "fail":
            checks.append(
                _mk_check(
                    "hub.downstream",
                    "fail",
                    f"Downstream MCP Hub config invalid: {hub_msg}",
                    hint=f"Fix JSON syntax in {hub_path}.",
                    meta={"hub_only": True, "enabled_servers": 0},
                )
            )
        elif hub_enabled_cnt == 0:
            checks.append(
                _mk_check(
                    "hub.downstream",
                    "warn",
                    f"Hub-only mode has no enabled downstream MCP servers ({hub_msg})",
                    hint=f"Add remote/stdio downstream MCP servers via /ui -> MCP Hub or {hub_path}.",
                    meta={"hub_only": True, "enabled_servers": 0},
                )
            )
        else:
            checks.append(
                _mk_check(
                    "hub.downstream",
                    "pass",
                    f"Hub-only downstream config ready ({hub_enabled_cnt} enabled server(s))",
                    meta={"hub_only": True, "enabled_servers": hub_enabled_cnt},
                )
            )

    state_meta = {
        "oauth_db": {"status": oauth_st, "detail": oauth_msg},
        "task_jobs_db": {"status": jobs_st, "detail": jobs_msg},
        "collab_db": {"status": collab_st, "detail": collab_msg},
        "mcp_hub_json": {"status": hub_st, "detail": hub_msg},
    }
    state_fails = [k for k, v in state_meta.items() if v["status"] == "fail"]
    if state_fails:
        checks.append(
            _mk_check(
                "state.integrity",
                "fail",
                f"State file check failed: {', '.join(state_fails)}",
                detail="; ".join(f"{k}: {state_meta[k]['detail']}" for k in state_fails),
                meta=state_meta,
            )
        )
    else:
        checks.append(
            _mk_check(
                "state.integrity",
                "pass",
                f"oauth.db={oauth_st}, task_jobs.db={jobs_st}, collab.db={collab_st}, mcp_hub.json={hub_st}",
                meta=state_meta,
            )
        )

    # 10. Optional --live public URL health, OAuth metadata, and /ui 404 isolation probe
    if live:
        checks.extend(
            _probe_live_public_url(
                _setting("TASK_GATEWAY_PUBLIC_URL", ""),
                extra_tokens=extra_tokens,
            )
        )

    counts = {
        "pass": sum(1 for c in checks if c["status"] == "pass"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "fail": sum(1 for c in checks if c["status"] == "fail"),
    }
    return {
        "ok": counts["fail"] == 0,
        "version": _PKG_VERSION,
        "home_dir": str(home),
        "env_file": str(env_file),
        "live": bool(live),
        "summary": counts,
        "checks": checks,
    }


def run_doctor(home_dir: Path | None = None, *, live: bool = False, as_json: bool = False) -> int:
    report = collect_doctor_report(home_dir, live=live)
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"GemBridge Doctor v{report['version']}")
        print(f"Home: {report['home_dir']}")
        print("-" * 64)
        for chk in report["checks"]:
            tag = chk["status"].upper().ljust(4)
            print(f"[{tag}] {chk['id']:<26} {chk['summary']}")
            if chk.get("detail") and chk["status"] != "pass":
                print(f"       detail: {chk['detail']}")
            if chk.get("hint") and chk["status"] != "pass":
                print(f"       hint  : {chk['hint']}")
        print("-" * 64)
        s = report["summary"]
        print(f"Summary: {s['pass']} passed, {s['warn']} warnings, {s['fail']} failed")
    return 0 if report["ok"] else 1
