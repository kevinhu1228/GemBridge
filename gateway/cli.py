#!/usr/bin/env python3
"""
Unified CLI for GemBridge (`gembridge up`, `gembridge init`, `gembridge verify`, `gembridge status`, etc.).

Example:
  gembridge up --workspace /path/to/your/code --tunnel quick
  gembridge up --workspace /path/to/your/code --tunnel funnel
  gembridge up --workspace /path/to/your/code --tunnel none --read-only
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Mapping
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

GATEWAY_DIR = Path(__file__).resolve().parent
REPO_ROOT = GATEWAY_DIR.parent
if __package__ in (None, ""):
    _repo_root_str = str(REPO_ROOT)
    if _repo_root_str not in sys.path:
        sys.path.insert(0, _repo_root_str)
    from gateway import __version__ as _PKG_VERSION
    from gateway import config as cfg
    from gateway import doctor
    from gateway import mcp_server
    from gateway import service as svc
else:
    from . import __version__ as _PKG_VERSION
    from . import config as cfg
    from . import doctor
    from . import mcp_server
    from . import service as svc

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_TRYCF_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _kill_tree(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if IS_WIN:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            return
        except (subprocess.TimeoutExpired, OSError):
            pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass


_TUN_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")


def _is_usable_lan_ip(ip_s: str) -> bool:
    """Return True for a routable non-loopback, non-link-local, non-TUN-benchmark IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip_s)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return False
    if addr in _TUN_FAKE_IP_NET:
        return False
    return True


def _detect_primary_lan_ip() -> str:
    """Best-effort detection of the host's primary non-loopback IPv4 address without sending packets."""
    for target in (
        ("10.255.255.255", 80),
        ("192.168.255.255", 80),
        ("172.16.255.255", 80),
        ("100.100.100.100", 80),
        ("192.0.0.8", 80),
    ):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(target)
                ip_s = sock.getsockname()[0]
                if ip_s and _is_usable_lan_ip(ip_s):
                    return ip_s
        except OSError:
            continue
    try:
        fallback_ips: list[str] = []
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            cand = str(info[4][0] or "")
            if _is_usable_lan_ip(cand):
                if cfg.is_safe_private_ip(cand):
                    return cand
                fallback_ips.append(cand)
        if fallback_ips:
            return fallback_ips[0]
    except OSError:
        pass
    return ""


def _probe_port_state(port: int, host: str = "127.0.0.1") -> str:
    """Return 'free', 'gembridge', or 'other' for <host>:<port>."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    try:
        with opener.open(f"http://{url_host}:{port}/health", timeout=1.0) as resp:
            if resp.status == 200:
                body = resp.read(512).decode("utf-8", errors="replace")
                if "task-gateway" in body or "gembridge" in body.lower():
                    return "gembridge"
                return "other"
    except Exception:
        pass
    sock_host = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    fam = socket.AF_INET6 if ":" in sock_host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        if sock.connect_ex((sock_host, port)) == 0:
            return "other"
    return "free"


def _fetch_local_overview(port: int) -> dict | None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/_local/api/overview", timeout=1.5) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        pass
    return None


def _resolve_tunnel_mode(requested: str, *, configured_public_url: str = "") -> str:
    if requested != "auto":
        return requested
    # Respect a configured custom public origin (BYO reverse proxy: Nginx/Caddy/frp)
    # instead of hijacking or overwriting it with Tailscale Funnel / cloudflared.
    if cfg.is_custom_public_url(configured_public_url):
        return "none"
    if _is_tailscale_funnel_available():
        return "funnel"
    if shutil.which("cloudflared"):
        return "quick"
    if shutil.which("tailscale"):
        return "funnel"
    return "none"


def _start_tunnel(
    tunnel_mode: str,
    port: int,
    *,
    tunnel_protocol: str = "http2",
    status_out: dict[str, str] | None = None,
) -> tuple[str, subprocess.Popen | None]:
    """Start requested HTTPS tunnel and return (public_url, child_proc_or_None)."""
    def _record(reason: str, detail: str = "") -> None:
        if status_out is not None:
            status_out["reason"] = reason
            status_out["detail"] = detail

    if tunnel_mode == "quick":
        cf_bin = shutil.which("cloudflared")
        if not cf_bin:
            print("[WARN] 'cloudflared' not found on PATH; running in local-only mode (--tunnel none).")
            _record("missing_binary", "'cloudflared' not found on PATH.")
            return "", None
        cf_kwargs: dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
        }
        if not IS_WIN:
            cf_kwargs["start_new_session"] = True
        else:
            cf_kwargs["creationflags"] = CREATE_NO_WINDOW
        cf_cmd = [cf_bin, "tunnel", "--url", f"http://127.0.0.1:{port}"]
        proto = str(tunnel_protocol or "http2").strip().lower()
        if proto in ("http2", "quic"):
            cf_cmd.extend(["--protocol", proto])
        try:
            cf_proc = subprocess.Popen(
                cf_cmd,
                **cf_kwargs,
            )
        except OSError as exc:
            print(f"[WARN] Failed to launch cloudflared ({exc}); running in local-only mode.")
            _record("error", f"Failed to launch cloudflared ({exc}).")
            return "", None
        url_found = threading.Event()
        found_holder = {"url": ""}

        def _watch_cf() -> None:
            assert cf_proc is not None and cf_proc.stdout is not None
            for raw_ln in cf_proc.stdout:
                line = raw_ln.decode("utf-8", errors="replace")
                m = _TRYCF_RE.search(line)
                if m and not found_holder["url"]:
                    found_holder["url"] = m.group(0).rstrip("/")
                    url_found.set()

        threading.Thread(target=_watch_cf, daemon=True).start()
        if url_found.wait(timeout=20.0):
            _record("ok", "")
            return found_holder["url"], cf_proc
        print("[WARN] Timed out waiting for trycloudflare.com URL (tunnel may still be connecting).")
        _record("timeout", "Timed out waiting for trycloudflare.com URL.")
        return "", cf_proc

    if tunnel_mode == "funnel":
        ts_bin = shutil.which("tailscale")
        if not ts_bin:
            print("[WARN] 'tailscale' not found on PATH; running in local-only mode.")
            _record("missing_binary", "'tailscale' not found on PATH.")
            return "", None
        try:
            res = subprocess.run(
                [ts_bin, "funnel", "--bg", str(port)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                creationflags=CREATE_NO_WINDOW,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            print(f"[WARN] tailscale funnel failed ({exc}); running in local-only mode.")
            _record("error", f"tailscale funnel failed ({exc}).")
            return "", None
        combined = f"{res.stdout or ''}\n{res.stderr or ''}".strip()
        auth_url_m = re.search(r"https://login\.tailscale\.com/\S+", combined)
        if auth_url_m:
            print("[ACTION REQUIRED] Enable Tailscale Funnel once in your browser:")
            print(f"  {auth_url_m.group(0)}")
            print("Then re-run 'gembridge up' (or run with '--tunnel quick' using cloudflared).")
            _record("auth_required", "Tailscale Funnel requires one-time browser activation.")
            return "", None
        if res.returncode != 0:
            first_err = next((ln.strip() for ln in combined.splitlines() if ln.strip()), f"exit {res.returncode}")
            print(f"[WARN] tailscale funnel failed ({first_err}); running in local-only mode.")
            _record("error", f"tailscale funnel failed ({first_err}).")
            return "", None
        ts_url = _detect_tailscale_url()
        if ts_url:
            _record("ok", "")
            return ts_url, None
        _record("error", "Tailscale Funnel succeeded but .ts.net DNS name was not detected.")
        return "", None

    _record("none", "")
    return "", None


def _print_next_steps_footer() -> None:
    print("Next steps:")
    print("  Open /ui -> Generate 2-Min Pairing Code -> open a new chat and mention @Gembridge")


_CI_ENV_KEYS = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "TRAVIS",
    "BUILDKITE",
    "JENKINS_URL",
    "TF_BUILD",
    "CONTINUOUS_INTEGRATION",
)
_FALSY_ENV_VALUES = frozenset({"", "0", "false", "no", "off"})


def _env_is_truthy(env: Mapping[str, str], key: str) -> bool:
    return str(env.get(key, "") or "").strip().lower() not in _FALSY_ENV_VALUES


def _stream_is_tty(stream: Any) -> bool:
    isatty_fn = getattr(stream, "isatty", None)
    try:
        return bool(callable(isatty_fn) and isatty_fn())
    except Exception:
        return False


def _can_auto_open_browser(
    *,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    stdin: Any = None,
    stdout: Any = None,
    modules: Mapping[str, Any] | None = None,
) -> tuple[bool, str]:
    """Return (allowed, skip_reason) for automatic browser opening on first-run Setup Wizard."""
    cur_env = os.environ if env is None else env
    cur_platform = sys.platform if platform is None else platform
    cur_stdin = sys.stdin if stdin is None else stdin
    cur_stdout = sys.stdout if stdout is None else stdout
    cur_modules = sys.modules if modules is None else modules

    if any(_env_is_truthy(cur_env, k) for k in _CI_ENV_KEYS):
        return False, "ci"
    if any(str(cur_env.get(k, "") or "").strip() for k in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT")):
        return False, "ssh"
    if str(cur_env.get("PYTEST_CURRENT_TEST", "") or "").strip():
        return False, "test_env"
    if "unittest" in cur_modules or "pytest" in cur_modules:
        return False, "test_runner"
    if not cur_platform.startswith("win") and cur_platform != "darwin":
        has_display = bool(
            str(cur_env.get("DISPLAY", "") or "").strip()
            or str(cur_env.get("WAYLAND_DISPLAY", "") or "").strip()
        )
        if not has_display:
            return False, "headless_display"
    if not _stream_is_tty(cur_stdout) or not _stream_is_tty(cur_stdin):
        return False, "non_tty"
    return True, ""


def _should_open_browser(
    args: argparse.Namespace,
    *,
    is_setup_wizard: bool,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    stdin: Any = None,
    stdout: Any = None,
    modules: Mapping[str, Any] | None = None,
) -> bool:
    if getattr(args, "exit_after_ready", False):
        return False
    open_pref = getattr(args, "open_browser", None)
    if open_pref is False:
        return False
    if open_pref is True:
        return True
    if not is_setup_wizard:
        return False
    allowed, _reason = _can_auto_open_browser(
        env=env,
        platform=platform,
        stdin=stdin,
        stdout=stdout,
        modules=modules,
    )
    return allowed


def _try_open_browser(url: str) -> bool:
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


def _print_no_tunnel_hint() -> None:
    print("[TIP] No HTTPS tunnel detected (cloud AI clients like Gemini/Claude Web require HTTPS).")
    if IS_WIN:
        print("      Quick trial (no account): winget install Cloudflare.cloudflared")
    elif sys.platform == "darwin":
        print("      Quick trial (no account): brew install cloudflared")
    else:
        print("      Quick trial (no account): https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/")
    print("      Permanent HTTPS URL     : https://tailscale.com/download (then run: tailscale funnel --bg 8787)")


def _wait_health(port: int, timeout_s: float = 15.0, host: str = "127.0.0.1") -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    url_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    url = f"http://{url_host}:{port}/health"
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _detect_tailscale_url() -> str:
    ts = shutil.which("tailscale")
    if not ts:
        return ""
    try:
        proc = subprocess.run(
            [ts, "status", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            if str(data.get("BackendState") or "") not in ("", "Running"):
                return ""
            dns = ((data.get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
            if dns and dns.endswith(".ts.net"):
                return f"https://{dns}"
    except Exception:
        pass
    return ""


def _is_tailscale_funnel_available() -> bool:
    """Return True if Tailscale is running with a .ts.net DNS name and Funnel is available/configured."""
    ts = shutil.which("tailscale")
    if not ts or not _detect_tailscale_url():
        return False
    try:
        proc = subprocess.run(
            [ts, "funnel", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        has_active_cfg = ("funnel on" in combined) or ("https://" in combined and "proxy" in combined)
        if (
            proc.returncode == 0
            and has_active_cfg
            and "not enabled" not in combined
            and "funnel is not" not in combined
            and "no serve config" not in combined
            and "no funnel" not in combined
        ):
            return True
    except Exception:
        pass
    return False


def _copy_clipboard(secret: str) -> bool:
    try:
        if IS_WIN:
            subprocess.run(["clip"], input=secret.encode("ascii"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5, creationflags=CREATE_NO_WINDOW)
            return True
        if sys.platform == "darwin" and shutil.which("pbcopy"):
            subprocess.run(["pbcopy"], input=secret.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
            return True
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cmd[0]):
                subprocess.run(cmd, input=secret.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
                return True
    except Exception:
        return False
    return False


def _is_ephemeral_url(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse((url or "").strip()).hostname or "").lower()
    except ValueError:
        return False
    return host == "trycloudflare.com" or host.endswith(".trycloudflare.com")


def _is_non_loopback_https_url(url: str | None) -> bool:
    raw = str(url or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlparse(raw)
    except ValueError:
        return False
    if (parsed.scheme or "").lower() != "https":
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "127.0.0.1", "::1"):
        return False
    try:
        if ipaddress.ip_address(host).is_loopback:
            return False
    except ValueError:
        pass
    return True


def _sync_runtime_public_url(
    port: int,
    token: str,
    public_url: str | None = None,
    *,
    persist: bool = False,
    tunnel_status: str | None = None,
    tunnel_detail: str = "",
) -> bool:
    """Hot-sync live tunnel URL and/or tunnel_status into the running gateway without touching UI CSRF."""
    if not token:
        return False
    body: dict[str, Any] = {}
    if public_url is not None:
        body["public_url"] = public_url
        body["persist"] = bool(persist)
    if tunnel_status is not None:
        body["tunnel_status"] = tunnel_status
        body["tunnel_detail"] = tunnel_detail
    if not body:
        return False
    payload = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/_local/api/runtime-url",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=3.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _sync_tunnel_after_start(
    port: int,
    token: str,
    env_file: Path,
    env_map: dict[str, str],
    tunnel_mode: str,
    public_url: str,
    *,
    tunnel_status: str | None = None,
    tunnel_detail: str = "",
) -> None:
    """
    Sync live tunnel URL & status to the running gateway:
    - Persist TASK_GATEWAY_PUBLIC_URL ONLY for permanent Tailscale Funnel URLs.
    - NEVER persist ephemeral *.trycloudflare.com URLs into gateway.env.
    - Under --tunnel none, hot-clear stale *.trycloudflare.com URLs in runtime memory.
    """
    if public_url:
        is_funnel = (tunnel_mode == "funnel") and (not _is_ephemeral_url(public_url))
        eff_status = tunnel_status or ("ready" if _is_non_loopback_https_url(public_url) else "local_only")
        synced = _sync_runtime_public_url(
            port,
            token,
            public_url,
            persist=is_funnel,
            tunnel_status=eff_status,
            tunnel_detail=tunnel_detail,
        )
        if is_funnel and not synced and env_file.is_file():
            cfg.upsert_env_values(env_file, {"TASK_GATEWAY_PUBLIC_URL": public_url})
        return
    existing_pub = env_map.get("TASK_GATEWAY_PUBLIC_URL", "").strip()
    if existing_pub and _is_ephemeral_url(existing_pub):
        _sync_runtime_public_url(
            port,
            token,
            "",
            persist=False,
            tunnel_status=tunnel_status or "local_only",
            tunnel_detail=tunnel_detail,
        )
        return
    if tunnel_status is not None:
        _sync_runtime_public_url(
            port,
            token,
            tunnel_status=tunnel_status,
            tunnel_detail=tunnel_detail,
        )


def _boot_tunnel_with_status(
    *,
    port: int,
    token: str,
    env_file: Path,
    env_map: dict[str, str],
    requested_tunnel: str,
    tunnel_mode: str,
    configured_public_url: str,
    validated_public_url: str,
    tunnel_protocol: str,
) -> tuple[str, subprocess.Popen | None, str, str]:
    """Start tunnel (if requested), sync live tunnel_status transitions, and return (effective_public_url, proc, status, detail)."""
    if tunnel_mode in ("quick", "funnel"):
        needed_bin = "cloudflared" if tunnel_mode == "quick" else "tailscale"
        if shutil.which(needed_bin):
            start_detail = (
                "Starting cloudflared quick tunnel..."
                if tunnel_mode == "quick"
                else "Starting Tailscale Funnel..."
            )
            _sync_runtime_public_url(
                port,
                token,
                tunnel_status="starting",
                tunnel_detail=start_detail,
            )
        info: dict[str, str] = {}
        pub_url, cf_proc = _start_tunnel(
            tunnel_mode,
            port,
            tunnel_protocol=tunnel_protocol,
            status_out=info,
        )
        if pub_url and _is_non_loopback_https_url(pub_url):
            _sync_tunnel_after_start(
                port,
                token,
                env_file,
                env_map,
                tunnel_mode,
                pub_url,
                tunnel_status="ready",
                tunnel_detail="",
            )
            return pub_url, cf_proc, "ready", ""

        reason = info.get("reason", "")
        detail = info.get("detail", "")
        if reason == "missing_binary" and not shutil.which("cloudflared") and not shutil.which("tailscale"):
            final_status = "local_only"
            final_detail = detail or "Neither cloudflared nor tailscale found on PATH."
        else:
            final_status = "error"
            final_detail = detail or f"Tunnel ({tunnel_mode}) failed to start."
        _sync_tunnel_after_start(
            port,
            token,
            env_file,
            env_map,
            tunnel_mode,
            "",
            tunnel_status=final_status,
            tunnel_detail=final_detail,
        )
        return "", cf_proc, final_status, final_detail

    eff_pub = configured_public_url if (configured_public_url and not _is_ephemeral_url(configured_public_url)) else ""
    if eff_pub and _is_non_loopback_https_url(eff_pub):
        if validated_public_url:
            _sync_runtime_public_url(
                port,
                token,
                eff_pub,
                persist=True,
                tunnel_status="ready",
                tunnel_detail="",
            )
        else:
            _sync_runtime_public_url(
                port,
                token,
                tunnel_status="ready",
                tunnel_detail="",
            )
        return eff_pub, None, "ready", ""

    if eff_pub and validated_public_url:
        detail = "Public URL must use https:// for cloud AI clients."
        _sync_runtime_public_url(
            port,
            token,
            eff_pub,
            persist=True,
            tunnel_status="local_only",
            tunnel_detail=detail,
        )
        return eff_pub, None, "local_only", detail

    if requested_tunnel == "auto" and not shutil.which("cloudflared") and not shutil.which("tailscale"):
        local_detail = "Neither cloudflared nor tailscale found on PATH."
    else:
        local_detail = ""
    _sync_tunnel_after_start(
        port,
        token,
        env_file,
        env_map,
        "none",
        "",
        tunnel_status="local_only",
        tunnel_detail=local_detail,
    )
    return eff_pub, None, "local_only", local_detail


def _ensure_ripgreprc(home_dir: Path) -> None:
    rg_cfg = home_dir / ".ripgreprc"
    if not rg_cfg.exists():
        rg_cfg.write_text("--max-columns=2048\n--max-columns-preview\n", encoding="utf-8", newline="\n")


def _validate_home_dir(home_dir: Path) -> Path:
    resolved = home_dir.expanduser().resolve()
    if resolved == resolved.parent or resolved == Path.home().resolve():
        raise ValueError(
            f"Refusing to use filesystem root or user home directory ({resolved}) as control plane."
        )
    return resolved


def _validate_cli_workspace(
    raw_ws: str,
    home_dir: Path,
    *,
    allow_broad: bool = False,
    allow_self: bool = False,
) -> Path:
    ws = cfg.validate_workspace_path(
        raw_ws,
        allow_broad_roots=allow_broad,
        forbidden_dirs=(home_dir,),
        must_exist=True,
    )
    if (
        not allow_self
        and (REPO_ROOT / "init.py").is_file()
        and os.path.normcase(str(ws)) == os.path.normcase(str(REPO_ROOT.resolve()))
    ):
        raise ValueError(
            f"Target --workspace ({ws}) points to GemBridge itself. "
            "Pick one of your own code project folders (or pass --allow-self-workspace if intentional)."
        )
    return ws


def _write_pid_file(home_dir: Path, *, server_pid: int, port: int, tunnel_pid: int = 0) -> Path:
    state_dir = home_dir / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    pid_file = state_dir / "task_gateway.pid"
    payload = {
        "supervisor_pid": os.getpid(),
        "server_pid": int(server_pid),
        "port": int(port),
        "launcher": "cli_up",
        "tunnel_pid": int(tunnel_pid),
    }
    pid_file.write_text(json.dumps(payload), encoding="utf-8")
    return pid_file


def _cleanup_pid_file(pid_file: Path | None, *, expected_server_pid: int | None) -> None:
    if pid_file is None or not pid_file.exists():
        return
    try:
        data = json.loads(pid_file.read_text(encoding="utf-8"))
        if expected_server_pid is not None and int(data.get("server_pid") or 0) != int(expected_server_pid):
            return
    except Exception:
        pass
    try:
        pid_file.unlink(missing_ok=True)
    except OSError:
        pass


def _resolve_requested_profile(args: argparse.Namespace) -> str | None:
    if getattr(args, "read_only", False):
        return "readonly"
    if getattr(args, "standard", False):
        return "standard"
    if getattr(args, "allow_shell", False):
        return "power"
    return None


def _resolve_port(explicit_port: int, env_map: dict[str, str]) -> int:
    if explicit_port:
        return cfg.validate_port(explicit_port)
    raw = env_map.get("TASK_GATEWAY_PORT", "").strip()
    if raw:
        return cfg.validate_port(int(raw))
    return 8787


def _run_up(args: argparse.Namespace) -> int:
    try:
        home_dir = _validate_home_dir(Path(args.home) if args.home else cfg.resolve_home())
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2
    if args.port:
        try:
            cfg.validate_port(args.port)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2

    raw_host_arg = str(getattr(args, "host", "") or "").strip()
    validated_host_arg = ""
    if raw_host_arg:
        try:
            validated_host_arg = cfg.validate_bind_host(raw_host_arg)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2

    raw_cidrs_arg = str(getattr(args, "ui_cidrs", "") or "").strip()
    validated_cidrs_str = ""
    if raw_cidrs_arg:
        try:
            parsed_cidrs = cfg.parse_ui_allowed_cidrs(raw_cidrs_arg)
            validated_cidrs_str = ",".join(str(n) for n in parsed_cidrs)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2

    req_ui_lan: bool | None = getattr(args, "ui_lan", None)
    if validated_cidrs_str and req_ui_lan is False:
        sys.stderr.write("[ERROR] Conflicting flags: --ui-cidrs cannot be combined with --no-ui-lan.\n")
        return 2

    raw_public_url_arg = getattr(args, "public_url", None)
    has_public_url_arg = raw_public_url_arg is not None and str(raw_public_url_arg).strip() != ""
    validated_public_url = ""
    if has_public_url_arg:
        try:
            validated_public_url = cfg.normalize_public_url(str(raw_public_url_arg))
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2
        if args.tunnel in ("quick", "funnel"):
            sys.stderr.write(
                f"[ERROR] Conflicting flags: --public-url cannot be combined with --tunnel {args.tunnel}.\n"
                "        Omit --tunnel (defaults to auto -> none for custom domains) or pass --tunnel none.\n"
            )
            return 2

    env_file = home_dir / "gateway.env"
    req_profile = _resolve_requested_profile(args)
    req_hub_only: bool | None = getattr(args, "hub_only", None)
    env_map_pre = cfg.parse_env_file(env_file) if env_file.is_file() else {}
    eff_hub_only_pre = (
        req_hub_only
        if req_hub_only is not None
        else (cfg.get_hub_only(env_map=env_map_pre) if env_file.is_file() else False)
    )
    has_saved_ws_pre = cfg.is_real_saved_workspace(
        env_map_pre.get("TASK_GATEWAY_WORKSPACE_ROOT", "") or env_map_pre.get("LSM_WORKSPACE_ROOT", ""),
        home_dir,
    )

    enter_setup = bool(getattr(args, "setup", False)) or (
        not args.workspace
        and not eff_hub_only_pre
        and (not env_file.is_file() or not has_saved_ws_pre)
    )

    if enter_setup:
        want_lan_setup = (req_ui_lan is True) or (req_ui_lan is None and cfg.get_ui_allow_lan(env_map=env_map_pre))
        tok_pre = env_map_pre.get("TASK_GATEWAY_TOKEN", "").strip()
        if want_lan_setup and not cfg.validate_gateway_token(tok_pre)[0]:
            sys.stderr.write(
                "[ERROR] --ui-lan requires an initialized gateway.env with a valid TASK_GATEWAY_TOKEN.\n"
                "        Initialize and start in one command: gembridge up --workspace <path-to-code> --ui-lan\n"
            )
            return 2
        home_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("state", "logs"):
            (home_dir / sub).mkdir(parents=True, exist_ok=True)
        setup_empty_ws = cfg.ensure_hub_empty_workspace(home_dir)
        cfg.tighten_file_acl(home_dir, is_dir=True)
        _ensure_ripgreprc(home_dir)
        if env_file.is_file() and req_hub_only is False:
            cfg.upsert_env_values(env_file, {"TASK_GATEWAY_HUB_ONLY": "0"})
        env_map = cfg.parse_env_file(env_file) if env_file.is_file() else {}
        try:
            port = _resolve_port(args.port, env_map)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2

        port_state = _probe_port_state(port)
        if port_state == "gembridge":
            print(f"[INFO] GemBridge is already running on http://127.0.0.1:{port}/ui")
            print("       Run 'gembridge ui' to open it, 'gembridge status' to inspect, 'gembridge stop' to stop, or pass '--port <other>'.")
            if getattr(args, "open_browser", None) is True:
                _try_open_browser(f"http://127.0.0.1:{port}/ui")
            return 2
        if port_state == "other":
            sys.stderr.write(f"[ERROR] Port {port} on 127.0.0.1 is already in use by another process. Try --port {port + 1}.\n")
            return 2

        sub_env = os.environ.copy()
        if not env_file.is_file():
            for stale_k in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_EXTRA_ROOTS",
                "TASK_GATEWAY_PUBLIC_URL",
            ):
                sub_env.pop(stale_k, None)
        sub_env["LAGK_HOME"] = str(home_dir)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_ALLOW_SETUP_UI"] = "1"
        sub_env["TASK_GATEWAY_SETUP_REQUIRED"] = "1"
        if req_hub_only is False:
            sub_env["TASK_GATEWAY_HUB_ONLY"] = "0"
        eff_prof = req_profile or (env_map.get("TASK_GATEWAY_SECURITY_PROFILE", "").strip().lower() or "power")
        if eff_prof not in ("power", "standard", "readonly"):
            eff_prof = "power"
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = eff_prof
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1" if eff_prof == "power" else "0"
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1" if eff_prof == "readonly" else "0"

        gw_kwargs: dict[str, object] = {
            "cwd": str(setup_empty_ws),
            "env": sub_env,
            "stdin": subprocess.DEVNULL,
        }
        if not IS_WIN:
            gw_kwargs["start_new_session"] = True
        else:
            gw_kwargs["creationflags"] = CREATE_NO_WINDOW

        gw_proc: subprocess.Popen | None = None
        cf_proc: subprocess.Popen | None = None
        pid_file: Path | None = None
        stop_evt = threading.Event()

        def _on_setup_signal(_signum: int, _frame: object) -> None:
            stop_evt.set()

        signal.signal(signal.SIGINT, _on_setup_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _on_setup_signal)

        try:
            gw_proc = subprocess.Popen([sys.executable, str(GATEWAY_DIR / "task_gateway.py")], **gw_kwargs)
            pid_file = _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port)
            if not _wait_health(port, timeout_s=15.0):
                sys.stderr.write(f"[ERROR] GemBridge setup server failed to become healthy on http://127.0.0.1:{port}/health\n")
                return 1
            print("=" * 64)
            print(f"  GemBridge v{_PKG_VERSION} - First-Run Setup Wizard")
            print("-" * 64)
            print(f"  Local Console  : http://127.0.0.1:{port}/ui")
            print("  Mode           : SETUP REQUIRED (loopback-only; tunnel starts after setup)")
            print("  Next Step      : Open /ui to choose your workspace & security profile.")
            print("=" * 64)
            if args.exit_after_ready:
                return 0
            if _should_open_browser(args, is_setup_wizard=True):
                _try_open_browser(f"http://127.0.0.1:{port}/ui")
            print("Waiting for setup completion in /ui... (Press Ctrl+C to stop)")

            tunnel_started = False
            last_poll = 0.0
            while not stop_evt.is_set():
                if gw_proc.poll() is not None:
                    sys.stderr.write(f"[ERROR] task_gateway.py exited unexpectedly (rc={gw_proc.returncode}).\n")
                    return 1
                now_m = time.monotonic()
                if not tunnel_started and (now_m - last_poll) >= 0.5:
                    last_poll = now_m
                    ov = _fetch_local_overview(port)
                    if ov and ov.get("ok") and not ov.get("setup_required"):
                        tunnel_started = True
                        post_env = cfg.parse_env_file(env_file) if env_file.is_file() else {}
                        if validated_public_url:
                            cfg.upsert_env_values(env_file, {"TASK_GATEWAY_PUBLIC_URL": validated_public_url})
                            post_env = cfg.parse_env_file(env_file)
                        setup_tok = post_env.get("TASK_GATEWAY_TOKEN", "").strip()
                        cfg_pub_raw = validated_public_url or post_env.get("TASK_GATEWAY_PUBLIC_URL", "").strip()
                        try:
                            cfg_pub = cfg.normalize_public_url(cfg_pub_raw)
                        except ValueError:
                            cfg_pub = ""
                        t_mode = _resolve_tunnel_mode(args.tunnel, configured_public_url=cfg_pub)
                        pub_url, cf_proc, _t_status, _t_detail = _boot_tunnel_with_status(
                            port=port,
                            token=setup_tok,
                            env_file=env_file,
                            env_map=post_env,
                            requested_tunnel=args.tunnel,
                            tunnel_mode=t_mode,
                            configured_public_url=cfg_pub,
                            validated_public_url=validated_public_url,
                            tunnel_protocol=getattr(args, "tunnel_protocol", "http2"),
                        )
                        if cf_proc is not None:
                            _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port, tunnel_pid=cf_proc.pid)
                        mcp_ep = f"{pub_url}/mcp" if pub_url else f"http://127.0.0.1:{port}/mcp"
                        print("")
                        print("=" * 64)
                        print(f"  GemBridge v{_PKG_VERSION} is LIVE")
                        print("-" * 64)
                        print(f"  MCP Endpoint   : {mcp_ep}")
                        if cfg.is_custom_public_url(pub_url):
                            print(f"  Public Origin  : {pub_url} (custom reverse proxy; verify with 'gembridge doctor --live')")
                        ov_hub = bool(ov.get("hub_only", False))
                        ov_ws_disp = "(none - hub-only mode)" if ov_hub else (ov.get("workspace_root") or "-")
                        if ov_hub:
                            ov_mode_disp = (
                                f"HUB-ONLY READ-ONLY ({ov.get('mcp_tools_count', 2)} core native + Hub tools)"
                                if ov.get("read_only")
                                else f"HUB-ONLY ROUTER ({ov.get('mcp_tools_count', 3)} core native + Hub tools)"
                            )
                        else:
                            ov_mode_disp = f"{str(ov.get('security_profile', 'power')).upper()} ({ov.get('mcp_tools_count', 20)} MCP tools)"
                        print(f"  Local Console  : http://127.0.0.1:{port}/ui")
                        print(f"  Workspace      : {ov_ws_disp}")
                        print(f"  Mode           : {ov_mode_disp}")
                        print(f"  Token          : hidden in {env_file} (use 'gembridge pair', /ui, or 'gembridge token')")
                        print("=" * 64)
                        if args.tunnel == "auto" and t_mode == "none" and not pub_url:
                            _print_no_tunnel_hint()
                        _print_next_steps_footer()
                        print("Press Ctrl+C to stop GemBridge cleanly.")
                time.sleep(0.3)
            return 0
        finally:
            _kill_tree(cf_proc)
            _kill_tree(gw_proc)
            _cleanup_pid_file(pid_file, expected_server_pid=gw_proc.pid if gw_proc else None)

    if not env_file.is_file():
        init_port = args.port or 8787
        init_py = REPO_ROOT / "init.py"
        if eff_hub_only_pre and not args.workspace:
            home_dir.mkdir(parents=True, exist_ok=True)
            for sub in ("state", "logs"):
                (home_dir / sub).mkdir(parents=True, exist_ok=True)
            cfg.ensure_hub_empty_workspace(home_dir)
            cfg.tighten_file_acl(home_dir, is_dir=True)
            _ensure_ripgreprc(home_dir)
            init_prof = req_profile or "standard"
            cfg.upsert_env_values(
                env_file,
                {
                    "TASK_GATEWAY_TOKEN": secrets.token_hex(32),
                    "TASK_GATEWAY_PORT": str(init_port),
                    "TASK_GATEWAY_HUB_ONLY": "1",
                    "TASK_GATEWAY_SECURITY_PROFILE": init_prof,
                    "TASK_GATEWAY_ALLOW_SHELL": "1" if init_prof == "power" else "0",
                    "TASK_GATEWAY_READ_ONLY": "1" if init_prof == "readonly" else "0",
                    "LAGK_HOME": str(home_dir),
                },
            )
        elif init_py.is_file() and (REPO_ROOT / "templates").is_dir():
            init_cmd = [
                sys.executable,
                str(init_py),
                "--non-interactive",
                "--home",
                str(home_dir),
                "--workspace",
                str(Path(args.workspace).expanduser().resolve()),
                "--port",
                str(init_port),
            ]
            if args.allow_self_workspace:
                init_cmd.append("--allow-self-workspace")
            init_env = os.environ.copy()
            if getattr(args, "allow_broad_workspace", False):
                init_env["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"
            res = subprocess.run(init_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=init_env)
            if res.returncode != 0:
                sys.stderr.write(res.stderr or res.stdout)
                return res.returncode
        else:
            cli_allow_broad = bool(getattr(args, "allow_broad_workspace", False))
            try:
                ws = _validate_cli_workspace(
                    args.workspace,
                    home_dir,
                    allow_broad=(cli_allow_broad or cfg.get_allow_broad_roots(home_dir)),
                    allow_self=bool(args.allow_self_workspace),
                )
            except ValueError as exc:
                sys.stderr.write(f"[ERROR] {exc}\n")
                return 2
            home_dir.mkdir(parents=True, exist_ok=True)
            for sub in ("state", "logs"):
                (home_dir / sub).mkdir(parents=True, exist_ok=True)
            cfg.tighten_file_acl(home_dir, is_dir=True)
            _ensure_ripgreprc(home_dir)
            init_prof = req_profile or "power"
            init_vals: dict[str, str | None] = {
                "TASK_GATEWAY_TOKEN": secrets.token_hex(32),
                "TASK_GATEWAY_PORT": str(init_port),
                "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                "TASK_GATEWAY_SECURITY_PROFILE": init_prof,
                "TASK_GATEWAY_ALLOW_SHELL": "1" if init_prof == "power" else "0",
                "TASK_GATEWAY_READ_ONLY": "1" if init_prof == "readonly" else "0",
                "LAGK_HOME": str(home_dir),
            }
            if cli_allow_broad:
                init_vals["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"
            cfg.upsert_env_values(env_file, init_vals)

    home_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("state", "logs"):
        (home_dir / sub).mkdir(parents=True, exist_ok=True)
    _ensure_ripgreprc(home_dir)

    env_map = cfg.parse_env_file(env_file)
    cli_allow_broad = bool(getattr(args, "allow_broad_workspace", False))
    allow_broad = cli_allow_broad or (
        os.environ.get("TASK_GATEWAY_ALLOW_BROAD_ROOTS", env_map.get("TASK_GATEWAY_ALLOW_BROAD_ROOTS", "0"))
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )
    updates: dict[str, str | None] = {}
    if cli_allow_broad:
        updates["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"
    if args.workspace:
        try:
            ws_path = _validate_cli_workspace(
                args.workspace,
                home_dir,
                allow_broad=allow_broad,
                allow_self=bool(args.allow_self_workspace),
            )
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2
        updates["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws_path)
    if args.port:
        updates["TASK_GATEWAY_PORT"] = str(args.port)
    if req_profile is not None:
        updates["TASK_GATEWAY_SECURITY_PROFILE"] = req_profile
        updates["TASK_GATEWAY_ALLOW_SHELL"] = "1" if req_profile == "power" else "0"
        updates["TASK_GATEWAY_READ_ONLY"] = "1" if req_profile == "readonly" else "0"
    elif "TASK_GATEWAY_SECURITY_PROFILE" not in env_map and "TASK_GATEWAY_READ_ONLY" not in env_map and "TASK_GATEWAY_ALLOW_SHELL" not in env_map:
        def_prof = "standard" if eff_hub_only_pre else "power"
        updates["TASK_GATEWAY_SECURITY_PROFILE"] = def_prof
        updates["TASK_GATEWAY_ALLOW_SHELL"] = "1" if def_prof == "power" else "0"
        updates["TASK_GATEWAY_READ_ONLY"] = "0"
    if args.extra_roots:
        updates["TASK_GATEWAY_EXTRA_ROOTS"] = args.extra_roots
    if req_hub_only is not None:
        updates["TASK_GATEWAY_HUB_ONLY"] = "1" if req_hub_only else "0"
    if req_ui_lan is not None:
        updates["TASK_GATEWAY_UI_ALLOW_LAN"] = "1" if req_ui_lan else "0"
    if validated_host_arg:
        updates["TASK_GATEWAY_BIND_HOST"] = validated_host_arg
    if validated_cidrs_str:
        updates["TASK_GATEWAY_UI_ALLOWED_CIDRS"] = validated_cidrs_str
    if validated_public_url:
        updates["TASK_GATEWAY_PUBLIC_URL"] = validated_public_url
    if updates:
        cfg.upsert_env_values(env_file, updates)
        env_map = cfg.parse_env_file(env_file)

    try:
        port = _resolve_port(args.port, env_map)
        eff_ui_lan = req_ui_lan if req_ui_lan is not None else cfg.get_ui_allow_lan(env_map=env_map)
        eff_bind_host = validated_host_arg or (
            cfg.validate_bind_host(env_map["TASK_GATEWAY_BIND_HOST"])
            if env_map.get("TASK_GATEWAY_BIND_HOST", "").strip()
            else ("0.0.0.0" if eff_ui_lan else "127.0.0.1")
        )
        if eff_ui_lan:
            cfg.parse_ui_allowed_cidrs(validated_cidrs_str or env_map.get("TASK_GATEWAY_UI_ALLOWED_CIDRS", ""))
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2
    probe_host = cfg.get_probe_host(env_map=env_map, bind_host=eff_bind_host)
    ws_str = env_map.get("TASK_GATEWAY_WORKSPACE_ROOT", "")
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    ok_tok, tok_err = cfg.validate_gateway_token(token)
    if not ok_tok:
        sys.stderr.write(f"[ERROR] {tok_err}\n")
        return 2

    if args.copy_token:
        copied = _copy_clipboard(token)
        print("[CLIPBOARD] TASK_GATEWAY_TOKEN copied to clipboard." if copied else "[WARN] Clipboard utility not available.")

    port_state = _probe_port_state(port, host=probe_host)
    if port_state == "gembridge":
        print(f"[INFO] GemBridge is already running on http://{probe_host}:{port}/ui")
        print("       Run 'gembridge ui' to open it, 'gembridge status' to inspect, 'gembridge stop' to stop, or pass '--port <other>'.")
        if getattr(args, "open_browser", None) is True:
            _try_open_browser(f"http://{probe_host}:{port}/ui")
        return 2
    if port_state == "other":
        sys.stderr.write(f"[ERROR] Port {port} on {probe_host} is already in use by another process. Try --port {port + 1}.\n")
        return 2

    # Resolve tunnel mode: respect custom reverse-proxy public URL, otherwise prefer Funnel > cloudflared
    raw_cfg_pub = validated_public_url or os.environ.get("TASK_GATEWAY_PUBLIC_URL", env_map.get("TASK_GATEWAY_PUBLIC_URL", "")).strip()
    try:
        configured_public_url = cfg.normalize_public_url(raw_cfg_pub)
    except ValueError:
        configured_public_url = ""
    tunnel_mode = _resolve_tunnel_mode(args.tunnel, configured_public_url=configured_public_url)
    if probe_host != "127.0.0.1" and tunnel_mode in ("funnel", "quick"):
        print(
            f"[WARN] Binding to specific interface {eff_bind_host} disables 127.0.0.1:{port}, which "
            f"'{tunnel_mode}' tunnels connect to. Use --ui-lan without --host (binds 0.0.0.0) when combining LAN UI and tunnels."
        )

    sub_env = os.environ.copy()
    sub_env["LAGK_HOME"] = str(home_dir)
    sub_env["LAGK_ENV_FILE"] = str(env_file)
    sub_env["TASK_GATEWAY_PORT"] = str(port)
    if validated_public_url:
        sub_env["TASK_GATEWAY_PUBLIC_URL"] = validated_public_url
    if req_ui_lan is not None:
        sub_env["TASK_GATEWAY_UI_ALLOW_LAN"] = "1" if req_ui_lan else "0"
    if validated_host_arg:
        sub_env["TASK_GATEWAY_BIND_HOST"] = validated_host_arg
    if validated_cidrs_str:
        sub_env["TASK_GATEWAY_UI_ALLOWED_CIDRS"] = validated_cidrs_str
    if req_profile is not None:
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = req_profile
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1" if req_profile == "power" else "0"
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1" if req_profile == "readonly" else "0"
    if req_hub_only is not None:
        sub_env["TASK_GATEWAY_HUB_ONLY"] = "1" if req_hub_only else "0"
    if args.extra_roots:
        sub_env["TASK_GATEWAY_EXTRA_ROOTS"] = args.extra_roots
    if cli_allow_broad:
        sub_env["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"

    eff_hub_only = req_hub_only if req_hub_only is not None else cfg.get_hub_only(env_map=env_map)
    gw_cwd = cfg.ensure_hub_empty_workspace(home_dir) if eff_hub_only else home_dir
    gw_kwargs: dict[str, object] = {
        "cwd": str(gw_cwd),
        "env": sub_env,
        "stdin": subprocess.DEVNULL,
    }
    if not IS_WIN:
        gw_kwargs["start_new_session"] = True
    else:
        gw_kwargs["creationflags"] = CREATE_NO_WINDOW

    gw_proc: subprocess.Popen | None = None
    cf_proc: subprocess.Popen | None = None
    pid_file: Path | None = None
    stop_evt = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    try:
        gw_proc = subprocess.Popen([sys.executable, str(GATEWAY_DIR / "task_gateway.py")], **gw_kwargs)
        pid_file = _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port)
        if not _wait_health(port, timeout_s=15.0, host=probe_host):
            sys.stderr.write(f"[ERROR] GemBridge failed to become healthy on http://{probe_host}:{port}/health\n")
            return 1

        effective_public_url, cf_proc, _t_status, _t_detail = _boot_tunnel_with_status(
            port=port,
            token=token,
            env_file=env_file,
            env_map=env_map,
            requested_tunnel=args.tunnel,
            tunnel_mode=tunnel_mode,
            configured_public_url=configured_public_url,
            validated_public_url=validated_public_url,
            tunnel_protocol=getattr(args, "tunnel_protocol", "http2"),
        )
        if cf_proc is not None:
            _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port, tunnel_pid=cf_proc.pid)

        prev_env_file = os.environ.get("LAGK_ENV_FILE")
        prev_home = os.environ.get("LAGK_HOME")
        try:
            os.environ["LAGK_HOME"] = str(home_dir)
            os.environ["LAGK_ENV_FILE"] = str(env_file)
            if req_profile is not None:
                eff_profile = req_profile
                read_only_eff = eff_profile == "readonly"
                allow_shell_eff = eff_profile == "power"
            else:
                eff_profile, allow_shell_eff, read_only_eff = cfg.get_security_profile(home_dir)
        finally:
            if prev_env_file is None:
                os.environ.pop("LAGK_ENV_FILE", None)
            else:
                os.environ["LAGK_ENV_FILE"] = prev_env_file
            if prev_home is None:
                os.environ.pop("LAGK_HOME", None)
            else:
                os.environ["LAGK_HOME"] = prev_home

        allow_desktop_eff = str(env_map.get("TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF", "0")).strip().lower() in (
            "1", "true", "yes", "on",
        )
        builtin_memory_eff = str(env_map.get("TASK_GATEWAY_BUILTIN_MEMORY", "1")).strip().lower() not in (
            "0", "false", "no", "off",
        )
        tools_cnt = len(
            mcp_server.list_effective_tool_names(
                allow_shell=allow_shell_eff,
                read_only=read_only_eff,
                allow_desktop_handoff=allow_desktop_eff,
                builtin_memory=builtin_memory_eff,
                hub_only=eff_hub_only,
            )
        )
        if eff_hub_only:
            mode_label = (
                f"HUB-ONLY READ-ONLY ({tools_cnt} core native + Hub tools)"
                if read_only_eff
                else f"HUB-ONLY ROUTER ({tools_cnt} core native + Hub tools)"
            )
        else:
            mode_label = (
                f"READ-ONLY AUDIT ({tools_cnt} MCP tools)"
                if read_only_eff
                else (f"POWER MODE ({tools_cnt} MCP tools)" if allow_shell_eff else f"STANDARD SAFE ({tools_cnt} MCP tools)")
            )

        mcp_endpoint = f"{effective_public_url}/mcp" if effective_public_url else f"http://127.0.0.1:{port}/mcp"
        print("=" * 64)
        print(f"  GemBridge v{_PKG_VERSION} is LIVE")
        print("-" * 64)
        print(f"  MCP Endpoint   : {mcp_endpoint}")
        if cfg.is_custom_public_url(effective_public_url):
            print(f"  Public Origin  : {effective_public_url} (custom reverse proxy; verify with 'gembridge doctor --live')")
        if eff_ui_lan:
            if probe_host == "127.0.0.1":
                print(f"  Local Console  : http://127.0.0.1:{port}/ui (zero-login loopback)")
            lan_disp = (
                eff_bind_host
                if eff_bind_host not in ("0.0.0.0", "::", "127.0.0.1", "::1")
                else (_detect_primary_lan_ip() or "<lan-ip>")
            )
            lan_url_host = f"[{lan_disp}]" if (":" in lan_disp and not lan_disp.startswith("[")) else lan_disp
            print(f"  LAN Console    : http://{lan_url_host}:{port}/ui (token login; private LAN/Tailscale CIDRs only)")
        else:
            print(f"  Local Console  : http://127.0.0.1:{port}/ui")
        print(f"  Workspace      : {'(none - hub-only mode)' if eff_hub_only else ws_str}")
        if not eff_hub_only and env_map.get("TASK_GATEWAY_EXTRA_ROOTS"):
            print(f"  Extra Mounts   : {env_map['TASK_GATEWAY_EXTRA_ROOTS']}")
        print(f"  Mode           : {mode_label}")
        print(f"  Token          : hidden in {env_file} (use 'gembridge pair', /ui, --copy-token, or 'gembridge token')")
        print("=" * 64)
        if args.tunnel == "auto" and tunnel_mode == "none" and not effective_public_url:
            _print_no_tunnel_hint()
        _print_next_steps_footer()
        if args.exit_after_ready:
            return 0
        if _should_open_browser(args, is_setup_wizard=False):
            _try_open_browser(f"http://127.0.0.1:{port}/ui")
        print("Press Ctrl+C to stop GemBridge cleanly.")

        while not stop_evt.is_set():
            if gw_proc.poll() is not None:
                sys.stderr.write(f"[ERROR] task_gateway.py exited unexpectedly (rc={gw_proc.returncode}).\n")
                return 1
            time.sleep(0.3)
        return 0
    finally:
        _kill_tree(cf_proc)
        _kill_tree(gw_proc)
        _cleanup_pid_file(pid_file, expected_server_pid=gw_proc.pid if gw_proc else None)


def _run_pair(args: argparse.Namespace) -> int:
    raw_profile = getattr(args, "profile", None)
    read_only = bool(getattr(args, "read_only", False))
    if read_only and raw_profile and raw_profile != "readonly":
        sys.stderr.write(
            f"[ERROR] Conflicting flags: --read-only cannot be combined with --profile {raw_profile}.\n"
        )
        return 2
    max_profile = "readonly" if read_only else (raw_profile or "inherit")

    home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
    env_file = home_dir / "gateway.env"
    if not env_file.is_file():
        sys.stderr.write(f"[ERROR] Missing {env_file}. Run 'gembridge up' first.\n")
        return 1
    env_map = cfg.parse_env_file(env_file)
    try:
        port = _resolve_port(getattr(args, "port", 0), env_map)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    ok_tok, tok_err = cfg.validate_gateway_token(token)
    if not ok_tok:
        sys.stderr.write(f"[ERROR] {tok_err}\n")
        return 1

    url = f"http://127.0.0.1:{port}/_local/api/oauth/pairing-code"
    payload = json.dumps({"max_profile": max_profile}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:200]
        sys.stderr.write(f"[ERROR] Pairing code request failed (HTTP {exc.code}): {body}\n")
        return 1
    except Exception:
        sys.stderr.write(
            f"[ERROR] Could not reach GemBridge on http://127.0.0.1:{port}. "
            "Start it first with 'gembridge up'.\n"
        )
        return 1

    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    code = data.get("code", "")
    ttl_sec = data.get("ttl_sec", 120)
    mcp_url = data.get("mcp_url") or f"http://127.0.0.1:{port}/mcp"
    eff_profile = str(data.get("max_profile") or max_profile or "inherit").strip().lower()
    print("=" * 64)
    print("  GemBridge One-Time OAuth Pairing Code")
    print("-" * 64)
    print(f"  Pairing Code   : {code}")
    print(f"  Valid For      : {ttl_sec}s (single-use; master token stays private)")
    if eff_profile != "inherit":
        print(f"  Profile Cap    : {eff_profile}")
    print(f"  MCP Endpoint   : {mcp_url}")
    if mcp_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        print("  Hint           : Using manual Tailscale Funnel or reverse proxy? Pass --public-url https://<host> to 'gembridge up'.")
    print("=" * 64)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gembridge", description="GemBridge unified CLI")
    parser.add_argument("-V", "--version", action="version", version=f"gembridge {_PKG_VERSION}")
    sub = parser.add_subparsers(dest="cmd")

    p_up = sub.add_parser("up", help="Start GemBridge (+ optional HTTPS tunnel) in one terminal")
    p_up.add_argument("--workspace", default="", help="Code workspace folder to expose (omit on first run to open /ui Setup Wizard)")
    p_up.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_up.add_argument("--port", type=int, default=0, help="Local port (default: from gateway.env or 8787)")
    p_up.add_argument("--host", default="", help="Bind host override (default: 127.0.0.1, or 0.0.0.0 with --ui-lan)")
    p_up.add_argument(
        "--ui-lan",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Allow token-authenticated /ui access from private LAN/Tailscale CIDRs (default: off)",
    )
    p_up.add_argument("--ui-cidrs", default="", help="Comma-separated private LAN/Tailscale CIDRs allowed for /ui (used with --ui-lan)")
    p_up.add_argument("--tunnel", choices=("auto", "quick", "funnel", "none"), default="auto", help="HTTPS tunnel mode (auto respects custom --public-url, else prefers Tailscale Funnel > cloudflared)")
    p_up.add_argument("--tunnel-protocol", choices=("auto", "http2", "quic"), default="http2", help="cloudflared quick-tunnel transport protocol (default: http2 for China/Asia UDP safety; quic avoids TCP HoL; auto lets cloudflared negotiate)")
    p_up.add_argument("--public-url", default="", help="Custom public origin behind your own reverse proxy, e.g. https://mcp.example.com (implies --tunnel none)")
    p_up.add_argument("--setup", action="store_true", help="Open loopback-only First-Run Setup Wizard at /ui (disables public tunnels)")
    p_up.add_argument("--allow-shell", action="store_true", help="Explicitly run in Power mode (default)")
    p_up.add_argument("--standard", "--strict", dest="standard", action="store_true", help="Run in Standard mode (allowlisted runners only, no arbitrary shell)")
    p_up.add_argument("--read-only", action="store_true", help="Run in strict Read-Only audit mode (zero writes, zero shell)")
    p_up.add_argument(
        "--hub-only",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Run as a pure MCP Hub router with no local workspace tools (sets TASK_GATEWAY_HUB_ONLY=1/0; defaults to standard profile on workspace-less init)",
    )
    p_up.add_argument("--extra-roots", default="", help="Extra named mounts, e.g. 'docs:ro=/path/to/docs;libs=/path/to/libs'")
    p_up.add_argument("--copy-token", action="store_true", help="Copy TASK_GATEWAY_TOKEN to clipboard")
    p_up.add_argument(
        "--open",
        dest="open_browser",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Open Local Control Center (/ui) in default browser once ready (first-run Setup Wizard auto-opens unless --no-open)",
    )
    p_up.add_argument("--allow-self-workspace", dest="allow_self_workspace", action="store_true", help=argparse.SUPPRESS)
    p_up.add_argument("--allow-broad-workspace", dest="allow_broad_workspace", action="store_true", help=argparse.SUPPRESS)
    p_up.add_argument("--exit-after-ready", action="store_true", help=argparse.SUPPRESS)

    p_ui = sub.add_parser("ui", help="Open the Local Control Center (/ui) in your default browser")
    p_ui.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_ui.add_argument("--port", type=int, default=0, help="Override local port (default: from gateway.env or 8787)")

    p_pair = sub.add_parser("pair", help="Generate a 2-minute one-time OAuth pairing code (XXXX-XXXX)")
    p_pair.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_pair.add_argument("--port", type=int, default=0, help="Override local port (default: from gateway.env or 8787)")
    p_pair.add_argument("--read-only", action="store_true", help="Issue a read-only pairing code (shorthand for --profile readonly)")
    p_pair.add_argument(
        "--profile",
        choices=("readonly", "standard", "power", "inherit"),
        default=None,
        help="Cap the OAuth grant created by this pairing code to a maximum security profile",
    )
    p_pair.add_argument("--json", action="store_true", help="Output pairing code metadata as JSON")

    p_doc = sub.add_parser("doctor", help="Diagnose local GemBridge installation, ACLs, port, tunnels, and state")
    p_doc.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_doc.add_argument("--json", action="store_true", help="Output structured diagnostic report as JSON")
    p_doc.add_argument("--live", action="store_true", help="Also probe configured public HTTPS /health endpoint")

    p_svc = sub.add_parser("service", help="Install, uninstall, inspect, or render an OS background service")
    p_svc.add_argument("action", choices=("install", "uninstall", "status", "render"), help="Service management action")
    p_svc.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_svc.add_argument("--task-name", default=svc.DEFAULT_TASK_NAME, help=f"Service / task name (default: {svc.DEFAULT_TASK_NAME})")
    p_svc.add_argument("--dry-run", action="store_true", help="Preview changes without modifying OS services")

    p_tok = sub.add_parser("token", help="Copy TASK_GATEWAY_TOKEN to clipboard without printing it")
    p_tok.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")

    for passthrough in ("init", "verify", "status", "stop", "restart", "rotate-token"):
        p_pt = sub.add_parser(passthrough, help=f"Delegate to GemBridge {passthrough}", add_help=False)
        p_pt.add_argument("rest", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    passthrough_cmds = ("init", "verify", "status", "stop", "restart", "rotate-token")
    if raw_argv and raw_argv[0] in passthrough_cmds:
        cmd, rest = raw_argv[0], raw_argv[1:]
        if cmd == "init":
            script = REPO_ROOT / "init.py"
            if not script.is_file():
                sys.exit(
                    "[ERROR] init.py is only available from a GemBridge source checkout. "
                    "Use 'gembridge up --workspace <path>' to initialize and 'gembridge service install' to register a background service."
                )
            sys.exit(subprocess.call([sys.executable, str(script), *rest]))
        if cmd == "verify":
            script = REPO_ROOT / "verify.py"
            if not script.is_file():
                sys.exit(
                    "[ERROR] verify.py is only available from a GemBridge source checkout. "
                    "Run 'gembridge doctor' (or 'gembridge doctor --live') to diagnose your installation."
                )
            sys.exit(subprocess.call([sys.executable, str(script), *rest]))
        ctl = GATEWAY_DIR / "task_gateway_ctl.py"
        sys.exit(subprocess.call([sys.executable, str(ctl), cmd, *rest]))

    args = parser.parse_args(raw_argv)
    if args.cmd == "up":
        sys.exit(_run_up(args))
    if args.cmd == "ui":
        home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
        env_map = cfg.parse_env_file(home_dir / "gateway.env") if (home_dir / "gateway.env").is_file() else {}
        try:
            port = _resolve_port(args.port, env_map)
        except ValueError as exc:
            sys.exit(f"[ERROR] {exc}")
        url = f"http://127.0.0.1:{port}/ui"
        if _probe_port_state(port) != "gembridge":
            print(f"[WARN] GemBridge does not appear to be running on port {port}. Start it with: gembridge up")
        print(f"Opening {url}")
        webbrowser.open(url)
        sys.exit(0)
    if args.cmd == "pair":
        sys.exit(_run_pair(args))
    if args.cmd == "doctor":
        home_arg = Path(args.home).expanduser().resolve() if args.home else None
        sys.exit(doctor.run_doctor(home_arg, live=args.live, as_json=args.json))
    if args.cmd == "service":
        home_arg = Path(args.home).expanduser().resolve() if args.home else None
        sys.exit(
            svc.run_service_command(
                args.action,
                home_dir=home_arg,
                task_name=args.task_name,
                dry_run=args.dry_run,
            )
        )
    if args.cmd == "token":
        home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
        env_file = home_dir / "gateway.env"
        if not env_file.is_file():
            sys.exit(f"[ERROR] Missing {env_file}. Run 'gembridge up' first.")
        env_map = cfg.parse_env_file(env_file)
        tok = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
        ok_tok, tok_err = cfg.validate_gateway_token(tok)
        if not ok_tok:
            sys.exit(f"[ERROR] {tok_err}")
        if _copy_clipboard(tok):
            print("[CLIPBOARD] TASK_GATEWAY_TOKEN copied to clipboard (secret hidden).")
            sys.exit(0)
        port = cfg.get_bind_port(home_dir)
        sys.exit(
            f"[ERROR] Clipboard utility not available. Open http://127.0.0.1:{port}/ui, "
            f"use 'gembridge pair', or read {env_file} privately."
        )

    parser.print_help()
    sys.exit(0)


if __name__ == "__main__":
    main()
