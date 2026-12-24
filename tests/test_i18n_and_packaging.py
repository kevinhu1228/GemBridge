"""Unit & integration tests for GemBridge i18n, OAuth localization, Unicode validators, LAN error_code, and packaging."""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from starlette.applications import Starlette

import gateway
from gateway import collab_store, local_ui, memory_store, oauth_i18n, oauth_server, task_gateway
from gateway.hub import oauth_client

REPO_ROOT = Path(__file__).resolve().parent.parent
GATEWAY_DIR = REPO_ROOT / "gateway"
UI_ASSETS_DIR = GATEWAY_DIR / "ui_assets"
LOCALES_DIR = UI_ASSETS_DIR / "locales"
EXPECTED_LOCALES: tuple[str, ...] = ("en", "zh", "zh-TW", "ja", "es", "ko")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(40)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    client_ip: str = "127.0.0.1",
    host: str = "127.0.0.1:18799",
    port: int = 18799,
) -> tuple[int, dict[str, str], bytes]:
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", host.encode("latin-1"))]
    if body:
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    p_only = path
    qs = b""
    if "?" in path:
        p_only, qs_s = path.split("?", 1)
        qs = qs_s.encode("ascii")

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": p_only,
        "raw_path": p_only.encode("ascii"),
        "query_string": qs,
        "headers": raw_headers,
        "client": (client_ip, 54321),
        "server": ("127.0.0.1", port),
    }

    sent = False
    done = asyncio.Event()

    async def _receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await done.wait()
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers") or []:
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))
            if not msg.get("more_body", False):
                done.set()

    await app(scope, _receive, _send)
    return status, resp_headers, b"".join(chunks)


def _walk_schema_and_placeholders(
    base: Any,
    other: Any,
    *,
    path: str,
    locale: str,
    errors: list[str],
) -> None:
    if type(base) is not type(other):
        errors.append(f"{locale}:{path} type mismatch: expected {type(base).__name__}, got {type(other).__name__}")
        return
    if isinstance(base, dict):
        base_keys = set(base.keys())
        other_keys = set(other.keys())
        missing = sorted(base_keys - other_keys)
        extra = sorted(other_keys - base_keys)
        if missing:
            errors.append(f"{locale}:{path} missing keys: {missing}")
        if extra:
            errors.append(f"{locale}:{path} extra keys: {extra}")
        for k in sorted(base_keys & other_keys):
            child_path = f"{path}.{k}" if path else k
            _walk_schema_and_placeholders(base[k], other[k], path=child_path, locale=locale, errors=errors)
    elif isinstance(base, list):
        if len(base) != len(other):
            errors.append(f"{locale}:{path} list length mismatch: expected {len(base)}, got {len(other)}")
            return
        for idx, (b_item, o_item) in enumerate(zip(base, other)):
            _walk_schema_and_placeholders(b_item, o_item, path=f"{path}[{idx}]", locale=locale, errors=errors)
    elif isinstance(base, str):
        base_ph = set(_PLACEHOLDER_RE.findall(base))
        other_ph = set(_PLACEHOLDER_RE.findall(other))
        if base_ph != other_ph:
            errors.append(f"{locale}:{path} placeholder mismatch: expected {sorted(base_ph)}, got {sorted(other_ph)}")


class TestLocaleFilesAndPackaging(unittest.TestCase):
    def test_pyproject_package_data_matches_all_ui_assets_and_metadata(self) -> None:
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        proj = pyproject["project"]
        self.assertEqual(proj["version"], gateway.__version__)
        self.assertNotIn("Local Remote", proj["description"])
        for kw in ("cursor", "codex", "tailscale", "remote-mcp", "meta-muse"):
            self.assertIn(kw, proj["keywords"], f"Missing keyword {kw!r} in pyproject.toml")

        globs = pyproject["tool"]["setuptools"]["package-data"]["gateway"]
        self.assertIn("ui_assets/*", globs)
        self.assertIn("ui_assets/locales/*.json", globs)

        # Every real file under gateway/ui_assets/ must match at least one package-data glob.
        asset_files = sorted(p for p in UI_ASSETS_DIR.rglob("*") if p.is_file())
        self.assertGreaterEqual(len(asset_files), 4)
        for asset in asset_files:
            rel = asset.relative_to(GATEWAY_DIR).as_posix()
            self.assertTrue(
                any(fnmatch.fnmatchcase(rel, pat) for pat in globs),
                f"package-data globs {globs!r} do not match {rel!r}",
            )

        # Also verify synthetic locale paths match package-data globs even if locales/ is empty.
        for code in EXPECTED_LOCALES:
            synth = f"ui_assets/locales/{code}.json"
            self.assertTrue(
                any(fnmatch.fnmatchcase(synth, pat) for pat in globs),
                f"package-data globs {globs!r} do not match {synth!r}",
            )

    def test_six_ui_locale_json_files_deep_parity_and_zero_em_dashes(self) -> None:
        present = [LOCALES_DIR / f"{code}.json" for code in EXPECTED_LOCALES if (LOCALES_DIR / f"{code}.json").is_file()]
        if len(present) < len(EXPECTED_LOCALES):
            self.skipTest("All 6 gateway/ui_assets/locales/*.json files are not yet present")

        parsed: dict[str, dict[str, Any]] = {}
        for code in EXPECTED_LOCALES:
            p = LOCALES_DIR / f"{code}.json"
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", raw, f"Em-dash found in {p.name}")
            obj = json.loads(raw)
            self.assertIsInstance(obj, dict, f"{p.name} root must be a JSON object")
            parsed[code] = obj

        base_en = parsed["en"]
        errors: list[str] = []
        for code in EXPECTED_LOCALES:
            if code == "en":
                continue
            _walk_schema_and_placeholders(base_en, parsed[code], path="", locale=code, errors=errors)
            if isinstance(base_en.get("modes"), list):
                en_ids = [m.get("id") for m in base_en["modes"] if isinstance(m, dict)]
                loc_ids = [m.get("id") for m in parsed[code].get("modes", []) if isinstance(m, dict)]
                if en_ids != loc_ids:
                    errors.append(f"{code}:modes[].id mismatch: expected {en_ids}, got {loc_ids}")

        self.assertEqual(errors, [], "Locale parity errors:\n" + "\n".join(errors[:25]))

    def test_local_ui_serialize_locales_js_escapes_script_breakout_and_passes_node(self) -> None:
        tricky = {
            "en": {
                "xss": "</script><script>alert(1)</script>&<!--x-->",
                "ls": "line1\u2028line2\u2029line3",
            }
        }
        js = local_ui._serialize_locales_js(tricky)
        self.assertTrue(js.startswith("const I18N_LOCALES = "))
        self.assertNotIn("</script>", js.lower())
        self.assertNotIn("<", js)
        self.assertNotIn(">", js)
        self.assertNotIn("&", js)
        self.assertNotIn("\u2028", js)
        self.assertNotIn("\u2029", js)

        node = shutil.which("node")
        if node:
            with tempfile.TemporaryDirectory(prefix="gb_locales_js_") as td:
                js_path = Path(td) / "locales.js"
                js_path.write_text(
                    js + "\nif (I18N_LOCALES.en.xss !== '</script><script>alert(1)</script>&<!--x-->') process.exit(2);\n",
                    encoding="utf-8",
                )
                res = subprocess.run(
                    [node, str(js_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                self.assertEqual(res.returncode, 0, res.stderr)


class TestAcceptLanguageAndOAuthI18n(unittest.TestCase):
    def test_parse_accept_language_edge_cases(self) -> None:
        cases = [
            # Fallback & empty
            (None, "en"),
            ("", "en"),
            ("   ", "en"),
            ("fr-FR, de;q=0.9", "en"),
            # q= priority
            ("en;q=0.5, ja;q=0.9", "ja"),
            ("es;q=0.7, ko;q=0.8, zh;q=0.2", "ko"),
            ("en-US,en;q=0.9,zh-CN;q=0.8", "en"),
            ("fr-FR, fr;q=0.9, es-419;q=0.8, en;q=0.7", "es"),
            # q=0 exclusions
            ("zh;q=0, en;q=0.5", "en"),
            ("en;q=0, ja;q=0.5", "ja"),
            ("ja;q=0, zh;q=0.6", "zh"),
            ("zh;q=0, zh-TW;q=0.8", "zh-TW"),
            ("zh-Hant;q=0, zh;q=0.8", "zh"),
            ("ja;q=0", "en"),
            ("en-GB;q=0, en-US;q=0.9, ja;q=0.5", "en"),
            # Traditional vs Simplified Chinese
            ("zh-Hant-TW,zh;q=0.8", "zh-TW"),
            ("zh-Hant", "zh-TW"),
            ("zh-TW", "zh-TW"),
            ("zh-HK", "zh-TW"),
            ("zh-MO", "zh-TW"),
            ("zh-CN", "zh"),
            ("zh-SG", "zh"),
            ("zh-Hans-CN", "zh"),
            ("zh", "zh"),
            # Regional variants
            ("es-419,en;q=0.8", "es"),
            ("ja-JP,en;q=0.5", "ja"),
            ("ko-KR,en;q=0.5", "ko"),
            # Malformed / adversarial / oversized (>512B)
            ("ja;q=nan", "en"),
            ("ja;q=inf", "en"),
            ("ja;q=-inf", "en"),
            ("ja;q=1.5", "en"),
            ("ja;q=-0.1", "en"),
            ("ja;q=abc", "en"),
            ("ja;q=0.5;q=0.9", "en"),
            (";;;,,,", "en"),
            ("ja\r\nX-Inject: 1", "en"),
            ("ja, " + ("en;q=0.1, " * 60), "en"),
            ("a" * 513, "en"),
        ]
        for hdr, expected in cases:
            with self.subTest(header=hdr[:40] if isinstance(hdr, str) else hdr):
                self.assertEqual(oauth_i18n.parse_accept_language(hdr), expected)

    def test_resolve_oauth_lang_allowlist(self) -> None:
        self.assertEqual(oauth_i18n.resolve_oauth_lang("ja", "en-US"), "ja")
        self.assertEqual(oauth_i18n.resolve_oauth_lang("zh-tw", "en-US"), "zh-TW")
        self.assertEqual(oauth_i18n.resolve_oauth_lang("zh-TW", "en-US"), "zh-TW")
        self.assertEqual(oauth_i18n.resolve_oauth_lang('"><script>alert(1)</script>', "ko-KR"), "ko")
        self.assertEqual(oauth_i18n.resolve_oauth_lang("fr", "es-419"), "es")
        self.assertEqual(oauth_i18n.resolve_oauth_lang("", None), "en")

    def test_oauth_i18n_tables_zero_em_dashes_and_key_parity(self) -> None:
        src = (GATEWAY_DIR / "oauth_i18n.py").read_text(encoding="utf-8")
        self.assertNotIn("\u2014", src, "Em-dash found in gateway/oauth_i18n.py")

        en_consent_keys = set(oauth_i18n.OAUTH_CONSENT_STRINGS["en"].keys())
        en_cb_keys = set(oauth_i18n.HUB_OAUTH_CALLBACK_STRINGS["en"].keys())
        for code in EXPECTED_LOCALES:
            self.assertEqual(set(oauth_i18n.OAUTH_CONSENT_STRINGS[code].keys()), en_consent_keys)
            self.assertEqual(set(oauth_i18n.HUB_OAUTH_CALLBACK_STRINGS[code].keys()), en_cb_keys)
            self.assertIn("TASK_GATEWAY_ALLOW_SHELL=1", oauth_i18n.OAUTH_CONSENT_STRINGS[code]["scope_shell_on_strong"])
            self.assertIn("{token_cmd}", oauth_i18n.OAUTH_CONSENT_STRINGS[code]["token_hint"])

    def test_oauth_authorize_six_locales_csp_vary_post_persistence_and_xss(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_oauth_i18n_") as td:
                root = Path(td)
                db_path = root / "oauth.db"
                ws = root / "demo-ws"
                ws.mkdir()
                tok = secrets.token_hex(32)
                store = oauth_server.OAuthStore(db_path, tok)
                cb_uri = "https://client.example/cb"
                evil_name = 'Client <script>alert("x")</script>'
                reg = store.register_client(evil_name, [cb_uri])
                cid = reg["client_id"]
                _ver, challenge = _pkce_pair()

                routes = oauth_server.build_oauth_routes(
                    oauth_store=store,
                    workspace_root=ws,
                    public_url_configured="https://gw.example",
                    bind_port=8787,
                    trusted_proxy_hops=1,
                    api_token=tok,
                    record_auth_failure=lambda _ip: None,
                    is_ip_rate_limited=lambda _ip: False,
                    client_ip=lambda _req: "127.0.0.1",
                    audit_event=lambda *_a, **_kw: None,
                    allow_shell=True,
                    read_only=False,
                )
                app = Starlette(routes=routes)

                base_q = {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": cb_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": 'st"<x>',
                    "scope": "mcp:tools",
                }

                # 1. All 6 locales via Accept-Language
                accept_map = {
                    "en": "en-US,en;q=0.9",
                    "zh": "zh-CN,zh;q=0.9",
                    "zh-TW": "zh-Hant-TW,zh;q=0.8",
                    "ja": "ja-JP,en;q=0.5",
                    "es": "es-419,en;q=0.5",
                    "ko": "ko-KR,en;q=0.5",
                }
                for code, accept_hdr in accept_map.items():
                    st, hdrs, body = await _asgi_request(
                        app,
                        "GET",
                        f"/oauth/authorize?{urlencode(base_q)}",
                        headers={"Accept-Language": accept_hdr},
                    )
                    self.assertEqual(st, 200)
                    self.assertEqual(hdrs.get("vary"), "Accept-Language")
                    csp = hdrs.get("content-security-policy", "")
                    self.assertEqual(
                        csp,
                        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
                    )
                    self.assertNotIn("form-action", csp.lower())

                    page = body.decode("utf-8")
                    self.assertNotIn("\u2014", page)
                    self.assertIn(f'<html lang="{oauth_i18n.HTML_LANG_ATTR[code]}"', page)
                    self.assertIn("TASK_GATEWAY_ALLOW_SHELL=1", page)
                    self.assertIn("gembridge token", page)
                    self.assertIn(f'name="lang" value="{code}"', page)
                    self.assertRegex(page, r'name="csrf"\s+value="[^"]+"')
                    # XSS escaping on client_name and state
                    self.assertNotIn('<script>alert("x")</script>', page)
                    self.assertIn("&lt;script&gt;", page)
                    # Switcher links preserve OAuth params and never leak csrf
                    self.assertIn("lang=ja", page)
                    self.assertNotIn("csrf=", page)

                # 2. Explicit ?lang=ja overrides Accept-Language: en-US, and persists across POST 401/400 errors!
                q_ja = {**base_q, "lang": "ja"}
                st_g, _, body_g = await _asgi_request(
                    app,
                    "GET",
                    f"/oauth/authorize?{urlencode(q_ja)}",
                    headers={"Accept-Language": "en-US"},
                )
                self.assertEqual(st_g, 200)
                page_g = body_g.decode("utf-8")
                self.assertIn('<html lang="ja"', page_g)
                m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', page_g)
                self.assertIsNotNone(m_csrf)
                assert m_csrf is not None

                # 2a. POST 401 bad token preserves Japanese + hidden lang=ja
                bad_tok_form = urlencode(
                    {
                        "csrf": m_csrf.group(1),
                        **base_q,
                        "lang": "ja",
                        "gateway_token": "wrong_token_value",
                        "client_alias": "マイPC",
                        "approve": "1",
                    }
                ).encode("utf-8")
                st_401, hdrs_401, body_401 = await _asgi_request(
                    app,
                    "POST",
                    "/oauth/authorize",
                    body=bad_tok_form,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept-Language": "en-US",
                    },
                )
                self.assertEqual(st_401, 401)
                self.assertEqual(hdrs_401.get("vary"), "Accept-Language")
                page_401 = body_401.decode("utf-8")
                self.assertIn('<html lang="ja"', page_401)
                self.assertIn('name="lang" value="ja"', page_401)
                self.assertIn("無効です", page_401)
                self.assertIn("マイPC", page_401)
                self.assertIn("TASK_GATEWAY_ALLOW_SHELL=1", page_401)
                self.assertIn("gembridge token", page_401)

                # 2b. POST 400 expired/bogus CSRF preserves zh-TW
                bad_csrf_form = urlencode(
                    {
                        "csrf": "expired_csrf_tok",
                        **base_q,
                        "lang": "zh-TW",
                        "gateway_token": tok,
                        "approve": "1",
                    }
                ).encode("utf-8")
                st_csrf, _, body_csrf = await _asgi_request(
                    app,
                    "POST",
                    "/oauth/authorize",
                    body=bad_csrf_form,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept-Language": "en-US",
                    },
                )
                self.assertEqual(st_csrf, 400)
                page_csrf = body_csrf.decode("utf-8")
                self.assertIn('<html lang="zh-TW"', page_csrf)
                self.assertIn('name="lang" value="zh-TW"', page_csrf)
                self.assertIn("工作階段已過期", page_csrf)

                # 2c. POST 400 invalid alias preserves ko + escapes XSS in alias value
                m_csrf2 = re.search(r'name="csrf"\s+value="([^"]+)"', page_csrf)
                self.assertIsNotNone(m_csrf2)
                assert m_csrf2 is not None
                bad_alias_form = urlencode(
                    {
                        "csrf": m_csrf2.group(1),
                        **base_q,
                        "lang": "ko",
                        "gateway_token": tok,
                        "client_alias": "<script>x</script>",
                        "approve": "1",
                    }
                ).encode("utf-8")
                st_al, _, body_al = await _asgi_request(
                    app,
                    "POST",
                    "/oauth/authorize",
                    body=bad_alias_form,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept-Language": "en-US",
                    },
                )
                self.assertEqual(st_al, 400)
                page_al = body_al.decode("utf-8")
                self.assertIn('<html lang="ko"', page_al)
                self.assertIn('name="lang" value="ko"', page_al)
                self.assertIn("클라이언트 라벨", page_al)
                self.assertNotIn("<script>x</script>", page_al)

                # 2d. Malicious ?lang= falls back safely to Accept-Language
                q_evil_lang = {**base_q, "lang": '"><script>alert(1)</script>'}
                st_el, _, body_el = await _asgi_request(
                    app,
                    "GET",
                    f"/oauth/authorize?{urlencode(q_evil_lang)}",
                    headers={"Accept-Language": "es-ES"},
                )
                self.assertEqual(st_el, 200)
                page_el = body_el.decode("utf-8")
                self.assertIn('<html lang="es"', page_el)
                self.assertIn('name="lang" value="es"', page_el)
                self.assertNotIn("<script>alert(1)</script>", page_el)

                # 2e. Language switcher link works directly via GET
                m_href = re.search(r'href="(/oauth/authorize\?[^"]*lang=zh-TW[^"]*)"', page_el)
                self.assertIsNotNone(m_href)
                assert m_href is not None
                parsed_href = urlparse(m_href.group(1).replace("&amp;", "&"))
                qs_map = parse_qs(parsed_href.query)
                self.assertEqual(qs_map.get("lang"), ["zh-TW"])
                self.assertEqual(qs_map.get("client_id"), [cid])
                self.assertNotIn("csrf", qs_map)

        asyncio.run(_run())

    def test_hub_oauth_callback_html_localized_and_escaped(self) -> None:
        async def _run() -> None:
            routes = local_ui.build_local_ui_routes(
                bind_port=18799,
                api_token=secrets.token_hex(32),
                get_overview=lambda: {"ok": True},
                set_writes_paused=lambda p: bool(p),
                cancel_job=lambda _jid: {"ok": True},
                revoke_all_oauth=lambda: 0,
                audit_event=lambda *_a, **_kw: None,
                hub_oauth_callback=lambda st, _code, err, desc, _iss: (
                    (400, f"Authorization failed: {desc}") if err else (200, "GemBridge MCP authorization succeeded. You may close this tab and return to GemBridge.")
                ),
            )
            app = Starlette(routes=routes)

            st_ja, hdrs_ja, body_ja = await _asgi_request(
                app,
                "GET",
                "/_local/oauth/callback?state=ok&code=abc",
                headers={"Accept-Language": "ja-JP"},
            )
            self.assertEqual(st_ja, 200)
            self.assertEqual(hdrs_ja.get("vary"), "Accept-Language")
            self.assertEqual(
                hdrs_ja.get("content-security-policy"),
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            )
            html_ja = body_ja.decode("utf-8")
            self.assertIn('<html lang="ja"', html_ja)
            self.assertIn("認可が完了しました", html_ja)
            self.assertNotIn("\u2014", html_ja)

            # XSS payload in error_description is escaped cleanly
            st_err, _, body_err = await _asgi_request(
                app,
                "GET",
                "/_local/oauth/callback?state=ok&error=access_denied&error_description=%3Cscript%3Ealert(1)%3C/script%3E",
                headers={"Accept-Language": "zh-TW"},
            )
            self.assertEqual(st_err, 400)
            html_err = body_err.decode("utf-8")
            self.assertIn('<html lang="zh-TW"', html_err)
            self.assertIn("授權失敗", html_err)
            self.assertNotIn("<script>alert(1)</script>", html_err)
            self.assertIn("&lt;script&gt;", html_err)

        asyncio.run(_run())

        # Direct check on oauth_client helper import & loopback renderer parity
        self.assertIs(oauth_client.render_hub_oauth_callback_html, oauth_i18n.render_hub_oauth_callback_html)
        rendered_ko = oauth_client.render_hub_oauth_callback_html(
            400,
            "Invalid or expired OAuth state parameter.",
            accept_language="ko-KR",
        )
        self.assertIn('<html lang="ko"', rendered_ko)
        self.assertIn("만료", rendered_ko)
        self.assertNotIn("\u2014", rendered_ko)


class TestNonAsciiValidators(unittest.TestCase):
    VALID_UNICODE = ("マイPC", "내컴퓨터", "mi-diseño", "工作區-1")
    INVALID_INPUTS = (
        "<script>",
        "../a",
        "a\x00b",
        "a\nb",
        "a\rb",
        "a\tb",
        "foo bar",
        "a\\b",
    )

    def test_oauth_client_alias_and_slugify_unicode(self) -> None:
        for good in self.VALID_UNICODE:
            with self.subTest(good=good):
                self.assertEqual(oauth_server.validate_client_alias(good), good)
                slug = oauth_server._slugify_client_name(good)
                self.assertTrue(slug and slug != "client", f"Unexpected fallback slug for {good!r}: {slug!r}")

        for bad in self.INVALID_INPUTS:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    oauth_server.validate_client_alias(bad)

    def test_collab_thread_id_unicode_and_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_collab_i18n_") as td:
            store = collab_store.CollabStore(Path(td) / "collab.db")
            try:
                for good in self.VALID_UNICODE:
                    with self.subTest(good=good):
                        self.assertEqual(store._normalize_thread_id(good), good)

                for bad in (*self.INVALID_INPUTS, "a/b"):
                    with self.subTest(bad=bad):
                        with self.assertRaises(ValueError):
                            store._normalize_thread_id(bad)
            finally:
                store.close()

    def test_memory_project_scope_unicode_and_rejection(self) -> None:
        for good in self.VALID_UNICODE:
            with self.subTest(good=good):
                self.assertEqual(memory_store.normalize_scope(f"project:{good}"), f"project:{good}")
                self.assertIsNotNone(memory_store._SAFE_PROJECT_RE.match(good))

        # Spaces in real-world folder names (e.g. "deepseek 破甲", "Obsidian Vault") auto-normalize to "_"
        self.assertEqual(memory_store.normalize_scope("project:foo bar"), "project:foo_bar")
        self.assertEqual(memory_store.normalize_scope("project:deepseek 破甲"), "project:deepseek_破甲")
        self.assertEqual(memory_store.normalize_scope("@drive_d/deepseek 破甲/notes"), "project:deepseek_破甲")

        for bad in self.INVALID_INPUTS:
            if bad == "foo bar":
                continue
            with self.subTest(bad=bad):
                self.assertIsNone(memory_store._SAFE_PROJECT_RE.match(bad))
                with self.assertRaises(ValueError):
                    memory_store.normalize_scope(f"project:{bad}")


class TestLocalUiErrorCodesAndAppShellHidden(unittest.TestCase):
    def test_lan_login_and_guard_error_codes_preserve_english_error(self) -> None:
        port = 18799
        lan_host = f"192.168.1.50:{port}"
        lan_origin = f"http://{lan_host}"

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_ui_errcode_") as td:
                root = Path(td)
                home, ws = root / "home", root / "ws"
                home.mkdir()
                ws.mkdir()
                tok = secrets.token_hex(32)
                app = task_gateway.create_app(
                    home_dir=home,
                    env_overrides={
                        "TASK_GATEWAY_TOKEN": tok,
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                        "TASK_GATEWAY_PORT": str(port),
                        "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                        "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
                        "TASK_GATEWAY_UI_ALLOW_LAN": "1",
                    },
                )
                ctx = app.state.ctx
                try:
                    # 1. Unauthenticated LAN GET /_local/api/overview -> 401 auth_required
                    st_401, _, raw_401 = await _asgi_request(
                        app,
                        "GET",
                        "/_local/api/overview",
                        client_ip="192.168.1.42",
                        host=lan_host,
                        port=port,
                    )
                    self.assertEqual(st_401, 401)
                    d_401 = json.loads(raw_401.decode("utf-8"))
                    self.assertEqual(d_401["error_code"], "auth_required")
                    self.assertEqual(d_401["error"], "Authentication required")
                    self.assertTrue(d_401["auth_required"])

                    # 2. Loopback POST without CSRF -> 403 csrf_invalid + English /csrf/i error
                    st_csrf, _, raw_csrf = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/pause",
                        body=b'{"paused":false}',
                        client_ip="127.0.0.1",
                        host=f"127.0.0.1:{port}",
                        port=port,
                        headers={
                            "Content-Type": "application/json",
                            "Origin": f"http://127.0.0.1:{port}",
                        },
                    )
                    self.assertEqual(st_csrf, 403)
                    d_csrf = json.loads(raw_csrf.decode("utf-8"))
                    self.assertEqual(d_csrf["error_code"], "csrf_invalid")
                    self.assertRegex(d_csrf["error"], re.compile(r"csrf", re.IGNORECASE))

                    # 3. Malformed JSON body -> 400 body_invalid
                    st_bad_json, _, raw_bad_json = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/auth/login",
                        body=b"{not-json",
                        client_ip="192.168.1.42",
                        host=lan_host,
                        port=port,
                        headers={"Content-Type": "application/json", "Origin": lan_origin},
                    )
                    self.assertEqual(st_bad_json, 400)
                    d_bj = json.loads(raw_bad_json.decode("utf-8"))
                    self.assertEqual(d_bj["error_code"], "body_invalid")
                    self.assertEqual(d_bj["error"], "Invalid JSON body")

                    # 4. Wrong token -> 401 invalid_token, then 9th attempt -> 429 rate_limited
                    for _ in range(8):
                        st_wt, _, raw_wt = await _asgi_request(
                            app,
                            "POST",
                            "/_local/api/auth/login",
                            body=b'{"token":"wrong"}',
                            client_ip="192.168.1.99",
                            host=lan_host,
                            port=port,
                            headers={"Content-Type": "application/json", "Origin": lan_origin},
                        )
                        self.assertEqual(st_wt, 401)
                        d_wt = json.loads(raw_wt.decode("utf-8"))
                        self.assertEqual(d_wt["error_code"], "invalid_token")
                        self.assertEqual(d_wt["error"], "Invalid access token")

                    st_rl, _, raw_rl = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/auth/login",
                        body=b'{"token":"wrong"}',
                        client_ip="192.168.1.99",
                        host=lan_host,
                        port=port,
                        headers={"Content-Type": "application/json", "Origin": lan_origin},
                    )
                    self.assertEqual(st_rl, 429)
                    d_rl = json.loads(raw_rl.decode("utf-8"))
                    self.assertEqual(d_rl["error_code"], "rate_limited")
                    self.assertIn("Too many failed login attempts", d_rl["error"])
                finally:
                    ctx.close_loggers()

                # 5. Empty token setup_required -> 503 setup_required
                home2, ws2 = root / "home2", root / "ws2"
                home2.mkdir()
                ws2.mkdir()
                app2 = task_gateway.create_app(
                    home_dir=home2,
                    env_overrides={
                        "TASK_GATEWAY_TOKEN": "",
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws2),
                        "TASK_GATEWAY_PORT": str(port),
                        "TASK_GATEWAY_ALLOW_SETUP_UI": "1",
                        "TASK_GATEWAY_UI_ALLOW_LAN": "1",
                    },
                )
                try:
                    st_503, _, raw_503 = await _asgi_request(
                        app2,
                        "POST",
                        "/_local/api/auth/login",
                        body=b'{"token":""}',
                        client_ip="192.168.1.42",
                        host=lan_host,
                        port=port,
                        headers={"Content-Type": "application/json", "Origin": lan_origin},
                    )
                    self.assertEqual(st_503, 503)
                    d_503 = json.loads(raw_503.decode("utf-8"))
                    self.assertEqual(d_503["error_code"], "setup_required")
                    self.assertIn("TASK_GATEWAY_TOKEN", d_503["error"])
                finally:
                    app2.state.ctx.close_loggers()

        asyncio.run(_run())

    def test_app_shell_hidden_attr_replacement(self) -> None:
        # Test replacement semantics directly on _render_dashboard_html using a controlled template
        orig = local_ui._get_assembled_template
        try:
            local_ui._get_assembled_template = lambda: (  # type: ignore[assignment]
                '<div id="app-shell"__APP_SHELL_HIDDEN_ATTR__></div>'
                '<script nonce="__CSP_NONCE__">const UI_CSRF=__UI_CSRF_JSON__;'
                'const UI_AUTH_REQUIRED=__UI_AUTH_REQUIRED_JSON__;'
                'const UI_ACCESS_MODE=__UI_ACCESS_MODE_JSON__;</script>'
            )
            html_locked = local_ui._render_dashboard_html("", csp_nonce="n1", auth_required=True, access_mode="lan")
            html_open = local_ui._render_dashboard_html("tok", csp_nonce="n2", auth_required=False, access_mode="loopback")
            self.assertIn('<div id="app-shell" hidden></div>', html_locked)
            self.assertIn('<div id="app-shell"></div>', html_open)
            self.assertNotIn("__APP_SHELL_HIDDEN_ATTR__", html_locked)
            self.assertNotIn("__APP_SHELL_HIDDEN_ATTR__", html_open)
        finally:
            local_ui._get_assembled_template = orig  # type: ignore[assignment]


if __name__ == "__main__":
    unittest.main()
