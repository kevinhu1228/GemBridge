"""Unit, Node.js DOM runtime, mobile CSS, and 6-locale parity tests for Pure Hub UX, client tabs & clean Collab Board."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from typing import Any

from gateway import local_ui

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ASSETS_DIR = REPO_ROOT / "gateway" / "ui_assets"
LOCALES_DIR = UI_ASSETS_DIR / "locales"
EXPECTED_LOCALES: tuple[str, ...] = ("en", "zh", "zh-TW", "ja", "es", "ko")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


def _extract_section(html: str, section_id: str) -> str:
    m = re.search(
        rf'<section\b[^>]*\bid="{re.escape(section_id)}"[^>]*>([\s\S]*?)</section>',
        html,
    )
    assert m is not None, f"Missing <section id={section_id!r}>"
    return m.group(0)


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


class TestUiV013StaticAndMobileInvariants(unittest.TestCase):
    def test_01_ci_locked_dom_ids_csp_hygiene_zero_em_dashes_and_new_elements(self) -> None:
        for asset in sorted(p for p in UI_ASSETS_DIR.rglob("*") if p.is_file()):
            rel = asset.relative_to(UI_ASSETS_DIR).as_posix()
            text = asset.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"Em-dash (\\u2014) found in {rel}")

        html = (UI_ASSETS_DIR / "console.html").read_text(encoding="utf-8")
        css = (UI_ASSETS_DIR / "console.css").read_text(encoding="utf-8")
        app_js = (UI_ASSETS_DIR / "app.js").read_text(encoding="utf-8")

        # Strict CSP hygiene: ZERO inline event handlers and ZERO inline style= attributes in console.html
        self.assertIsNone(re.search(r"\bon[a-z]+\s*=", html, flags=re.IGNORECASE))
        self.assertIsNone(re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE))

        # Brand mark count (login gate + sidebar rail) & #app-shell hidden placeholder
        self.assertEqual(html.count("__BRAND_MARK_SVG__"), 2)
        self.assertIn('id="app-shell"__APP_SHELL_HIDDEN_ATTR__', html)

        # Preserve all CI-locked DOM IDs
        locked_ids = (
            "hero-ro-hints-pill",
            "ws-ro-hints-row",
            "ws-ro-hints-switch",
            "ov-gemini-tip",
            "hub-mode-guide",
            "ha-trans-seg",
            "ha-panel-http",
            "ha-lan-http-wrap",
            "ha-edit-oauth-row",
            "hub-oauth-link-dialog",
            "ui-login-gate",
        )
        for dom_id in locked_ids:
            self.assertIn(f'id="{dom_id}"', html, f"Missing CI-locked DOM ID: {dom_id}")

        # 1. Onboarding: primary Choose Folder -> Start CTA intact + secondary 1-click Hub-Only button
        onboarding = _extract_section(html, "view-onboarding")
        self.assertIn('id="ob-ws-input"', onboarding)
        self.assertIn('id="ob-browse-btn"', onboarding)
        self.assertIn('id="ob-submit-btn"', onboarding)
        self.assertIn('data-action="complete-onboarding"', onboarding)
        self.assertRegex(
            onboarding,
            r'<button\b[^>]*\bid="ob-hub-only-btn"[^>]*\bdata-action="start-hub-only"[^>]*>',
        )

        # 2. Overview: #hero-hub-only-pill hidden by default + 5 client connect tabs + zero TASK_GATEWAY_
        overview = _extract_section(html, "view-overview")
        self.assertNotIn("TASK_GATEWAY_", overview)
        self.assertNotIn("TASK_GATEWAY_", app_js)
        m_hub_pill = re.search(r'<span\b[^>]*\bid="hero-hub-only-pill"[^>]*>', overview)
        self.assertIsNotNone(m_hub_pill)
        assert m_hub_pill is not None
        self.assertIn("hidden", m_hub_pill.group(0))
        for tab in ("web", "ide", "cli", "codex", "opencode"):
            self.assertIn(f'data-conn-tab="{tab}"', overview)
            self.assertIn(f'id="conn-tab-{tab}"', overview)

        # 3. Workspace: Hub-Only switch row inside #ws-primary-sec before #ws-mounts-title (zero <details>)
        ws_sec = _extract_section(html, "view-workspace")
        mounts_idx = ws_sec.index('id="ws-mounts-title"')
        self.assertLess(ws_sec.index('id="ws-hub-only-row"'), mounts_idx)
        self.assertLess(ws_sec.index('id="ws-hub-only-btn"'), mounts_idx)
        self.assertNotIn("<details", ws_sec[:mounts_idx])
        self.assertRegex(
            ws_sec,
            r'<button\b[^>]*\bid="ws-hub-only-btn"[^>]*\bdata-action="toggle-hub-only"[^>]*>',
        )

        # 4. Memory & Board: clean Collab Board without cluttered manual relay bar / starter template chips
        mem_sec = _extract_section(html, "view-memory")
        self.assertIn('id="collab-leases-panel"', mem_sec)
        self.assertIn('id="collab-post-form"', mem_sec)
        self.assertIn('id="btn-copy-handoff"', mem_sec)
        for stripped in (
            "collab-relay-bar",
            "collab-starter-bar",
            "copy-handoff-web",
            "copy-handoff-agent",
            "fill-handoff-template",
        ):
            self.assertNotIn(stripped, html)
            self.assertNotIn(stripped, app_js)

        # 5. Mobile responsive @media (max-width: 640px) polish present in console.css
        m_mobile = re.search(r"@media\s*\(\s*max-width:\s*640px\s*\)\s*\{([\s\S]*?)\n\}", css)
        self.assertIsNotNone(m_mobile, "Missing @media (max-width: 640px) block in console.css")
        assert m_mobile is not None
        mobile_css = m_mobile.group(1)
        for sel in (
            ".pause-box",
            ".pairing-main",
            ".pairing-controls",
            ".conn-tab-seg",
            ".ob-actions",
        ):
            self.assertIn(sel, mobile_css, f"Missing mobile responsive rule {sel} in @media (max-width: 640px)")

        # Rendered /ui dashboard HTML serves Pure Hub & client-tab controls cleanly
        local_ui._load_ui_assets.cache_clear()
        local_ui._get_assembled_template.cache_clear()
        rendered = local_ui._render_dashboard_html("csrf_v013_test", csp_nonce="nonce_v013", auth_required=True, access_mode="lan")
        self.assertIn('id="app-shell" hidden', rendered)
        for token in (
            'id="ob-hub-only-btn"',
            'id="hero-hub-only-pill"',
            'id="ws-hub-only-btn"',
            'id="conn-tab-codex"',
            'id="conn-tab-opencode"',
        ):
            self.assertIn(token, rendered)
        self.assertNotIn('id="collab-relay-bar"', rendered)
        self.assertNotIn('id="collab-starter-bar"', rendered)


class TestUiV013SixLocaleParity(unittest.TestCase):
    def test_02_six_locales_deep_parity_placeholders_and_hub_keys(self) -> None:
        required_v013_keys = (
            "obHubOnlyBtn",
            "heroHubOnlyPill",
            "hubOnlyWsVal",
            "hubOnlyAttachBtn",
            "hubOnlyAttachAria",
            "wsHubOnlyTitle",
            "wsHubOnlyBadgeOn",
            "wsHubOnlyBadgeOff",
            "wsHubOnlyDescOff",
            "wsHubOnlyDescOn",
            "wsHubOnlyEnterBtn",
            "wsHubOnlyRestoreBtn",
            "connTabWeb",
            "connTabIde",
            "connTabCli",
            "connTabCodex",
            "connTabOpencode",
            "toastHubOnlyOn",
            "toastHubOnlyOff",
            "toastHubOnlyAttached",
        )
        stripped_keys = (
            "collabRelayTitle",
            "collabStarterLbl",
            "collabTplPlanChip",
            "collabTplReviewChip",
            "collabCopyWebBtn",
            "collabCopyAgentBtn",
            "handoffWebPrompt",
            "handoffAgentPrompt",
            "toastHandoffWebCopied",
            "toastHandoffAgentCopied",
        )
        parsed: dict[str, dict[str, Any]] = {}
        for code in EXPECTED_LOCALES:
            raw = (LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8")
            self.assertNotIn("\u2014", raw, f"Em-dash in {code}.json")
            data = json.loads(raw)
            parsed[code] = data
            for k in required_v013_keys:
                self.assertTrue(str(data.get(k) or "").strip(), f"Missing/empty {k} in {code}.json")
            for sk in stripped_keys:
                self.assertNotIn(sk, data, f"Stripped relay key {sk} still present in {code}.json")

            # Modes ID parity
            mode_ids = [m.get("id") for m in data.get("modes", []) if isinstance(m, dict)]
            self.assertEqual(mode_ids, ["power", "standard", "readonly"], f"Mode IDs drifted in {code}.json")

        base_en = parsed["en"]
        errors: list[str] = []
        for code in EXPECTED_LOCALES:
            if code == "en":
                continue
            _walk_schema_and_placeholders(base_en, parsed[code], path="", locale=code, errors=errors)
        self.assertEqual(errors, [], "6-locale parity errors:\n" + "\n".join(errors))


class TestUiV013RuntimeDomSimulation(unittest.TestCase):
    def test_03_node_dom_simulation_hub_only_handoff_cards_recipes_and_i18n(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not found on PATH")

        locales_bundle = {
            code: json.loads((LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
            for code in EXPECTED_LOCALES
        }
        i18n_js = (UI_ASSETS_DIR / "i18n.js").read_text(encoding="utf-8")
        app_js = (UI_ASSETS_DIR / "app.js").read_text(encoding="utf-8")

        harness = r"""
const assert = require("assert");

class FakeClassList {
  constructor(el) { this._el = el; }
  _set() { return new Set(String(this._el.className || "").split(/\s+/).filter(Boolean)); }
  _save(s) { this._el.className = Array.from(s).join(" "); }
  add(...cs) { const s = this._set(); cs.forEach(c => s.add(c)); this._save(s); }
  remove(...cs) { const s = this._set(); cs.forEach(c => s.delete(c)); this._save(s); }
  toggle(c, force) {
    const s = this._set();
    const next = force === undefined ? !s.has(c) : !!force;
    if (next) s.add(c); else s.delete(c);
    this._save(s);
    return next;
  }
  contains(c) { return this._set().has(c); }
}

const byId = new Map();
const allEls = [];

class FakeEl {
  constructor(tag, id, attrs) {
    this.tagName = tag.toUpperCase();
    this.id = id || "";
    this.className = (attrs && attrs.className) || "";
    this.classList = new FakeClassList(this);
    this.dataset = Object.assign({}, (attrs && attrs.dataset) || {});
    this.attributes = Object.assign({}, (attrs && attrs.attrs) || {});
    this.hidden = !!(attrs && attrs.hidden);
    this.open = !!(attrs && attrs.open);
    this.disabled = false;
    this.value = (attrs && attrs.value) || "";
    this.placeholder = "";
    this.title = "";
    this.textContent = "";
    this._innerHTML = "";
    this.style = {};
    this.options = (attrs && attrs.options) || [];
    this.children = [];
    this.parentElement = null;
    this._listeners = {};
    this.focused = false;
    this.selected = false;
    this.scrolledIntoView = false;
    this.modalOpen = false;
    if (this.id) byId.set(this.id, this);
    allEls.push(this);
  }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(v) { this._innerHTML = String(v || ""); }
  appendChild(child) { child.parentElement = this; this.children.push(child); return child; }
  replaceChildren(...nodes) { this.children = []; nodes.forEach(n => this.appendChild(n)); }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); }
  focus() { this.focused = true; document.activeElement = this; }
  select() { this.selected = true; }
  scrollIntoView() { this.scrolledIntoView = true; }
  showModal() { this.modalOpen = true; this.open = true; }
  close() { this.modalOpen = false; this.open = false; }
  contains(other) {
    let cur = other;
    while (cur) { if (cur === this) return true; cur = cur.parentElement; }
    return false;
  }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (sel === "[data-action]" && cur.dataset && cur.dataset.action) return cur;
      if (sel === "[data-view]" && cur.dataset && cur.dataset.view) return cur;
      if (sel === "[data-theme-btn]" && cur.dataset && cur.dataset.themeBtn) return cur;
      if (sel === "[data-conn-tab]" && cur.dataset && cur.dataset.connTab) return cur;
      if (sel === "[data-filter]" && cur.dataset && cur.dataset.filter) return cur;
      if (sel === "[data-hd-mode]" && cur.dataset && cur.dataset.hdMode) return cur;
      if (sel === "[data-ha-tab]" && cur.dataset && cur.dataset.haTab) return cur;
      if (sel === "[data-ha-transport]" && cur.dataset && cur.dataset.haTransport) return cur;
      if (sel === "[data-mem-tab]" && cur.dataset && cur.dataset.memTab) return cur;
      if (sel === "[data-collab-thread]" && cur.dataset && cur.dataset.collabThread !== undefined) return cur;
      if (sel === "select[data-lang-select]" && cur.tagName === "SELECT" && "langSelect" in cur.dataset) return cur;
      if (sel === "[data-proc-input]" && cur.dataset && cur.dataset.procInput) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelector() { return null; }
  querySelectorAll() { return []; }
}

const docListeners = {};
const storage = new Map([["gembridge-lang", "en"]]);
let copiedClipboard = "";

global.localStorage = {
  getItem: k => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: k => storage.delete(k)
};
Object.defineProperty(global, "navigator", {
  value: {
    languages: ["en-US"],
    language: "en-US",
    clipboard: {
      writeText: async (txt) => { copiedClipboard = String(txt); }
    }
  },
  configurable: true,
  writable: true
});
global.window = {
  location: { protocol: "http:", hostname: "127.0.0.1", port: "8787" },
  addEventListener: () => {}
};
global.document = {
  title: "",
  activeElement: null,
  documentElement: { dataset: {}, lang: "en" },
  body: new FakeEl("body", ""),
  getElementById: id => {
    if (!byId.has(id)) new FakeEl("div", id);
    return byId.get(id);
  },
  createElement: tag => new FakeEl(tag, ""),
  querySelector: sel => {
    if (sel.startsWith('[data-theme-btn="')) {
      const t = sel.slice(17, -2);
      return allEls.find(e => e.dataset.themeBtn === t) || new FakeEl("button", "", { dataset: { themeBtn: t } });
    }
    if (sel.startsWith('[data-filter="')) {
      const f = sel.slice(14, -2);
      return allEls.find(e => e.dataset.filter === f) || new FakeEl("button", "", { dataset: { filter: f } });
    }
    if (sel.startsWith('[data-hd-mode="')) {
      const m = sel.slice(15, -2);
      return allEls.find(e => e.dataset.hdMode === m) || new FakeEl("button", "", { dataset: { hdMode: m } });
    }
    return null;
  },
  querySelectorAll: sel => {
    if (sel === ".nav-btn") return allEls.filter(e => e.classList.contains("nav-btn"));
    if (sel === "[data-theme-btn]") return allEls.filter(e => e.dataset.themeBtn);
    if (sel === "[data-lang-select]") return allEls.filter(e => "langSelect" in e.dataset);
    if (sel === "[data-conn-tab]") return allEls.filter(e => e.dataset.connTab);
    if (sel === "[data-mem-tab]") return allEls.filter(e => e.dataset.memTab);
    if (sel === "dialog" || sel === "dialog[open]") return [];
    return [];
  },
  addEventListener: (ev, fn) => { (docListeners[ev] = docListeners[ev] || []).push(fn); }
};

global.setInterval = () => 1;
global.clearInterval = () => {};
global.setTimeout = () => 1;
global.clearTimeout = () => {};
global.EventSource = undefined;

const apiCalls = [];
let mockOverviewState = {
  version: "0.13.0",
  port: 8787,
  setup_required: true,
  hub_only: false,
  has_saved_workspace: false,
  git_summary: null,
  security_profile: "power",
  writes_paused: false,
  read_only: false,
  mcp_tools_count: 3,
  mcp_readonly_hints_all: false,
  mcp_url: "https://demo.tail123.ts.net/mcp",
  tunnel_status: "ready",
  workspace_root: "",
  workspace_context_trusted: true,
  checkpoints: [],
  mcp_hub: { servers: [] },
  procs: [],
  jobs: [],
  oauth_grants: []
};
let nextOnboardingError = "";
let mockCollabPosts = [];

global.fetch = async (url, opts) => {
  const method = (opts && opts.method) || "GET";
  let parsedBody = null;
  if (opts && opts.body) {
    try { parsedBody = JSON.parse(opts.body); } catch (e) { parsedBody = opts.body; }
  }
  apiCalls.push({ url, method, body: parsedBody });

  if (url === "/_local/api/overview") {
    return {
      ok: true,
      status: 200,
      headers: { get: () => "" },
      json: async () => Object.assign({}, mockOverviewState)
    };
  }
  if (url === "/_local/api/onboarding") {
    if (nextOnboardingError) {
      const msg = nextOnboardingError;
      nextOnboardingError = "";
      return {
        ok: false,
        status: 400,
        headers: { get: () => "" },
        json: async () => ({ ok: false, error: msg })
      };
    }
    mockOverviewState.setup_required = false;
    mockOverviewState.hub_only = !!(parsedBody && parsedBody.hub_only);
    if (parsedBody && parsedBody.security_profile) {
      mockOverviewState.security_profile = parsedBody.security_profile;
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => "" },
      json: async () => ({ ok: true, hub_only: mockOverviewState.hub_only })
    };
  }
  if (url === "/_local/api/config") {
    if (parsedBody && typeof parsedBody.hub_only === "boolean") {
      mockOverviewState.hub_only = parsedBody.hub_only;
    }
    if (parsedBody && parsedBody.workspace_root) {
      mockOverviewState.workspace_root = parsedBody.workspace_root;
      mockOverviewState.has_saved_workspace = true;
    }
    return {
      ok: true,
      status: 200,
      headers: { get: () => "" },
      json: async () => ({ ok: true, hub_only: mockOverviewState.hub_only, workspace_root: mockOverviewState.workspace_root })
    };
  }
  if (url === "/_local/api/fs/browse") {
    return {
      ok: true,
      status: 200,
      headers: { get: () => "" },
      json: async () => ({ current: "D:/picked/project", parent: "D:/picked", is_drives: false, dirs: [] })
    };
  }
  if (url.startsWith("/_local/api/collab?")) {
    return {
      ok: true,
      status: 200,
      headers: { get: () => "" },
      json: async () => ({
        ok: true,
        posts: mockCollabPosts,
        threads: [{ thread_id: "default", count: mockCollabPosts.length }],
        leases: []
      })
    };
  }
  return {
    ok: true,
    status: 200,
    headers: { get: () => "" },
    json: async () => ({ ok: true })
  };
};

// Build key DOM elements matching console.html
new FakeEl("section", "view-onboarding", { hidden: true });
new FakeEl("section", "view-overview");
new FakeEl("section", "view-workspace", { hidden: true });
new FakeEl("section", "view-hub", { hidden: true });
new FakeEl("section", "view-memory", { hidden: true });
new FakeEl("section", "view-runtime", { hidden: true });
new FakeEl("section", "view-activity", { hidden: true });

const obHubBtn = new FakeEl("button", "ob-hub-only-btn", { dataset: { action: "start-hub-only" } });
const obSubBtn = new FakeEl("button", "ob-submit-btn", { dataset: { action: "complete-onboarding" } });
new FakeEl("input", "ob-ws-input");
new FakeEl("div", "ob-err");
new FakeEl("div", "ob-mode-group");

new FakeEl("article", "hero-card");
new FakeEl("span", "hero-dot", { className: "dot" });
new FakeEl("h2", "hero-heading");
new FakeEl("span", "hero-pill", { className: "pill" });
new FakeEl("span", "hero-pill-text");
new FakeEl("span", "hero-tools-pill");
const heroHubPill = new FakeEl("span", "hero-hub-only-pill", { className: "pill info", hidden: true });
new FakeEl("button", "hero-ro-hints-pill", { className: "pill", hidden: true, dataset: { action: "jump-ro-hints" } });
new FakeEl("div", "ov-tunnel-banner", { hidden: true });
new FakeEl("div", "ov-glance");
new FakeEl("div", "ov-mode-group");
new FakeEl("div", "oauth-wrap");
new FakeEl("div", "ov-gemini-tip", { hidden: true });
new FakeEl("pre", "connect-snippet");
for (const tab of ["web", "ide", "cli", "codex", "opencode"]) {
  new FakeEl("button", "conn-tab-" + tab, { dataset: { connTab: tab } });
}

new FakeEl("span", "ws-root-val");
const wsEnginePill = new FakeEl("span", "ws-engine-pill", { className: "pill mono" });
const wsBrowseBtn = new FakeEl("button", "ws-browse-btn", { dataset: { action: "open-folder", target: "workspace" } });
const wsBroadRow = new FakeEl("div", "ws-broad-row", { className: "panel-row" });
const wsBroadSw = new FakeEl("button", "ws-broad-switch");
new FakeEl("div", "ws-broad-bar", { hidden: true });
const wsMountsGroup = new FakeEl("div", "ws-mounts-group", { className: "sec-group" });
const wsAddMountBtn = new FakeEl("button", "ws-add-mount-btn");
new FakeEl("div", "mounts-wrap");
new FakeEl("span", "ws-hub-only-title");
const wsHubBadge = new FakeEl("span", "ws-hub-only-badge", { className: "pill" });
const wsHubDesc = new FakeEl("p", "ws-hub-only-desc");
const wsHubBtn = new FakeEl("button", "ws-hub-only-btn", { dataset: { action: "toggle-hub-only" } });
const wsCopyLanBtn = new FakeEl("button", "ws-copy-lan-cmd-btn", { dataset: { action: "copy-ui-lan-cmd" } });

const folderDlg = new FakeEl("dialog", "folder-dialog");
new FakeEl("h2", "fp-title");

// Collab Board DOM
new FakeEl("div", "mem-panel-memory");
new FakeEl("div", "mem-panel-board", { hidden: true });
new FakeEl("input", "collab-post-scope", { value: "global" });
new FakeEl("input", "collab-post-thread", { value: "default" });
new FakeEl("select", "collab-post-kind", { value: "directive" });
new FakeEl("textarea", "collab-post-body", { value: "" });
const btnCopyHandoff = new FakeEl("button", "btn-copy-handoff", { dataset: { action: "copy-handoff-prompt" } });
new FakeEl("div", "collab-posts-wrap");
new FakeEl("div", "collab-leases-panel", { hidden: true });
new FakeEl("div", "collab-leases-wrap");
new FakeEl("div", "collab-thread-pills");

const UI_CSRF = "csrf_v013_node";
const DEFAULT_VERSION = "0.13.0";
const UI_AUTH_REQUIRED = false;
const UI_ACCESS_MODE = "loopback";
const I18N_LOCALES = __LOCALES_JSON__;

__I18N_JS__
__APP_JS__

async function fireClick(el) {
  const fns = docListeners["click"] || [];
  for (const fn of fns) {
    await fn({ target: el, preventDefault: () => {}, stopPropagation: () => {} });
  }
}

(async () => {
  await new Promise(r => Promise.resolve().then(r));
  await refresh(true);
  assert.strictEqual(byId.get("view-onboarding").hidden, false);

  // 1. Onboarding 1-click Pure Hub Router mode (including error recovery + standard profile)
  await fireClick(new FakeEl("button", "", { dataset: { action: "select-ob-mode", mode: "standard" } }));
  nextOnboardingError = "Simulated onboarding check";
  await fireClick(obHubBtn);
  assert.strictEqual(byId.get("ob-err").textContent, "Simulated onboarding check");
  assert.strictEqual(obHubBtn.disabled, false);
  assert.strictEqual(obSubBtn.disabled, false);

  apiCalls.length = 0;
  await fireClick(obHubBtn);
  const obCall = apiCalls.find(c => c.url === "/_local/api/onboarding" && c.method === "POST");
  assert.ok(obCall, "Expected POST /_local/api/onboarding");
  assert.deepStrictEqual(obCall.body, { hub_only: true, security_profile: "standard" });
  assert.strictEqual(currentView, "overview");
  assert.strictEqual(byId.get("view-onboarding").hidden, true);

  // 2. Overview in Hub-Only mode: pill visible + Workspace glance tile shows MCP Hub Router + Attach Folder...
  assert.strictEqual(heroHubPill.hidden, false);
  assert.strictEqual(heroHubPill.textContent, "MCP Hub Router");
  const glanceHubHtml = byId.get("ov-glance").innerHTML;
  assert.ok(glanceHubHtml.includes("MCP Hub Router (No local folder)"), glanceHubHtml);
  assert.ok(glanceHubHtml.includes("Attach Folder..."), glanceHubHtml);

  // 3. Workspace in Hub-Only mode (has_saved_workspace = false): dimmed folder controls + Attach Folder... opens picker with ""
  setView("workspace");
  assert.strictEqual(byId.get("ws-root-val").textContent, "MCP Hub Router (No local folder)");
  assert.strictEqual(wsEnginePill.hidden, true);
  assert.strictEqual(wsBrowseBtn.textContent, "Attach Folder...");
  assert.strictEqual(wsHubBadge.textContent, "Hub-Only Active");
  assert.strictEqual(wsHubBtn.textContent, "Attach Folder...");
  assert.strictEqual(wsBroadRow.classList.contains("is-muted-row"), true);
  assert.strictEqual(wsBroadSw.disabled, true);
  assert.strictEqual(wsMountsGroup.classList.contains("is-muted-group"), true);
  assert.strictEqual(wsAddMountBtn.disabled, true);

  // Copy LAN command uses --hub-only when in Hub-Only mode
  await fireClick(wsCopyLanBtn);
  assert.strictEqual(copiedClipboard, "gembridge up --hub-only --ui-lan");

  // Clicking wsHubBtn when has_saved_workspace === false opens folder picker with empty path (never hub_empty_workspace)
  apiCalls.length = 0;
  await fireClick(wsHubBtn);
  assert.strictEqual(folderDlg.modalOpen, true);
  const browseCall = apiCalls.find(c => c.url === "/_local/api/fs/browse");
  assert.ok(browseCall);
  assert.strictEqual(browseCall.body.path, "");

  // Selecting folder while hub_only === true sends { workspace_root: chosen, hub_only: false }!
  apiCalls.length = 0;
  await selectCurrentFolder();
  const upgradeCall = apiCalls.find(c => c.url === "/_local/api/config" && c.method === "POST");
  assert.ok(upgradeCall);
  assert.deepStrictEqual(upgradeCall.body, { workspace_root: "D:/picked/project", hub_only: false });
  assert.strictEqual(heroHubPill.hidden, true);
  assert.strictEqual(wsBroadSw.disabled, false);
  assert.strictEqual(wsAddMountBtn.disabled, false);
  assert.strictEqual(wsEnginePill.hidden, false);
  assert.strictEqual(wsHubBtn.textContent, "Switch to Hub-Only");

  // 4. Switching to Hub-Only from Workspace when has_saved_workspace === true, then restoring in 1 click
  apiCalls.length = 0;
  await fireClick(wsHubBtn);
  const toHubCall = apiCalls.find(c => c.url === "/_local/api/config" && c.method === "POST");
  assert.deepStrictEqual(toHubCall.body, { hub_only: true });
  assert.strictEqual(wsHubBtn.textContent, "Restore saved workspace");

  apiCalls.length = 0;
  await fireClick(wsHubBtn);
  const restoreCall = apiCalls.find(c => c.url === "/_local/api/config" && c.method === "POST");
  assert.deepStrictEqual(restoreCall.body, { hub_only: false });
  assert.strictEqual(wsHubBtn.textContent, "Switch to Hub-Only");

  // 5. Clean Collab Board: structured fields render without per-card manual prompt copy clutter
  mockCollabPosts = [
    {
      seq: 7,
      kind: "handoff",
      trust_tier: "human",
      author: "human",
      scope: "project:kit",
      thread_id: "v013",
      body: "Implement pure hub router mode\nGoal: 1-click onboarding without folder",
      created_at: 1734770000
    },
    {
      seq: 11,
      kind: "blocked",
      trust_tier: "agent",
      author: "codex-cli",
      scope: "global",
      thread_id: "default",
      body: "Need Web review on multi-IP TLS fallback",
      structured: { blocked_by: "TLS check", unblocked_by: "Web architect audit", advances_while_blocked: "Unit tests" },
      created_at: 1734770600
    }
  ];
  await refresh(false);
  setView("memory");
  setMemorySubTab("board");
  await loadCollab(false);

  const postsHtml = byId.get("collab-posts-wrap").innerHTML;
  assert.ok(!postsHtml.includes('data-action="copy-handoff-web"'), postsHtml);
  assert.ok(!postsHtml.includes('data-action="copy-handoff-agent"'), postsHtml);
  assert.ok(postsHtml.includes("collab-post-structured"), postsHtml);
  assert.ok(postsHtml.includes("Web architect audit"), postsHtml);

  await fireClick(btnCopyHandoff);
  assert.ok(copiedClipboard.includes('collab_board(action="resume")'), copiedClipboard);

  // 6. OpenCode & Codex CLI quick-connect snippets
  const codexSnip = buildConnectSnippet("codex");
  assert.ok(codexSnip.includes("[mcp_servers.gembridge]"), codexSnip);
  assert.ok(codexSnip.includes('url = "https://demo.tail123.ts.net/mcp"'), codexSnip);
  assert.ok(codexSnip.includes("<YOUR_GATEWAY_TOKEN>"), codexSnip);
  assert.ok(!codexSnip.includes("TASK_GATEWAY_"), codexSnip);

  const opencodeSnip = buildConnectSnippet("opencode");
  const ocParsed = JSON.parse(opencodeSnip);
  assert.strictEqual(ocParsed.mcp.gembridge.type, "remote");
  assert.strictEqual(ocParsed.mcp.gembridge.url, "https://demo.tail123.ts.net/mcp");
  assert.strictEqual(ocParsed.mcp.gembridge.headers.Authorization, "Bearer <YOUR_GATEWAY_TOKEN>");
  assert.ok(!opencodeSnip.includes("TASK_GATEWAY_"), opencodeSnip);

  // 7. Switching across all 6 locales updates static & dynamic labels cleanly
  for (const lang of ["en", "zh", "zh-TW", "ja", "es", "ko"]) {
    setLang(lang);
    assert.ok(byId.get("ob-hub-only-btn").textContent.length > 3);
    assert.ok(byId.get("ws-hub-only-title").textContent.length > 3);
  }

  console.log("V013_UI_NODE_DOM_OK");
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
        script = (
            harness.replace("__LOCALES_JSON__", json.dumps(locales_bundle, ensure_ascii=False))
            .replace("__I18N_JS__", i18n_js)
            .replace("__APP_JS__", app_js)
        )
        with tempfile.TemporaryDirectory(prefix="gb_v013_ui_node_") as td:
            js_file = Path(td) / "v013_dom_test.js"
            js_file.write_text(script, encoding="utf-8")
            res = subprocess.run(
                [node, str(js_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(
                res.returncode,
                0,
                f"v0.13 Node DOM test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
            self.assertIn("V013_UI_NODE_DOM_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
