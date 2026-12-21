"""Unit, DOM-simulation, and 6-locale regression tests for P2 /ui simplification."""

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


def _extract_section(html: str, section_id: str) -> str:
    m = re.search(
        rf'<section\b[^>]*\bid="{re.escape(section_id)}"[^>]*>([\s\S]*?)</section>',
        html,
    )
    assert m is not None, f"Missing <section id={section_id!r}>"
    return m.group(0)


def _extract_details(html: str, details_id: str) -> str:
    m = re.search(
        rf'<details\b[^>]*\bid="{re.escape(details_id)}"[^>]*>([\s\S]*?)</details>',
        html,
    )
    assert m is not None, f"Missing <details id={details_id!r}>"
    # Handle nested <details> (e.g. #ws-toolsets-details inside #ws-acc-token)
    start = m.start()
    pos = start
    depth = 0
    for tag in re.finditer(r"<(/?)details\b", html[start:], flags=re.IGNORECASE):
        if tag.group(1):
            depth -= 1
            if depth == 0:
                end = start + tag.end() + 1
                return html[start:end]
        else:
            depth += 1
    return m.group(0)


class TestUiP2SimplificationStatic(unittest.TestCase):
    def test_01_overview_html_tunnel_banner_pairing_toggle_dedup_and_no_env_vars(self) -> None:
        html = (UI_ASSETS_DIR / "console.html").read_text(encoding="utf-8")
        app_js = (UI_ASSETS_DIR / "app.js").read_text(encoding="utf-8")
        css = (UI_ASSETS_DIR / "console.css").read_text(encoding="utf-8")

        # Zero em-dashes in UI assets
        for fname in ("console.html", "console.css", "app.js"):
            self.assertNotIn("\u2014", (UI_ASSETS_DIR / fname).read_text(encoding="utf-8"), fname)

        # Deduplicated Copy token: removed from hero, kept in OAuth section
        self.assertNotIn("btn-copy-tok-hero", html)
        self.assertNotIn("btn-copy-tok-hero", app_js)
        self.assertIn('id="btn-copy-tok-oauth"', html)

        overview = _extract_section(html, "view-overview")
        # Keep #oauth-wrap and #ov-gemini-tip intact
        self.assertIn('id="oauth-wrap"', overview)
        self.assertIn('id="ov-gemini-tip"', overview)
        self.assertIn('data-action="dismiss-gemini-tip"', overview)
        self.assertIn("https://gemini.google.com/customize/connectors", overview)

        # Zero raw TASK_GATEWAY_* names on Overview HTML or connect snippets
        self.assertNotIn("TASK_GATEWAY_", overview)
        self.assertNotIn("TASK_GATEWAY_", app_js)

        # HTTPS Tunnel Status Banner inside Overview / hero card
        self.assertIn('id="ov-tunnel-banner"', overview)
        self.assertIn('id="ov-tunnel-title"', overview)
        self.assertIn('id="ov-tunnel-desc"', overview)
        self.assertIn('id="ov-tunnel-detail"', overview)
        self.assertIn('id="btn-tunnel-set-url"', overview)
        self.assertIn('data-action="open-pub-url"', overview)

        # #hero-ro-hints-pill kept in DOM and hidden by default until ON
        m_pill = re.search(r'<button\b[^>]*\bid="hero-ro-hints-pill"[^>]*>', overview)
        self.assertIsNotNone(m_pill)
        assert m_pill is not None
        self.assertIn("hidden", m_pill.group(0))
        self.assertIn(".pill[hidden]", css)

        # Pairing options collapsed behind Options toggle inside #pairing-row
        self.assertIn('id="btn-pairing-options"', overview)
        self.assertIn('data-action="toggle-pairing-options"', overview)
        m_panel = re.search(r'<div\b[^>]*\bid="pairing-options-panel"[^>]*>', overview)
        self.assertIsNotNone(m_panel)
        assert m_panel is not None
        self.assertIn("hidden", m_panel.group(0))
        self.assertIn('id="pairing-alias-input"', overview)
        self.assertIn('id="pairing-profile-select"', overview)

        # CSP hygiene: zero inline onclick/onchange/style attributes in console.html
        self.assertIsNone(re.search(r'\bon[a-z]+\s*=', html, flags=re.IGNORECASE))
        self.assertIsNone(re.search(r'\bstyle\s*=', html, flags=re.IGNORECASE))

    def test_02_workspace_tab_accordions_and_folder_browse_buttons(self) -> None:
        html = (UI_ASSETS_DIR / "console.html").read_text(encoding="utf-8")
        ws_sec = _extract_section(html, "view-workspace")

        # Primary Workspace & Extra Mounts stay open outside <details>
        first_acc_idx = ws_sec.index('id="ws-acc-desktop"')
        self.assertLess(ws_sec.index('id="ws-primary-sec"'), first_acc_idx)
        self.assertLess(ws_sec.index('id="ws-mounts-title"'), first_acc_idx)
        self.assertNotIn("<details", ws_sec[: ws_sec.index('id="ws-mounts-title"')])

        # 4 expert <details class="sec-group ws-accordion"> panels, all collapsed by default
        acc_expected = {
            "ws-acc-desktop": ("ws-ro-hints-row", "ws-ro-hints-switch", "ws-desktop-switch", "ws-copy-lan-cmd-btn"),
            "ws-acc-context": (
                "ws-trust-row",
                "ws-trust-current-btn",
                "ws-trust-input",
                "ws-trust-browse-btn",
                "ws-skill-custom-input",
                "ws-skill-browse-btn",
            ),
            "ws-acc-vision": ("ws-vision-config-btn", "ws-vision-badge"),
            "ws-acc-token": ("ws-tok-stats", "ws-toolsets-details", "ws-autocompact-switch"),
        }
        for acc_id, inner_ids in acc_expected.items():
            open_tag = re.search(rf'<details\b[^>]*\bid="{re.escape(acc_id)}"[^>]*>', ws_sec)
            self.assertIsNotNone(open_tag, f"Missing accordion {acc_id}")
            assert open_tag is not None
            self.assertIn("sec-group", open_tag.group(0))
            self.assertNotRegex(open_tag.group(0), r"\bopen\b", f"{acc_id} must be collapsed by default")
            block = _extract_details(ws_sec, acc_id)
            for inner_id in inner_ids:
                self.assertIn(f'id="{inner_id}"', block, f"{inner_id} missing inside {acc_id}")

        # Browse... buttons reuse #folder-dialog via data-action="open-folder"
        self.assertRegex(
            ws_sec,
            r'id="ws-trust-browse-btn"[^>]*data-action="open-folder"[^>]*data-target="trust-root"',
        )
        self.assertRegex(
            ws_sec,
            r'id="ws-skill-browse-btn"[^>]*data-action="open-folder"[^>]*data-target="skill-root"',
        )

    def test_03_six_locale_parity_and_honest_power_mode_copy(self) -> None:
        required_new_keys = (
            "heroTunnelStarting",
            "heroLocalOnly",
            "heroTunnelError",
            "tunnelStartingTitle",
            "tunnelStartingDesc",
            "tunnelLocalTitle",
            "tunnelLocalDesc",
            "tunnelErrorTitle",
            "tunnelErrorDesc",
            "tunnelSetUrlBtn",
            "pairOptionsBtn",
            "glanceWsChangeAria",
            "glanceUndo",
            "glanceUndoVal",
            "fpTitleTrust",
            "fpTitleSkill",
        )
        forbidden_power_phrases = (
            "zero prompts",
            "zero-popup",
            "免弹窗",
            "免彈窗",
            "零审批",
            "免逐次審核",
            "承認不要",
            "sin avisos",
            "확인 창 없음",
        )
        parsed: dict[str, dict[str, Any]] = {}
        for code in EXPECTED_LOCALES:
            raw = (LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8")
            self.assertNotIn("\u2014", raw, f"Em-dash in {code}.json")
            data = json.loads(raw)
            parsed[code] = data
            for key in required_new_keys:
                self.assertTrue(str(data.get(key) or "").strip(), f"Missing/empty {key} in {code}.json")
            self.assertIn("{n}", str(data["glanceUndoVal"]), f"Missing {{n}} placeholder in {code}.json")

            power_mode = next((m for m in data["modes"] if m.get("id") == "power"), None)
            self.assertIsNotNone(power_mode, f"Missing power mode in {code}.json")
            assert power_mode is not None
            combined_power = (str(power_mode.get("badge", "")) + " " + str(power_mode.get("desc", ""))).lower()
            for bad in forbidden_power_phrases:
                self.assertNotIn(bad, combined_power, f"Misleading phrase {bad!r} in {code}.json power mode")

            # Also verify no TASK_GATEWAY_ leaks in Overview-facing copy
            for k in (
                "heroReady",
                "heroTunnelStarting",
                "heroLocalOnly",
                "heroTunnelError",
                "tunnelStartingTitle",
                "tunnelStartingDesc",
                "tunnelLocalTitle",
                "tunnelLocalDesc",
                "tunnelErrorTitle",
                "tunnelErrorDesc",
                "ovGeminiTipTitle",
                "ovGeminiTipDesc",
            ):
                self.assertNotIn("TASK_GATEWAY_", str(data.get(k, "")), f"Raw env var in {code}.json:{k}")

        en_keys = set(parsed["en"].keys())
        for code in EXPECTED_LOCALES:
            self.assertEqual(set(parsed[code].keys()), en_keys, f"Top-level key drift in {code}.json")

        # Rendered /ui includes all P2 elements cleanly
        local_ui._load_ui_assets.cache_clear()
        local_ui._get_assembled_template.cache_clear()
        rendered = local_ui._render_dashboard_html("csrf_p2_test", csp_nonce="nonce_p2")
        for token in (
            'id="ov-tunnel-banner"',
            'id="btn-pairing-options"',
            'id="pairing-options-panel"',
            'id="ws-acc-desktop"',
            'id="ws-acc-context"',
            'id="ws-trust-browse-btn"',
            'id="ws-skill-browse-btn"',
        ):
            self.assertIn(token, rendered)


class TestUiP2RuntimeBehaviorNode(unittest.TestCase):
    def test_04_node_dom_simulation_covers_all_p2_interactions(self) -> None:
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
      if (sel === "[data-collab-thread]" && cur.dataset && cur.dataset.collabThread) return cur;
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
global.localStorage = {
  getItem: k => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: k => storage.delete(k)
};
Object.defineProperty(global, "navigator", {
  value: { languages: ["en-US"], language: "en-US" },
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
    return [];
  },
  addEventListener: (ev, fn) => { (docListeners[ev] = docListeners[ev] || []).push(fn); }
};

// Stub timers / network so app.js bootstrap stays silent & deterministic
global.setInterval = () => 1;
global.clearInterval = () => {};
global.setTimeout = () => 1;
global.clearTimeout = () => {};
global.EventSource = undefined;
global.fetch = async (url, opts) => {
  if (url === "/_local/api/fs/browse") {
    return {
      ok: true,
      status: 200,
      headers: { get: () => "" },
      json: async () => ({ current: "D:/picked/dir", parent: "D:/picked", is_drives: false, dirs: [] })
    };
  }
  return {
    ok: true,
    status: 200,
    headers: { get: () => "" },
    json: async () => ({ ok: true })
  };
};

// Build key DOM hierarchy matching console.html
const heroCard = new FakeEl("article", "hero-card");
new FakeEl("span", "hero-dot", { className: "dot" });
new FakeEl("h2", "hero-heading");
new FakeEl("span", "hero-pill", { className: "pill" });
new FakeEl("span", "hero-pill-text");
new FakeEl("span", "hero-tools-pill");
new FakeEl("button", "hero-ro-hints-pill", { className: "pill", hidden: true, dataset: { action: "jump-ro-hints" } });
new FakeEl("div", "ov-tunnel-banner", { className: "panel-row tunnel-banner", hidden: true });
new FakeEl("div", "ov-tunnel-title");
new FakeEl("p", "ov-tunnel-desc");
new FakeEl("p", "ov-tunnel-detail", { hidden: true });
const btnTunnelSetUrl = new FakeEl("button", "btn-tunnel-set-url", { dataset: { action: "open-pub-url" } });
const pubUrlEditor = new FakeEl("div", "pub-url-editor", { hidden: true });
const pubUrlInput = new FakeEl("input", "pub-url-input");
const btnPairOpts = new FakeEl("button", "btn-pairing-options", {
  dataset: { action: "toggle-pairing-options" },
  attrs: { "aria-expanded": "false" }
});
const pairOptsPanel = new FakeEl("div", "pairing-options-panel", { hidden: true });
const pairAliasIn = new FakeEl("input", "pairing-alias-input");
const pairProfSel = new FakeEl("select", "pairing-profile-select", { value: "inherit" });
pairOptsPanel.appendChild(pairAliasIn);
pairOptsPanel.appendChild(pairProfSel);
new FakeEl("div", "ov-glance");
new FakeEl("div", "ov-mode-group");
new FakeEl("div", "oauth-wrap");
new FakeEl("div", "ov-gemini-tip", { hidden: true });
new FakeEl("pre", "connect-snippet");

// Workspace accordions hierarchy
const accDesktop = new FakeEl("details", "ws-acc-desktop", { className: "sec-group ws-accordion", open: false });
const deskPanel = new FakeEl("div", "");
const roHintsRow = new FakeEl("div", "ws-ro-hints-row");
const roHintsSw = new FakeEl("button", "ws-ro-hints-switch");
roHintsRow.appendChild(roHintsSw);
deskPanel.appendChild(roHintsRow);
accDesktop.appendChild(deskPanel);

const accContext = new FakeEl("details", "ws-acc-context", { className: "sec-group ws-accordion", open: false });
const accCtxStatus = new FakeEl("span", "ws-acc-context-status", { className: "pill", hidden: true });
const autoCtxSel = new FakeEl("select", "ws-auto-ctx-select", { value: "off" });
const autoCtxExpBadge = new FakeEl("span", "ws-auto-ctx-exp-badge", { className: "pill warn" });
const ctxPanel = new FakeEl("div", "");
const trustRow = new FakeEl("div", "ws-trust-row");
const trustCurBtn = new FakeEl("button", "ws-trust-current-btn", { hidden: true });
const trustInput = new FakeEl("input", "ws-trust-input");
const trustBrowseBtn = new FakeEl("button", "ws-trust-browse-btn", { dataset: { action: "open-folder", target: "trust-root" } });
const skillInput = new FakeEl("input", "ws-skill-custom-input");
const skillBrowseBtn = new FakeEl("button", "ws-skill-browse-btn", { dataset: { action: "open-folder", target: "skill-root" } });
ctxPanel.appendChild(autoCtxSel);
ctxPanel.appendChild(autoCtxExpBadge);
trustRow.appendChild(trustCurBtn);
trustRow.appendChild(trustInput);
trustRow.appendChild(trustBrowseBtn);
ctxPanel.appendChild(trustRow);
ctxPanel.appendChild(skillInput);
ctxPanel.appendChild(skillBrowseBtn);
accContext.appendChild(accCtxStatus);
accContext.appendChild(ctxPanel);

const folderDlg = new FakeEl("dialog", "folder-dialog");
new FakeEl("h2", "fp-title");

const UI_CSRF = "csrf_node_test";
const DEFAULT_VERSION = "0.12.2";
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
  applyStaticLabels();

  // 1. Tunnel status: starting (must NOT show green "Gateway ready")
  const baseOv = {
    version: "0.12.2",
    port: 8787,
    security_profile: "power",
    writes_paused: false,
    read_only: false,
    mcp_tools_count: 24,
    mcp_readonly_hints_all: false,
    mcp_url: "http://127.0.0.1:8787/mcp",
    tunnel_status: "starting",
    tunnel_detail: "Waiting for cloudflared URL",
    workspace_root: "D:/repo/demo",
    workspace_context_trusted: true,
    checkpoints: [{ cp_id: "c1" }, { cp_id: "c2" }],
    mcp_hub: { servers: [] },
    procs: [],
    jobs: [],
    oauth_grants: []
  };
  renderOverview(baseOv);
  assert.strictEqual(byId.get("ov-tunnel-banner").hidden, false);
  assert.ok(byId.get("ov-tunnel-banner").className.includes("is-info"));
  assert.strictEqual(byId.get("ov-tunnel-detail").hidden, false);
  assert.strictEqual(byId.get("ov-tunnel-detail").textContent, "Waiting for cloudflared URL");
  assert.strictEqual(byId.get("hero-dot").className, "dot info");
  assert.notStrictEqual(byId.get("hero-heading").textContent, "Gateway ready");
  assert.strictEqual(byId.get("hero-heading").textContent, "Starting HTTPS tunnel...");

  // #hero-ro-hints-pill hidden when OFF
  assert.strictEqual(byId.get("hero-ro-hints-pill").hidden, true);

  // #ov-glance has 1-click Change Workspace + Snapshots / Undo tile
  const glanceHtml = byId.get("ov-glance").innerHTML;
  assert.ok(glanceHtml.includes('id="btn-ov-change-ws"'), glanceHtml);
  assert.ok(glanceHtml.includes('data-action="open-folder"'), glanceHtml);
  assert.ok(glanceHtml.includes('data-target="workspace"'), glanceHtml);
  assert.ok(glanceHtml.includes('id="btn-ov-glance-undo"'), glanceHtml);
  assert.ok(glanceHtml.includes('data-view="activity"'), glanceHtml);
  assert.ok(glanceHtml.includes("2 saved"), glanceHtml);

  // 2. Tunnel status: local_only & absent fallback
  renderOverview(Object.assign({}, baseOv, { tunnel_status: "local_only", tunnel_detail: "" }));
  assert.strictEqual(byId.get("ov-tunnel-banner").hidden, false);
  assert.ok(byId.get("ov-tunnel-banner").className.includes("is-warn"));
  assert.strictEqual(byId.get("ov-tunnel-detail").hidden, true);
  assert.strictEqual(byId.get("hero-dot").className, "dot warn");

  renderOverview(Object.assign({}, baseOv, { tunnel_status: undefined, mcp_url: "http://localhost:8787/mcp" }));
  assert.strictEqual(byId.get("ov-tunnel-banner").hidden, false);
  assert.ok(byId.get("ov-tunnel-banner").className.includes("is-warn"));

  // 3. Tunnel status: error
  renderOverview(Object.assign({}, baseOv, { tunnel_status: "error", tunnel_detail: "cloudflared exited 1" }));
  assert.strictEqual(byId.get("ov-tunnel-banner").hidden, false);
  assert.ok(byId.get("ov-tunnel-banner").className.includes("is-danger"));
  assert.strictEqual(byId.get("ov-tunnel-detail").textContent, "cloudflared exited 1");

  // Clicking Set Public URL opens #pub-url-editor
  assert.strictEqual(pubUrlEditor.hidden, true);
  latestData = baseOv;
  await fireClick(btnTunnelSetUrl);
  assert.strictEqual(pubUrlEditor.hidden, false);
  assert.strictEqual(pubUrlInput.focused, true);

  // 4. Tunnel status: ready + non-loopback HTTPS hides banner and restores green Gateway ready
  renderOverview(Object.assign({}, baseOv, {
    tunnel_status: "ready",
    mcp_url: "https://abc.trycloudflare.com/mcp",
    mcp_readonly_hints_all: true
  }));
  assert.strictEqual(byId.get("ov-tunnel-banner").hidden, true);
  assert.strictEqual(byId.get("hero-dot").className, "dot");
  assert.strictEqual(byId.get("hero-heading").textContent, "Gateway ready");
  // #hero-ro-hints-pill visible when ON
  assert.strictEqual(byId.get("hero-ro-hints-pill").hidden, false);
  assert.strictEqual(byId.get("hero-ro-hints-pill").className, "pill ok");

  // 5. Pairing options toggle
  assert.strictEqual(pairOptsPanel.hidden, true);
  await fireClick(btnPairOpts);
  assert.strictEqual(pairOptsPanel.hidden, false);
  assert.strictEqual(btnPairOpts.getAttribute("aria-expanded"), "true");
  await fireClick(btnPairOpts);
  assert.strictEqual(pairOptsPanel.hidden, true);
  assert.strictEqual(btnPairOpts.getAttribute("aria-expanded"), "false");

  // 6. Connect snippets contain ZERO TASK_GATEWAY_ strings across all 5 client recipes
  for (const tab of ["web", "ide", "cli", "codex", "opencode"]) {
    const snip = buildConnectSnippet(tab);
    assert.ok(!snip.includes("TASK_GATEWAY_"), "Raw env var in snippet: " + snip);
  }

  // 7. Workspace Trust Gate stays collapsed when auto_load_context is off (default),
  //    and auto-expands enclosing <details> when auto_load_context is enabled on untrusted workspace
  assert.strictEqual(autoCtxExpBadge.textContent, "Experimental");
  accContext.open = false;
  renderWorkspace(Object.assign({}, baseOv, { workspace_context_trusted: true }));
  assert.strictEqual(accContext.open, false);
  assert.strictEqual(autoCtxSel.value, "off");

  renderWorkspace(Object.assign({}, baseOv, { workspace_context_trusted: false, workspace_is_broad: false }));
  assert.strictEqual(accContext.open, false);
  assert.strictEqual(accCtxStatus.hidden, true);
  assert.strictEqual(trustCurBtn.hidden, false);

  renderWorkspace(Object.assign({}, baseOv, {
    auto_load_context: "auto",
    workspace_context_trusted: false,
    workspace_is_broad: false
  }));
  assert.strictEqual(accContext.open, true);
  assert.strictEqual(accCtxStatus.hidden, false);
  assert.strictEqual(trustCurBtn.hidden, false);

  // 8. jump-ro-hints opens enclosing <details>, scrolls row, and focuses switch
  accDesktop.open = false;
  roHintsRow.scrolledIntoView = false;
  roHintsSw.focused = false;
  const jumpBtn = new FakeEl("button", "", { dataset: { action: "jump-ro-hints" } });
  await fireClick(jumpBtn);
  assert.strictEqual(currentView, "workspace");
  assert.strictEqual(accDesktop.open, true);
  assert.strictEqual(roHintsRow.scrolledIntoView, true);
  assert.strictEqual(roHintsSw.focused, true);

  // 9. Browse... buttons on #ws-trust-input and #ws-skill-custom-input reuse #folder-dialog
  await fireClick(trustBrowseBtn);
  assert.strictEqual(folderDlg.modalOpen, true);
  assert.strictEqual(byId.get("fp-title").textContent, "Select trusted folder");
  await selectCurrentFolder();
  assert.strictEqual(trustInput.value, "D:/picked/dir");
  assert.strictEqual(folderDlg.modalOpen, false);

  await fireClick(skillBrowseBtn);
  assert.strictEqual(folderDlg.modalOpen, true);
  assert.strictEqual(byId.get("fp-title").textContent, "Select skills directory");
  await selectCurrentFolder();
  assert.strictEqual(skillInput.value, "D:/picked/dir");
  assert.strictEqual(folderDlg.modalOpen, false);

  console.log("P2_NODE_DOM_OK");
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
        with tempfile.TemporaryDirectory(prefix="gb_p2_node_") as td:
            js_file = Path(td) / "p2_dom_test.js"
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
            self.assertEqual(res.returncode, 0, f"Node DOM test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            self.assertIn("P2_NODE_DOM_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
