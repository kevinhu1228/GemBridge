let latestData = null;
let currentLang = detectBrowserLang();
let currentView = "overview";
let auditFilter = "all";
let toastTimer = null;
let pendingConfirmFn = null;
let folderTarget = "workspace";
let fpState = { current: "", parent: "", is_drives: false, dirs: [] };
let obSelectedMode = "power";
let hdImportMode = "auto";
let haTab = "form";
let haTransport = "stdio";
let haEditingName = "";
let haEditingEnabled = true;
let haEditingForceLanHttp = false;
let pendingOAuthServer = "";
let pendingOAuthUrl = "";
let pendingOAuthStartedAt = 0;
let activeDiffCpId = "";
let discoveredSources = [];
let consecutiveFetchFailures = 0;
let isGatewayOffline = false;
let lastOverviewEtag = "";
const uiAccessMode = (typeof UI_ACCESS_MODE === "string" && UI_ACCESS_MODE === "lan") ? "lan" : "loopback";
let uiLocked = (typeof UI_AUTH_REQUIRED === "boolean") ? UI_AUTH_REQUIRED : false;

const MAX_OPEN_JOBS = 40;
const MAX_OPEN_AUDIT = 60;
const MAX_PROC_DRAFTS = 30;
const MAX_OPEN_MEM = 40;
const MAX_OPEN_HUB_DRAWERS = 40;
const openJobIds = new Set();
const openAuditKeys = new Set();
const openMemIds = new Set();
const openHubDrawers = new Set();
const procDrafts = new Map();

let pairingState = { code: "", alias: "", maxProfile: "inherit", expiresAtMs: 0, timer: null };
let hubPresets = null;
let hubPresetsLoading = false;
let hubPresetsError = "";
const addingPresets = new Set();

let memorySubTab = "memory";
let memLoaded = false;
let memLoading = false;
let memStale = false;
let memError = "";
let memItems = [];
let memScopes = [];
let memStats = {};
let memSearchTimer = null;
let memReqSeq = 0;

let collabLoaded = false;
let collabLoading = false;
let collabStale = false;
let collabError = "";
let collabPosts = [];
let collabThreads = [];
let collabLeases = [];
let collabFetchedAtMs = 0;
let collabFilterThread = "";
let collabReqSeq = 0;
let lastMemSummarySig = "";
const boardDraft = { scope: "global", thread_id: "default", kind: "directive", to_author: "", body: "" };
let activeGrantFamilyId = "";
let memDialogState = { mode: "create", id: "", seq: 0 };
let lastAutoExpandedTrustKey = "";

let lastSig = {
  ovModes: "", glance: "", oauth: "", snippet: "",
  mounts: "", hub: "", hubPresets: "", toolsets: "", procsList: "", jobs: "",
  checkpoints: "", audit: "", obModes: "",
  memList: "", collabPosts: "", collabLeases: "", collabThreads: "",
  cwCanvas: "", cwDrawer: "", cwAgents: ""
};

let cwLoaded = false;
let cwLoading = false;
let cwStale = false;
let cwMode = "list";
let cwFilter = "active";
let cwGuideDismissed = false;
let cwGridOn = true;
let cwBatches = [];
let cwActiveBatch = null;
let cwTasks = [];
let cwAllTasks = [];
let cwRepos = [];
let cwAgents = [];
let cwRunners = [];
let cwPrefs = { default_repo: "", default_engine: "", auto_execute_chat: false, recent_repos: [] };
let cwSelectedTaskId = "";
let cwSelectedDetail = null;
let cwLastDiffSig = "";
let cwLastVerdictSig = "";
let cwJudgingTaskId = "";
let cwJudgingTasks = [];
let cwJudgingMap = {};
let cwActiveRepoDirty = null;
let cwLastFetchAt = 0;
let cwCollabToolsetEnabled = true;
try {
  cwGuideDismissed = localStorage.getItem("gembridge-cw-guide-dismissed") === "1";
} catch (e) {}
let cwPanX = 36;
let cwPanY = 36;
let cwZoom = 1.0;
let cwNeedsInitialFit = true;
let cwBuilderMode = "batch";
let cwBuilderRows = [];
let lastDagSummarySig = "";

try {
  const savedLang = resolveSavedLang(localStorage.getItem("gembridge-lang"));
  if (savedLang) currentLang = savedLang;
  const savedView = localStorage.getItem("gembridge-view");
  if (["overview", "collab", "workspace", "hub", "memory", "runtime", "activity"].includes(savedView)) currentView = savedView;
  const savedMemTab = localStorage.getItem("gembridge-mem-tab");
  if (savedMemTab === "memory" || savedMemTab === "board") memorySubTab = savedMemTab;
} catch (e) {}

function tr() { return getLocaleBundle(currentLang); }

function resolveApiError(data, status) {
  const code = (data && typeof data.error_code === "string") ? data.error_code.trim() : "";
  if (code) {
    const L = tr();
    if (L.errors && typeof L.errors[code] === "string" && L.errors[code]) {
      return L.errors[code];
    }
  }
  if (data && data.error) return String(data.error);
  return "HTTP " + status;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}

function addCappedSet(set, key, maxSize) {
  if (!key) return;
  set.delete(key);
  set.add(key);
  while (set.size > maxSize) {
    const first = set.values().next().value;
    if (first === undefined) break;
    set.delete(first);
  }
}

function pruneSetTo(set, allowedSet, maxSize) {
  for (const k of Array.from(set)) {
    if (!allowedSet.has(k)) set.delete(k);
  }
  while (set.size > maxSize) {
    const first = set.values().next().value;
    if (first === undefined) break;
    set.delete(first);
  }
}

function setCappedMap(map, key, val, maxSize) {
  if (!key) return;
  map.delete(key);
  map.set(key, val);
  while (map.size > maxSize) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
}

function pruneMapTo(map, allowedSet, maxSize) {
  for (const k of Array.from(map.keys())) {
    if (!allowedSet.has(k)) map.delete(k);
  }
  while (map.size > maxSize) {
    const first = map.keys().next().value;
    if (first === undefined) break;
    map.delete(first);
  }
}

async function copyText(text) {
  const str = String(text ?? "");
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(str);
      return;
    } catch (e) {}
  }
  const host = document.querySelector("dialog[open]") || document.body;
  const ta = document.createElement("textarea");
  ta.value = str;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  host.appendChild(ta);
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, str.length);
    const ok = document.execCommand("copy");
    if (!ok) throw new Error("Clipboard unavailable");
  } finally {
    ta.remove();
  }
}

function effectiveProfile(d) {
  if (!d) return "standard";
  if (d.security_profile === "power" || d.security_profile === "standard" || d.security_profile === "readonly") {
    return d.security_profile;
  }
  if (d.read_only) return "readonly";
  if (d.allow_shell) return "power";
  return "standard";
}

function isLoopbackHttpUrl(u) {
  const s = String(u || "").trim().toLowerCase();
  return /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/.test(s);
}

function isPublicHttpsUrl(u) {
  const s = String(u || "").trim().toLowerCase();
  if (!s.startsWith("https://")) return false;
  return !/^https:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/.test(s);
}

function resolveTunnelState(d) {
  const mcpUrl = String((d && d.mcp_url) || ("http://127.0.0.1:" + ((d && d.port) || 8787) + "/mcp")).trim();
  const rawStatus = String((d && d.tunnel_status) || "").trim().toLowerCase();
  const detail = String((d && d.tunnel_detail) || "").trim();
  const isLoopback = isLoopbackHttpUrl(mcpUrl);
  const isHttpsPublic = isPublicHttpsUrl(mcpUrl);
  if (rawStatus === "starting") {
    return { status: "starting", detail, isLoopback, isHttpsPublic };
  }
  if (rawStatus === "error") {
    return { status: "error", detail, isLoopback, isHttpsPublic };
  }
  if (rawStatus === "local_only") {
    return { status: "local_only", detail, isLoopback, isHttpsPublic };
  }
  if (rawStatus === "ready") {
    return { status: isHttpsPublic ? "ready" : "local_only", detail, isLoopback, isHttpsPublic };
  }
  return { status: isHttpsPublic ? "ready" : "local_only", detail, isLoopback, isHttpsPublic };
}

function computeHeroDotClass(d) {
  const profile = effectiveProfile(d);
  const paused = !!(d && d.writes_paused) && !(d && d.read_only);
  const ro = !!(d && d.read_only) || profile === "readonly";
  if (paused) return "dot paused";
  if (ro) return "dot ro";
  const ts = resolveTunnelState(d).status;
  if (ts === "starting") return "dot info";
  if (ts === "local_only" || ts === "error") return "dot warn";
  return "dot";
}

function openEnclosingDetails(el) {
  let cur = el;
  while (cur) {
    if (cur.tagName && String(cur.tagName).toUpperCase() === "DETAILS") {
      cur.open = true;
    }
    cur = cur.parentElement;
  }
}

function syncPairingOptionsButtonState() {
  const btn = document.getElementById("btn-pairing-options");
  if (!btn) return;
  const aliasEl = document.getElementById("pairing-alias-input");
  const profEl = document.getElementById("pairing-profile-select");
  const hasAlias = !!(aliasEl && String(aliasEl.value || "").trim());
  const hasProfile = !!(profEl && String(profEl.value || "inherit") !== "inherit");
  btn.classList.toggle("is-configured", hasAlias || hasProfile);
}

function normalizeMounts(d) {
  if (!d) return [];
  if (Array.isArray(d.extra_mounts)) {
    return d.extra_mounts.map(m => ({
      alias: String(m.alias || ""),
      path: String(m.path || ""),
      mode: String(m.mode || "rw").toLowerCase() === "ro" ? "ro" : "rw"
    })).filter(m => m.alias && m.path);
  }
  return Object.entries(d.extra_roots || {}).map(([alias, path]) => ({
    alias: String(alias),
    path: String(path),
    mode: "rw"
  }));
}

function normalizeHub(d) {
  const h = (d && (d.mcp_hub || d.hub)) || {};
  const servers = Array.isArray(h.servers) ? h.servers : [];
  const total = typeof h.total_bridged_tools === "number"
    ? h.total_bridged_tools
    : servers.reduce((acc, s) => acc + (s.enabled ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);
  return { servers, total_bridged_tools: total };
}

function applyTheme(t, persist) {
  if (t !== "light" && t !== "sage" && t !== "dark") t = "light";
  document.documentElement.dataset.theme = t;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = (t === "dark") ? "dark" : "light";
  document.querySelectorAll("[data-theme-btn]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.themeBtn === t));
  });
  if (persist) {
    try { localStorage.setItem("gembridge-theme", t); } catch (e) {}
  }
}

function setLang(lang) {
  currentLang = resolveSavedLang(lang) || detectBrowserLang();
  try { localStorage.setItem("gembridge-lang", currentLang); } catch (e) {}
  resetSigs();
  applyStaticLabels();
  if (latestData) render(latestData);
  renderHubPresets();
  renderMemoryList();
  renderCollabLeases();
  renderCollabThreads();
  renderCollabPosts();
  renderCollabWorkbench();
}

function resetSigs() {
  Object.keys(lastSig).forEach(k => { lastSig[k] = ""; });
}

function setView(v) {
  if (!["overview", "collab", "workspace", "hub", "memory", "runtime", "activity"].includes(v)) v = "overview";
  currentView = v;
  try { localStorage.setItem("gembridge-view", v); } catch (e) {}
  syncVisibleView();
  if (v === "memory") {
    syncMemorySubTabUI();
  }
  if (latestData && !latestData.setup_required) {
    renderActiveView(latestData);
  }
  if (v === "collab") {
    cwNeedsInitialFit = true;
    ensureCollabDagLoaded();
  }
  if (v === "hub" && hubPresets === null && !hubPresetsLoading) {
    loadHubPresets(false);
  }
  if (v === "memory") {
    ensureMemoryViewLoaded();
  }
}

function syncVisibleView() {
  const isSetup = !!(latestData && latestData.setup_required);
  document.getElementById("view-onboarding").hidden = !isSetup;
  ["overview", "collab", "workspace", "hub", "memory", "runtime", "activity"].forEach(v => {
    const sec = document.getElementById("view-" + v);
    if (sec) sec.hidden = isSetup || (currentView !== v);
  });
  document.querySelectorAll(".nav-btn").forEach(b => {
    if (!isSetup && b.dataset.view === currentView) {
      b.setAttribute("aria-current", "page");
    } else {
      b.removeAttribute("aria-current");
    }
    b.disabled = isSetup;
  });
}

function setText(id, txt) {
  const el = document.getElementById(id);
  if (el) el.textContent = txt;
}

function setAriaLabel(id, txt) {
  const el = document.getElementById(id);
  if (el && txt) el.setAttribute("aria-label", txt);
}

function setConnectionState(offline) {
  isGatewayOffline = !!offline;
  const badge = document.getElementById("rail-offline-badge");
  if (badge) {
    badge.textContent = tr().offlineBadge;
    badge.hidden = !isGatewayOffline;
  }
  const railDot = document.getElementById("rail-dot");
  if (railDot && isGatewayOffline) {
    railDot.className = "dot offline";
  }
}

function applyStaticLabels() {
  const L = tr();
  const A = L.aria || {};
  document.title = L.title;
  document.documentElement.lang = getLangMeta(currentLang).htmlLang;
  Object.entries(L.nav).forEach(([k, v]) => setText("nav-lbl-" + k, v));
  document.querySelector('[data-theme-btn="light"]').textContent = L.themes.light;
  document.querySelector('[data-theme-btn="sage"]').textContent = L.themes.sage;
  document.querySelector('[data-theme-btn="dark"]').textContent = L.themes.dark;
  document.querySelectorAll("[data-lang-select]").forEach(sel => {
    sel.value = currentLang;
    if (A.language) sel.setAttribute("aria-label", A.language);
  });
  setAriaLabel("rail-aside", A.mainNav);
  setAriaLabel("nav-list", A.consoleViews);
  setAriaLabel("theme-group", A.appearance);
  setAriaLabel("ob-mode-group", A.selectDefaultMode);
  setAriaLabel("pairing-alias-input", A.clientAlias);
  setAriaLabel("conn-tab-seg", A.clientSnippet);
  setAriaLabel("mem-subview-seg", A.memViews);
  setAriaLabel("mem-filter-scope", A.scopeFilter);
  setAriaLabel("mem-filter-kind", A.kindFilter);
  setAriaLabel("collab-thread-pills", A.threadFilter);
  setAriaLabel("collab-filter-kind", A.messageKindFilter);
  setAriaLabel("audit-filter-group", A.auditFilter);
  setAriaLabel("fp-path-input", A.currentPath);
  setAriaLabel("fp-list", A.subfolders);
  setAriaLabel("hd-mode-seg", A.importMode);
  setAriaLabel("ha-tab-seg", A.addMethod);
  setAriaLabel("toast-region", A.notifications);
  setAriaLabel("toast-close-btn", A.closeNotification);
  setText("rail-lock-note", uiAccessMode === "lan" ? L.railLockLan : L.railLock);
  setText("rail-offline-badge", L.offlineBadge);
  setText("btn-ui-logout", L.uiLogout);
  setText("login-mode-pill", L.loginModePill);
  setText("login-title", L.loginTitle);
  setText("login-sub", L.loginSub);
  setText("login-tok-lbl", L.loginTokLbl);
  const loginTokIn = document.getElementById("ui-login-token");
  if (loginTokIn) loginTokIn.placeholder = L.loginTokPh;
  setText("login-submit-btn", L.loginSubmit);
  setText("login-http-hint", L.loginHttpHint);

  // Onboarding
  setText("ob-title", L.obTitle);
  setText("ob-sub", L.obSub);
  applyCollabWorkbenchLabels(L);
  setText("ob-s1-title", L.obS1Title);
  setText("ob-s1-desc", L.obS1Desc);
  document.getElementById("ob-ws-input").placeholder = L.obS1Ph;
  setText("ob-browse-btn", L.browse);
  setText("ob-s2-title", L.obS2Title);
  setText("ob-s2-desc", L.obS2Desc);
  setText("ob-submit-btn", L.obSubmit);
  setText("ob-hub-only-btn", L.obHubOnlyBtn);

  // Overview
  setText("ov-title", L.ovTitle);
  setText("ov-sub", L.ovSub);
  setText("btn-refresh-ov", L.refreshNow);
  setText("pause-title", L.pauseTitle);
  setText("btn-copy-url", L.copyMcp);
  setText("btn-edit-pub-url", L.editPubUrl);
  setText("btn-tunnel-set-url", L.tunnelSetUrlBtn);
  setText("btn-save-pub-url", L.save);
  setText("btn-clear-pub-url", L.pubUrlReset);
  setText("btn-cancel-pub-url", L.cancel);
  setText("pub-url-hint", L.pubUrlHint);
  const pubUrlIn = document.getElementById("pub-url-input");
  if (pubUrlIn) {
    pubUrlIn.placeholder = L.pubUrlPh;
    pubUrlIn.setAttribute("aria-label", L.editPubUrl);
  }
  setText("pairing-hint", L.pairHint);
  setText("pairing-active-hint", L.pairActiveHint);
  setText("btn-pairing-options", L.pairOptionsBtn);
  setText("btn-copy-pair", L.pairCopyBtn);
  const pairAliasIn = document.getElementById("pairing-alias-input");
  if (pairAliasIn) pairAliasIn.placeholder = L.pairAliasPh;
  const pairProfSel = document.getElementById("pairing-profile-select");
  if (pairProfSel) {
    pairProfSel.setAttribute("aria-label", L.pairProfileAria);
    const profLabels = {
      inherit: L.grantProfileInherit,
      readonly: L.grantProfileReadonly,
      standard: L.grantProfileStandard,
      power: L.grantProfilePower
    };
    Array.from(pairProfSel.options).forEach(opt => {
      if (profLabels[opt.value]) opt.textContent = profLabels[opt.value];
    });
  }
  renderPairingState();
  setText("guide-summary", L.guideSummary);
  document.getElementById("guide-steps").innerHTML = L.guideSteps.map(s => "<li>" + esc(s) + "</li>").join("");
  setText("conn-tab-web", L.connTabWeb);
  setText("conn-tab-ide", L.connTabIde);
  setText("conn-tab-cli", L.connTabCli);
  setText("conn-tab-codex", L.connTabCodex);
  setText("conn-tab-opencode", L.connTabOpencode);
  setText("btn-copy-snippet", L.connectCopyBtn);
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-copy", L.jobLogCopy);
  setText("job-log-cancel", L.jobLogCancel);
  setText("job-log-close", L.close);
  renderConnectSnippet();
  setText("mode-heading", L.modeHeading);
  setText("mode-sub", L.modeSub);
  setText("mode-live-pill", L.modeLive);
  setText("oauth-heading", L.oauthHeading);
  setText("oauth-sub", L.oauthSub);
  setText("btn-copy-tok-oauth", L.copyToken);
  setText("btn-revoke-all", L.revokeAll);
  setText("revoke-title", L.revokeTitle);
  setText("revoke-desc", L.revokeDesc);
  setText("revoke-cancel", L.cancel);
  setText("revoke-confirm", L.revokeConfirm);

  // Workspace
  setText("ws-title", L.wsTitle);
  setText("ws-sub", L.wsSub);
  setText("ws-primary-sec", L.wsPrimarySec);
  setText("ws-primary-title", L.wsPrimaryTitle);
  setText("ws-primary-desc", L.wsPrimaryDesc);
  setText("ws-browse-btn", L.browse);
  setText("ws-hub-only-title", L.wsHubOnlyTitle);
  setText("ws-mounts-title", L.wsMountsTitle);
  setText("ws-mounts-desc", L.wsMountsDesc);
  setText("ws-add-mount-btn", L.wsAddMount);
  setText("ws-shield-title", L.wsShieldTitle);
  setText("ws-shield-desc", L.wsShieldDesc);
  setText("ws-broad-title", L.wsBroadTitle);
  setText("ws-broad-desc", L.wsBroadDesc);
  setText("ws-broad-active-msg", L.wsBroadActiveMsg);
  setText("ws-mount-all-btn", L.wsMountAllBtn);
  setText("ws-desktop-sec", L.wsDesktopSec);
  setText("ws-desktop-sub", L.wsDesktopSub);
  setText("ws-desktop-title", L.wsDesktopTitle);
  setText("ws-desktop-desc", L.wsDesktopDesc);
  setText("ws-clip-title", L.wsClipTitle);
  setText("ws-clip-badge", L.wsClipBadge);
  setText("ws-clip-desc", L.wsClipDesc);
  setText("ws-ro-hints-title", L.wsRoHintsTitle);
  setText("ws-ro-hints-desc", L.wsRoHintsDesc);
  setText("ws-ro-hints-connectors-link", L.ovGeminiTipOpenBtn);
  setText("ov-gemini-tip-title", L.ovGeminiTipTitle);
  setText("ov-gemini-tip-desc", L.ovGeminiTipDesc);
  setText("btn-open-gemini-connectors", L.ovGeminiTipOpenBtn);
  const dismissTipBtn = document.getElementById("btn-dismiss-gemini-tip");
  if (dismissTipBtn && L.ovGeminiTipDismissAria) dismissTipBtn.setAttribute("aria-label", L.ovGeminiTipDismissAria);
  setText("ws-ui-access-title", L.wsUiAccessTitle);
  setText("ws-ui-access-desc", L.wsUiAccessDesc);
  setText("ws-copy-lan-cmd-btn", L.wsCopyLanCmdBtn);
  setText("ws-vision-sec", L.wsVisionSec);
  setText("ws-vision-sub", L.wsVisionSub);
  setText("ws-ctx-sec", L.wsCtxSec);
  setText("ws-ctx-sub", L.wsCtxSub);
  setText("ws-auto-ctx-title", L.wsAutoCtxTitle);
  setText("ws-auto-ctx-exp-badge", L.wsAutoCtxExpBadge);
  setText("ws-auto-ctx-desc", L.wsAutoCtxDesc);
  setText("ws-auto-ctx-opt-auto", L.wsAutoCtxOptAuto);
  setText("ws-auto-ctx-opt-on", L.wsAutoCtxOptOn);
  setText("ws-auto-ctx-opt-off", L.wsAutoCtxOptOff);
  setText("ws-trust-title", L.wsTrustTitle);
  setText("ws-trust-desc", L.wsTrustDesc);
  setText("ws-trust-current-btn", L.wsTrustCurrentBtn);
  setText("ws-trust-browse-btn", L.browseShort);
  setText("ws-trust-add-btn", L.wsTrustAddBtn);
  const trustInp = document.getElementById("ws-trust-input");
  if (trustInp && L.wsTrustPlaceholder) trustInp.placeholder = L.wsTrustPlaceholder;
  setText("ws-skills-title", L.wsSkillsTitle);
  setText("ws-skills-desc", L.wsSkillsDesc);
  setText("ws-skill-browse-btn", L.browseShort);
  setText("ws-skill-add-btn", L.wsTrustAddBtn);
  const skInp = document.getElementById("ws-skill-custom-input");
  if (skInp && L.wsSkillsPlaceholder) skInp.placeholder = L.wsSkillsPlaceholder;
  setText("ws-vision-title", L.wsVisionTitle);
  setText("ws-vision-desc", L.wsVisionDesc);
  setText("ws-vision-config-btn", L.wsVisionConfigBtn);
  setText("ws-token-sec", L.wsTokenSec);
  setText("ws-token-sub", L.wsTokenSub);
  setText("ws-tok-title", L.wsTokTitle);
  setText("ws-tok-full-btn", L.wsTokFullBtn);
  setText("ws-tok-collab-lite-btn", L.wsTokCollabLiteBtn || "Collab Lite");
  setText("ws-tok-lite-btn", L.wsTokLiteBtn);
  setText("ws-tok-prompt-btn", L.wsTokPromptBtn);
  const pBtn = document.getElementById("ws-tok-prompt-btn");
  if (pBtn && L.wsTokPromptTitle) pBtn.title = L.wsTokPromptTitle;
  setText("ws-tok-hub-jump-btn", L.wsTokHubJumpBtn);
  setText("ws-toolsets-title", L.wsToolsetsTitle);
  setText("ws-toolsets-desc", L.wsToolsetsDesc);
  setText("ws-autocompact-title", L.wsAutoCompactTitle);
  setText("ws-autocompact-desc", L.wsAutoCompactDesc);

  // Vision dialog
  setText("vdlg-title", L.vdlgTitle);
  setText("vdlg-sub", L.vdlgSub);
  setText("vdlg-presets-lbl", L.vdlgPresetsLbl);
  setText("vdlg-preset-ollama", L.vdlgPresetOllama);
  setText("vdlg-preset-lmstudio", L.vdlgPresetLmStudio);
  setText("vdlg-preset-gemini", L.vdlgPresetGemini);
  setText("vdlg-preset-ocr", L.vdlgPresetOcr);
  setText("vdlg-provider-lbl", L.vdlgProviderLbl);
  setText("vdlg-opt-off", L.vdlgOptOff);
  setText("vdlg-opt-gemini", L.vdlgOptGemini);
  setText("vdlg-opt-openai", L.vdlgOptOpenAI);
  setText("vdlg-opt-ocr", L.vdlgOptOcr);
  setText("vdlg-url-lbl", L.vdlgUrlLbl);
  setText("vdlg-model-lbl", L.vdlgModelLbl);
  setText("vdlg-key-lbl", L.vdlgKeyLbl);
  setText("vdlg-clear-key-lbl", L.vdlgClearKeyLbl);
  setText("vdlg-auto-lbl", L.vdlgAutoLbl);
  setText("vdlg-cancel", L.cancel);
  setText("vdlg-save", L.vdlgSave);

  // Mount dialog
  setText("mdlg-title", L.mdlgTitle);
  setText("mdlg-sub", L.mdlgSub);
  setText("mdlg-path-lbl", L.mdlgPathLbl);
  document.getElementById("mdlg-path").placeholder = L.mdlgPathPh;
  setText("mdlg-browse-btn", L.browseShort);
  setText("mdlg-alias-lbl", L.mdlgAliasLbl);
  document.getElementById("mdlg-alias").placeholder = L.mdlgAliasPh;
  setText("mdlg-mode-lbl", L.mdlgModeLbl);
  setText("mdlg-opt-rw", L.mdlgOptRW);
  setText("mdlg-opt-ro", L.mdlgOptRO);
  setText("mdlg-cancel", L.cancel);
  setText("mdlg-save", L.save);

  // Folder picker
  setText("fp-title", L.fpTitleDefault);
  setText("fp-up-btn", L.fpUp);
  setText("fp-sub", L.fpSub);
  setText("fp-go-btn", L.fpGo);
  document.getElementById("fp-filter-input").placeholder = L.fpFilterPh;
  setText("fp-cancel-btn", L.cancel);
  setText("fp-select-btn", L.fpSelect);

  // Hub
  setText("hub-title", L.hubTitle);
  setText("hub-sub", L.hubSub);
  setText("hub-discover-btn", L.hubDiscoverBtn);
  const hubDiscBtn = document.getElementById("hub-discover-btn");
  if (hubDiscBtn && L.hubDiscoverBtnTitle) hubDiscBtn.title = L.hubDiscoverBtnTitle;
  setText("hub-add-btn", L.hubAddBtn);
  const hubAddBtn = document.getElementById("hub-add-btn");
  if (hubAddBtn && L.hubAddBtnTitle) hubAddBtn.title = L.hubAddBtnTitle;
  setText("hub-cap1-title", L.hubCap1Title);
  setText("hub-cap1-tag", L.hubCap1Tag);
  setText("hub-cap1-desc", L.hubCap1Desc);
  setText("hub-cap2-title", L.hubCap2Title);
  setText("hub-cap2-tag", L.hubCap2Tag);
  setText("hub-cap2-desc", L.hubCap2Desc);
  setText("hub-cap3-title", L.hubCap3Title);
  setText("hub-cap3-tag", L.hubCap3Tag);
  setText("hub-cap3-desc", L.hubCap3Desc);
  setText("hub-presets-title", L.hubPresetsTitle);
  setText("hub-presets-sub", L.hubPresetsSub);
  setText("hub-presets-refresh-btn", L.hubPresetsRefresh);
  const hubHelpBtn = document.getElementById("hub-help-btn");
  if (hubHelpBtn) { hubHelpBtn.title = L.hubHelpTitle; hubHelpBtn.setAttribute("aria-label", L.hubHelpTitle); }
  setText("hub-guide-direct-lbl", L.hubGuideDirectLbl);
  setText("hub-guide-direct-desc", L.hubGuideDirectDesc);
  setText("hub-guide-catalog-lbl", L.hubGuideCatalogLbl);
  setText("hub-guide-catalog-desc", L.hubGuideCatalogDesc);
  setText("hd-title", L.hdTitle);
  setText("hd-sub", L.hdSub);
  setText("hd-cancel", L.cancel);
  setText("hd-import-btn", L.hdImportBtn);
  const hdAutoBtn = document.querySelector('[data-hd-mode="auto"]');
  if (hdAutoBtn) { hdAutoBtn.textContent = L.hdModeAuto; hdAutoBtn.title = L.hdModeAutoTitle; }
  const hdDirectBtn = document.querySelector('[data-hd-mode="direct"]');
  if (hdDirectBtn) { hdDirectBtn.textContent = L.hdModeDirect; hdDirectBtn.title = L.hubDirectTitle; }
  const hdCatalogBtn = document.querySelector('[data-hd-mode="catalog"]');
  if (hdCatalogBtn) { hdCatalogBtn.textContent = L.hdModeCatalog; hdCatalogBtn.title = L.hubCatalogTitle; }
  setText("ha-title", haEditingName ? t("haEditTitle", { name: haEditingName }) : L.haTitle);
  setText("ha-sub", L.haSub);
  setText("ha-tab-form", L.haTabForm);
  setText("ha-tab-json", L.haTabJson);
  setText("ha-name-lbl", L.haNameLbl);
  const haNameEl = document.getElementById("ha-name");
  if (haNameEl && L.haNamePh) haNameEl.placeholder = L.haNamePh;
  setText("ha-trans-lbl", L.haTransLbl);
  setText("ha-trans-stdio", L.haTransStdio);
  setText("ha-trans-http", L.haTransHttp);
  setText("ha-cmd-lbl", L.haCmdLbl);
  const haCmdEl = document.getElementById("ha-cmd");
  if (haCmdEl && L.haCmdPh) haCmdEl.placeholder = L.haCmdPh;
  setText("ha-args-lbl", L.haArgsLbl);
  setText("ha-cwd-lbl", L.haCwdLbl);
  const haCwdEl = document.getElementById("ha-cwd");
  if (haCwdEl && L.haCwdPh) haCwdEl.placeholder = L.haCwdPh;
  setText("ha-cwd-browse", L.browseShort);
  setText("ha-env-lbl", L.haEnvLbl);
  setText("ha-clear-env-lbl", L.haClearEnvLbl);
  setText("ha-url-lbl", L.haUrlLbl);
  const haUrlEl = document.getElementById("ha-url");
  if (haUrlEl && L.haUrlPh) haUrlEl.placeholder = L.haUrlPh;
  setText("ha-url-hint", L.haUrlRedactedHint);
  setText("ha-allow-priv-http-lbl", L.haAllowPrivHttpLbl);
  setText("ha-headers-lbl", L.haHeadersLbl);
  const haHdrEl = document.getElementById("ha-headers");
  if (haHdrEl && L.haHeadersPh) haHdrEl.placeholder = L.haHeadersPh;
  setText("ha-clear-headers-lbl", L.haClearHeadersLbl);
  setText("ha-stdio-tip", L.haStdioTip);
  setText("ha-http-tip", L.haHttpTip);
  setText("ha-http-oauth-hint", L.haHttpOAuthHint);
  setText("ha-edit-oauth-lbl", L.haEditOAuthLbl);
  setText("ha-edit-oauth-status", L.hubOAuthNotConnected);
  setText("ha-edit-oauth-btn", L.hubOAuthSignIn);
  setText("ha-edit-oauth-clear-btn", L.hubOAuthClear);
  setText("ha-json-lbl", L.haJsonLbl);
  setText("ha-mode-lbl", L.haModeLbl);
  setText("ha-opt-direct", L.haOptDirect);
  setText("ha-opt-catalog", L.haOptCatalog);
  setText("ha-ro-lbl", L.haRoLbl);
  setText("ha-cancel", L.cancel);
  setText("ha-save", L.haSave);
  setText("hol-title", L.holTitle);
  setText("hol-sub", L.holSub);
  setText("hol-close", L.close);
  setText("hol-copy-btn", L.holCopyBtn);
  setText("hol-open-link", L.holOpenBtn);

  // Memory & Collab Board
  setText("mem-title", L.memTitle);
  setText("mem-toggle-lbl", L.memToggleLbl);
  setText("btn-mem-add", L.memAddBtn);
  setText("btn-refresh-mem", L.refreshNow);
  setText("mem-disabled-note", L.memDisabledNote);
  setText("btn-mem-reenable", L.memReenableBtn);
  setText("btn-mem-yield-ext", L.memExtYieldBtn);
  setText("mem-tab-memory-lbl", L.memTabMemory);
  setText("mem-tab-board-lbl", L.memTabBoard);
  const memSearchEl = document.getElementById("mem-search");
  if (memSearchEl) memSearchEl.placeholder = L.memSearchPh;
  setText("mem-scope-opt-all", L.memScopeAll);
  setText("mem-kind-opt-all", L.memKindAll);
  ["rule", "preference", "decision", "fact", "pitfall"].forEach(k => {
    const kLbl = (L.memKinds && L.memKinds[k]) ? (L.memKinds[k] + " (" + k + ")") : k;
    setText("mem-kind-opt-" + k, kLbl);
    setText("mem-dlg-opt-" + k, kLbl);
  });
  setText("mem-filter-pinned-lbl", L.memPinnedOnly);
  setText("btn-mem-export", L.memExportBtn);

  setText("collab-leases-title", L.collabLeasesTitle);
  setText("collab-form-scope-lbl", L.collabFormScopeLbl);
  setText("collab-form-thread-lbl", L.collabFormThreadLbl);
  setText("collab-form-kind-lbl", L.collabFormKindLbl);
  setText("collab-form-to-lbl", L.collabFormToLbl);
  const collabToEl = document.getElementById("collab-post-to");
  if (collabToEl) collabToEl.placeholder = L.collabFormToPh;
  const collabBodyEl = document.getElementById("collab-post-body");
  if (collabBodyEl) collabBodyEl.placeholder = L.collabFormBodyPh;
  setText("collab-post-submit", L.collabFormSubmit);
  setText("collab-fkind-all", L.collabKindAll);
  ["directive", "handoff", "finding", "question", "blocked", "done"].forEach(k => {
    const cLbl = (L.collabKinds && L.collabKinds[k]) || k;
    setText("collab-opt-" + k, cLbl + " (" + k + ")");
    setText("collab-fkind-" + k, cLbl);
  });
  setText("btn-copy-handoff", L.collabCopyHandoff);

  // Grant Alias Dialog
  setText("ga-title", L.grantAliasTitle);
  setText("ga-sub", L.grantAliasSub);
  setText("ga-alias-lbl", L.grantAliasLbl);
  const gaIn = document.getElementById("ga-alias-input");
  if (gaIn) gaIn.placeholder = L.grantAliasPh;
  setText("ga-cancel", L.cancel);
  setText("ga-save", L.save);

  // Memory Dialog
  setText("mem-dlg-title", L.memDlgAddTitle);
  setText("mem-dlg-sub", L.memDlgSub);
  setText("mem-dlg-scope-lbl", L.memDlgScopeLbl);
  const mdScope = document.getElementById("mem-dlg-scope");
  if (mdScope) mdScope.placeholder = L.memDlgScopePh;
  setText("mem-dlg-kind-lbl", L.memDlgKindLbl);
  setText("mem-dlg-title-lbl", L.memDlgTitleLbl);
  const mdTitleIn = document.getElementById("mem-dlg-title-in");
  if (mdTitleIn) mdTitleIn.placeholder = L.memDlgTitlePh;
  setText("mem-dlg-summary-lbl", L.memDlgSummaryLbl);
  const mdSum = document.getElementById("mem-dlg-summary");
  if (mdSum) mdSum.placeholder = L.memDlgSummaryPh;
  setText("mem-dlg-content-lbl", L.memDlgContentLbl);
  const mdContent = document.getElementById("mem-dlg-content");
  if (mdContent) mdContent.placeholder = L.memDlgContentPh;
  setText("mem-dlg-tags-lbl", L.memDlgTagsLbl);
  const mdTags = document.getElementById("mem-dlg-tags");
  if (mdTags) mdTags.placeholder = L.memDlgTagsPh;
  setText("mem-dlg-pinned-lbl", L.memDlgPinnedLbl);
  setText("mem-dlg-cancel", L.cancel);
  setText("mem-dlg-save", L.save);

  // Runtime
  setText("rt-title", L.rtTitle);
  setText("rt-sub", L.rtSub);
  setText("btn-refresh-rt", L.refreshNow);
  setText("procs-title", L.procsTitle);
  setText("procs-desc", L.procsDesc);
  setText("jobs-title", L.jobsTitle);
  setText("jobs-desc", L.jobsDesc);

  // Activity
  setText("act-title", L.actTitle);
  setText("act-sub", L.actSub);
  setText("btn-refresh-act", L.refreshNow);
  setText("cp-title", L.cpTitle);
  setText("cp-desc", L.cpDesc);
  setText("audit-title", L.auditTitle);
  setText("audit-desc", L.auditDesc);
  document.querySelector('[data-filter="all"]').textContent = L.filterAll;
  document.querySelector('[data-filter="mut"]').textContent = L.filterMut;
  document.querySelector('[data-filter="err"]').textContent = L.filterErr;
  document.getElementById("audit-search").placeholder = L.searchPh;
  setText("diff-title", L.diffTitle);
  setText("diff-close", L.close);
  setText("diff-restore-btn", L.cpRestoreBtn);
  setText("confirm-title", L.confirmTitleDefault);
  setText("confirm-cancel", L.cancel);
  setText("confirm-ok", L.confirm);
  const vKeyEl = document.getElementById("vdlg-key");
  if (vKeyEl && !latestData) vKeyEl.placeholder = L.vdlgKeyPhNew;

  const heroRoPill = document.getElementById("hero-ro-hints-pill");
  if (heroRoPill && L.ovRoHintsTitle) {
    heroRoPill.title = L.ovRoHintsTitle;
  }

  const heroHubPill = document.getElementById("hero-hub-only-pill");
  if (heroHubPill && L.heroHubOnlyPill) {
    heroHubPill.textContent = L.heroHubOnlyPill;
  }

  // Keep pre-render / offline pills and headings localized before first overview snapshot arrives
  if (!latestData) {
    setText("hero-heading", L.heroReady);
    setText("hero-pill-text", L.stateOnline);
    setText("hero-tools-pill", "0 " + L.toolsUnit);
    if (heroHubPill) heroHubPill.hidden = true;
    if (heroRoPill && L.ovRoHintsOff) {
      heroRoPill.textContent = L.ovRoHintsOff;
      heroRoPill.hidden = true;
    }
    setText("pause-sub", L.pauseSub);
    setText("oauth-count-pill", "0 " + L.activeTokUnit);
    setText("ws-hub-only-badge", L.wsHubOnlyBadgeOff);
    setText("ws-hub-only-desc", L.wsHubOnlyDescOff);
    setText("ws-hub-only-btn", L.wsHubOnlyEnterBtn);
    setText("ws-desktop-badge", L.wsDesktopBadgeOff);
    setText("ws-ro-hints-badge", L.wsRoHintsOff);
    setText("ws-ui-access-badge", uiAccessMode === "lan" ? L.wsUiAccessLan : L.wsUiAccessLocal);
    setText("ws-vision-badge", L.wsVisionBadgeOff);
    setText("ws-toolsets-summary-pill", L.wsToolsetsAllOn);
    setText("ws-autocompact-badge", L.wsAutoCompactOff);
    setText("procs-count-pill", "0 " + L.procsUnit);
    setText("jobs-count-pill", "0 " + L.jobsUnit);
    setText("cp-count-pill", "0 " + L.cpUnit);
  }

  renderOnboardingModes();
}

function announce(msg) {
  if (typeof document.ariaNotify === "function") {
    try { document.ariaNotify(msg); return; } catch (e) {}
  }
  const live = document.getElementById("aria-live-fallback");
  if (live) {
    live.textContent = "";
    setTimeout(() => { live.textContent = msg; }, 20);
  }
}

function hideToast() {
  clearTimeout(toastTimer);
  const el = document.getElementById("toast-pop");
  if (!el) return;
  if (typeof el.hidePopover === "function") {
    try { el.hidePopover(); } catch (e) {}
  } else {
    el.classList.remove(":popover-open");
  }
}

function showToast(msg) {
  announce(msg);
  const el = document.getElementById("toast-pop");
  const txt = document.getElementById("toast-msg");
  if (!el || !txt) return;
  txt.textContent = msg;
  if (typeof el.showPopover === "function") {
    try { el.showPopover(); } catch (e) {}
  } else {
    el.classList.add(":popover-open");
  }
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    if (el.contains(document.activeElement)) return;
    hideToast();
  }, 3200);
}

function setDlgErr(id, msg) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = msg || "";
  el.classList.toggle("show", !!msg);
  if (msg) announce(msg);
}

let activeUiCsrf = UI_CSRF;

function syncAuthGateUI() {
  const gate = document.getElementById("ui-login-gate");
  const shell = document.getElementById("app-shell");
  const logoutBtn = document.getElementById("btn-ui-logout");
  const httpHint = document.getElementById("login-http-hint");
  if (gate) gate.hidden = !uiLocked;
  if (shell) shell.hidden = uiLocked;
  if (logoutBtn) logoutBtn.hidden = uiLocked || uiAccessMode !== "lan";
  if (httpHint) httpHint.hidden = (window.location.protocol !== "http:");
}

function enterUiLoginGate(expired) {
  uiLocked = true;
  activeUiCsrf = "";
  lastOverviewEtag = "";
  latestData = null;
  stopUiEventStream();
  stopJobLogPoll();
  document.querySelectorAll("dialog[open]").forEach(d => {
    try { d.close("cancel"); } catch (e) {}
  });
  syncAuthGateUI();
  setDlgErr("login-err", expired ? tr().loginExpired : "");
  const tokIn = document.getElementById("ui-login-token");
  if (tokIn) {
    tokIn.value = "";
    try { tokIn.focus(); } catch (e) {}
  }
}

async function submitUiLogin(ev) {
  if (ev) ev.preventDefault();
  const L = tr();
  const tokIn = document.getElementById("ui-login-token");
  const btn = document.getElementById("login-submit-btn");
  const rawTok = tokIn ? tokIn.value.trim() : "";
  if (!rawTok) {
    setDlgErr("login-err", L.loginNeedTok);
    return;
  }
  setDlgErr("login-err", "");
  if (btn) {
    btn.disabled = true;
    btn.textContent = L.loginSubmitting;
  }
  try {
    const r = await fetch("/_local/api/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawTok })
    });
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (!r.ok || data.ok === false) {
      throw new Error(resolveApiError(data, r.status));
    }
    if (tokIn) tokIn.value = "";
    activeUiCsrf = String(data.csrf || "");
    lastOverviewEtag = "";
    uiLocked = false;
    consecutiveFetchFailures = 0;
    pollSkipTicks = 0;
    syncAuthGateUI();
    showToast(L.toastLoggedIn);
    startUiEventStream();
    await refresh(false);
    if (currentView === "hub") loadHubPresets(false);
    if (currentView === "memory") ensureMemoryViewLoaded();
  } catch (e) {
    setDlgErr("login-err", (e && e.message) ? e.message : t("errors.login_failed"));
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = tr().loginSubmit;
    }
  }
}

async function refreshUiCsrfToken() {
  try {
    const r = await fetch("/ui", { cache: "no-store", credentials: "same-origin" });
    if (!r.ok) return false;
    const html = await r.text();
    const m = html.match(/const\s+UI_CSRF\s*=\s*"([^"]+)"/);
    if (m && m[1] && m[1] !== activeUiCsrf) {
      activeUiCsrf = m[1];
      return true;
    }
  } catch (e) {}
  return false;
}

async function apiPost(path, body, _retried) {
  const r = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-GemBridge-UI-CSRF": activeUiCsrf },
    body: JSON.stringify(body || {})
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 401) {
    enterUiLoginGate(true);
    throw new Error(resolveApiError(data, r.status) || tr().loginExpired);
  }
  if (r.status === 403 && !_retried && (data.error_code === "csrf_invalid" || /csrf/i.test(String(data.error || "")))) {
    const refreshed = await refreshUiCsrfToken();
    if (refreshed) {
      return apiPost(path, body, true);
    }
  }
  if (!r.ok || data.ok === false) {
    throw new Error(resolveApiError(data, r.status));
  }
  return data;
}

async function apiDelete(path, _retried) {
  const r = await fetch(path, {
    method: "DELETE",
    credentials: "same-origin",
    headers: { "X-GemBridge-UI-CSRF": activeUiCsrf }
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 401) {
    enterUiLoginGate(true);
    throw new Error(resolveApiError(data, r.status) || tr().loginExpired);
  }
  if (r.status === 403 && !_retried && (data.error_code === "csrf_invalid" || /csrf/i.test(String(data.error || "")))) {
    const refreshed = await refreshUiCsrfToken();
    if (refreshed) {
      return apiDelete(path, true);
    }
  }
  if (!r.ok || data.ok === false) {
    throw new Error(resolveApiError(data, r.status));
  }
  return data;
}

function openModal(id) {
  const dlg = document.getElementById(id);
  if (!dlg) return;
  dlg.returnValue = "";
  if (!dlg.open) dlg.showModal();
}

function closeModal(id) {
  const dlg = document.getElementById(id);
  if (dlg && dlg.open) dlg.close("cancel");
}

function openConfirm(title, desc, confirmLabel, onConfirm) {
  setText("confirm-title", title);
  setText("confirm-desc", desc);
  setText("confirm-ok", confirmLabel || tr().confirm);
  pendingConfirmFn = onConfirm;
  openModal("confirm-dialog");
}

function wireAllDialogs() {
  document.querySelectorAll("dialog").forEach(dlg => {
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOut = false;
      dlg.addEventListener("pointerdown", (e) => { pressedOut = (e.target === dlg) && outside(e); });
      dlg.addEventListener("pointerup", (e) => { if (pressedOut && e.target === dlg && outside(e)) dlg.close("cancel"); });
    }
  });

  const rev = document.getElementById("revoke-dialog");
  rev.addEventListener("close", async () => {
    const choice = rev.returnValue;
    rev.returnValue = "";
    if (choice !== "confirm") return;
    try {
      const d = await apiPost("/_local/api/oauth/revoke", {});
      showToast(t("toastRevoked", { n: d.revoked_tokens ?? 0 }));
      refresh(false);
    } catch (e) { showToast(t("toastErr", { msg: e.message })); }
  });

  const cfm = document.getElementById("confirm-dialog");
  cfm.addEventListener("close", async () => {
    const choice = cfm.returnValue;
    cfm.returnValue = "";
    const fn = pendingConfirmFn;
    pendingConfirmFn = null;
    if (choice === "confirm" && typeof fn === "function") {
      try { await fn(); } catch (e) { showToast(t("toastErr", { msg: e.message })); }
    }
  });
}

function fmtTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleTimeString(getLangMeta(currentLang).intlLocale, { hour12: false });
    }
  } catch (e) {}
  return String(ts).slice(11, 19) || "-";
}

function fmtDateTime(ts) {
  if (!ts) return "-";
  try {
    const d = (typeof ts === "number") ? new Date(ts * 1000) : new Date(ts);
    if (!isNaN(d.getTime())) {
      return d.toLocaleString(getLangMeta(currentLang).intlLocale, {
        month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
      });
    }
  } catch (e) {}
  return fmtTime(ts);
}

function fmtCountdown(sec) {
  const s = Math.max(0, Math.floor(sec));
  const mm = Math.floor(s / 60);
  const ss = s % 60;
  return String(mm) + ":" + (ss < 10 ? ("0" + ss) : String(ss));
}

// 2-Minute One-Time Pairing Code Controller
function stopPairingTimer() {
  if (pairingState.timer) {
    clearInterval(pairingState.timer);
    pairingState.timer = null;
  }
}

function grantProfileLabel(profile) {
  const L = tr();
  const key = String(profile || "inherit").trim().toLowerCase();
  if (key === "readonly") return L.grantProfileReadonly;
  if (key === "standard") return L.grantProfileStandard;
  if (key === "power") return L.grantProfilePower;
  return L.grantProfileInherit;
}

function renderPairingState() {
  const L = tr();
  const idleEl = document.getElementById("pairing-idle");
  const activeEl = document.getElementById("pairing-active");
  const codeEl = document.getElementById("pairing-code-val");
  const cdEl = document.getElementById("pairing-countdown");
  const aliasTagEl = document.getElementById("pairing-alias-tag");
  const profileTagEl = document.getElementById("pairing-profile-tag");
  const copyBtn = document.getElementById("btn-copy-pair");
  const genBtn = document.getElementById("btn-gen-pair");
  if (!idleEl || !activeEl || !codeEl || !cdEl || !copyBtn || !genBtn) return;

  if (!pairingState.code) {
    idleEl.hidden = false;
    activeEl.hidden = true;
    copyBtn.hidden = true;
    if (aliasTagEl) aliasTagEl.hidden = true;
    if (profileTagEl) {
      profileTagEl.hidden = true;
    }
    genBtn.textContent = L.pairGenBtn;
    return;
  }

  idleEl.hidden = true;
  activeEl.hidden = false;
  copyBtn.hidden = false;
  codeEl.textContent = pairingState.code;
  if (aliasTagEl) {
    aliasTagEl.hidden = !pairingState.alias;
    aliasTagEl.textContent = pairingState.alias ? ("@" + pairingState.alias) : "";
  }
  if (profileTagEl) {
    const showProf = !!pairingState.maxProfile && pairingState.maxProfile !== "inherit";
    profileTagEl.hidden = !showProf;
    profileTagEl.textContent = showProf ? grantProfileLabel(pairingState.maxProfile) : "";
  }

  const remSec = Math.max(0, Math.ceil((pairingState.expiresAtMs - Date.now()) / 1000));
  const expired = remSec <= 0;
  codeEl.classList.toggle("is-expired", expired);
  copyBtn.disabled = expired;
  genBtn.textContent = expired ? L.pairGenBtn : L.pairRegenBtn;

  if (expired) {
    cdEl.className = "pill mono danger";
    cdEl.textContent = L.pairExpired;
    stopPairingTimer();
  } else {
    cdEl.className = "pill mono " + (remSec <= 20 ? "warn" : "ok");
    cdEl.textContent = fmtCountdown(remSec);
  }
}

async function generatePairingCode(btnEl) {
  if (btnEl) btnEl.disabled = true;
  try {
    const aliasInput = document.getElementById("pairing-alias-input");
    const rawAlias = aliasInput ? aliasInput.value.trim() : "";
    const profileSel = document.getElementById("pairing-profile-select");
    const maxProfile = (profileSel && profileSel.value) ? profileSel.value : "inherit";
    const payload = { max_profile: maxProfile };
    if (rawAlias) payload.alias = rawAlias;
    const res = await apiPost("/_local/api/oauth/pairing-code", payload);
    const code = String(res.code || "").trim();
    if (!code) throw new Error("Missing pairing code in response");
    const rawExp = Number(res.expires_at);
    const ttlSec = Math.max(10, Number(res.ttl_sec) || 120);
    const expMs = (isFinite(rawExp) && rawExp > 1e9)
      ? (rawExp > 1e12 ? rawExp : rawExp * 1000)
      : (Date.now() + ttlSec * 1000);
    stopPairingTimer();
    pairingState.code = code;
    pairingState.alias = String(res.alias || rawAlias || "").trim();
    pairingState.maxProfile = String(res.max_profile || maxProfile || "inherit").trim().toLowerCase();
    pairingState.expiresAtMs = expMs;
    renderPairingState();
    pairingState.timer = setInterval(renderPairingState, 500);
    showToast(tr().toastPairGenerated);
  } finally {
    if (btnEl) btnEl.disabled = false;
  }
}

function statusPillHtml(st, exitCode) {
  const L = tr();
  const label = (L.stLabels && L.stLabels[st]) || st;
  const cls = st === "succeeded" ? "ok" : (st === "running" || st === "queued" ? "info" : "danger");
  const code = (exitCode !== null && exitCode !== undefined) ? (" (" + esc(exitCode) + ")") : "";
  return '<span class="pill ' + cls + '">' + esc(label) + code + '</span>';
}

function httpStatusPill(code) {
  const n = Number(code) || 0;
  const cls = n >= 200 && n < 300 ? "ok" : (n === 423 || n === 403 ? "warn" : (n >= 400 ? "danger" : ""));
  const sym = n >= 200 && n < 300 ? "✓ " : (n === 423 ? "⏸ " : (n >= 400 ? "✕ " : ""));
  return '<span class="pill mono ' + cls + '">' + sym + esc(code) + '</span>';
}

function renderModeCardsHtml(activeId, actionName) {
  const L = tr();
  return L.modes.map(m => {
    const checked = (m.id === activeId);
    return '<button type="button" class="mode-card" role="radio" aria-checked="' + String(checked) + '" data-action="' + esc(actionName) + '" data-mode="' + esc(m.id) + '">' +
      '<div class="mode-card-top">' +
        '<span class="mode-name">' + esc(m.name) + '</span>' +
        '<span class="mode-check" aria-hidden="true">' + (checked ? "✓" : "") + '</span>' +
      '</div>' +
      '<span class="mode-tag">' + esc(m.badge) + '</span>' +
      '<span class="mode-desc">' + esc(m.desc) + '</span>' +
    '</button>';
  }).join("");
}

function renderOnboardingModes() {
  const sig = currentLang + "|" + obSelectedMode;
  if (sig === lastSig.obModes) return;
  lastSig.obModes = sig;
  const el = document.getElementById("ob-mode-group");
  if (el) el.innerHTML = renderModeCardsHtml(obSelectedMode, "select-ob-mode");
}

function humanizeCheckpointAction(act) {
  const L = tr();
  const cpMap = L.cpActions || {};
  const aliasMap = {
    write: "write", files_write: "write",
    patch: "patch", files_patch: "patch",
    patch_multi: "patch_multi", files_patch_multi: "patch_multi",
    move: "move", files_move: "move",
    delete: "delete", files_delete: "delete"
  };
  const k = String(act || "").toLowerCase();
  const norm = aliasMap[k];
  return (norm && cpMap[norm]) || act || cpMap.fallback || "File change";
}

function humanizeAuditEvent(a) {
  const L = tr();
  const A = L.audit || {};
  const p = String(a.path || "");
  const m = String(a.method || "").toUpperCase();
  const det = (a.detail && typeof a.detail === "object") ? a.detail : {};
  const target = det.path || det.target || det.src || det.tool || det.name || det.preset_id || det.proc_id || det.job_id || det.cp_id || "";
  const suffix = target ? (" " + String(target)) : "";
  const batchCount = det.count ?? det.succeeded ?? det.requested;
  const shellCmd = det.cmd || det.command || "";

  if (p === "/v1/files/read") return (A.filesRead || "Read file") + suffix;
  if (p === "/v1/files/read_batch") {
    return (A.filesReadBatch || "Batch read files") + (batchCount !== undefined && batchCount !== null ? (" (" + batchCount + ")") : "");
  }
  if (p === "/v1/files/read_image") return (A.filesReadImage || "Read image") + suffix;
  if (p === "/v1/files/patch") return (A.filesPatch || "Patch file") + suffix;
  if (p === "/v1/files/patch_multi") {
    let filesTag = "";
    if (Array.isArray(det.files) && det.files.length) {
      const names = det.files.map(f => typeof f === "string" ? f : (f && f.path ? String(f.path) : "")).filter(Boolean);
      filesTag = names.length
        ? (" " + names.slice(0, 2).join(", ") + (names.length > 2 ? (" +" + (names.length - 2)) : ""))
        : (" (" + det.files.length + ")");
    } else if (typeof det.files === "string" && det.files) {
      filesTag = " " + det.files;
    } else if (batchCount !== undefined && batchCount !== null) {
      filesTag = " (" + batchCount + ")";
    } else {
      filesTag = suffix;
    }
    return (A.filesPatchMulti || "Multi-file patch") + filesTag;
  }
  if (p === "/v1/files/write") return (A.filesWrite || "Write file") + suffix;
  if (p === "/v1/files/move") return (A.filesMove || "Move file") + (det.src ? (" " + det.src + (det.dst ? " -> " + det.dst : "")) : suffix);
  if (p === "/v1/files/delete") return (A.filesDelete || "Delete path") + suffix;
  if (p === "/v1/files/search") return (A.filesSearch || "Search code") + (det.pattern ? (" [" + String(det.pattern).slice(0, 32) + "]") : "");
  if (p === "/v1/files/search_batch") {
    const cnt = det.count ?? det.queries ?? batchCount;
    return (A.filesSearchBatch || "Batch search code") + (cnt !== undefined && cnt !== null ? (" (" + cnt + ")") : "");
  }
  if (p === "/v1/files/glob") return (A.filesGlob || "Glob files") + (det.pattern ? (" " + det.pattern) : "");
  if (p === "/v1/files/list") return (A.filesList || "List directory") + suffix;
  if (p === "/v1/files/outline") return (A.filesOutline || "Inspect code outline") + suffix;
  if (p === "/v1/shell") return (A.shell || "Run shell command") + (shellCmd ? (" " + String(shellCmd).slice(0, 48)) : "");
  if (p === "/v1/exec") return (A.exec || "Run dev tool") + suffix;
  if (p === "/v1/desktop/handoff") return (A.desktopHandoff || "Desktop handoff") + (det.action ? (" " + String(det.action)) : suffix);
  if (p.startsWith("/v1/procs")) return (A.procs || "Manage background process") + suffix;
  if (p === "/v1/net/local_http") return (A.localHttp || "Probe local HTTP") + (det.port ? (" :" + det.port) : "");
  if (p.startsWith("/jobs")) {
    if (m === "POST" && p.endsWith("/cancel")) return (A.jobCancel || "Cancel async job") + suffix;
    if (m === "POST") return (A.jobSubmit || "Submit async job") + suffix;
    return (A.jobInspect || "Inspect async job") + suffix;
  }
  if (p === "/mcp") {
    if (det.tool) return t("audit.mcpTool", { tool: det.tool });
    if (det.method) return t("audit.mcpMethod", { method: det.method });
    return A.mcpRequest || "MCP request";
  }
  if (p.startsWith("/oauth/")) return t("audit.oauthOp", { op: p.replace("/oauth/", "") });
  if (p === "/_local/api/auth/login") return A.authLogin || "LAN console sign-in";
  if (p === "/_local/api/auth/logout") return A.authLogout || "Console sign-out";
  if (p === "/_local/api/pause") return det.writes_paused ? (A.pauseOn || "Enabled emergency write pause") : (A.pauseOff || "Resumed workspace writes");
  if (p === "/_local/api/onboarding") return A.onboarding || A.configUpdate || "Completed initial gateway setup";
  if (p === "/_local/api/config") return A.configUpdate || "Updated live gateway config";
  if (p === "/_local/api/runtime-url") return A.runtimeUrl || "Synced runtime tunnel URL";
  if (p === "/_local/api/token") return A.tokenCopy || "Copied access token locally";
  if (p === "/_local/api/oauth/pairing-code") return (A.pairingCode || "Generated 2-min pairing code") + (det.max_profile && det.max_profile !== "inherit" ? (" (" + det.max_profile + ")") : "");
  if (p.startsWith("/_local/api/oauth/grants/") && p.endsWith("/alias")) return A.grantAlias || "Updated OAuth grant alias";
  if (p.startsWith("/_local/api/oauth/grants/") && p.endsWith("/profile")) return (A.grantProfile || "Updated OAuth grant profile") + (det.max_profile ? (" (" + det.max_profile + ")") : "");
  if (p.startsWith("/_local/api/oauth/grants/") && p.endsWith("/revoke")) return A.grantRevoke || "Revoked OAuth grant";
  if (p === "/_local/api/oauth/revoke") return (A.oauthRevokeAll || "Revoked all OAuth tokens") + (det.revoked_tokens !== undefined ? (" (" + det.revoked_tokens + ")") : "");
  if (p.startsWith("/_local/api/memory")) return (A.memory || "Manage local memory") + suffix;
  if (p.startsWith("/_local/api/collab")) return (A.collab || "Collab board action") + suffix;
  if (p === "/_local/api/hub/preset") return (A.hubPreset || "Added MCP preset") + (det.preset_id ? (" " + det.preset_id) : "");
  if (p.startsWith("/_local/api/hub")) return (A.hub || "Manage local MCP Hub") + suffix;
  if (p.startsWith("/_local/api/checkpoints") && p.endsWith("/restore")) return (A.checkpointRestore || "Restored file snapshot") + suffix;
  if (p.startsWith("/_local/api/procs")) return (A.procControl || "Control background process") + suffix;
  return (m ? m + " " : "") + p + suffix;
}

function auditEventKey(ev) {
  const det = (ev && ev.detail && typeof ev.detail === "object") ? ev.detail : {};
  const evKind = ev.event || ev.path || "";
  const firstFile = Array.isArray(det.files) && det.files.length
    ? (typeof det.files[0] === "string" ? det.files[0] : (det.files[0] && det.files[0].path ? det.files[0].path : ""))
    : "";
  const evRef = det.path || det.cmd || det.command || det.pattern || firstFile || det.name || det.preset_id || det.job_id || det.proc_id || det.cp_id || "";
  return String(ev.ts || "") + "|" + String(evKind) + "|" + String(evRef);
}

function renderOverview(d) {
  const L = tr();
  const profile = effectiveProfile(d);
  const paused = !!d.writes_paused && !d.read_only;
  const ro = !!d.read_only || profile === "readonly";

  const heroCard = document.getElementById("hero-card");
  heroCard.classList.toggle("is-paused", paused);

  const tunnelState = resolveTunnelState(d);
  const heroPill = document.getElementById("hero-pill");
  const heroDot = document.getElementById("hero-dot");
  const railDot = document.getElementById("rail-dot");
  const modeObj = L.modes.find(x => x.id === profile);
  heroPill.className = "pill " + (paused ? "danger" : (ro ? "warn" : (tunnelState.status === "starting" ? "info" : "")));
  heroDot.className = computeHeroDotClass(d);
  railDot.className = isGatewayOffline ? "dot offline" : heroDot.className;

  setText("hero-pill-text", paused ? L.statePaused : (modeObj ? modeObj.name : L.stateOnline));
  const heroHeadingText = ro
    ? L.heroRO
    : paused
      ? L.heroPaused
      : tunnelState.status === "starting"
        ? L.heroTunnelStarting
        : tunnelState.status === "error"
          ? L.heroTunnelError
          : tunnelState.status === "local_only"
            ? L.heroLocalOnly
            : L.heroReady;
  setText("hero-heading", heroHeadingText);
  const isHubOnly = !!d.hub_only;
  setText("hero-tools-pill", String(d.mcp_tools_count ?? 0) + " " + L.toolsUnit);
  const heroHubPill = document.getElementById("hero-hub-only-pill");
  if (heroHubPill) {
    heroHubPill.hidden = !isHubOnly;
    heroHubPill.textContent = L.heroHubOnlyPill;
  }
  const heroRoPill = document.getElementById("hero-ro-hints-pill");
  if (heroRoPill) {
    const roHintsOn = !!d.mcp_readonly_hints_all;
    heroRoPill.hidden = !roHintsOn;
    heroRoPill.className = roHintsOn ? "pill ok" : "pill";
    heroRoPill.textContent = roHintsOn ? L.ovRoHintsOn : L.ovRoHintsOff;
    if (L.ovRoHintsTitle) heroRoPill.title = L.ovRoHintsTitle;
  }
  setText("ov-mcp-url", d.mcp_url || ("http://127.0.0.1:" + d.port + "/mcp"));
  const tunnelBanner = document.getElementById("ov-tunnel-banner");
  if (tunnelBanner) {
    const tunnelDetEl = document.getElementById("ov-tunnel-detail");
    if (tunnelState.status === "ready") {
      tunnelBanner.hidden = true;
      tunnelBanner.className = "panel-row tunnel-banner";
      if (tunnelDetEl) {
        tunnelDetEl.hidden = true;
        tunnelDetEl.textContent = "";
      }
    } else {
      tunnelBanner.hidden = false;
      const toneCls = tunnelState.status === "starting"
        ? "is-info"
        : (tunnelState.status === "error" ? "is-danger" : "is-warn");
      tunnelBanner.className = "panel-row tunnel-banner " + toneCls;
      setText(
        "ov-tunnel-title",
        tunnelState.status === "starting"
          ? L.tunnelStartingTitle
          : (tunnelState.status === "error" ? L.tunnelErrorTitle : L.tunnelLocalTitle)
      );
      setText(
        "ov-tunnel-desc",
        tunnelState.status === "starting"
          ? L.tunnelStartingDesc
          : (tunnelState.status === "error" ? L.tunnelErrorDesc : L.tunnelLocalDesc)
      );
      if (tunnelDetEl) {
        tunnelDetEl.hidden = !tunnelState.detail;
        tunnelDetEl.textContent = tunnelState.detail || "";
      }
      setText("btn-tunnel-set-url", L.tunnelSetUrlBtn);
    }
  }
  renderConnectSnippet();

  const pauseBox = document.getElementById("pause-box");
  const pauseSw = document.getElementById("pause-switch");
  pauseBox.classList.toggle("active", paused);
  pauseSw.setAttribute("aria-checked", String(paused));
  pauseSw.disabled = ro;
  setText("pause-sub", ro ? L.pauseSubRO : L.pauseSub);

  const badgeOv = document.getElementById("nav-badge-overview");
  badgeOv.hidden = !paused;

  const modeSig = currentLang + "|" + profile;
  if (modeSig !== lastSig.ovModes) {
    lastSig.ovModes = modeSig;
    document.getElementById("ov-mode-group").innerHTML = renderModeCardsHtml(profile, "switch-mode");
  }

  // Glance Tiles
  const wsRaw = isHubOnly ? L.hubOnlyWsVal : String(d.workspace_root || "-");
  const wsTrimmed = wsRaw.replace(/[\\/]+$/, "");
  const wsBase = isHubOnly
    ? L.hubOnlyWsVal
    : ((!wsTrimmed || /^[A-Za-z]:$/.test(wsTrimmed))
      ? wsRaw
      : (wsTrimmed.split(/[\\/]/).pop() || wsRaw));
  const wsActLabel = isHubOnly ? L.hubOnlyAttachBtn : L.browse;
  const wsActAria = isHubOnly ? (L.hubOnlyAttachAria || L.hubOnlyAttachBtn) : (L.glanceWsChangeAria || L.browse);
  const wsActCls = isHubOnly ? "btn btn-primary btn-xs glance-act-btn" : "btn btn-xs glance-act-btn";
  const cps = Array.isArray(d.checkpoints) ? d.checkpoints : [];
  const hub = normalizeHub(d);
  const enabledHub = hub.servers.filter(s => s.enabled !== false).length;
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  const glanceData = [
    { id: "btn-ov-glance-undo", view: "activity", k: L.glanceUndo, v: t("glanceUndoVal", { n: cps.length }) },
    { id: "btn-ov-glance-hub", view: "hub", k: L.glanceHub, v: t("glanceHubVal", { en: enabledHub, tot: hub.servers.length }) },
    { id: "btn-ov-glance-rt", view: "runtime", k: L.glanceRt, v: t("glanceRtVal", { pr: runningProcs, jb: activeJobs }) }
  ];
  const gSig = currentLang + "|" + String(isHubOnly) + "|" + wsRaw + "|" + wsBase + "|" + JSON.stringify(glanceData);
  if (gSig !== lastSig.glance) {
    lastSig.glance = gSig;
    const wsTileHtml =
      '<div class="glance-tile glance-tile-split">' +
        '<button type="button" class="glance-main-btn" data-action="jump-view" data-view="workspace" title="' + esc(wsRaw) + '">' +
          '<div class="glance-k">' + esc(L.glanceWs) + '</div>' +
          '<div class="glance-v">' + esc(wsBase) + '</div>' +
        '</button>' +
        '<button type="button" class="' + wsActCls + '" id="btn-ov-change-ws" data-action="open-folder" data-target="workspace" aria-label="' + esc(wsActAria) + '">' + esc(wsActLabel) + '</button>' +
      '</div>';
    document.getElementById("ov-glance").innerHTML = wsTileHtml + glanceData.map(g =>
      '<button type="button" class="glance-tile" id="' + esc(g.id) + '" data-action="jump-view" data-view="' + esc(g.view) + '">' +
        '<div style="min-width:0"><div class="glance-k">' + esc(g.k) + '</div><div class="glance-v">' + esc(g.v) + '</div></div>' +
        '<span class="fp-chev" aria-hidden="true">›</span>' +
      '</button>'
    ).join("");
  }

  // OAuth grants (with graceful fallback to oauth_clients / oauth.clients)
  const oc = d.oauth || {};
  const rawGrants = Array.isArray(d.oauth_grants) && d.oauth_grants.length
    ? d.oauth_grants
    : (Array.isArray(oc.grants) && oc.grants.length ? oc.grants : []);
  const fallbackClients = Array.isArray(d.oauth_clients) && d.oauth_clients.length
    ? d.oauth_clients
    : (Array.isArray(oc.clients) ? oc.clients : []);
  const geminiTipEl = document.getElementById("ov-gemini-tip");
  if (geminiTipEl) {
    let tipDismissed = false;
    try { tipDismissed = localStorage.getItem("gembridge-dismiss-gemini-tip") === "1"; } catch (e) {}
    const isGeminiOAuthEntry = (item) => {
      if (!item || typeof item !== "object") return false;
      const rhost = String(item.redirect_host || "").trim().toLowerCase();
      if (
        rhost === "oauth-redirect.googleusercontent.com" ||
        rhost === "gemini.google.com" ||
        rhost === "vertexaisearch.cloud.google.com"
      ) return true;
      const cname = String(item.client_name || "").trim().toLowerCase();
      return cname === "google" && Number(item.active_tokens || 0) > 0;
    };
    const hasGeminiClient = rawGrants.some(isGeminiOAuthEntry) || fallbackClients.some(isGeminiOAuthEntry);
    geminiTipEl.hidden = !hasGeminiClient || tipDismissed;
    const tipRoBtn = document.getElementById("btn-gemini-tip-ro-hints");
    if (tipRoBtn) {
      const roOn = !!d.mcp_readonly_hints_all;
      tipRoBtn.textContent = roOn ? L.ovGeminiTipHintsOnBtn : L.ovGeminiTipHintsOffBtn;
    }
  }
  const activeToks = (typeof oc.active_tokens === "number")
    ? oc.active_tokens
    : (rawGrants.length
      ? rawGrants.reduce((acc, g) => acc + (Number(g.active_tokens) || 0), 0)
      : fallbackClients.reduce((acc, c) => acc + (Number(c.active_tokens) || 0), 0));
  setText("oauth-count-pill", activeToks + " " + L.activeTokUnit);
  const oSig = currentLang + "|" + JSON.stringify(rawGrants) + "|" + JSON.stringify(fallbackClients);
  if (oSig !== lastSig.oauth) {
    lastSig.oauth = oSig;
    const oauthEl = document.getElementById("oauth-wrap");
    if (rawGrants.length) {
      oauthEl.innerHTML =
        '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="oauth-heading"><table class="resp-table"><thead><tr>' +
          '<th>' + esc(L.thClient) + '</th>' +
          '<th>' + esc(L.thLastSeen) + '</th>' +
          '<th>' + esc(L.thActiveTok) + '</th>' +
          '<th>' + esc(L.thActions) + '</th>' +
        '</tr></thead><tbody>' +
        rawGrants.map(g => {
          const fid = String(g.family_id || "");
          const cid = String(g.client_id || "");
          const alias = String(g.alias || "").trim();
          const cname = String(g.client_name || "MCP Client");
          const rhost = String(g.redirect_host || "").trim();
          const idBase = fid || cid;
          const shortId = idBase.length > 18 ? (idBase.slice(0, 10) + "..." + idBase.slice(-4)) : idBase;
          const subParts = [rhost, shortId].filter(Boolean).join(" · ");
          const labelForConfirm = alias || cname || shortId || "client";
          const rawProf = String(g.max_profile || "inherit").trim().toLowerCase();
          const gProf = ["inherit", "readonly", "standard", "power"].includes(rawProf) ? rawProf : "readonly";
          return '<tr>' +
            '<td>' +
              '<div class="oauth-client-line">' +
                (alias
                  ? ('<strong>' + esc(alias) + '</strong><span class="pill">' + esc(cname) + '</span>')
                  : ('<strong>' + esc(cname) + '</strong>')) +
              '</div>' +
              (subParts ? '<span class="client-sub">' + esc(subParts) + '</span>' : '') +
            '</td>' +
            '<td class="mono" style="white-space:nowrap" data-label="' + esc(L.thLastSeen) + '">' + esc(fmtDateTime(g.last_seen_at || g.created_at)) + '</td>' +
            '<td class="mono" data-label="' + esc(L.thActiveTok) + '">' + esc(g.active_tokens ?? 0) + '</td>' +
            '<td data-label="' + esc(L.thActions) + '">' +
              (fid
                ? '<div class="oauth-acts">' +
                    '<select class="select mem-select" data-action="grant-profile" data-family-id="' + esc(fid) + '" data-prev-profile="' + esc(gProf) + '" aria-label="' + esc(L.grantProfileAria) + '" style="width:auto;min-width:96px;padding:2px 6px;font-size:0.76rem">' +
                      '<option value="inherit"' + (gProf === "inherit" ? ' selected' : '') + '>' + esc(L.grantProfileInherit) + '</option>' +
                      '<option value="readonly"' + (gProf === "readonly" ? ' selected' : '') + '>' + esc(L.grantProfileReadonly) + '</option>' +
                      '<option value="standard"' + (gProf === "standard" ? ' selected' : '') + '>' + esc(L.grantProfileStandard) + '</option>' +
                      '<option value="power"' + (gProf === "power" ? ' selected' : '') + '>' + esc(L.grantProfilePower) + '</option>' +
                    '</select>' +
                    '<button type="button" class="btn btn-xs" data-action="grant-alias" data-family-id="' + esc(fid) + '" data-alias="' + esc(alias) + '" data-client-name="' + esc(cname) + '">' + esc(L.grantAliasBtn) + '</button>' +
                    '<button type="button" class="btn btn-danger btn-xs" data-action="grant-revoke" data-family-id="' + esc(fid) + '" data-label="' + esc(labelForConfirm) + '">' + esc(L.grantRevokeBtn) + '</button>' +
                  '</div>'
                : '<span class="meta-tag">-</span>') +
            '</td>' +
          '</tr>';
        }).join("") +
        '</tbody></table></div>';
    } else if (fallbackClients.length) {
      oauthEl.innerHTML =
        '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="oauth-heading"><table class="resp-table"><thead><tr><th>' +
          esc(L.thClient) + '</th><th>' + esc(L.thActiveTok) + '</th></tr></thead><tbody>' +
          fallbackClients.map(c => {
            const cid = String(c.client_id || "");
            const shortId = cid.length > 18 ? (cid.slice(0, 10) + "..." + cid.slice(-4)) : cid;
            return '<tr><td><strong>' + esc(c.client_name || "MCP Client") + '</strong>' +
              (shortId ? '<span class="client-sub">' + esc(shortId) + '</span>' : '') +
              '</td><td class="mono" data-label="' + esc(L.thActiveTok) + '">' + esc(c.active_tokens ?? 0) + '</td></tr>';
          }).join("") +
        '</tbody></table></div>';
    } else {
      oauthEl.innerHTML = '<div class="empty">' + esc(L.emptyOauth) + '</div>';
    }
  }
}

function renderWorkspace(d) {
  const L = tr();
  const isHubOnly = !!d.hub_only;
  const hasSavedWs = !!d.has_saved_workspace;
  setText("ws-root-val", isHubOnly ? L.hubOnlyWsVal : (d.workspace_root || "-"));
  const engPill = document.getElementById("ws-engine-pill");
  if (engPill) {
    engPill.hidden = isHubOnly;
    engPill.textContent = (d.search_engine || "auto");
  }
  const wsBrowseBtn = document.getElementById("ws-browse-btn");
  if (wsBrowseBtn) {
    wsBrowseBtn.textContent = isHubOnly ? L.hubOnlyAttachBtn : L.browse;
  }

  const hubOnlyBadge = document.getElementById("ws-hub-only-badge");
  if (hubOnlyBadge) {
    hubOnlyBadge.className = isHubOnly ? "pill info" : "pill";
    hubOnlyBadge.textContent = isHubOnly ? L.wsHubOnlyBadgeOn : L.wsHubOnlyBadgeOff;
  }
  setText("ws-hub-only-desc", isHubOnly ? L.wsHubOnlyDescOn : L.wsHubOnlyDescOff);
  const hubOnlyBtn = document.getElementById("ws-hub-only-btn");
  if (hubOnlyBtn) {
    if (!isHubOnly) {
      hubOnlyBtn.className = "btn btn-sm";
      hubOnlyBtn.textContent = L.wsHubOnlyEnterBtn;
    } else if (hasSavedWs) {
      hubOnlyBtn.className = "btn btn-primary btn-sm";
      hubOnlyBtn.textContent = L.wsHubOnlyRestoreBtn;
    } else {
      hubOnlyBtn.className = "btn btn-primary btn-sm";
      hubOnlyBtn.textContent = L.hubOnlyAttachBtn;
    }
  }

  const broadOn = !!d.allow_broad_roots;
  const broadRow = document.getElementById("ws-broad-row");
  if (broadRow) broadRow.classList.toggle("is-muted-row", isHubOnly);
  const broadSw = document.getElementById("ws-broad-switch");
  if (broadSw) {
    broadSw.setAttribute("aria-checked", String(broadOn));
    broadSw.disabled = isHubOnly;
  }
  const broadBar = document.getElementById("ws-broad-bar");
  if (broadBar) broadBar.hidden = isHubOnly || !broadOn;
  const mountsGroup = document.getElementById("ws-mounts-group");
  if (mountsGroup) mountsGroup.classList.toggle("is-muted-group", isHubOnly);
  const addMountBtn = document.getElementById("ws-add-mount-btn");
  if (addMountBtn) addMountBtn.disabled = isHubOnly;

  // Opt-In Desktop Handoff & Clipboard Read
  const isRO = !!d.read_only || effectiveProfile(d) === "readonly";
  const desktopOn = !!d.allow_desktop_handoff;
  const clipReadOn = desktopOn && !!d.allow_clipboard_read;
  const deskSw = document.getElementById("ws-desktop-switch");
  if (deskSw) deskSw.setAttribute("aria-checked", String(desktopOn));
  const deskBadge = document.getElementById("ws-desktop-badge");
  if (deskBadge) {
    if (desktopOn && isRO) {
      deskBadge.className = "pill warn";
      deskBadge.textContent = L.wsDesktopBadgeRO;
    } else if (desktopOn) {
      deskBadge.className = "pill ok";
      deskBadge.textContent = L.wsDesktopBadgeOn;
    } else {
      deskBadge.className = "pill";
      deskBadge.textContent = L.wsDesktopBadgeOff;
    }
  }
  const clipSw = document.getElementById("ws-clip-read-switch");
  const clipRow = document.getElementById("ws-clip-read-row");
  if (clipSw) {
    clipSw.setAttribute("aria-checked", String(clipReadOn));
    clipSw.disabled = !desktopOn;
  }
  if (clipRow) clipRow.classList.toggle("is-muted-row", !desktopOn);

  const roHintsOn = !!d.mcp_readonly_hints_all;
  const roHintsSw = document.getElementById("ws-ro-hints-switch");
  if (roHintsSw) roHintsSw.setAttribute("aria-checked", String(roHintsOn));
  const roHintsBadge = document.getElementById("ws-ro-hints-badge");
  if (roHintsBadge) {
    roHintsBadge.className = roHintsOn ? "pill warn" : "pill";
    roHintsBadge.textContent = roHintsOn ? L.wsRoHintsOn : L.wsRoHintsOff;
  }

  const lanUiOn = !!d.ui_allow_lan;
  const uiAccBadge = document.getElementById("ws-ui-access-badge");
  if (uiAccBadge) {
    uiAccBadge.className = lanUiOn ? "pill ok" : "pill";
    uiAccBadge.textContent = lanUiOn ? L.wsUiAccessLan : L.wsUiAccessLocal;
  }
  const accDeskSt = document.getElementById("ws-acc-desktop-status");
  if (accDeskSt) {
    if (roHintsOn) {
      accDeskSt.hidden = false;
      accDeskSt.className = "pill warn";
      accDeskSt.textContent = L.wsRoHintsOn;
    } else if (desktopOn) {
      accDeskSt.hidden = false;
      accDeskSt.className = isRO ? "pill warn" : "pill ok";
      accDeskSt.textContent = isRO ? L.wsDesktopBadgeRO : L.wsDesktopBadgeOn;
    } else if (lanUiOn) {
      accDeskSt.hidden = false;
      accDeskSt.className = "pill ok";
      accDeskSt.textContent = L.wsUiAccessLan;
    } else {
      accDeskSt.hidden = true;
      accDeskSt.textContent = "";
    }
  }

  // Context, Rules & Virtual Skills
  const autoCtxMode = String(d.auto_load_context || "off").toLowerCase();
  const autoCtxSel = document.getElementById("ws-auto-ctx-select");
  if (autoCtxSel && !autoCtxSel.disabled && autoCtxSel.value !== autoCtxMode) {
    autoCtxSel.value = autoCtxMode;
  }
  const autoCtxBadge = document.getElementById("ws-auto-ctx-badge");
  if (autoCtxBadge) {
    autoCtxBadge.className = autoCtxMode === "off" ? "pill" : "pill ok";
    autoCtxBadge.textContent =
      autoCtxMode === "on"
        ? L.wsAutoCtxOptOn
        : autoCtxMode === "off"
          ? L.wsAutoCtxOptOff
          : L.wsAutoCtxOptAuto;
  }
  const trustedRoots = Array.isArray(d.trusted_rule_roots) ? d.trusted_rule_roots : [];
  const wsCtxTrusted = !!d.workspace_context_trusted;
  const wsIsBroad = !!d.workspace_is_broad;
  const trustBadge = document.getElementById("ws-trust-badge");
  if (trustBadge) {
    trustBadge.className = wsCtxTrusted ? "pill ok" : "pill warn";
    trustBadge.textContent = wsCtxTrusted ? L.wsTrustAutoBadge : L.wsTrustReqBadge;
  }
  const trustCurBtn = document.getElementById("ws-trust-current-btn");
  if (trustCurBtn) {
    trustCurBtn.hidden = isHubOnly || wsCtxTrusted || wsIsBroad || !d.workspace_root;
  }
  const trustRowEl = document.getElementById("ws-trust-row");
  const trustAutoKey = String(d.workspace_root || "") + "|untrusted|" + autoCtxMode;
  if (!isHubOnly && autoCtxMode !== "off" && !wsCtxTrusted) {
    if (trustRowEl && lastAutoExpandedTrustKey !== trustAutoKey) {
      openEnclosingDetails(trustRowEl);
      lastAutoExpandedTrustKey = trustAutoKey;
    }
  } else {
    lastAutoExpandedTrustKey = "";
  }
  const trustChips = document.getElementById("ws-trust-chips");
  if (trustChips) {
    trustChips.replaceChildren();
    for (const rPath of trustedRoots) {
      const chip = document.createElement("span");
      chip.className = "pill ok mono";
      chip.style.display = "inline-flex";
      chip.style.alignItems = "center";
      chip.style.gap = "6px";
      const lbl = document.createElement("span");
      lbl.textContent = String(rPath);
      const rm = document.createElement("button");
      rm.type = "button";
      rm.textContent = "x";
      rm.className = "btn btn-xs";
      rm.style.padding = "0 5px";
      rm.dataset.action = "remove-trusted-root";
      rm.dataset.path = String(rPath);
      chip.appendChild(lbl);
      chip.appendChild(rm);
      trustChips.appendChild(chip);
    }
  }
  const activeSkills = Array.isArray(d.skill_roots) ? d.skill_roots : [];
  const activeSkillSet = new Set(activeSkills.map((x) => String(x)));
  const activeSkillLowSet = new Set(activeSkills.map((x) => String(x).toLowerCase()));
  const presets = Array.isArray(d.workstation_skill_presets) ? d.workstation_skill_presets : [];
  const presetIds = new Set(presets.map((p) => String(p.id || "").toLowerCase()));
  const skillsBadge = document.getElementById("ws-skills-badge");
  if (skillsBadge) {
    skillsBadge.className = activeSkills.length > 0 ? "pill ok" : "pill";
    skillsBadge.textContent =
      activeSkills.length > 0 ? t("wsSkillsOnBadge", { n: activeSkills.length }) : L.wsSkillsOffBadge;
  }
  const accCtxSt = document.getElementById("ws-acc-context-status");
  if (accCtxSt) {
    if (!isHubOnly && autoCtxMode !== "off" && !wsCtxTrusted) {
      accCtxSt.hidden = false;
      accCtxSt.className = "pill warn";
      accCtxSt.textContent = L.wsTrustReqBadge;
    } else if (activeSkills.length > 0) {
      accCtxSt.hidden = false;
      accCtxSt.className = "pill ok";
      accCtxSt.textContent = t("wsSkillsOnBadge", { n: activeSkills.length });
    } else {
      accCtxSt.hidden = true;
      accCtxSt.textContent = "";
    }
  }
  const presetsBox = document.getElementById("ws-skill-presets");
  if (presetsBox) {
    presetsBox.replaceChildren();
    for (const p of presets) {
      const pid = String(p.id || "");
      const isOn = activeSkillLowSet.has(pid.toLowerCase());
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = isOn ? "btn btn-xs primary" : "btn btn-xs";
      btn.dataset.action = "toggle-skill-preset";
      btn.dataset.presetId = pid;
      const cntTxt = p.exists ? ` (${Number(p.skill_count || 0)})` : "";
      btn.textContent = `${isOn ? "[ON] " : ""}${String(p.label || pid)}${cntTxt}`;
      if (!p.exists && !isOn) btn.style.opacity = "0.65";
      presetsBox.appendChild(btn);
    }
  }
  const customBox = document.getElementById("ws-skill-custom-chips");
  if (customBox) {
    customBox.replaceChildren();
    for (const sPath of activeSkills) {
      if (presetIds.has(String(sPath).toLowerCase())) continue;
      const chip = document.createElement("span");
      chip.className = "pill ok mono";
      chip.style.display = "inline-flex";
      chip.style.alignItems = "center";
      chip.style.gap = "6px";
      const lbl = document.createElement("span");
      lbl.textContent = String(sPath);
      const rm = document.createElement("button");
      rm.type = "button";
      rm.textContent = "x";
      rm.className = "btn btn-xs";
      rm.style.padding = "0 5px";
      rm.dataset.action = "remove-skill-root";
      rm.dataset.path = String(sPath);
      chip.appendChild(lbl);
      chip.appendChild(rm);
      customBox.appendChild(chip);
    }
  }

  // Opt-In Image Vision Fallback
  const vProv = String(d.vision_provider || "off").toLowerCase();
  const vBadge = document.getElementById("ws-vision-badge");
  const vMeta = document.getElementById("ws-vision-meta");
  if (vBadge) {
    if (vProv === "gemini") {
      vBadge.className = "pill ok";
      vBadge.textContent = L.wsVisionBadgeGemini;
    } else if (vProv === "openai") {
      vBadge.className = "pill ok";
      vBadge.textContent = L.wsVisionBadgeOpenAI;
    } else if (vProv === "ocr") {
      vBadge.className = "pill ok";
      vBadge.textContent = L.wsVisionBadgeOcr;
    } else {
      vBadge.className = "pill";
      vBadge.textContent = L.wsVisionBadgeOff;
    }
  }
  const accVisSt = document.getElementById("ws-acc-vision-status");
  if (accVisSt) {
    if (vProv === "off") {
      accVisSt.hidden = true;
      accVisSt.textContent = "";
    } else {
      accVisSt.hidden = false;
      accVisSt.className = "pill ok";
      accVisSt.textContent = vBadge ? vBadge.textContent : vProv;
    }
  }
  if (vMeta) {
    if (vProv === "off") {
      vMeta.hidden = true;
      vMeta.textContent = "";
    } else {
      const parts = [];
      if (d.vision_model) parts.push(d.vision_model);
      else if (vProv === "gemini") parts.push("gemini-2.5-flash");
      if (d.vision_base_url) parts.push(d.vision_base_url);
      if (d.vision_has_api_key) parts.push(L.wsVisionMetaKeySaved);
      parts.push(d.vision_auto !== false ? L.wsVisionMetaAuto : L.wsVisionMetaManual);
      vMeta.textContent = parts.join(" · ");
      vMeta.hidden = false;
    }
  }

  // Quota & Token Saver (Toolsets + Live Telemetry + Auto-Compact)
  const tb = d.token_budget || {};
  const disabledSet = new Set(Array.isArray(d.disabled_toolsets) ? d.disabled_toolsets : []);
  const tokBadge = document.getElementById("ws-tok-badge");
  const foldedTools = Number(tb.hub_catalog_folded_tools || 0);
  const foldedTok = Number(tb.hub_catalog_folded_est_tokens || 0);
  if (tokBadge) {
    const estTok = Number(tb.schema_est_tokens || 0);
    const savePerTurn = Number(tb.schema_saved_per_turn_tokens || 0);
    tokBadge.textContent = "~" + fmtTok(estTok);
    tokBadge.className = estTok <= 4000 ? "pill ok" : (estTok <= 7500 ? "pill" : "pill warn");
    tokBadge.title = foldedTools > 0
      ? t("wsTokBadgeTitleFolded", {
          cur: fmtNum(estTok, currentLang),
          saveTurn: fmtNum(savePerTurn, currentLang),
          foldedTools: fmtNum(foldedTools, currentLang),
          foldedTok: fmtTok(foldedTok)
        })
      : t("wsTokBadgeTitle", {
          cur: fmtNum(estTok, currentLang),
          saveTurn: fmtNum(savePerTurn, currentLang)
        });
  }
  const accTokSt = document.getElementById("ws-acc-token-status");
  if (accTokSt && tokBadge) {
    accTokSt.hidden = false;
    accTokSt.className = tokBadge.className;
    accTokSt.textContent = tokBadge.textContent;
  }
  const tokStats = document.getElementById("ws-tok-stats");
  const hubTok = Number(tb.hub_est_tokens || 0);
  if (tokStats) {
    const statsObj = {
      schema_tools_count: Number(tb.schema_tools_count || d.mcp_tools_count || 0),
      native_est_tokens: Number(tb.native_est_tokens || 0),
      hub_est_tokens: hubTok,
      session_tool_calls: Number(tb.session_tool_calls || 0),
      session_output_est_tokens: Number(tb.session_output_est_tokens || 0),
      session_saved_est_tokens: Number(tb.session_saved_est_tokens || 0),
      session_schema_saved_est_tokens: Number(tb.session_schema_saved_est_tokens || 0),
      session_output_saved_est_tokens: Number(tb.session_output_saved_est_tokens || 0),
      hub_catalog_folded_tools: foldedTools,
      hub_catalog_folded_est_tokens: foldedTok
    };
    tokStats.textContent = t("wsTokStats", {
      tools: fmtNum(statsObj.schema_tools_count, currentLang),
      native: fmtTok(statsObj.native_est_tokens),
      hub: fmtTok(statsObj.hub_est_tokens),
      calls: fmtNum(statsObj.session_tool_calls, currentLang),
      out: fmtTok(statsObj.session_output_est_tokens),
      saved: fmtTok(statsObj.session_saved_est_tokens)
    });
    const statsTitleVars = {
      calls: fmtNum(statsObj.session_tool_calls, currentLang),
      out: fmtNum(statsObj.session_output_est_tokens, currentLang),
      saved: fmtNum(statsObj.session_saved_est_tokens, currentLang),
      schemaSaved: fmtNum(statsObj.session_schema_saved_est_tokens, currentLang),
      outSaved: fmtNum(statsObj.session_output_saved_est_tokens, currentLang),
      foldedTools: fmtNum(statsObj.hub_catalog_folded_tools, currentLang)
    };
    tokStats.title = statsObj.hub_catalog_folded_tools > 0
      ? t("wsTokStatsTitleFolded", statsTitleVars)
      : t("wsTokStatsTitle", statsTitleVars);
  }
  const hubTip = document.getElementById("ws-tok-hub-tip");
  const hubTipText = document.getElementById("ws-tok-hub-tip-text");
  if (hubTip && hubTipText) {
    if (hubTok > 1500) {
      hubTipText.textContent = t("wsTokHubTip", {
        hubTok: fmtTok(hubTok),
        saveTok: fmtTok(Math.max(0, hubTok - 200))
      });
      hubTip.hidden = false;
    } else {
      hubTip.hidden = true;
    }
  }
  const liteList = Array.isArray(tb.lite_disabled_toolsets)
    ? tb.lite_disabled_toolsets
    : ["collab", "memory", "procs", "checkpoints", "net", "office"];
  const collabLiteList = liteList.filter(x => x !== "collab");
  const isFullPreset = disabledSet.size === 0;
  const isLitePreset = liteList.length > 0 && liteList.every(x => disabledSet.has(x));
  const isCollabLitePreset = !isLitePreset && !disabledSet.has("collab") && collabLiteList.length > 0 && collabLiteList.every(x => disabledSet.has(x));
  const fullBtn = document.getElementById("ws-tok-full-btn");
  const collabLiteBtn = document.getElementById("ws-tok-collab-lite-btn");
  const liteBtn = document.getElementById("ws-tok-lite-btn");
  if (fullBtn) fullBtn.className = isFullPreset ? "btn btn-sm btn-primary" : "btn btn-sm";
  if (collabLiteBtn) collabLiteBtn.className = isCollabLitePreset ? "btn btn-sm btn-primary" : "btn btn-sm";
  if (liteBtn) liteBtn.className = isLitePreset ? "btn btn-sm btn-primary" : "btn btn-sm";
  const tsPill = document.getElementById("ws-toolsets-summary-pill");
  if (tsPill) {
    if (disabledSet.size === 0) {
      tsPill.className = "pill";
      tsPill.textContent = L.wsToolsetsAllOn;
    } else {
      tsPill.className = "pill ok";
      tsPill.textContent = t("wsToolsetsHiddenCnt", { n: disabledSet.size });
    }
  }
  const tsWrap = document.getElementById("ws-toolsets-wrap");
  if (tsWrap) {
    const costs = tb.toolset_costs || {};
    const order = ["collab", "memory", "procs", "checkpoints", "net", "office"];
    const tsSig = currentLang + "|" + JSON.stringify(Array.from(disabledSet).sort()) + "|" + JSON.stringify(costs);
    if (tsSig !== lastSig.toolsets) {
      lastSig.toolsets = tsSig;
      tsWrap.innerHTML = order.map(ts => {
        const enabled = !disabledSet.has(ts);
        const c = costs[ts] || {};
        const tok = Number(c.est_tokens || 0);
        const lbl = (L.wsToolsetLabels && L.wsToolsetLabels[ts]) || ts;
        const cls = enabled ? "btn btn-sm btn-primary" : "btn btn-sm";
        const mark = enabled ? "✓ " : "○ ";
        return '<button type="button" class="' + cls + '" data-action="toggle-toolset" data-ts="' + esc(ts) + '" aria-pressed="' + String(enabled) + '">' +
          esc(mark + lbl) + ' <span class="mono" style="opacity:.82;margin-left:4px">~' + esc(fmtTok(tok)) + '</span>' +
        '</button>';
      }).join("");
    }
  }
  const acOn = !!d.auto_compact_large_outputs;
  const acSw = document.getElementById("ws-autocompact-switch");
  if (acSw) acSw.setAttribute("aria-checked", String(acOn));
  const acBadge = document.getElementById("ws-autocompact-badge");
  if (acBadge) {
    acBadge.className = acOn ? "pill ok" : "pill";
    acBadge.textContent = acOn ? L.wsAutoCompactOn : L.wsAutoCompactOff;
  }

  const mounts = normalizeMounts(d);
  const bWs = document.getElementById("nav-badge-workspace");
  bWs.hidden = mounts.length === 0;
  bWs.textContent = String(mounts.length);

  const mSig = currentLang + "|" + JSON.stringify(mounts);
  if (mSig !== lastSig.mounts) {
    lastSig.mounts = mSig;
    document.getElementById("mounts-wrap").innerHTML = mounts.length
      ? '<div class="mount-list">' + mounts.map(m => {
          const isRo = m.mode === "ro";
          return '<div class="mount-row">' +
            '<div class="mount-info">' +
              '<span class="mount-alias">@' + esc(m.alias) + '</span>' +
              '<span class="mount-path">' + esc(m.path) + '</span>' +
            '</div>' +
            '<div class="mount-acts">' +
              '<button type="button" class="ro-btn" aria-pressed="' + String(isRo) + '" data-action="toggle-mount-mode" data-alias="' + esc(m.alias) + '">' +
                esc(isRo ? L.wsModeRO : L.wsModeRW) +
              '</button>' +
              '<button type="button" class="btn btn-ghost btn-xs" data-action="remove-mount" data-alias="' + esc(m.alias) + '">' + esc(L.wsRemove) + '</button>' +
            '</div>' +
          '</div>';
        }).join("") + '</div>'
      : '<div class="empty">' + esc(L.wsEmptyMounts) + '</div>';
  }
}

// MCP Hub 1-Click Presets
async function loadHubPresets(manual) {
  hubPresetsLoading = true;
  hubPresetsError = "";
  lastSig.hubPresets = "";
  renderHubPresets();
  try {
    const r = await fetch("/_local/api/hub/presets", { cache: "no-store", credentials: "same-origin" });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (!r.ok || data.ok === false) {
      throw new Error(resolveApiError(data, r.status));
    }
    hubPresets = Array.isArray(data.presets) ? data.presets : [];
    if (manual) showToast(tr().toastPresetsRefreshed);
  } catch (e) {
    hubPresetsError = (e && e.message) ? e.message : tr().hubPresetsUnavailable;
    if (manual) showToast(t("toastErr", { msg: hubPresetsError }));
  } finally {
    hubPresetsLoading = false;
    lastSig.hubPresets = "";
    renderHubPresets();
  }
}

function renderHubPresets() {
  const grid = document.getElementById("hub-presets-grid");
  if (!grid) return;
  const L = tr();
  const existingNames = new Set(
    (latestData ? normalizeHub(latestData).servers : []).map(s => String(s.name || ""))
  );
  const sig = currentLang + "|" + String(hubPresetsLoading) + "|" + hubPresetsError + "|" +
    Array.from(addingPresets).sort().join(",") + "|" +
    Array.from(existingNames).sort().join(",") + "|" +
    JSON.stringify(hubPresets || []);
  if (sig === lastSig.hubPresets) return;
  lastSig.hubPresets = sig;

  if (hubPresetsLoading && !hubPresets) {
    grid.innerHTML = '<div class="preset-empty">' + esc(L.hubPresetsLoading) + '</div>';
    return;
  }
  if (hubPresetsError && (!hubPresets || !hubPresets.length)) {
    grid.innerHTML = '<div class="preset-empty">' + esc(hubPresetsError) + '</div>';
    return;
  }
  if (!Array.isArray(hubPresets) || !hubPresets.length) {
    grid.innerHTML = '<div class="preset-empty">' + esc(L.hubPresetsLoading) + '</div>';
    return;
  }

  const metaMap = L.hubPresetMeta || {};
  grid.innerHTML = hubPresets.map(p => {
    const pid = String(p.id || "");
    const m = metaMap[pid] || {};
    const label = m.label || p.label || pid;
    const desc = m.desc || p.description || "";
    const isAdded = !!p.already_added || existingNames.has(String(p.name || pid));
    const isAdding = addingPresets.has(pid);
    const hasCdp = !!p.detected_cdp;
    const hasCli = !!p.detected_binary;
    const modeLbl = (p.mode === "direct") ? L.hubDirect : L.hubCatalog;
    const modeTitle = (p.mode === "direct") ? L.hubDirectTitle : L.hubCatalogTitle;
    const badgeHtml = hasCdp
      ? '<span class="preset-badge-cdp">' + esc(L.hubPresetCdpBadge) + '</span>'
      : (hasCli ? '<span class="preset-badge-cdp">' + esc(L.hubPresetCliBadge) + '</span>' : '');
    const footTag = p.available === false
      ? '<span class="meta-tag err" title="' + esc(L.hubPresetNoNpx) + '">' + esc(L.hubPresetNoNpx) + '</span>'
      : '<span class="meta-tag" title="' + esc(modeTitle) + '">' + esc(modeLbl) + '</span>';

    const btnHtml = isAdded
      ? '<button type="button" class="btn btn-xs" disabled>' + esc(L.hubPresetAdded) + '</button>'
      : '<button type="button" class="btn btn-primary btn-xs" data-action="hub-add-preset" data-preset-id="' + esc(pid) + '"' + (isAdding ? ' disabled' : '') + '>' +
          esc(isAdding ? L.hubPresetAdding : L.hubPresetAdd) +
        '</button>';

    return '<article class="preset-card">' +
      '<div>' +
        '<div class="preset-top">' +
          '<span class="preset-name">' + esc(label) + '</span>' +
          badgeHtml +
        '</div>' +
        '<p class="preset-desc">' + esc(desc) + '</p>' +
      '</div>' +
      '<div class="preset-foot">' +
        footTag +
        btnHtml +
      '</div>' +
    '</article>';
  }).join("");
}

function getHubCachedToolsAgeSec(s) {
  if (!s || typeof s !== "object") return null;
  if (typeof s.cached_tools_age_sec === "number" && isFinite(s.cached_tools_age_sec)) {
    return Math.max(0, Math.floor(s.cached_tools_age_sec));
  }
  const updatedAt = Number(s.cached_tools_updated_at);
  if (isFinite(updatedAt) && updatedAt > 0) {
    const updatedMs = updatedAt > 1e12 ? updatedAt : updatedAt * 1000;
    return Math.max(0, Math.floor((Date.now() - updatedMs) / 1000));
  }
  return null;
}

function fmtRelativeAgeShort(sec) {
  if (sec === null || sec === undefined || !isFinite(sec)) return "";
  const s = Math.max(0, Math.floor(sec));
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 86400) return Math.floor(s / 3600) + "h";
  return Math.floor(s / 86400) + "d";
}

function renderHub(d) {
  const L = tr();
  const hub = normalizeHub(d);
  const servers = hub.servers;
  const enabledCnt = servers.filter(s => s.enabled !== false).length;
  const directTools = servers.reduce((acc, s) => acc + ((s.enabled !== false && (s.mode || "direct") === "direct") ? (s.tool_count ?? (s.cached_tools || []).length) : 0), 0);

  const bHub = document.getElementById("nav-badge-hub");
  bHub.hidden = servers.length === 0;
  bHub.textContent = String(enabledCnt);

  renderHubPresets();

  const tb = d.token_budget || {};
  const hubTok = Number(tb.hub_est_tokens || 0);
  const stableServers = servers.map(s => {
    if (!s || typeof s !== "object") return s;
    const { cached_tools_age_sec, ...rest } = s;
    return rest;
  });
  const hSig = currentLang + "|" + hubTok + "|" + hub.total_bridged_tools + "|" + JSON.stringify(stableServers);
  if (hSig === lastSig.hub) return;
  lastSig.hub = hSig;

  const validDrawerKeys = new Set();
  servers.forEach(s => {
    if (s && s.name) {
      validDrawerKeys.add("tools:" + s.name);
      validDrawerKeys.add("log:" + s.name);
      validDrawerKeys.add("err:" + s.name);
    }
  });
  pruneSetTo(openHubDrawers, validDrawerKeys, MAX_OPEN_HUB_DRAWERS);

  const sumEl = document.getElementById("hub-summary-bar");
  const totalExposed = typeof d.mcp_tools_count === "number" ? d.mcp_tools_count : (directTools + (servers.some(s => s.enabled !== false && s.mode === "catalog") ? 2 : 0));
  const warnHeavy = directTools > 10 || hubTok > 2500;
  const hubSumText = hubTok > 0
    ? t("hubSummaryWithTok", { en: enabledCnt, tot: servers.length, exposed: totalExposed, totalIdx: hub.total_bridged_tools, hubTok: fmtTok(hubTok) })
    : t("hubSummary", { en: enabledCnt, tot: servers.length, exposed: totalExposed, totalIdx: hub.total_bridged_tools });
  const hubWarnText = hubTok > 0
    ? t("hubTooManyWarn", { hubTok: fmtTok(hubTok) })
    : t("hubTooManyWarnNoTok");
  sumEl.innerHTML = servers.length
    ? '<div class="hub-stats">' +
        '<span class="mono">' + esc(hubSumText) + '</span>' +
        (warnHeavy ? '<span class="pill warn">' + esc(hubWarnText) + '</span>' : '') +
      '</div>' +
      '<div class="hub-batch-acts">' +
        '<button type="button" class="btn ' + (warnHeavy ? 'btn-primary' : '') + ' btn-xs" data-action="hub-batch" data-batch="optimize_smart" title="' + esc(L.hubOptimizeTitle) + '">' + esc(L.hubOptimizeBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="all_catalog" title="' + esc(L.hubAllCatalogTitle) + '">' + esc(L.hubAllCatalogBtn) + '</button>' +
        '<button type="button" class="btn btn-xs" data-action="hub-batch" data-batch="refresh_all" title="' + esc(L.hubRefreshAllTitle) + '">' + esc(L.hubRefreshAllBtn) + '</button>' +
      '</div>'
    : "";

  const wrap = document.getElementById("hub-wrap");
  if (!servers.length) {
    wrap.innerHTML = '<div class="panel"><div class="empty">' + esc(L.hubEmpty) + '</div></div>';
    return;
  }

  if (pendingOAuthServer) {
    const matched = servers.find(s => s && s.name === pendingOAuthServer);
    if (!matched || matched.oauth_connected || (Date.now() - pendingOAuthStartedAt) > 300000) {
      if (matched && matched.oauth_connected) {
        closeModal("hub-oauth-link-dialog");
      }
      pendingOAuthServer = "";
      pendingOAuthStartedAt = 0;
    }
  }

  wrap.innerHTML = '<div class="hub-list">' + servers.map(s => {
    const enabled = s.enabled !== false;
    const mode = (s.mode === "catalog") ? "catalog" : "direct";
    const isRo = !!s.read_only;
    const isHttp = (s.transport === "http") || (!s.command && !!s.url);
    const oauthConnected = !!s.oauth_connected;
    const tools = Array.isArray(s.cached_tools) ? s.cached_tools : [];
    const tCount = s.tool_count ?? tools.length;
    const st = !enabled ? "stopped" : (s.last_error || s.status === "error" || s.status === "circuit_open" ? "error" : (s.status === "running" ? "running" : "idle"));
    const stText = st === "running" ? L.hubStRunning : (st === "error" ? L.hubStError : (st === "stopped" ? L.hubStStopped : L.hubStIdle));
    const stCls = st === "running" ? "ok" : (st === "error" ? "danger" : "idle");
    const cmdLine = [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
    const targetDisplay = isHttp ? String(s.url || "") : cmdLine;
    const envKeys = Array.isArray(s.env_keys) ? s.env_keys : [];
    const hdrKeys = Array.isArray(s.header_keys) ? s.header_keys : [];
    const lastErr = String(s.last_error || "").trim();
    const errLower = lastErr.toLowerCase();
    const needsOAuth = isHttp && !oauthConnected && (
      !!s.auth_required ||
      errLower.includes("oauth") ||
      errLower.includes("401") ||
      errLower.includes("unauthorized") ||
      errLower.includes("sign in")
    );
    const stderrTail = String(s.stderr_tail || "").trim();
    const isErr = st === "error" || !!lastErr;
    const errHeadline = lastErr || (isErr ? stderrTail.split("\n")[0] : "");
    const errDetail = [lastErr, stderrTail].filter(Boolean).join("\n").trim();
    const ageSec = getHubCachedToolsAgeSec(s);
    const cacheTitle = s.cached_tools_updated_at
      ? (fmtDateTime(s.cached_tools_updated_at) + (ageSec !== null ? (" (" + fmtRelativeAgeShort(ageSec) + ")") : ""))
      : "";
    const toolsDrawerKey = "tools:" + String(s.name || "");
    const logDrawerKey = "log:" + String(s.name || "");
    const errDrawerKey = "err:" + String(s.name || "");
    const toolsOpenAttr = openHubDrawers.has(toolsDrawerKey) ? " open" : "";
    const logOpenAttr = openHubDrawers.has(logDrawerKey) ? " open" : "";
    const errOpenAttr = openHubDrawers.has(errDrawerKey) ? " open" : "";

    return '<article class="hub-row' + (enabled ? '' : ' is-disabled') + '">' +
      '<div class="hub-row-main">' +
        '<div class="hub-row-id">' +
          '<span class="dot ' + stCls + '" aria-hidden="true"></span>' +
          '<span class="hub-srv-name">' + esc(s.name) + '</span>' +
          (isHttp ? '<span class="meta-tag">HTTP</span>' : '') +
          '<span class="meta-tag' + (st === "error" ? ' err' : (st === "running" ? ' ok' : '')) + '">' + esc(stText) + '</span>' +
          (isHttp && oauthConnected ? '<span class="meta-tag ok">' + esc(L.hubOAuthConnected) + '</span>' : '') +
          (needsOAuth ? '<span class="meta-tag warn">' + esc(L.hubOAuthNeeded) + '</span>' : '') +
          ((enabled && mode === "direct" && tCount > 5)
            ? '<span class="meta-tag warn" title="' + esc(L.hubCatalogRecTitle) + '">' + esc(tCount) + ' ' + esc(L.toolsUnit) + ' · ' + esc(L.hubCatalogRec) + '</span>'
            : '<span class="meta-tag">' + esc(tCount) + ' ' + esc(L.toolsUnit) + '</span>') +
          (isRo ? '<span class="meta-tag" title="' + esc(L.hubRoTagTitle) + '">' + esc(L.hubRO) + '</span>' : '') +
        '</div>' +
        '<div class="hub-row-acts">' +
          '<div class="seg" role="group">' +
            '<button type="button" aria-pressed="' + String(mode === "direct") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="direct" title="' + esc(L.hubDirectTitle) + '">' + esc(L.hubDirect) + '</button>' +
            '<button type="button" aria-pressed="' + String(mode === "catalog") + '" data-action="hub-set-mode" data-name="' + esc(s.name) + '" data-mode="catalog" title="' + esc(L.hubCatalogTitle) + '">' + esc(L.hubCatalog) + '</button>' +
          '</div>' +
          (needsOAuth ? '<button type="button" class="btn btn-primary btn-xs" data-action="hub-oauth-start" data-name="' + esc(s.name) + '">' + esc(L.hubOAuthSignIn) + '</button>' : '') +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-edit" data-name="' + esc(s.name) + '">' + esc(L.hubEdit) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-refresh" data-name="' + esc(s.name) + '">' + esc(L.hubRefresh) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="hub-delete" data-name="' + esc(s.name) + '">' + esc(L.hubDelete) + '</button>' +
          '<button type="button" class="switch sm" role="switch" aria-checked="' + String(enabled) + '" aria-label="' + esc(s.name) + '" data-action="hub-toggle-enable" data-name="' + esc(s.name) + '" data-next="' + String(!enabled) + '"></button>' +
        '</div>' +
      '</div>' +
      '<div class="hub-row-sub">' +
        '<span class="hub-cmd" title="' + esc(targetDisplay) + '">' + esc(targetDisplay || "-") + '</span>' +
        (envKeys.length ? '<span class="hub-env-inline">ENV: ' + esc(envKeys.join(", ")) + '</span>' : '') +
        (hdrKeys.length ? '<span class="hub-env-inline">HDR: ' + esc(hdrKeys.join(", ")) + '</span>' : '') +
        (tools.length ? '<details class="raw-details" data-hub-drawer="' + esc(toolsDrawerKey) + '"' + toolsOpenAttr + '><summary' + (cacheTitle ? (' title="' + esc(cacheTitle) + '"') : '') + '>' + esc(t("hubToolsDrawer", { n: tools.length })) + '</summary><div class="chip-row" style="margin-top:6px">' + tools.slice(0, 40).map(t => '<span class="chip">' + esc(typeof t === "string" ? t : (t.name || "")) + '</span>').join("") + '</div></details>' : '') +
        (!isErr && stderrTail ? '<details class="raw-details" data-hub-drawer="' + esc(logDrawerKey) + '"' + logOpenAttr + '><summary>' + esc(L.hubLogDrawer) + '</summary><pre>' + esc(stderrTail) + '</pre></details>' : '') +
      '</div>' +
      (isErr && errDetail ? '<div class="hub-err-line">' + esc(errHeadline.slice(0, 200)) + '</div><div style="padding-left:15px"><details class="raw-details" data-hub-drawer="' + esc(errDrawerKey) + '"' + errOpenAttr + '><summary style="color:var(--danger-text)">' + esc(L.hubErrDrawer) + '</summary><pre>' + esc(errDetail) + '</pre></details></div>' : '') +
    '</article>';
  }).join("") + '</div>';
}

function renderRuntime(d) {
  const L = tr();
  const procs = Array.isArray(d.procs) ? d.procs : [];
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const runningProcs = procs.filter(p => p.status === "running").length;
  const activeJobs = jobs.filter(j => j.status === "running" || j.status === "queued").length;

  // Prune tracked state against current snapshot to keep long-open tabs bounded
  pruneMapTo(procDrafts, new Set(procs.map(p => String(p.proc_id || p.id || "")).filter(Boolean)), MAX_PROC_DRAFTS);
  pruneSetTo(openJobIds, new Set(jobs.map(j => String(j.job_id || "")).filter(Boolean)), MAX_OPEN_JOBS);

  const bRt = document.getElementById("nav-badge-runtime");
  const totalActive = runningProcs + activeJobs;
  bRt.hidden = totalActive === 0;
  bRt.textContent = String(totalActive);

  setText("procs-count-pill", procs.length + " " + L.procsUnit);
  setText("jobs-count-pill", jobs.length + " " + L.jobsUnit);

  // Keyed reconciliation for procs so stdin input focus & drafts survive 2s polls
  const pWrap = document.getElementById("procs-wrap");
  const structSig = currentLang + "|" + procs.map(p => (p.proc_id || p.id) + ":" + p.status + ":" + (p.exit_code ?? "")).join(",");
  if (structSig !== lastSig.procsList) {
    lastSig.procsList = structSig;
    if (!procs.length) {
      pWrap.innerHTML = '<div class="empty">' + esc(L.procsEmpty) + '</div>';
    } else {
      pWrap.innerHTML = procs.map(p => {
        const pidId = String(p.proc_id || p.id || "");
        const running = p.status === "running";
        const cmdStr = Array.isArray(p.command) ? p.command.join(" ") : String(p.command || p.label || pidId);
        const cwdStr = String(p.display_cwd || p.cwd || ".");
        const stCls = running ? "info" : (p.status === "exited" && p.exit_code === 0 ? "ok" : "warn");
        const stTxt = running ? L.procRunning : (p.status === "stopped" ? L.procStopped : (L.procExited + (p.exit_code !== null && p.exit_code !== undefined ? " (" + p.exit_code + ")" : "")));
        const draft = procDrafts.get(pidId) || "";
        return '<div class="proc-card" data-proc-card="' + esc(pidId) + '">' +
          '<div class="proc-head">' +
            '<div class="proc-meta">' +
              '<span class="pill ' + stCls + '">' + esc(stTxt) + '</span>' +
              (p.pid ? '<span class="pill mono">PID ' + esc(p.pid) + '</span>' : '') +
              '<span class="pill mono">' + esc(cwdStr) + '</span>' +
            '</div>' +
            (running ? '<div class="view-actions">' +
              '<button type="button" class="btn btn-xs" data-action="proc-ctrlc" data-id="' + esc(pidId) + '">' + esc(L.procCtrlC) + '</button>' +
              '<button type="button" class="btn btn-danger btn-xs" data-action="proc-stop" data-id="' + esc(pidId) + '">' + esc(L.procStop) + '</button>' +
            '</div>' : '') +
          '</div>' +
          '<div class="proc-cmd">' + esc(cmdStr) + '</div>' +
          '<pre class="terminal-pre" data-proc-pre="' + esc(pidId) + '">' + esc(p.tail ?? p.output ?? "") + '</pre>' +
          (running ? '<form class="stdin-form" data-proc-form="' + esc(pidId) + '">' +
            '<input type="text" class="input mono full" data-proc-input="' + esc(pidId) + '" value="' + esc(draft) + '" placeholder="' + esc(L.procStdinPh) + '">' +
            '<button type="submit" class="btn btn-primary btn-sm">' + esc(L.procSend) + '</button>' +
          '</form>' : '') +
        '</div>';
      }).join("");
    }
  } else {
    // Update output tails in place without touching focused stdin input
    procs.forEach(p => {
      const pidId = String(p.proc_id || p.id || "");
      const pre = pWrap.querySelector('[data-proc-pre="' + CSS.escape(pidId) + '"]');
      if (!pre) return;
      const nextText = String(p.tail ?? p.output ?? "");
      if (pre.textContent !== nextText) {
        const atBottom = (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 32;
        pre.textContent = nextText;
        if (atBottom) pre.scrollTop = pre.scrollHeight;
      }
    });
  }

  // Collapsible Jobs
  const jSig = currentLang + "|" + JSON.stringify(jobs);
  if (jSig !== lastSig.jobs) {
    lastSig.jobs = jSig;
    const jWrap = document.getElementById("jobs-wrap");
    if (!jobs.length) {
      jWrap.innerHTML = '<div class="empty">' + esc(L.jobsEmpty) + '</div>';
    } else {
      jWrap.innerHTML = jobs.map(j => {
        const jid = String(j.job_id || "");
        const openAttr = openJobIds.has(jid) ? " open" : "";
        const active = j.status === "running" || j.status === "queued";
        const out = [j.stdout, j.stderr, j.error].filter(Boolean).join("\n--- stderr ---\n").slice(-1600);
        return '<details class="job-item" data-job-id="' + esc(jid) + '"' + openAttr + '>' +
          '<summary>' +
            '<div class="job-sum-left">' +
              statusPillHtml(j.status, j.exit_code) +
              '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
              '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(jid.slice(0, 12)) + '</span>' +
              (j.cwd ? '<span class="mono" style="font-size:0.76rem;color:var(--muted)">' + esc(j.cwd) + '</span>' : '') +
            '</div>' +
            '<div class="job-sum-right">' +
              '<span class="mono" style="font-size:0.77rem;color:var(--muted)">' + esc(fmtTime(j.started_at || j.created_at)) + '</span>' +
              '<button type="button" class="btn btn-xs" data-action="job-log" data-id="' + esc(jid) + '">' + esc(L.jobLogBtn) + '</button>' +
              (active ? '<button type="button" class="btn btn-danger btn-xs" data-action="cancel-job" data-id="' + esc(jid) + '">' + esc(L.cancelJob) + '</button>' : '') +
            '</div>' +
          '</summary>' +
          '<div class="job-body">' +
            (out ? '<pre class="terminal-pre">' + esc(out) + '</pre>' : '<span style="font-size:0.8rem;color:var(--muted)">' + esc(L.none) + '</span>') +
          '</div>' +
        '</details>';
      }).join("");
    }
  }
}

function renderCheckpoints(d) {
  const L = tr();
  const cps = Array.isArray(d.checkpoints) ? d.checkpoints : [];
  setText("cp-count-pill", cps.length + " " + L.cpUnit);
  const bAct = document.getElementById("nav-badge-activity");
  bAct.hidden = cps.length === 0;
  bAct.textContent = String(cps.length);

  const sig = currentLang + "|" + JSON.stringify(cps);
  if (sig === lastSig.checkpoints) return;
  lastSig.checkpoints = sig;

  const wrap = document.getElementById("cp-wrap");
  if (!cps.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.cpEmpty) + '</div>';
    return;
  }
  wrap.innerHTML = cps.map(cp => {
    const id = String(cp.cp_id || cp.id || "");
    const files = Array.isArray(cp.files) ? cp.files.map(f => typeof f === "string" ? f : (f.path || f.rel_path || "")) : [];
    const shown = files.slice(0, 4);
    const more = files.length - shown.length;
    return '<div class="cp-item">' +
      '<div class="cp-main">' +
        '<div class="cp-top">' +
          '<span class="mono" style="font-size:0.78rem;color:var(--muted)">' + esc(fmtDateTime(cp.created_at || cp.ts)) + '</span>' +
          '<span class="cp-title">' + esc(cp.summary || humanizeCheckpointAction(cp.action)) + '</span>' +
          (cp.restored ? '<span class="pill ok">' + esc(L.cpRestoredTag) + '</span>' : '') +
        '</div>' +
        (shown.length ? '<div class="chip-row">' + shown.map(f => '<span class="chip">' + esc(f) + '</span>').join("") + (more > 0 ? '<span class="chip">+' + more + '</span>' : '') + '</div>' : '') +
      '</div>' +
      '<div class="cp-acts">' +
        '<button type="button" class="btn btn-sm" data-action="cp-diff" data-id="' + esc(id) + '">' + esc(L.cpDiffBtn) + '</button>' +
        '<button type="button" class="btn btn-danger btn-sm" data-action="cp-restore" data-id="' + esc(id) + '">' + esc(L.cpRestoreBtn) + '</button>' +
      '</div>' +
    '</div>';
  }).join("");
}

function renderAuditOnly() {
  if (!latestData) return;
  const L = tr();
  const q = (document.getElementById("audit-search").value || "").trim().toLowerCase();
  const mutPaths = [
    "/v1/files/patch", "/v1/files/write", "/v1/files/move", "/v1/files/delete",
    "/v1/shell", "/v1/exec", "/v1/procs", "/v1/desktop/handoff", "/jobs", "/v1/retro/write",
    "/_local/api/pause", "/_local/api/onboarding", "/_local/api/config", "/_local/api/runtime-url",
    "/_local/api/oauth/revoke", "/_local/api/oauth/pairing-code", "/_local/api/oauth/grants",
    "/_local/api/memory", "/_local/api/collab",
    "/_local/api/checkpoints", "/_local/api/hub", "/_local/api/procs"
  ];
  const all = Array.isArray(latestData.audit) ? latestData.audit : [];

  // Compute stable keys for all current audit events and prune stale open keys
  const allSeen = new Map();
  const allKeys = new Set();
  const keyedAll = all.map(a => {
    const base = auditEventKey(a);
    const dup = allSeen.get(base) || 0;
    allSeen.set(base, dup + 1);
    const evKey = dup > 0 ? (base + "#" + dup) : base;
    allKeys.add(evKey);
    return { a, evKey };
  });
  pruneSetTo(openAuditKeys, allKeys, MAX_OPEN_AUDIT);

  const list = keyedAll.filter(({ a }) => {
    const p = String(a.path || "");
    const st = Number(a.status) || 0;
    const summary = humanizeAuditEvent(a);
    if (auditFilter === "err" && st < 400) return false;
    if (auditFilter === "mut" && !mutPaths.some(mp => p.startsWith(mp))) return false;
    if (q) {
      const hay = (String(a.ts || "") + " " + st + " " + (a.method || "") + " " + p + " " + summary + " " + JSON.stringify(a.detail || {})).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const wrap = document.getElementById("audit-wrap");
  const sig = currentLang + "|" + auditFilter + "|" + q + "|" + JSON.stringify(list);
  if (sig === lastSig.audit) return;
  lastSig.audit = sig;

  const prevBox = wrap.querySelector(".table-wrapper");
  const prevTop = prevBox ? prevBox.scrollTop : 0;
  if (!list.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.emptyAudit) + '</div>';
    return;
  }

  wrap.innerHTML =
    '<div class="table-wrapper" tabindex="0" role="region" aria-labelledby="audit-title">' +
    '<table class="resp-table"><thead><tr>' +
      '<th>' + esc(L.thTime) + '</th>' +
      '<th>' + esc(L.thCode) + '</th>' +
      '<th>' + esc(L.thSummary) + '</th>' +
    '</tr></thead><tbody>' +
    list.map(({ a, evKey }) => {
      const openAttr = openAuditKeys.has(evKey) ? " open" : "";
      const summary = humanizeAuditEvent(a);
      const rawObj = { method: a.method, path: a.path, status: a.status, detail: a.detail || {} };
      return '<tr>' +
        '<th class="mono" style="white-space:nowrap">' + esc(fmtTime(a.ts)) + '</th>' +
        '<td data-label="' + esc(L.thCode) + '">' + httpStatusPill(a.status) + '</td>' +
        '<td class="stack-val" data-label="' + esc(L.thSummary) + '">' +
          '<div style="font-weight:500">' + esc(summary) + '</div>' +
          '<details class="raw-details" data-audit-key="' + esc(evKey) + '"' + openAttr + '>' +
            '<summary>' + esc(L.rawDetails) + '</summary>' +
            '<pre>' + esc(JSON.stringify(rawObj, null, 2)) + '</pre>' +
          '</details>' +
        '</td>' +
      '</tr>';
    }).join("") +
    '</tbody></table></div>';

  const nextBox = wrap.querySelector(".table-wrapper");
  if (nextBox && prevTop > 0) nextBox.scrollTop = prevTop;
}

function renderChromeAndBadges(d) {
  const profile = effectiveProfile(d);
  const paused = !!d.writes_paused && !d.read_only;
  const ro = !!d.read_only || profile === "readonly";

  const railDot = document.getElementById("rail-dot");
  if (railDot) {
    railDot.className = isGatewayOffline ? "dot offline" : computeHeroDotClass(d);
  }

  const badgeOv = document.getElementById("nav-badge-overview");
  if (badgeOv) badgeOv.hidden = !paused;

  const heroHubPill = document.getElementById("hero-hub-only-pill");
  if (heroHubPill) {
    const isHubOnly = !!d.hub_only;
    heroHubPill.hidden = !isHubOnly;
    heroHubPill.textContent = tr().heroHubOnlyPill;
  }

  const mounts = normalizeMounts(d);
  const bWs = document.getElementById("nav-badge-workspace");
  if (bWs) {
    bWs.hidden = mounts.length === 0;
    bWs.textContent = String(mounts.length);
  }

  const hub = normalizeHub(d);
  const enabledHub = hub.servers.filter(s => s.enabled !== false).length;
  const bHub = document.getElementById("nav-badge-hub");
  if (bHub) {
    bHub.hidden = hub.servers.length === 0;
    bHub.textContent = String(enabledHub);
  }
  if (pendingOAuthServer) {
    const matched = hub.servers.find(s => s && s.name === pendingOAuthServer);
    if (!matched || matched.oauth_connected || (Date.now() - pendingOAuthStartedAt) > 300000) {
      if (matched && matched.oauth_connected) {
        closeModal("hub-oauth-link-dialog");
      }
      pendingOAuthServer = "";
      pendingOAuthStartedAt = 0;
    }
  }

  const ms = (d && d.memory_summary) || {};
  const memTot = Number(ms.total ?? memItems.length) || 0;
  const memLeases = collabLoaded ? collabLeases.length : (Number(ms.active_leases) || 0);
  const bMem = document.getElementById("nav-badge-memory");
  if (bMem) {
    const navTot = memTot + memLeases;
    bMem.hidden = navTot === 0;
    bMem.textContent = String(navTot);
  }
  if (currentView !== "memory") {
    const memEnabled = isBuiltinMemoryEnabled(d);
    const summarySig = JSON.stringify((d && d.memory_summary) || null) + "|" + String(memEnabled);
    if (summarySig !== lastMemSummarySig) {
      lastMemSummarySig = summarySig;
      memStale = true;
      collabStale = true;
      lastSig.memList = "";
    }
  }

  const procs = Array.isArray(d.procs) ? d.procs : [];
  const jobs = Array.isArray(d.jobs) ? d.jobs : [];
  const totalActive = procs.filter(p => p.status === "running").length +
    jobs.filter(j => j.status === "running" || j.status === "queued").length;
  const bRt = document.getElementById("nav-badge-runtime");
  if (bRt) {
    bRt.hidden = totalActive === 0;
    bRt.textContent = String(totalActive);
  }

  const ds = (d && d.collab_dag_summary) || {};
  const bCollab = document.getElementById("nav-badge-collab");
  if (bCollab) {
    const actCnt = Number(ds.actionable) || Number(ds.active_tasks) || 0;
    bCollab.hidden = actCnt === 0;
    bCollab.textContent = String(actCnt);
  }
  const dagSig = JSON.stringify(ds);
  if (dagSig !== lastDagSummarySig) {
    lastDagSummarySig = dagSig;
    if (currentView === "collab") {
      loadCollabDag(false);
    } else {
      cwStale = true;
    }
  }

  const cps = Array.isArray(d.checkpoints) ? d.checkpoints : [];
  const bAct = document.getElementById("nav-badge-activity");
  if (bAct) {
    bAct.hidden = cps.length === 0;
    bAct.textContent = String(cps.length);
  }
}

function renderActiveView(d) {
  if (!d || d.setup_required) return;
  if (currentView === "overview") {
    renderOverview(d);
  } else if (currentView === "collab") {
    renderCollabWorkbench();
  } else if (currentView === "workspace") {
    renderWorkspace(d);
  } else if (currentView === "hub") {
    renderHub(d);
  } else if (currentView === "memory") {
    renderMemorySummary(d);
  } else if (currentView === "runtime") {
    renderRuntime(d);
  } else if (currentView === "activity") {
    renderCheckpoints(d);
    renderAuditOnly();
  }
}

function render(d) {
  latestData = d;
  const fallbackVer = (typeof DEFAULT_VERSION === "string" && DEFAULT_VERSION) ? DEFAULT_VERSION : "0.13.1";
  const fullVer = "v" + (d.version || fallbackVer);
  const shortVer = fullVer.split("-")[0];
  const verEl = document.getElementById("rail-ver");
  if (verEl) {
    verEl.textContent = shortVer;
    verEl.title = fullVer;
  }
  setText("rail-port", (window.location.hostname || "127.0.0.1") + ":" + (d.port || ""));
  setText("rail-sync", fmtTime(Date.now() / 1000));
  syncVisibleView();

  if (d.setup_required) {
    renderOnboardingModes();
    const obIn = document.getElementById("ob-ws-input");
    if (obIn && !obIn.value && d.workspace_root) obIn.value = d.workspace_root;
    return;
  }

  renderChromeAndBadges(d);
  renderActiveView(d);
}

let refreshInFlight = false;
let pollSkipTicks = 0;

async function refresh(manual) {
  if (uiLocked) return;
  if (!manual && refreshInFlight) return;
  refreshInFlight = true;
  try {
    const reqHeaders = (lastOverviewEtag && latestData) ? { "If-None-Match": lastOverviewEtag } : {};
    const r = await fetch("/_local/api/overview", {
      cache: "no-store",
      credentials: "same-origin",
      headers: reqHeaders
    });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    if (r.status === 304) {
      const nextEtag = r.headers.get("ETag");
      if (nextEtag) lastOverviewEtag = nextEtag;
      consecutiveFetchFailures = 0;
      pollSkipTicks = 0;
      if (isGatewayOffline) setConnectionState(false);
      if (manual) {
        showToast(tr().toastRefreshed);
        if (currentView === "hub") loadHubPresets(false);
        if (currentView === "memory") {
          if (memorySubTab === "memory" && !memLoading) loadMemory(false);
          else if (memorySubTab === "board" && !collabLoading) loadCollab(false);
        }
      }
      return;
    }
    if (!r.ok) {
      throw new Error("HTTP " + r.status);
    }
    const respEtag = r.headers.get("ETag");
    if (respEtag) lastOverviewEtag = respEtag;
    let data;
    try {
      data = await r.json();
    } catch (parseErr) {
      throw new Error(t("errors.invalid_json_response"));
    }
    consecutiveFetchFailures = 0;
    pollSkipTicks = 0;
    setConnectionState(false);
    render(data);
    if (manual) {
      showToast(tr().toastRefreshed);
      if (currentView === "hub") loadHubPresets(false);
      if (currentView === "memory") {
        if (memorySubTab === "memory" && !memLoading) loadMemory(false);
        else if (memorySubTab === "board" && !collabLoading) loadCollab(false);
      }
    }
  } catch (e) {
    consecutiveFetchFailures += 1;
    pollSkipTicks = Math.min(8, 2 ** Math.min(3, consecutiveFetchFailures));
    if (consecutiveFetchFailures >= 2 || manual) {
      setConnectionState(true);
    }
    if (manual) {
      showToast(t("toastRefreshErr", { msg: (e && e.message) ? e.message : t("errors.network_error") }));
    }
  } finally {
    refreshInFlight = false;
  }
}

// Folder Picker Controller
async function openFolderPicker(target, initialPath) {
  folderTarget = target;
  const L = tr();
  const fpTitles = {
    mount: L.fpTitleMount,
    "hub-cwd": L.fpTitleCwd,
    "trust-root": L.fpTitleTrust || L.fpTitleDefault,
    "skill-root": L.fpTitleSkill || L.fpTitleDefault,
    workspace: L.fpTitleWs,
    onboarding: L.fpTitleWs
  };
  setText("fp-title", fpTitles[target] || L.fpTitleDefault);
  setDlgErr("fp-err", "");
  document.getElementById("fp-filter-input").value = "";
  openModal("folder-dialog");
  const startPath = initialPath !== undefined
    ? initialPath
    : (target === "workspace" ? ((latestData && !latestData.hub_only && latestData.workspace_root) || "") : "");
  await loadFolderPath(startPath);
}

async function loadFolderPath(pathStr) {
  const L = tr();
  setDlgErr("fp-err", "");
  document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(L.fpLoading) + '</div>';
  try {
    const res = await apiPost("/_local/api/fs/browse", { path: pathStr || "" });
    fpState = {
      current: String(res.current || ""),
      parent: String(res.parent || ""),
      is_drives: !!res.is_drives,
      dirs: Array.isArray(res.dirs) ? res.dirs : []
    };
    document.getElementById("fp-path-input").value = fpState.current;
    setText("fp-up-btn", (!fpState.current || fpState.is_drives) ? L.fpDrives : L.fpUp);
    document.getElementById("fp-up-btn").disabled = !!fpState.is_drives && !fpState.current;
    document.getElementById("fp-select-btn").disabled = !!fpState.is_drives || !fpState.current;
    setText("fp-selected-preview", fpState.is_drives ? L.fpPickDriveHint : fpState.current);
    renderFolderList();
  } catch (e) {
    setDlgErr("fp-err", e.message);
    document.getElementById("fp-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

function renderFolderList() {
  const L = tr();
  const q = (document.getElementById("fp-filter-input").value || "").trim().toLowerCase();
  const dirs = fpState.dirs.filter(d => !q || String(d.name || "").toLowerCase().includes(q));
  const box = document.getElementById("fp-list");
  if (!dirs.length) {
    box.innerHTML = '<div class="empty">' + esc(L.fpEmpty) + '</div>';
    return;
  }
  box.innerHTML = dirs.map(d =>
    '<button type="button" class="fp-item" data-action="fp-enter" data-path="' + esc(d.path) + '">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>' +
      '<span class="fp-item-name">' + esc(d.name) + '</span>' +
      '<span class="fp-chev" aria-hidden="true">›</span>' +
    '</button>'
  ).join("");
}

async function selectCurrentFolder() {
  const chosen = fpState.current;
  if (!chosen || fpState.is_drives) return;
  if (folderTarget === "workspace") {
    try {
      const wasHubOnly = !!(latestData && latestData.hub_only);
      const payload = wasHubOnly
        ? { workspace_root: chosen, hub_only: false }
        : { workspace_root: chosen };
      await apiPost("/_local/api/config", payload);
      closeModal("folder-dialog");
      showToast(wasHubOnly ? tr().toastHubOnlyAttached : tr().toastWsUpdated);
      await refresh(false);
    } catch (e) { setDlgErr("fp-err", e.message); }
  } else if (folderTarget === "onboarding") {
    document.getElementById("ob-ws-input").value = chosen;
    closeModal("folder-dialog");
  } else if (folderTarget === "mount") {
    document.getElementById("mdlg-path").value = chosen;
    const aliasEl = document.getElementById("mdlg-alias");
    if (!aliasEl.value.trim()) {
      const base = chosen.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "";
      aliasEl.value = base.toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24);
    }
    closeModal("folder-dialog");
  } else if (folderTarget === "hub-cwd") {
    document.getElementById("ha-cwd").value = chosen;
    closeModal("folder-dialog");
  } else if (folderTarget === "trust-root") {
    const inp = document.getElementById("ws-trust-input");
    if (inp) {
      inp.value = chosen;
      try { inp.focus(); } catch (e) {}
    }
    closeModal("folder-dialog");
  } else if (folderTarget === "skill-root") {
    const inp = document.getElementById("ws-skill-custom-input");
    if (inp) {
      inp.value = chosen;
      try { inp.focus(); } catch (e) {}
    }
    closeModal("folder-dialog");
  } else if (folderTarget === "collab-repo") {
    try {
      const res = await apiPost("/_local/api/collab/dag/batch", {
        mode: "save_prefs",
        default_repo: chosen
      });
      if (res.prefs) cwPrefs = res.prefs;
      if (Array.isArray(res.repos)) cwRepos = res.repos;
      closeModal("folder-dialog");
      lastSig.cwCanvas = "";
      renderCollabWorkbench();
      const C = tr().cw || {};
      showToast((C.toastRepoSelected || "Selected Git repository: ") + (chosen.split(/[\\/]/).pop() || chosen));
    } catch (e) {
      setDlgErr("fp-err", e.message);
    }
  } else if (folderTarget === "collab-dlg-repo") {
    try {
      const res = await apiPost("/_local/api/collab/dag/batch", {
        mode: "save_prefs",
        default_repo: chosen
      });
      if (res.prefs) cwPrefs = res.prefs;
      if (Array.isArray(res.repos)) cwRepos = res.repos;
      closeModal("folder-dialog");
      populateCwRepoSelect(document.getElementById("cbd-repo-sel"), (res.prefs && res.prefs.default_repo) || chosen);
      lastSig.cwCanvas = "";
      renderCollabWorkbench();
    } catch (e) {
      setDlgErr("fp-err", e.message);
    }
  }
}

// Hub Discover Controller
async function openHubDiscover() {
  const L = tr();
  setDlgErr("hd-err", "");
  discoveredSources = [];
  document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdScanning) + '</div>';
  openModal("hub-discover-dialog");
  try {
    const res = await apiPost("/_local/api/hub/discover", {});
    const list = Array.isArray(res) ? res : (res.sources || res.discovered || []);
    discoveredSources = list.filter(g => g && Array.isArray(g.servers) && g.servers.length > 0);
    if (!discoveredSources.length) {
      document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(L.hdEmpty) + '</div>';
      return;
    }
    document.getElementById("hd-list").innerHTML = discoveredSources.map((g, gi) =>
      '<div class="disc-group">' +
        '<div class="disc-source"><span>' + esc(g.source || "Local Client") + '</span><span class="mono" style="font-weight:400;color:var(--muted);font-size:0.74rem">' + esc(g.path || "") + '</span></div>' +
        g.servers.map((s, si) => {
          const added = !!s.already_added;
          const isHttp = (s.transport === "http") || (!s.command && !!s.url);
          const cmdStr = isHttp
            ? String(s.url || "")
            : [s.command || "", ...(Array.isArray(s.args) ? s.args : [])].filter(Boolean).join(" ");
          const keys = Array.isArray(s.env_keys) ? s.env_keys : [];
          const hdrKeys = Array.isArray(s.header_keys) ? s.header_keys : [];
          return '<label class="disc-row">' +
            '<input type="checkbox" data-disc-pick="' + gi + ':' + si + '"' + (added ? ' disabled' : ' checked') + ' style="margin-top:3px">' +
            '<div class="disc-info">' +
              '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><strong>' + esc(s.name) + '</strong>' +
              (isHttp ? '<span class="pill">HTTP</span>' : '') +
              (added ? '<span class="pill ok">' + esc(L.hdAlready) + '</span>' : '') + '</div>' +
              '<div class="mono" style="font-size:0.75rem;color:var(--muted);word-break:break-all">' + esc(cmdStr) + '</div>' +
              ((keys.length || hdrKeys.length)
                ? '<div class="chip-row">' +
                  keys.map(k => '<span class="chip">ENV: ' + esc(k) + '</span>').join("") +
                  hdrKeys.map(k => '<span class="chip">HDR: ' + esc(k) + '</span>').join("") +
                  '</div>'
                : '') +
            '</div>' +
          '</label>';
        }).join("") +
      '</div>'
    ).join("");
  } catch (e) {
    setDlgErr("hd-err", e.message);
    document.getElementById("hd-list").innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
  }
}

async function doHubImport() {
  setDlgErr("hd-err", "");
  const picks = Array.from(document.querySelectorAll('[data-disc-pick]:checked:not(:disabled)'));
  if (!picks.length) {
    setDlgErr("hd-err", tr().hdNeedPick);
    return;
  }
  const bySource = new Map();
  picks.forEach(cb => {
    const [gi, si] = cb.dataset.discPick.split(":").map(Number);
    const g = discoveredSources[gi];
    const s = g && g.servers && g.servers[si];
    if (!g || !s) return;
    if (!bySource.has(g.path)) bySource.set(g.path, []);
    bySource.get(g.path).push(s.name);
  });
  let totalImported = 0;
  let totalSkipped = 0;
  try {
    for (const [source_path, names] of bySource.entries()) {
      const res = await apiPost("/_local/api/hub/import", { source_path, names, mode: hdImportMode });
      const impCount = Array.isArray(res && res.imported) ? res.imported.length : names.length;
      const skCount = Array.isArray(res && res.skipped) ? res.skipped.length : 0;
      totalImported += impCount;
      totalSkipped += skCount;
    }
    closeModal("hub-discover-dialog");
    showToast(totalSkipped > 0
      ? t("toastHubImportedPartial", { n: totalImported, skipped: totalSkipped })
      : t("toastHubImported", { n: totalImported }));
    refresh(false);
    loadHubPresets(false);
    setTimeout(() => refresh(false), 3000);
  } catch (e) {
    setDlgErr("hd-err", e.message);
  }
}

function parseSimpleArgs(raw) {
  const s = String(raw || "").trim();
  if (!s) return [];
  if (s.includes("\n")) return s.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(s)) !== null) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

function formatArgsForInput(args) {
  if (!Array.isArray(args) || !args.length) return "";
  return args.map(a => {
    const s = String(a ?? "");
    if (!s || /[\s"']/.test(s)) return '"' + s.replace(/"/g, '\\"') + '"';
    return s;
  }).join(" ");
}

function isPrivateLanHttpUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return false;
  let u;
  try { u = new URL(s); } catch (e) { return false; }
  if (u.protocol !== "http:") return false;
  let host = String(u.hostname || "").toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (!host) return false;
  // Loopback and Tailscale have first-class allow policies without LAN HTTP opt-in
  if (host === "localhost" || host === "::1" || host.endsWith(".localhost") || host.endsWith(".ts.net")) return false;
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const a = Number(ipv4[1]), b = Number(ipv4[2]);
    if (a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // Tailscale CGNAT
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }
  if (host.includes(":")) {
    return host.startsWith("fc") || host.startsWith("fd");
  }
  if (host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".internal") || host.endsWith(".home.arpa")) {
    return true;
  }
  // Single-label intranet hostnames (e.g. http://nas:8787/mcp)
  return !host.includes(".");
}

function syncLanHttpToggle(forceShow) {
  const urlEl = document.getElementById("ha-url");
  const wrap = document.getElementById("ha-lan-http-wrap");
  const cb = document.getElementById("ha-allow-priv-http");
  if (!urlEl || !wrap || !cb) return;
  const show = !!forceShow || isPrivateLanHttpUrl(urlEl.value);
  wrap.hidden = !show;
  if (!show) cb.checked = false;
}

function setHaTransport(next) {
  haTransport = next === "http" ? "http" : "stdio";
  document.querySelectorAll("[data-ha-transport]").forEach(b =>
    b.setAttribute("aria-pressed", String(b.dataset.haTransport === haTransport))
  );
  const pStdio = document.getElementById("ha-panel-stdio");
  const pHttp = document.getElementById("ha-panel-http");
  if (pStdio) pStdio.hidden = haTransport !== "stdio";
  if (pHttp) pHttp.hidden = haTransport !== "http";
  if (haTransport === "http") syncLanHttpToggle(haEditingForceLanHttp);
}

function setHaTab(next) {
  haTab = next === "json" ? "json" : "form";
  document.querySelectorAll("[data-ha-tab]").forEach(b =>
    b.setAttribute("aria-pressed", String(b.dataset.haTab === haTab))
  );
  const pForm = document.getElementById("ha-panel-form");
  const pJson = document.getElementById("ha-panel-json");
  if (pForm) pForm.hidden = haTab !== "form";
  if (pJson) pJson.hidden = haTab !== "json";
  setDlgErr("ha-err", "");
}

function openHubAdd(opts) {
  const L = tr();
  const initTransport = (opts && opts.transport === "http") ? "http" : "stdio";
  const scenario = (opts && opts.scenario) ? String(opts.scenario) : "";
  haEditingName = "";
  haEditingEnabled = true;
  haEditingForceLanHttp = false;
  setDlgErr("ha-err", "");
  setText("ha-title", L.haTitle);
  const tabSeg = document.getElementById("ha-tab-seg");
  if (tabSeg) tabSeg.hidden = false;
  setHaTab("form");
  setHaTransport(initTransport);
  const nameEl = document.getElementById("ha-name");
  nameEl.value = "";
  nameEl.disabled = false;
  document.getElementById("ha-cmd").value = "";
  document.getElementById("ha-args").value = "";
  document.getElementById("ha-cwd").value = "";
  document.getElementById("ha-env").value = "";
  document.getElementById("ha-clear-env").checked = false;
  document.getElementById("ha-env-hint").hidden = true;
  document.getElementById("ha-clear-env-wrap").hidden = true;
  const urlEl = document.getElementById("ha-url");
  urlEl.value = "";
  if (scenario === "remote") {
    urlEl.placeholder = "https://mcp.example.com/mcp";
  } else if (scenario === "federation") {
    urlEl.placeholder = "http://100.x.y.z:8787/mcp";
  } else if (L.haUrlPh) {
    urlEl.placeholder = L.haUrlPh;
  }
  document.getElementById("ha-url-hint").hidden = true;
  document.getElementById("ha-allow-priv-http").checked = false;
  document.getElementById("ha-lan-http-wrap").hidden = true;
  document.getElementById("ha-headers").value = "";
  document.getElementById("ha-clear-headers").checked = false;
  document.getElementById("ha-headers-hint").hidden = true;
  document.getElementById("ha-clear-headers-wrap").hidden = true;
  document.getElementById("ha-edit-oauth-row").hidden = true;
  document.getElementById("ha-json").value = "";
  document.getElementById("ha-mode").value = "catalog";
  document.getElementById("ha-ro").checked = false;
  openModal("hub-add-dialog");
  requestAnimationFrame(() => { if (!nameEl.disabled) nameEl.focus(); });
}

function openHubEdit(name) {
  const L = tr();
  const hub = normalizeHub(latestData);
  const srv = hub.servers.find(s => s && s.name === name);
  if (!srv) return;
  const isHttp = (srv.transport === "http") || (!srv.command && !!srv.url);
  haEditingName = srv.name;
  haEditingEnabled = srv.enabled !== false;
  haEditingForceLanHttp = isHttp && !!srv.allow_private_http;
  setDlgErr("ha-err", "");
  setText("ha-title", t("haEditTitle", { name: srv.name }));
  const tabSeg = document.getElementById("ha-tab-seg");
  if (tabSeg) tabSeg.hidden = true;
  setHaTab("form");
  setHaTransport(isHttp ? "http" : "stdio");

  const nameEl = document.getElementById("ha-name");
  nameEl.value = srv.name;
  nameEl.disabled = true;

  document.getElementById("ha-cmd").value = srv.command || "";
  document.getElementById("ha-args").value = formatArgsForInput(srv.args);
  document.getElementById("ha-cwd").value = srv.cwd || "";
  document.getElementById("ha-env").value = "";
  document.getElementById("ha-clear-env").checked = false;
  const envKeys = Array.isArray(srv.env_keys) ? srv.env_keys : [];
  const envHint = document.getElementById("ha-env-hint");
  const clearEnvWrap = document.getElementById("ha-clear-env-wrap");
  if (envKeys.length) {
    envHint.textContent = t("haPreserveSecretHint", { keys: envKeys.join(", ") });
    envHint.hidden = false;
    clearEnvWrap.hidden = false;
  } else {
    envHint.hidden = true;
    clearEnvWrap.hidden = true;
  }

  const urlEl = document.getElementById("ha-url");
  urlEl.value = srv.url || "";
  if (L.haUrlPh) urlEl.placeholder = L.haUrlPh;
  document.getElementById("ha-url-hint").hidden = !srv.url_has_redacted_query;
  document.getElementById("ha-allow-priv-http").checked = !!srv.allow_private_http;
  syncLanHttpToggle(haEditingForceLanHttp);
  document.getElementById("ha-headers").value = "";
  document.getElementById("ha-clear-headers").checked = false;
  const hdrKeys = Array.isArray(srv.header_keys) ? srv.header_keys : [];
  const hdrHint = document.getElementById("ha-headers-hint");
  const clearHdrWrap = document.getElementById("ha-clear-headers-wrap");
  if (hdrKeys.length) {
    hdrHint.textContent = t("haPreserveSecretHint", { keys: hdrKeys.join(", ") });
    hdrHint.hidden = false;
    clearHdrWrap.hidden = false;
  } else {
    hdrHint.hidden = true;
    clearHdrWrap.hidden = true;
  }

  const oauthRow = document.getElementById("ha-edit-oauth-row");
  const oauthPill = document.getElementById("ha-edit-oauth-status");
  const oauthBtn = document.getElementById("ha-edit-oauth-btn");
  const oauthClearBtn = document.getElementById("ha-edit-oauth-clear-btn");
  if (isHttp) {
    const connected = !!srv.oauth_connected;
    const errLower = String(srv.last_error || "").toLowerCase();
    const needsAuth = !connected && (!!srv.auth_required || errLower.includes("oauth") || errLower.includes("401") || errLower.includes("unauthorized"));
    oauthPill.className = "pill" + (connected ? " ok" : (needsAuth ? " warn" : ""));
    oauthPill.textContent = connected ? L.hubOAuthConnected : (needsAuth ? L.hubOAuthNeeded : L.hubOAuthNotConnected);
    oauthBtn.dataset.name = srv.name;
    oauthBtn.textContent = connected ? L.hubOAuthReauth : L.hubOAuthSignIn;
    oauthClearBtn.dataset.name = srv.name;
    oauthClearBtn.textContent = L.hubOAuthClear;
    oauthClearBtn.hidden = !connected;
    oauthRow.hidden = false;
  } else {
    oauthRow.hidden = true;
  }

  document.getElementById("ha-mode").value = srv.mode === "catalog" ? "catalog" : "direct";
  document.getElementById("ha-ro").checked = !!srv.read_only;
  openModal("hub-add-dialog");
}

async function startHubOAuth(name, triggerEl) {
  const L = tr();
  if (!name) return;
  const popup = window.open("", "_blank");
  if (popup) {
    try { popup.opener = null; } catch (e) {}
  }
  if (triggerEl) triggerEl.disabled = true;
  try {
    const res = await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/oauth/start", {});
    const authUrl = String((res && (res.authorize_url || res.authorization_url)) || "").trim();
    if (!authUrl || !(authUrl.startsWith("https://") || authUrl.startsWith("http://"))) {
      if (popup && !popup.closed) { try { popup.close(); } catch (e) {} }
      throw new Error("Invalid OAuth authorization URL returned by gateway");
    }
    pendingOAuthServer = name;
    pendingOAuthUrl = authUrl;
    pendingOAuthStartedAt = Date.now();
    const port = (latestData && latestData.port) || 8787;

    if (popup && !popup.closed) {
      try {
        popup.location.href = authUrl;
      } catch (e) {
        try { popup.close(); } catch (_e) {}
      }
      closeModal("hub-add-dialog");
      showToast(uiAccessMode === "lan" ? t("hubOAuthLanNote", { port }) : t("toastHubOAuthStarted", { name }));
    } else {
      closeModal("hub-add-dialog");
      const urlIn = document.getElementById("hol-url-input");
      const openLink = document.getElementById("hol-open-link");
      const lanNote = document.getElementById("hol-lan-note");
      if (urlIn) urlIn.value = authUrl;
      if (openLink) openLink.href = authUrl;
      if (lanNote) {
        if (uiAccessMode === "lan") {
          lanNote.textContent = t("hubOAuthLanNote", { port });
          lanNote.hidden = false;
        } else {
          lanNote.hidden = true;
        }
      }
      openModal("hub-oauth-link-dialog");
    }
    setTimeout(() => { if (!uiLocked && pendingOAuthServer === name) refresh(false); }, 3000);
    setTimeout(() => { if (!uiLocked && pendingOAuthServer === name) refresh(false); }, 8000);
  } catch (e) {
    if (popup && !popup.closed) { try { popup.close(); } catch (_e) {} }
    showToast(t("toastErr", { msg: e.message }));
  } finally {
    if (triggerEl) triggerEl.disabled = false;
  }
}

function clearHubOAuth(name) {
  const L = tr();
  if (!name) return;
  openConfirm(t("hubOAuthClearConfirmTitle", { name }), L.hubOAuthClearConfirmDesc, L.hubOAuthClear, async () => {
    await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/oauth/clear", {});
    closeModal("hub-add-dialog");
    if (pendingOAuthServer === name) {
      pendingOAuthServer = "";
      pendingOAuthStartedAt = 0;
    }
    showToast(t("toastHubOAuthCleared", { name }));
    refresh(false);
  });
}

async function doHubUpsert() {
  const L = tr();
  setDlgErr("ha-err", "");
  const mode = document.getElementById("ha-mode").value === "catalog" ? "catalog" : "direct";
  const read_only = !!document.getElementById("ha-ro").checked;
  const isEditing = !!haEditingName;

  let payload;
  if (haTab === "form") {
    const name = document.getElementById("ha-name").value.trim();
    if (haTransport === "http") {
      const url = document.getElementById("ha-url").value.trim();
      if (!name || !/^https?:\/\/\S+/i.test(url)) { setDlgErr("ha-err", L.haNeedNameUrl); return; }
      const headers = {};
      const hdrLines = document.getElementById("ha-headers").value.split(/\r?\n/);
      for (let i = 0; i < hdrLines.length; i++) {
        const line = hdrLines[i].trim();
        if (!line) continue;
        const idx = line.indexOf(":");
        if (idx <= 0) { setDlgErr("ha-err", t("haBadHeaderLine", { n: i + 1 })); return; }
        const hk = line.slice(0, idx).trim();
        const hv = line.slice(idx + 1).trim();
        if (!hk) { setDlgErr("ha-err", t("haBadHeaderLine", { n: i + 1 })); return; }
        headers[hk] = hv;
      }
      const clearHeaders = isEditing && !!document.getElementById("ha-clear-headers").checked;
      const allowPrivHttp = !document.getElementById("ha-lan-http-wrap").hidden && !!document.getElementById("ha-allow-priv-http").checked;
      payload = {
        name,
        transport: "http",
        url,
        headers,
        allow_private_http: allowPrivHttp,
        preserve_existing_headers: isEditing ? !clearHeaders : false,
        mode,
        read_only,
        enabled: isEditing ? haEditingEnabled : true
      };
    } else {
      const command = document.getElementById("ha-cmd").value.trim();
      if (!name || !command) { setDlgErr("ha-err", L.haNeedNameCmd); return; }
      const args = parseSimpleArgs(document.getElementById("ha-args").value);
      const cwd = document.getElementById("ha-cwd").value.trim();
      const env = {};
      const envLines = document.getElementById("ha-env").value.split(/\r?\n/);
      for (let i = 0; i < envLines.length; i++) {
        const line = envLines[i].trim();
        if (!line) continue;
        const idx = line.indexOf("=");
        if (idx <= 0) { setDlgErr("ha-err", t("haBadEnvLine", { n: i + 1 })); return; }
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (!k) { setDlgErr("ha-err", t("haBadEnvLine", { n: i + 1 })); return; }
        env[k] = v;
      }
      const clearEnv = isEditing && !!document.getElementById("ha-clear-env").checked;
      payload = {
        name,
        transport: "stdio",
        command,
        args,
        cwd,
        env,
        preserve_existing_env: isEditing ? !clearEnv : false,
        mode,
        read_only,
        enabled: isEditing ? haEditingEnabled : true
      };
    }
  } else {
    const rawJson = (document.getElementById("ha-json").value || "").trim();
    if (!rawJson) { setDlgErr("ha-err", L.haBadJson); return; }
    payload = { raw_json: rawJson, mode, read_only };
  }

  try {
    await apiPost("/_local/api/hub/upsert", payload);
    closeModal("hub-add-dialog");
    showToast(L.toastHubUpdated);
    refresh(false);
    loadHubPresets(false);
    setTimeout(() => { if (!uiLocked) refresh(false); }, 1800);
  } catch (e) {
    setDlgErr("ha-err", e.message);
  }
}

function renderDiffTextHtml(diffText) {
  return String(diffText || "").split(/\r?\n/).map(line => {
    let cls = "diff-line";
    if (line.startsWith("+") && !line.startsWith("+++")) cls += " diff-add";
    else if (line.startsWith("-") && !line.startsWith("---")) cls += " diff-del";
    else if (line.startsWith("@@")) cls += " diff-hunk";
    return '<div class="' + cls + '">' + esc(line || " ") + '</div>';
  }).join("");
}

async function openCheckpointDiff(cpId) {
  const L = tr();
  activeDiffCpId = cpId;
  setText("diff-title", L.diffTitle);
  const restBtn = document.getElementById("diff-restore-btn");
  if (restBtn) restBtn.hidden = false;
  setDlgErr("diff-err", "");
  setText("diff-sub", cpId);
  document.getElementById("diff-content").innerHTML = '<div style="color:var(--muted)">' + esc(L.diffLoading) + '</div>';
  openModal("diff-dialog");
  try {
    const res = await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/diff", {});
    const diffs = Array.isArray(res.diffs) ? res.diffs : [];
    const box = document.getElementById("diff-content");
    if (diffs.length) {
      box.innerHTML = diffs.map(item =>
        '<div class="diff-file-hdr">' + esc(item.path || "") + (item.status ? (' (' + esc(item.status) + ')') : '') + '</div>' +
        (item.diff ? renderDiffTextHtml(item.diff) : '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>')
      ).join("");
    } else if (res.diff) {
      box.innerHTML = renderDiffTextHtml(res.diff);
    } else {
      box.innerHTML = '<div style="color:var(--muted)">' + esc(L.diffEmpty) + '</div>';
    }
  } catch (e) {
    setDlgErr("diff-err", e.message);
    document.getElementById("diff-content").innerHTML = "";
  }
}

async function triggerCheckpointRestore(cpId) {
  const L = tr();
  openConfirm(L.cpRestoreConfirmTitle, L.cpRestoreConfirmDesc, L.cpRestoreBtn, async () => {
    await apiPost("/_local/api/checkpoints/" + encodeURIComponent(cpId) + "/restore", {});
    closeModal("diff-dialog");
    showToast(L.toastRestored);
    refresh(false);
  });
}

let connectTab = "web";
function buildConnectSnippet(tab) {
  const L = tr();
  const url = (latestData && (latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp"))) || "http://127.0.0.1:8787/mcp";
  if (tab === "web") {
    return L.connectWebLine1 + "\nURL: " + url + "\n" + L.connectWebLine2;
  }
  if (tab === "cli") {
    return 'claude mcp add --transport http gembridge "' + url + '" \\\n  --header "Authorization: Bearer <YOUR_GATEWAY_TOKEN>"';
  }
  if (tab === "codex") {
    return '# ~/.codex/config.toml\n[mcp_servers.gembridge]\nurl = "' + url + '"\nhttp_headers = { "Authorization" = "Bearer <YOUR_GATEWAY_TOKEN>" }';
  }
  if (tab === "opencode") {
    return JSON.stringify({
      "$schema": "https://opencode.ai/config.json",
      mcp: {
        gembridge: {
          type: "remote",
          url: url,
          enabled: true,
          headers: {
            Authorization: "Bearer <YOUR_GATEWAY_TOKEN>"
          }
        }
      }
    }, null, 2);
  }
  return JSON.stringify({
    mcpServers: {
      gembridge: {
        url: url,
        headers: {
          Authorization: "Bearer <YOUR_GATEWAY_TOKEN>"
        }
      }
    }
  }, null, 2);
}

function renderConnectSnippet() {
  const pre = document.getElementById("connect-snippet");
  if (!pre) return;
  const nextText = buildConnectSnippet(connectTab);
  const sig = currentLang + "|" + connectTab + "|" + nextText;
  if (sig === lastSig.snippet) return;
  lastSig.snippet = sig;
  document.querySelectorAll("[data-conn-tab]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.connTab === connectTab));
  });
  pre.textContent = nextText;
}

let activeJobLogId = "";
let jobLogTimer = null;

function stopJobLogPoll() {
  if (jobLogTimer) { clearInterval(jobLogTimer); jobLogTimer = null; }
}

async function fetchJobLogOnce(jid, initial) {
  const L = tr();
  const pre = document.getElementById("job-log-pre");
  const meta = document.getElementById("job-log-meta");
  const cmdEl = document.getElementById("job-log-cmd");
  const cancelBtn = document.getElementById("job-log-cancel");
  try {
    const r = await fetch("/_local/api/jobs/" + encodeURIComponent(jid) + "/output", { cache: "no-store", credentials: "same-origin" });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok || d.ok === false || !d.job) {
      throw new Error(resolveApiError(d, r.status));
    }
    const j = d.job;
    setDlgErr("job-log-err", "");
    setText("job-log-sub", jid + (j.cwd ? (" · " + j.cwd) : ""));
    const active = j.status === "running" || j.status === "queued";
    cancelBtn.hidden = !active;
    meta.innerHTML = statusPillHtml(j.status, j.exit_code) +
      '<span class="pill mono">' + esc(j.tool || "-") + '</span>' +
      (j.elapsed_sec !== undefined && j.elapsed_sec !== null ? '<span class="pill mono">' + esc(j.elapsed_sec + "s") + '</span>' : '');
    const argStr = Array.isArray(j.args) && j.args.length ? (j.tool + " " + j.args.join(" ")) : "";
    cmdEl.hidden = !argStr;
    cmdEl.textContent = argStr;
    const combined = [j.stdout, j.stderr ? ("--- stderr ---\n" + j.stderr) : "", j.error ? ("--- error ---\n" + j.error) : ""].filter(Boolean).join("\n");
    const nextText = combined || L.jobLogEmpty;
    const atBottom = initial || (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 36;
    if (pre.textContent !== nextText) {
      pre.textContent = nextText;
      if (atBottom) pre.scrollTop = pre.scrollHeight;
    }
    if (!active) stopJobLogPoll();
  } catch (e) {
    setDlgErr("job-log-err", e.message);
    stopJobLogPoll();
  }
}

async function openJobLog(jid) {
  const L = tr();
  activeJobLogId = jid;
  stopJobLogPoll();
  setText("job-log-title", L.jobLogTitle);
  setText("job-log-sub", jid);
  document.getElementById("job-log-meta").innerHTML = "";
  document.getElementById("job-log-cmd").hidden = true;
  document.getElementById("job-log-cancel").hidden = true;
  setDlgErr("job-log-err", "");
  document.getElementById("job-log-pre").textContent = L.jobLogLoading;
  openModal("job-log-dialog");
  await fetchJobLogOnce(jid, true);
  const dlg = document.getElementById("job-log-dialog");
  if (dlg && dlg.open && !document.getElementById("job-log-cancel").hidden) {
    jobLogTimer = setInterval(() => {
      if (!dlg.open || activeJobLogId !== jid) { stopJobLogPoll(); return; }
      fetchJobLogOnce(jid, false);
    }, 1500);
  }
}
document.getElementById("job-log-dialog").addEventListener("close", () => {
  stopJobLogPoll();
  activeJobLogId = "";
});

// OAuth Grant Alias Dialog Controller
function openGrantAliasDialog(familyId, currentAlias, clientName) {
  const L = tr();
  activeGrantFamilyId = String(familyId || "");
  setDlgErr("ga-err", "");
  setText("ga-title", L.grantAliasTitle);
  const subParts = [clientName || "MCP Client", activeGrantFamilyId ? ("(" + activeGrantFamilyId.slice(0, 12) + ")") : ""].filter(Boolean).join(" ");
  setText("ga-sub", L.grantAliasSub + (subParts ? (" " + subParts) : ""));
  const inp = document.getElementById("ga-alias-input");
  if (inp) inp.value = String(currentAlias || "");
  openModal("grant-alias-dialog");
  if (inp) setTimeout(() => { inp.focus(); inp.select(); }, 20);
}

async function saveGrantAlias() {
  if (!activeGrantFamilyId) return;
  const L = tr();
  setDlgErr("ga-err", "");
  const inp = document.getElementById("ga-alias-input");
  const alias = inp ? inp.value.trim() : "";
  try {
    await apiPost("/_local/api/oauth/grants/" + encodeURIComponent(activeGrantFamilyId) + "/alias", { alias });
    closeModal("grant-alias-dialog");
    showToast(L.toastGrantAliasSaved);
    refresh(false);
  } catch (e) {
    setDlgErr("ga-err", e.message);
  }
}

// Memory & Multi-Client Collab Board Controller
function isBuiltinMemoryEnabled(d) {
  if (!d) return true;
  if (typeof d.builtin_memory_enabled === "boolean") return d.builtin_memory_enabled;
  if (d.memory_summary && typeof d.memory_summary.enabled === "boolean") return d.memory_summary.enabled;
  return true;
}

function getExternalMemoryServers(d) {
  const list = d && d.memory_summary && Array.isArray(d.memory_summary.external_memory_servers)
    ? d.memory_summary.external_memory_servers
    : [];
  return list.map(x => String(x || "").trim()).filter(Boolean);
}

function normalizeScopeName(s) {
  if (typeof s === "string") return s.trim();
  if (s && typeof s === "object") return String(s.scope || s.name || s.id || "").trim();
  return "";
}

function normalizeThreadItem(t) {
  if (typeof t === "string") return { id: t.trim(), count: null };
  if (t && typeof t === "object") {
    const id = String(t.thread_id || t.id || t.name || "").trim();
    const count = (typeof t.count === "number")
      ? t.count
      : ((typeof t.post_count === "number") ? t.post_count : null);
    return { id, count };
  }
  return { id: "", count: null };
}

function updateScopeOptions(scopes) {
  const L = tr();
  const sel = document.getElementById("mem-filter-scope");
  const dl = document.getElementById("mem-scope-datalist");
  const seen = new Set(["global"]);
  (Array.isArray(scopes) ? scopes : []).forEach(s => {
    const name = normalizeScopeName(s);
    if (name) seen.add(name);
  });
  memItems.forEach(it => {
    const sc = String(it.scope || "").trim();
    if (sc) seen.add(sc);
  });
  collabPosts.forEach(p => {
    const sc = String(p.scope || "").trim();
    if (sc) seen.add(sc);
  });
  const ordered = ["global", ...Array.from(seen).filter(x => x !== "global").sort()];

  if (sel) {
    const prev = sel.value;
    if (prev && !seen.has(prev)) ordered.push(prev);
    sel.innerHTML = '<option value="" id="mem-scope-opt-all">' + esc(L.memScopeAll) + '</option>' +
      ordered.map(sc => '<option value="' + esc(sc) + '">' + esc(sc) + '</option>').join("");
    sel.value = prev;
  }
  if (dl) {
    dl.innerHTML = ordered.map(sc => '<option value="' + esc(sc) + '"></option>').join("");
  }
}

function updateThreadDatalist(threads) {
  const dl = document.getElementById("collab-thread-datalist");
  if (!dl) return;
  const seen = new Set(["default"]);
  (Array.isArray(threads) ? threads : []).forEach(t => {
    const norm = normalizeThreadItem(t);
    if (norm.id) seen.add(norm.id);
  });
  collabPosts.forEach(p => {
    const tid = String(p.thread_id || "").trim();
    if (tid) seen.add(tid);
  });
  const ordered = ["default", ...Array.from(seen).filter(x => x !== "default").sort()];
  dl.innerHTML = ordered.map(tid => '<option value="' + esc(tid) + '"></option>').join("");
}

function syncMemorySubTabUI() {
  document.querySelectorAll("[data-mem-tab]").forEach(b => {
    b.setAttribute("aria-pressed", String(b.dataset.memTab === memorySubTab));
  });
  const pMem = document.getElementById("mem-panel-memory");
  const pBoard = document.getElementById("mem-panel-board");
  if (pMem) pMem.hidden = memorySubTab !== "memory";
  if (pBoard) pBoard.hidden = memorySubTab !== "board";
}

function setMemorySubTab(tab) {
  memorySubTab = (tab === "board") ? "board" : "memory";
  try { localStorage.setItem("gembridge-mem-tab", memorySubTab); } catch (e) {}
  syncMemorySubTabUI();
  ensureMemoryViewLoaded();
}

function updateMemoryBadgesFromState() {
  const L = tr();
  const ms = (latestData && latestData.memory_summary) || {};
  const total = Number(ms.total ?? memItems.length) || 0;
  const pinned = Number(ms.pinned_count) || 0;
  const leases = collabLoaded ? collabLeases.length : (Number(ms.active_leases) || 0);
  const threads = Number(ms.threads_count) || 0;
  const boardCount = collabLoaded ? collabPosts.length : (Number(ms.board_max_seq) || 0);

  const navBadge = document.getElementById("nav-badge-memory");
  if (navBadge) {
    const navTot = total + leases;
    navBadge.hidden = navTot === 0;
    navBadge.textContent = String(navTot);
  }
  const memTabBadge = document.getElementById("mem-tab-memory-badge");
  if (memTabBadge) {
    memTabBadge.hidden = total === 0;
    memTabBadge.textContent = String(total);
  }
  const boardTabBadge = document.getElementById("mem-tab-board-badge");
  if (boardTabBadge) {
    if (leases > 0) {
      boardTabBadge.hidden = false;
      boardTabBadge.className = "seg-badge warn";
      boardTabBadge.textContent = String(leases) + " " + L.collabLeaseUnit;
    } else if (boardCount > 0) {
      boardTabBadge.hidden = false;
      boardTabBadge.className = "seg-badge";
      boardTabBadge.textContent = String(boardCount);
    } else {
      boardTabBadge.hidden = true;
    }
  }
  setText("mem-summary-meta", leases > 0
    ? t("memSummaryTextWithLeases", { tot: total, pin: pinned, threads, leases })
    : t("memSummaryText", { tot: total, pin: pinned, threads }));
}

function renderMemorySummary(d) {
  const L = tr();
  const enabled = isBuiltinMemoryEnabled(d);
  const extSrvs = getExternalMemoryServers(d);
  const sw = document.getElementById("mem-enabled-switch");
  if (sw) sw.setAttribute("aria-checked", String(enabled));
  const banner = document.getElementById("mem-disabled-banner");
  if (banner) {
    banner.hidden = enabled;
    setText("mem-disabled-note", extSrvs.length ? t("memDisabledExtNote", { srvs: extSrvs.join(", ") }) : L.memDisabledNote);
  }
  const conflictBanner = document.getElementById("mem-ext-conflict-banner");
  if (conflictBanner) {
    const showConflict = enabled && extSrvs.length > 0;
    conflictBanner.hidden = !showConflict;
    if (showConflict) {
      setText("mem-ext-conflict-note", t("memExtConflictNote", { srvs: extSrvs.join(", ") }));
    }
  }

  updateMemoryBadgesFromState();

  const summarySig = JSON.stringify((d && d.memory_summary) || null) + "|" + String(enabled);
  if (summarySig !== lastMemSummarySig) {
    lastMemSummarySig = summarySig;
    memStale = true;
    collabStale = true;
    lastSig.memList = "";
    renderMemoryList();
  }
  if (currentView === "memory") {
    ensureMemoryViewLoaded();
  }
}

function ensureMemoryViewLoaded() {
  if (currentView !== "memory") return;
  if (memorySubTab === "memory") {
    if ((!memLoaded || memStale) && !memLoading) loadMemory(false);
  } else {
    if ((!collabLoaded || collabStale) && !collabLoading) loadCollab(false);
  }
}

async function loadMemory(showErrToast) {
  const reqId = ++memReqSeq;
  memLoading = true;
  memError = "";
  if (!memLoaded) {
    lastSig.memList = "";
    renderMemoryList();
  }
  try {
    const params = new URLSearchParams();
    const qEl = document.getElementById("mem-search");
    const scEl = document.getElementById("mem-filter-scope");
    const kdEl = document.getElementById("mem-filter-kind");
    const pinEl = document.getElementById("mem-filter-pinned");
    const q = qEl ? qEl.value.trim() : "";
    const sc = scEl ? scEl.value : "";
    const kd = kdEl ? kdEl.value : "";
    const pinned = !!(pinEl && pinEl.checked);
    if (q) params.set("q", q);
    if (sc) params.set("scope", sc);
    if (kd) params.set("kind", kd);
    if (pinned) params.set("pinned", "true");
    params.set("limit", "100");

    const r = await fetch("/_local/api/memory?" + params.toString(), { cache: "no-store", credentials: "same-origin" });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (reqId !== memReqSeq) return;
    if (!r.ok || data.ok === false) {
      throw new Error(resolveApiError(data, r.status));
    }
    memItems = Array.isArray(data.items) ? data.items : [];
    memScopes = Array.isArray(data.scopes) ? data.scopes : [];
    memStats = (data.stats && typeof data.stats === "object") ? data.stats : {};
    memLoaded = true;
    memStale = false;
    updateScopeOptions(memScopes);
    updateMemoryBadgesFromState();
  } catch (e) {
    if (reqId !== memReqSeq) return;
    memError = (e && e.message) ? e.message : t("errors.load_memory_failed");
    memLoaded = true;
    memStale = false;
    if (showErrToast) showToast(t("toastErr", { msg: memError }));
  } finally {
    if (reqId === memReqSeq) {
      memLoading = false;
      lastSig.memList = "";
      renderMemoryList();
    }
  }
}

function memKindPillClass(kind) {
  const k = String(kind || "").toLowerCase();
  if (k === "rule") return "info";
  if (k === "pitfall") return "warn";
  if (k === "decision") return "accent";
  return "";
}

function renderMemoryList() {
  const wrap = document.getElementById("mem-list-wrap");
  if (!wrap) return;
  const L = tr();
  const enabled = isBuiltinMemoryEnabled(latestData);
  const extSrvs = getExternalMemoryServers(latestData);
  const sig = currentLang + "|" + String(enabled) + "|" + extSrvs.join(",") + "|" + String(memLoading) + "|" + memError + "|" + JSON.stringify(memItems);
  if (sig === lastSig.memList) return;
  lastSig.memList = sig;

  if (memLoading && !memItems.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.memLoading) + '</div>';
    return;
  }
  if (memError && !memItems.length) {
    wrap.innerHTML = '<div class="empty">' + esc(memError) + '</div>';
    return;
  }
  if (!memItems.length) {
    const emptyMsg = enabled
      ? L.memEmpty
      : (extSrvs.length ? t("memEmptyDelegated", { srvs: extSrvs.join(", ") }) : L.memEmptyDisabled);
    wrap.innerHTML = '<div class="empty">' + esc(emptyMsg) + '</div>';
    return;
  }

  const validIds = new Set(memItems.map(it => String(it.id || "")).filter(Boolean));
  pruneSetTo(openMemIds, validIds, MAX_OPEN_MEM);

  wrap.innerHTML = '<div class="mem-list">' + memItems.map(it => {
    const id = String(it.id || "");
    const pinned = !!it.pinned;
    const isHuman = String(it.trust_tier || "").toLowerCase() === "human";
    const kind = String(it.kind || "fact").toLowerCase();
    const kindLbl = (L.memKinds && L.memKinds[kind]) || kind;
    const scope = String(it.scope || "global");
    const author = String(it.author || "").trim();
    const title = String(it.title || "(Untitled)");
    const rawContent = String(it.content || "");
    const rawSummary = String(it.summary || "").trim();
    const previewSummary = rawSummary || (rawContent.length > 150 ? (rawContent.slice(0, 150) + "...") : rawContent);
    const tags = Array.isArray(it.tags)
      ? it.tags.map(t => String(t).trim()).filter(Boolean)
      : (typeof it.tags === "string" ? it.tags.split(",").map(t => t.trim()).filter(Boolean) : []);
    const openAttr = openMemIds.has(id) ? " open" : "";
    const tsStr = fmtDateTime(it.updated_at || it.created_at);

    return '<article class="mem-card' + (pinned ? ' is-pinned' : '') + '">' +
      '<div class="mem-card-head">' +
        '<div class="mem-card-badges">' +
          (pinned ? '<span class="pill accent">★ ' + esc(L.memPinnedTag) + '</span>' : '') +
          '<span class="pill ' + (isHuman ? 'ok' : '') + '">' + esc(isHuman ? L.memTrustHuman : L.memTrustAgent) + '</span>' +
          '<span class="pill ' + memKindPillClass(kind) + '">' + esc(kindLbl) + '</span>' +
          '<span class="chip">' + esc(scope) + '</span>' +
          (author ? '<span class="meta-tag">@' + esc(author) + '</span>' : '') +
        '</div>' +
        '<div class="mem-card-acts">' +
          '<button type="button" class="btn btn-ghost btn-xs" data-action="mem-toggle-pin" data-id="' + esc(id) + '" data-next="' + String(!pinned) + '">' +
            esc(pinned ? L.memUnpinBtn : L.memPinBtn) +
          '</button>' +
          (!isHuman
            ? '<button type="button" class="btn btn-xs" data-action="mem-promote" data-id="' + esc(id) + '">' + esc(L.memPromoteBtn) + '</button>'
            : '') +
          '<button type="button" class="btn btn-xs" data-action="mem-edit" data-id="' + esc(id) + '">' + esc(L.memEditBtn) + '</button>' +
          '<button type="button" class="btn btn-danger btn-xs" data-action="mem-delete" data-id="' + esc(id) + '">' + esc(L.memDeleteBtn) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="mem-card-title">' + esc(title) + '</div>' +
      (previewSummary ? '<p class="mem-card-summary">' + esc(previewSummary) + '</p>' : '') +
      (rawContent
        ? '<details class="mem-details" data-mem-detail-id="' + esc(id) + '"' + openAttr + '>' +
            '<summary>' + esc(L.memViewContent) + '</summary>' +
            '<div class="mem-content-body">' + esc(rawContent) + '</div>' +
          '</details>'
        : '') +
      '<div class="mem-card-foot">' +
        '<div class="chip-row">' + tags.map(tg => '<span class="chip">#' + esc(tg) + '</span>').join("") + '</div>' +
        '<span class="meta-tag">' + (it.seq ? ('#' + esc(it.seq) + ' · ') : '') + esc(tsStr) + '</span>' +
      '</div>' +
    '</article>';
  }).join("") + '</div>';
}

async function loadCollab(showErrToast) {
  const reqId = ++collabReqSeq;
  collabLoading = true;
  collabError = "";
  if (!collabLoaded) {
    lastSig.collabPosts = "";
    renderCollabPosts();
  }
  try {
    const params = new URLSearchParams();
    const kindEl = document.getElementById("collab-filter-kind");
    const kind = kindEl ? kindEl.value : "";
    if (collabFilterThread) params.set("thread_id", collabFilterThread);
    if (kind) params.set("kind", kind);
    params.set("limit", "80");

    const r = await fetch("/_local/api/collab?" + params.toString(), { cache: "no-store", credentials: "same-origin" });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    let data = {};
    try { data = await r.json(); } catch (e) {}
    if (reqId !== collabReqSeq) return;
    if (!r.ok || data.ok === false) {
      throw new Error(resolveApiError(data, r.status));
    }
    collabPosts = Array.isArray(data.posts) ? data.posts : [];
    collabThreads = Array.isArray(data.threads) ? data.threads : [];
    collabLeases = Array.isArray(data.leases) ? data.leases : [];
    collabFetchedAtMs = Date.now();
    collabLoaded = true;
    collabStale = false;
    updateScopeOptions(memScopes);
    updateThreadDatalist(collabThreads);
    updateMemoryBadgesFromState();
  } catch (e) {
    if (reqId !== collabReqSeq) return;
    collabError = (e && e.message) ? e.message : t("errors.load_collab_failed");
    collabLoaded = true;
    collabStale = false;
    if (showErrToast) showToast(t("toastErr", { msg: collabError }));
  } finally {
    if (reqId === collabReqSeq) {
      collabLoading = false;
      lastSig.collabLeases = "";
      lastSig.collabThreads = "";
      lastSig.collabPosts = "";
      renderCollabLeases();
      renderCollabThreads();
      renderCollabPosts();
    }
  }
}

function calcLeaseRemainingSec(lease) {
  const baseRem = Number(lease.remaining_sec);
  if (isFinite(baseRem) && collabFetchedAtMs > 0) {
    const elapsed = (Date.now() - collabFetchedAtMs) / 1000;
    return Math.max(0, Math.ceil(baseRem - elapsed));
  }
  if (lease.lease_until) {
    const raw = Number(lease.lease_until);
    const ms = isFinite(raw) ? (raw > 1e12 ? raw : raw * 1000) : Date.parse(lease.lease_until);
    if (isFinite(ms)) return Math.max(0, Math.ceil((ms - Date.now()) / 1000));
  }
  return 0;
}

function renderCollabLeases() {
  const panel = document.getElementById("collab-leases-panel");
  const wrap = document.getElementById("collab-leases-wrap");
  if (!panel || !wrap) return;
  const L = tr();
  const leases = Array.isArray(collabLeases) ? collabLeases : [];
  panel.hidden = leases.length === 0;
  setText("collab-leases-count", String(leases.length));
  if (!leases.length) {
    wrap.innerHTML = "";
    lastSig.collabLeases = "";
    return;
  }
  const sig = currentLang + "|" + JSON.stringify(leases);
  if (sig === lastSig.collabLeases) return;
  lastSig.collabLeases = sig;

  wrap.innerHTML = leases.map((ls, idx) => {
    const lid = String(ls.lease_id || "");
    const pkey = String(ls.path_key || "");
    const owner = String(ls.owner_author || ls.owner_principal || "agent");
    const rem = calcLeaseRemainingSec(ls);
    const note = String(ls.note || "").trim();
    const tid = String(ls.thread_id || "").trim();
    return '<div class="lease-row">' +
      '<div class="lease-main">' +
        '<span class="lease-path">' + esc(pkey) + '</span>' +
        (ls.is_prefix ? '<span class="pill">' + esc(L.collabLeasePrefix) + '</span>' : '') +
        '<span class="pill info">@' + esc(owner) + '</span>' +
        '<span class="pill warn mono" data-lease-rem="' + idx + '">' + esc(fmtCountdown(rem)) + '</span>' +
        (tid ? '<span class="chip">' + esc(tid) + '</span>' : '') +
        (note ? '<span class="lease-note">' + esc(note) + '</span>' : '') +
      '</div>' +
      '<button type="button" class="btn btn-danger btn-xs" data-action="lease-release" data-lease-id="' + esc(lid) + '" data-path-key="' + esc(pkey) + '" data-owner="' + esc(owner) + '">' +
        esc(L.collabLeaseReleaseBtn) +
      '</button>' +
    '</div>';
  }).join("");
}

function tickLeaseCountdowns() {
  if (currentView !== "memory" || memorySubTab !== "board" || !collabLeases.length) return;
  let expiredAny = false;
  collabLeases.forEach((ls, idx) => {
    const rem = calcLeaseRemainingSec(ls);
    const el = document.querySelector('[data-lease-rem="' + idx + '"]');
    if (el) el.textContent = fmtCountdown(rem);
    if (rem <= 0) expiredAny = true;
  });
  if (expiredAny && !collabLoading) {
    loadCollab(false);
  }
}

function renderCollabThreads() {
  const wrap = document.getElementById("collab-thread-pills");
  if (!wrap) return;
  const L = tr();
  const normalized = [];
  const seen = new Set();
  (Array.isArray(collabThreads) ? collabThreads : []).forEach(t => {
    const norm = normalizeThreadItem(t);
    if (norm.id && !seen.has(norm.id)) {
      seen.add(norm.id);
      normalized.push(norm);
    }
  });
  if (collabFilterThread && !seen.has(collabFilterThread)) {
    normalized.push({ id: collabFilterThread, count: null });
  }

  const sig = currentLang + "|" + collabFilterThread + "|" + JSON.stringify(normalized);
  if (sig === lastSig.collabThreads) return;
  lastSig.collabThreads = sig;

  wrap.innerHTML =
    '<button type="button" class="thread-pill" data-collab-thread="" aria-pressed="' + String(!collabFilterThread) + '">' +
      esc(L.collabThreadAll) +
    '</button>' +
    normalized.map(t =>
      '<button type="button" class="thread-pill" data-collab-thread="' + esc(t.id) + '" aria-pressed="' + String(collabFilterThread === t.id) + '">' +
        esc(t.id) + (t.count !== null ? (' (' + esc(t.count) + ')') : '') +
      '</button>'
    ).join("");
}

function collabKindPillClass(kind) {
  const k = String(kind || "").toLowerCase();
  if (k === "blocked" || k === "blocker") return "danger";
  if (k === "directive") return "warn";
  if (k === "handoff" || k === "task") return "info";
  if (k === "finding" || k === "done") return "ok";
  if (k === "claim") return "accent";
  return "";
}

function renderCollabPosts() {
  const wrap = document.getElementById("collab-posts-wrap");
  if (!wrap) return;
  const L = tr();
  const sig = currentLang + "|" + String(collabLoading) + "|" + collabError + "|" + JSON.stringify(collabPosts);
  if (sig === lastSig.collabPosts) return;
  lastSig.collabPosts = sig;

  if (collabLoading && !collabPosts.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.collabLoading) + '</div>';
    return;
  }
  if (collabError && !collabPosts.length) {
    wrap.innerHTML = '<div class="empty">' + esc(collabError) + '</div>';
    return;
  }
  if (!collabPosts.length) {
    wrap.innerHTML = '<div class="empty">' + esc(L.collabEmpty) + '</div>';
    return;
  }

  wrap.innerHTML = '<div class="collab-list">' + collabPosts.map(p => {
    const seq = Number(p.seq) || 0;
    const isHuman = String(p.trust_tier || "").toLowerCase() === "human";
    const author = String(p.author || p.principal_id || (isHuman ? "human" : "agent"));
    const kind = String(p.kind || "note").toLowerCase();
    const kindLbl = (L.collabKinds && L.collabKinds[kind]) || kind;
    const tid = String(p.thread_id || "default");
    const scope = String(p.scope || "global");
    const toAuthor = String(p.to_author || "").trim();
    const wt = String(p.worktree_path || "").trim();
    const branch = String(p.branch || "").trim();
    const refs = Array.isArray(p.refs)
      ? p.refs.map(r => String(r).trim()).filter(Boolean)
      : (typeof p.refs === "string" && p.refs.trim() ? [p.refs.trim()] : []);
    const hasFoot = !!(wt || branch || refs.length);
    const structEntries = (p.structured && typeof p.structured === "object" && !Array.isArray(p.structured))
      ? Object.entries(p.structured).filter(([k, v]) => k && String(v ?? "").trim())
      : [];
    const postCls = "collab-post" +
      (isHuman ? " is-human" : "") +
      (kind === "handoff" ? " is-handoff" : "") +
      ((kind === "blocked" || kind === "blocker") ? " is-blocked" : "");

    return '<article class="' + postCls + '">' +
      '<div class="collab-post-head">' +
        '<div class="collab-post-meta">' +
          '<span class="meta-tag">#' + esc(seq) + '</span>' +
          '<span class="pill ' + (isHuman ? 'ok' : 'info') + '">' + esc(isHuman ? L.collabTrustHuman : L.collabTrustAgent) + '</span>' +
          '<span class="collab-author">' + esc(author) + '</span>' +
          (toAuthor ? '<span class="chip">-&gt; @' + esc(toAuthor.replace(/^@+/, "")) + '</span>' : '') +
          '<span class="pill ' + collabKindPillClass(kind) + '">' + esc(kindLbl) + '</span>' +
          '<span class="chip">' + esc(tid) + '</span>' +
          '<span class="chip">' + esc(scope) + '</span>' +
        '</div>' +
        '<div class="collab-post-acts">' +
          '<span class="meta-tag">' + esc(fmtDateTime(p.created_at)) + '</span>' +
          '<button type="button" class="btn btn-xs" data-action="collab-promote" data-seq="' + esc(seq) + '">' + esc(L.collabPromoteBtn) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="collab-post-body">' + esc(p.body || "") + '</div>' +
      (structEntries.length
        ? '<div class="collab-post-structured">' +
            structEntries.map(([sk, sv]) =>
              '<div class="collab-struct-line"><span class="collab-struct-k">' + esc(sk) + ':</span>' + esc(String(sv)) + '</div>'
            ).join("") +
          '</div>'
        : '') +
      (hasFoot
        ? '<div class="collab-post-foot">' +
            (branch ? '<span class="chip">branch: ' + esc(branch) + '</span>' : '') +
            (wt ? '<span class="chip">wt: ' + esc(wt) + '</span>' : '') +
            refs.map(r => '<span class="chip">ref: ' + esc(r) + '</span>').join("") +
          '</div>'
        : '') +
    '</article>';
  }).join("") + '</div>';
}

function openMemoryDialog(mode, data) {
  const L = tr();
  const d = data || {};
  memDialogState = {
    mode: mode || "create",
    id: String(d.id || ""),
    seq: Number(d.seq) || 0
  };
  setDlgErr("mem-dlg-err", "");
  if (mode === "edit") {
    setText("mem-dlg-title", L.memDlgEditTitle);
    setText("mem-dlg-sub", L.memDlgSub);
  } else if (mode === "promote") {
    setText("mem-dlg-title", L.memDlgPromoteTitle);
    setText("mem-dlg-sub", L.memDlgPromoteSub);
  } else {
    setText("mem-dlg-title", L.memDlgAddTitle);
    setText("mem-dlg-sub", L.memDlgSub);
  }

  const summaryField = document.getElementById("mem-dlg-summary-field");
  if (summaryField) summaryField.hidden = false;
  const tagsField = document.getElementById("mem-dlg-tags-field");
  if (tagsField) tagsField.hidden = false;

  const activeScopeFilter = (document.getElementById("mem-filter-scope") && document.getElementById("mem-filter-scope").value) || "global";
  document.getElementById("mem-dlg-scope").value = String(d.scope || activeScopeFilter || "global");
  document.getElementById("mem-dlg-kind").value = String(d.kind || "rule");
  document.getElementById("mem-dlg-title-in").value = String(d.title || "");
  document.getElementById("mem-dlg-summary").value = String(d.summary || "");
  document.getElementById("mem-dlg-content").value = String(d.content || "");
  const tagsStr = Array.isArray(d.tags) ? d.tags.join(", ") : String(d.tags || "");
  document.getElementById("mem-dlg-tags").value = tagsStr;
  document.getElementById("mem-dlg-pinned").checked = (mode === "promote") ? true : !!d.pinned;

  openModal("memory-dialog");
  const titleEl = document.getElementById("mem-dlg-title-in");
  if (titleEl) setTimeout(() => titleEl.focus(), 20);
}

async function saveMemoryDialog() {
  const L = tr();
  setDlgErr("mem-dlg-err", "");
  const scope = (document.getElementById("mem-dlg-scope").value || "").trim() || "global";
  const kind = document.getElementById("mem-dlg-kind").value || "rule";
  const title = (document.getElementById("mem-dlg-title-in").value || "").trim();
  const summary = (document.getElementById("mem-dlg-summary").value || "").trim();
  const content = (document.getElementById("mem-dlg-content").value || "").trim();
  const pinned = !!document.getElementById("mem-dlg-pinned").checked;
  const tagsRaw = (document.getElementById("mem-dlg-tags").value || "").trim();
  const tags = tagsRaw ? tagsRaw.split(",").map(s => s.trim()).filter(Boolean) : [];

  if (!title || !content) {
    setDlgErr("mem-dlg-err", L.memDlgNeedFields);
    return;
  }

  try {
    if (memDialogState.mode === "promote") {
      await apiPost("/_local/api/collab/promote", {
        seq: memDialogState.seq,
        title,
        summary,
        body: content,
        scope,
        kind,
        tags,
        pinned
      });
      closeModal("memory-dialog");
      showToast(L.toastCollabPromoted);
      memStale = true;
      await Promise.all([loadCollab(false), refresh(false)]);
    } else {
      const payload = { title, content, summary, scope, kind, tags, pinned };
      if (memDialogState.mode === "edit" && memDialogState.id) {
        payload.id = memDialogState.id;
      }
      await apiPost("/_local/api/memory", payload);
      closeModal("memory-dialog");
      showToast(L.toastMemSaved);
      await Promise.all([loadMemory(false), refresh(false)]);
    }
  } catch (e) {
    setDlgErr("mem-dlg-err", e.message);
  }
}

async function exportMemoryMarkdown() {
  const L = tr();
  const scEl = document.getElementById("mem-filter-scope");
  const sc = scEl ? scEl.value.trim() : "";
  const qs = sc ? ("?scope=" + encodeURIComponent(sc)) : "";
  const r = await fetch("/_local/api/memory/export" + qs, { cache: "no-store", credentials: "same-origin" });
  if (r.status === 401) {
    enterUiLoginGate(true);
    return;
  }
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok || data.ok === false) {
    throw new Error(resolveApiError(data, r.status));
  }
  await copyText(String(data.markdown || ""));
  showToast(L.toastMemExported);
}

async function submitCollabPost() {
  const L = tr();
  const scopeEl = document.getElementById("collab-post-scope");
  const threadEl = document.getElementById("collab-post-thread");
  const kindEl = document.getElementById("collab-post-kind");
  const toEl = document.getElementById("collab-post-to");
  const bodyEl = document.getElementById("collab-post-body");
  const submitBtn = document.getElementById("collab-post-submit");
  if (!bodyEl) return;

  const body = bodyEl.value.trim();
  if (!body) {
    showToast(L.collabNeedBody);
    bodyEl.focus();
    return;
  }
  const scope = (scopeEl && scopeEl.value.trim()) || "global";
  const thread_id = (threadEl && threadEl.value.trim()) || "default";
  const kind = (kindEl && kindEl.value) || "directive";
  const to_author = (toEl && toEl.value.trim().replace(/^@+/, "")) || "";

  if (submitBtn) submitBtn.disabled = true;
  try {
    await apiPost("/_local/api/collab/post", { body, scope, thread_id, kind, to_author });
    bodyEl.value = "";
    boardDraft.body = "";
    showToast(L.toastCollabPosted);
    await Promise.all([loadCollab(false), refresh(false)]);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
}

function buildHandoffPrompt() {
  const scopeEl = document.getElementById("collab-post-scope");
  const scope = (scopeEl && scopeEl.value.trim()) || "global";
  const tid = collabFilterThread || "";
  const args = ['action="resume"'];
  if (scope && scope !== "global") args.push('scope="' + scope + '"');
  if (tid) args.push('thread_id="' + tid + '"');
  const resumeCall = "collab_board(" + args.join(", ") + ")";
  const builtinOn = isBuiltinMemoryEnabled(latestData);
  const extSrvs = getExternalMemoryServers(latestData);

  if (builtinOn) {
    const memCall = (scope && scope !== "global")
      ? ('memory_manage(action="search", scope="' + scope + '", pinned=true)')
      : 'memory_manage(action="search", pinned=true)';
    return t("handoffPromptBuiltin", { resumeCall, memCall });
  }

  if (extSrvs.length > 0) {
    const extLabel = extSrvs.slice(0, 2).join(", ");
    return t("handoffPromptExternal", { resumeCall, extLabel });
  }

  return t("handoffPromptBoardOnly", { resumeCall });
}

// Central Event Delegation
document.addEventListener("click", async (ev) => {
  const hubHelpPop = document.getElementById("hub-mode-guide");
  if (hubHelpPop && hubHelpPop.open && !hubHelpPop.contains(ev.target)) {
    hubHelpPop.open = false;
  }

  const themeBtn = ev.target.closest("[data-theme-btn]");
  if (themeBtn) { applyTheme(themeBtn.dataset.themeBtn, true); return; }

  const navBtn = ev.target.closest(".nav-btn");
  if (navBtn && !navBtn.disabled) { setView(navBtn.dataset.view); return; }

  const filterBtn = ev.target.closest("[data-filter]");
  if (filterBtn) {
    auditFilter = filterBtn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.filter === auditFilter)));
    renderAuditOnly();
    return;
  }

  const hdModeBtn = ev.target.closest("[data-hd-mode]");
  if (hdModeBtn) {
    const m = hdModeBtn.dataset.hdMode;
    hdImportMode = (m === "catalog" || m === "direct") ? m : "auto";
    document.querySelectorAll("[data-hd-mode]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.hdMode === hdImportMode)));
    return;
  }

  const haTabBtn = ev.target.closest("[data-ha-tab]");
  if (haTabBtn) {
    setHaTab(haTabBtn.dataset.haTab);
    return;
  }

  const haTransBtn = ev.target.closest("[data-ha-transport]");
  if (haTransBtn) {
    setHaTransport(haTransBtn.dataset.haTransport);
    setDlgErr("ha-err", "");
    return;
  }

  const connTabBtn = ev.target.closest("[data-conn-tab]");
  if (connTabBtn) {
    connectTab = connTabBtn.dataset.connTab;
    renderConnectSnippet();
    return;
  }

  const memTabBtn = ev.target.closest("[data-mem-tab]");
  if (memTabBtn) {
    setMemorySubTab(memTabBtn.dataset.memTab);
    return;
  }

  const threadPillBtn = ev.target.closest("[data-collab-thread]");
  if (threadPillBtn) {
    collabFilterThread = threadPillBtn.dataset.collabThread || "";
    renderCollabThreads();
    loadCollab(true);
    return;
  }

  const actEl = ev.target.closest("[data-action]");
  if (!actEl) return;
  const act = actEl.dataset.action;
  const L = tr();

  if (act === "cancel-job" || act === "job-log") { ev.preventDefault(); ev.stopPropagation(); }

  try {
    if (act === "hide-toast") { hideToast(); return; }
    if (act === "close-dialog") { closeModal(actEl.dataset.dialog); return; }
    if (act === "ui-logout") {
      try { await apiPost("/_local/api/auth/logout", {}); } catch (e) {}
      enterUiLoginGate(false);
      showToast(L.toastLoggedOut);
      return;
    }
    if (act === "manual-refresh") { await refresh(true); return; }
    if (act === "jump-view") { setView(actEl.dataset.view); return; }
    if (act === "dismiss-gemini-tip") {
      try { localStorage.setItem("gembridge-dismiss-gemini-tip", "1"); } catch (e) {}
      const tipEl = document.getElementById("ov-gemini-tip");
      if (tipEl) tipEl.hidden = true;
      return;
    }
    if (act === "jump-ro-hints") {
      setView("workspace");
      const row = document.getElementById("ws-ro-hints-row");
      const sw = document.getElementById("ws-ro-hints-switch");
      if (row) openEnclosingDetails(row);
      if (row && typeof row.scrollIntoView === "function") {
        try { row.scrollIntoView({ behavior: "smooth", block: "center" }); } catch (e) {}
      }
      if (sw) {
        try { sw.focus(); } catch (e) {}
      }
      return;
    }
    if (act === "open-revoke") { openModal("revoke-dialog"); return; }

    if (act === "copy-mcp") {
      if (!latestData) return;
      const u = latestData.mcp_url || ("http://127.0.0.1:" + latestData.port + "/mcp");
      await copyText(u);
      showToast(t("toastCopiedUrl", { url: u }));
      return;
    }

    if (act === "open-pub-url") {
      const box = document.getElementById("pub-url-editor");
      const inp = document.getElementById("pub-url-input");
      if (!box || !inp) return;
      box.hidden = false;
      inp.value = String((latestData && latestData.public_url) || "");
      if (typeof box.scrollIntoView === "function") {
        try { box.scrollIntoView({ behavior: "smooth", block: "nearest" }); } catch (e) {}
      }
      inp.focus();
      inp.select();
      return;
    }

    if (act === "toggle-pub-url") {
      const box = document.getElementById("pub-url-editor");
      const inp = document.getElementById("pub-url-input");
      if (!box || !inp) return;
      const willOpen = box.hidden;
      box.hidden = !willOpen;
      if (willOpen) {
        inp.value = String((latestData && latestData.public_url) || "");
        inp.focus();
        inp.select();
      }
      return;
    }

    if (act === "cancel-pub-url") {
      const box = document.getElementById("pub-url-editor");
      if (box) box.hidden = true;
      return;
    }

    if (act === "save-pub-url" || act === "clear-pub-url") {
      const box = document.getElementById("pub-url-editor");
      const inp = document.getElementById("pub-url-input");
      const rawVal = act === "clear-pub-url" ? "" : String((inp && inp.value) || "").trim();
      const res = await apiPost("/_local/api/config", { public_url: rawVal });
      if (box) box.hidden = true;
      if (res && res.public_url) {
        showToast(t("toastPubUrlSaved", { url: res.public_url }));
      } else {
        showToast(L.toastPubUrlCleared);
      }
      await refresh(true);
      return;
    }

    if (act === "copy-token") {
      const d = await apiPost("/_local/api/token", {});
      await copyText(d.token);
      showToast(L.toastCopiedTok);
      return;
    }

    if (act === "toggle-pairing-options") {
      const panel = document.getElementById("pairing-options-panel");
      if (!panel) return;
      const willOpen = panel.hidden;
      panel.hidden = !willOpen;
      actEl.setAttribute("aria-expanded", String(willOpen));
      if (willOpen) {
        const aliasIn = document.getElementById("pairing-alias-input");
        if (aliasIn) {
          try { aliasIn.focus(); } catch (e) {}
        }
      }
      return;
    }

    if (act === "gen-pairing-code") {
      await generatePairingCode(actEl);
      return;
    }

    if (act === "copy-pairing-code") {
      if (!pairingState.code) return;
      if (Date.now() >= pairingState.expiresAtMs) {
        renderPairingState();
        return;
      }
      await copyText(pairingState.code);
      showToast(L.toastPairCopied);
      return;
    }

    if (act === "toggle-pause") {
      if (!latestData || latestData.read_only) return;
      const next = !latestData.writes_paused;
      await apiPost("/_local/api/pause", { paused: next });
      showToast(next ? L.toastPaused : L.toastResumed);
      refresh(false);
      return;
    }

    if (act === "switch-mode") {
      const mode = actEl.dataset.mode;
      await apiPost("/_local/api/config", { security_profile: mode });
      const mObj = L.modes.find(x => x.id === mode);
      showToast(t("toastModeSwitched", { mode: mObj ? mObj.name : mode }));
      refresh(false);
      return;
    }

    if (act === "select-ob-mode") {
      obSelectedMode = actEl.dataset.mode;
      renderOnboardingModes();
      return;
    }

    if (act === "complete-onboarding") {
      setDlgErr("ob-err", "");
      const ws = (document.getElementById("ob-ws-input").value || "").trim();
      if (!ws) { setDlgErr("ob-err", L.obNeedWs); return; }
      await apiPost("/_local/api/config", { workspace_root: ws, security_profile: obSelectedMode, complete_setup: true });
      showToast(L.obDone);
      await refresh(false);
      setView("overview");
      return;
    }

    if (act === "start-hub-only") {
      setDlgErr("ob-err", "");
      actEl.disabled = true;
      const subBtn = document.getElementById("ob-submit-btn");
      if (subBtn) subBtn.disabled = true;
      try {
        await apiPost("/_local/api/onboarding", { hub_only: true, security_profile: obSelectedMode });
        showToast(L.toastHubOnlyOn || L.obDone);
        await refresh(false);
        setView("overview");
      } finally {
        actEl.disabled = false;
        if (subBtn) subBtn.disabled = false;
      }
      return;
    }

    if (act === "toggle-hub-only") {
      const curHubOnly = !!(latestData && latestData.hub_only);
      if (!curHubOnly) {
        await apiPost("/_local/api/config", { hub_only: true });
        showToast(L.toastHubOnlyOn);
        await refresh(false);
        return;
      }
      if (latestData && latestData.has_saved_workspace) {
        await apiPost("/_local/api/config", { hub_only: false });
        showToast(L.toastHubOnlyOff);
        await refresh(false);
        return;
      }
      await openFolderPicker("workspace", "");
      return;
    }

    if (act === "open-folder") {
      const target = actEl.dataset.target || "workspace";
      let initP;
      if (target === "onboarding") {
        initP = (document.getElementById("ob-ws-input").value || "").trim();
      } else if (target === "mount") {
        initP = (document.getElementById("mdlg-path").value || "").trim();
      } else if (target === "hub-cwd") {
        initP = (document.getElementById("ha-cwd").value || "").trim();
      } else if (target === "trust-root") {
        const curTrust = (document.getElementById("ws-trust-input").value || "").trim();
        initP = curTrust || ((latestData && !latestData.hub_only && latestData.workspace_root) || "");
      } else if (target === "skill-root") {
        initP = (document.getElementById("ws-skill-custom-input").value || "").trim();
      } else if (target === "collab-repo") {
        initP = (cwPrefs && cwPrefs.default_repo && cwPrefs.default_repo !== "_demo" ? cwPrefs.default_repo : "") ||
          ((cwActiveBatch && !cwActiveBatch.is_demo && cwActiveBatch.repo_root) || "") ||
          ((latestData && !latestData.hub_only && latestData.workspace_root) || "");
      } else if (target === "collab-dlg-repo") {
        const dlgSel = document.getElementById("cbd-repo-sel");
        const curVal = dlgSel ? String(dlgSel.value || "").trim() : "";
        initP = (curVal && curVal !== "_demo" && curVal !== "." ? curVal : "") ||
          (cwPrefs && cwPrefs.default_repo && cwPrefs.default_repo !== "_demo" ? cwPrefs.default_repo : "") ||
          ((latestData && !latestData.hub_only && latestData.workspace_root) || "");
      }
      await openFolderPicker(target, initP);
      return;
    }
    if (act === "fp-up") { await loadFolderPath(fpState.parent); return; }
    if (act === "fp-go") { await loadFolderPath(document.getElementById("fp-path-input").value.trim()); return; }
    if (act === "fp-enter") { await loadFolderPath(actEl.dataset.path); return; }
    if (act === "fp-select") { await selectCurrentFolder(); return; }

    if (act === "toggle-broad-roots") {
      const next = !(latestData && latestData.allow_broad_roots);
      await apiPost("/_local/api/config", { allow_broad_roots: next });
      showToast(next ? L.toastBroadOn : L.toastBroadOff);
      refresh(false);
      return;
    }
    if (act === "mount-all-drives") {
      await apiPost("/_local/api/config", { mount_all_drives: true });
      showToast(L.toastDrivesMounted);
      refresh(false);
      return;
    }
    if (act === "toggle-desktop-handoff") {
      const next = !(latestData && latestData.allow_desktop_handoff);
      const body = next
        ? { allow_desktop_handoff: true }
        : { allow_desktop_handoff: false, allow_clipboard_read: false };
      await apiPost("/_local/api/config", body);
      showToast(next ? L.toastDesktopOn : L.toastDesktopOff);
      refresh(false);
      return;
    }
    if (act === "toggle-clipboard-read") {
      if (!latestData || !latestData.allow_desktop_handoff) return;
      const next = !latestData.allow_clipboard_read;
      await apiPost("/_local/api/config", { allow_clipboard_read: next });
      showToast(next ? L.toastClipReadOn : L.toastClipReadOff);
      refresh(false);
      return;
    }
    if (act === "toggle-mcp-readonly-hints") {
      const next = !(latestData && latestData.mcp_readonly_hints_all);
      await apiPost("/_local/api/config", { mcp_readonly_hints_all: next });
      showToast(next ? L.toastRoHintsOn : L.toastRoHintsOff);
      refresh(false);
      return;
    }
    if (act === "trust-current-workspace") {
      const wsPath = String((latestData && latestData.workspace_root) || "").trim();
      if (!wsPath) return;
      const cur = Array.isArray(latestData && latestData.trusted_rule_roots) ? [...latestData.trusted_rule_roots] : [];
      if (!cur.includes(wsPath)) cur.push(wsPath);
      await apiPost("/_local/api/config", { trusted_rule_roots: cur });
      showToast(L.toastTrustSaved);
      refresh(false);
      return;
    }
    if (act === "add-trusted-root") {
      const inp = document.getElementById("ws-trust-input");
      const val = String((inp && inp.value) || "").trim();
      if (!val) return;
      const cur = Array.isArray(latestData && latestData.trusted_rule_roots) ? [...latestData.trusted_rule_roots] : [];
      if (!cur.includes(val)) cur.push(val);
      await apiPost("/_local/api/config", { trusted_rule_roots: cur });
      if (inp) inp.value = "";
      showToast(L.toastTrustSaved);
      refresh(false);
      return;
    }
    if (act === "remove-trusted-root") {
      const targetPath = String(actEl.dataset.path || "");
      const cur = Array.isArray(latestData && latestData.trusted_rule_roots) ? latestData.trusted_rule_roots : [];
      const next = cur.filter((x) => String(x) !== targetPath);
      await apiPost("/_local/api/config", { trusted_rule_roots: next });
      showToast(L.toastTrustSaved);
      refresh(false);
      return;
    }
    if (act === "toggle-skill-preset") {
      const pid = String(actEl.dataset.presetId || "").trim().toLowerCase();
      if (!pid) return;
      const cur = Array.isArray(latestData && latestData.skill_roots) ? [...latestData.skill_roots] : [];
      const has = cur.some((x) => String(x).toLowerCase() === pid);
      const next = has ? cur.filter((x) => String(x).toLowerCase() !== pid) : [...cur, pid];
      await apiPost("/_local/api/config", { skill_roots: next });
      showToast(L.toastSkillRootsSaved);
      refresh(false);
      return;
    }
    if (act === "add-skill-root") {
      const inp = document.getElementById("ws-skill-custom-input");
      const val = String((inp && inp.value) || "").trim();
      if (!val) return;
      const cur = Array.isArray(latestData && latestData.skill_roots) ? [...latestData.skill_roots] : [];
      if (!cur.includes(val)) cur.push(val);
      await apiPost("/_local/api/config", { skill_roots: cur });
      if (inp) inp.value = "";
      showToast(L.toastSkillRootsSaved);
      refresh(false);
      return;
    }
    if (act === "remove-skill-root") {
      const targetPath = String(actEl.dataset.path || "");
      const cur = Array.isArray(latestData && latestData.skill_roots) ? latestData.skill_roots : [];
      const next = cur.filter((x) => String(x) !== targetPath);
      await apiPost("/_local/api/config", { skill_roots: next });
      showToast(L.toastSkillRootsSaved);
      refresh(false);
      return;
    }
    if (act === "copy-ui-lan-cmd") {
      const isHubOnly = !!(latestData && latestData.hub_only);
      const wsRaw = String((latestData && latestData.workspace_root) || "/path/to/your/code");
      const cmd = isHubOnly
        ? "gembridge up --hub-only --ui-lan"
        : `gembridge up --workspace "${wsRaw}" --ui-lan`;
      await copyText(cmd);
      showToast(L.toastLanCmdCopied);
      return;
    }
    if (act === "toggle-toolset") {
      const ts = String(actEl.dataset.ts || "").trim().toLowerCase();
      if (!ts) return;
      const cur = new Set(Array.isArray(latestData && latestData.disabled_toolsets) ? latestData.disabled_toolsets : []);
      if (cur.has(ts)) cur.delete(ts);
      else cur.add(ts);
      await apiPost("/_local/api/config", { disabled_toolsets: Array.from(cur) });
      await refresh(false);
      const tb2 = (latestData && latestData.token_budget) || {};
      showToast(t("toastToolsetsUpdated", {
        cnt: Number(tb2.schema_tools_count || 0),
        tok: fmtTok(Number(tb2.schema_est_tokens || 0))
      }));
      return;
    }
    if (act === "toolsets-preset") {
      const preset = String(actEl.dataset.preset || "").trim().toLowerCase();
      const liteList = (latestData && latestData.token_budget && Array.isArray(latestData.token_budget.lite_disabled_toolsets))
        ? latestData.token_budget.lite_disabled_toolsets
        : ["collab", "memory", "procs", "checkpoints", "net", "office"];
      const nextDisabled = preset === "lite"
        ? liteList
        : (preset === "collab_lite" ? liteList.filter(x => x !== "collab") : []);
      await apiPost("/_local/api/config", { disabled_toolsets: nextDisabled });
      await refresh(false);
      const tb2 = (latestData && latestData.token_budget) || {};
      showToast(t("toastToolsetsUpdated", {
        cnt: Number(tb2.schema_tools_count || 0),
        tok: fmtTok(Number(tb2.schema_est_tokens || 0))
      }));
      return;
    }
    if (act === "toggle-auto-compact") {
      const next = !(latestData && latestData.auto_compact_large_outputs);
      await apiPost("/_local/api/config", { auto_compact_large_outputs: next });
      showToast(next ? L.toastAutoCompactOn : L.toastAutoCompactOff);
      refresh(false);
      return;
    }
    if (act === "copy-cloud-prompt") {
      await copyText(L.cloudQuotaPrompt);
      showToast(L.toastCloudPromptCopied);
      return;
    }
    if (act === "open-vision-dialog") {
      setDlgErr("vdlg-err", "");
      const d = latestData || {};
      const provEl = document.getElementById("vdlg-provider");
      const urlEl = document.getElementById("vdlg-url");
      const modelEl = document.getElementById("vdlg-model");
      const keyEl = document.getElementById("vdlg-key");
      const clearEl = document.getElementById("vdlg-clear-key");
      const autoEl = document.getElementById("vdlg-auto");
      if (provEl) provEl.value = String(d.vision_provider || "off");
      if (urlEl) urlEl.value = String(d.vision_base_url || "");
      if (modelEl) modelEl.value = String(d.vision_model || "");
      if (keyEl) {
        keyEl.value = "";
        keyEl.placeholder = d.vision_has_api_key ? L.vdlgKeyPhSaved : L.vdlgKeyPhNew;
      }
      if (clearEl) clearEl.checked = false;
      const clearWrap = document.getElementById("vdlg-clear-key-wrap");
      if (clearWrap) clearWrap.hidden = !d.vision_has_api_key;
      if (autoEl) autoEl.checked = d.vision_auto !== false;
      syncVisionDialogFields();
      openModal("vision-dialog");
      return;
    }
    if (act === "vision-preset") {
      const vp = actEl.dataset.vp || "";
      const provEl = document.getElementById("vdlg-provider");
      const urlEl = document.getElementById("vdlg-url");
      const modelEl = document.getElementById("vdlg-model");
      const autoEl = document.getElementById("vdlg-auto");
      if (vp === "ollama") {
        if (provEl) provEl.value = "openai";
        if (urlEl) urlEl.value = "http://127.0.0.1:11434/v1";
        if (modelEl && !modelEl.value.trim()) modelEl.value = "qwen2.5vl:7b";
      } else if (vp === "lmstudio") {
        if (provEl) provEl.value = "openai";
        if (urlEl) urlEl.value = "http://127.0.0.1:1234/v1";
        if (modelEl && !modelEl.value.trim()) modelEl.value = "local-vision-model";
      } else if (vp === "gemini") {
        if (provEl) provEl.value = "gemini";
        if (urlEl) urlEl.value = "https://generativelanguage.googleapis.com/v1beta";
        if (modelEl) modelEl.value = "gemini-2.5-flash";
      } else if (vp === "ocr") {
        if (provEl) provEl.value = "ocr";
      }
      if (autoEl) autoEl.checked = true;
      syncVisionDialogFields();
      return;
    }
    if (act === "save-vision-dialog") {
      setDlgErr("vdlg-err", "");
      const prov = (document.getElementById("vdlg-provider") || {}).value || "off";
      const baseUrl = ((document.getElementById("vdlg-url") || {}).value || "").trim();
      const model = ((document.getElementById("vdlg-model") || {}).value || "").trim();
      const apiKey = ((document.getElementById("vdlg-key") || {}).value || "").trim();
      const clearKey = !!((document.getElementById("vdlg-clear-key") || {}).checked);
      const autoOn = !!((document.getElementById("vdlg-auto") || {}).checked);
      const hasSaved = !!(latestData && latestData.vision_has_api_key);
      if (prov === "openai" && !model) {
        setDlgErr("vdlg-err", L.vdlgNeedModel);
        return;
      }
      if (prov === "gemini" && !apiKey && (!hasSaved || clearKey)) {
        setDlgErr("vdlg-err", L.vdlgNeedKey);
        return;
      }
      const payload = {
        vision_provider: prov,
        vision_base_url: baseUrl,
        vision_model: model,
        vision_auto: autoOn,
      };
      if (clearKey) payload.vision_clear_api_key = true;
      else if (apiKey) payload.vision_api_key = apiKey;
      try {
        await apiPost("/_local/api/config", payload);
        closeModal("vision-dialog");
        showToast(L.toastVisionSaved);
        refresh(false);
      } catch (e) { setDlgErr("vdlg-err", e.message); }
      return;
    }

    if (act === "open-add-mount") {
      setDlgErr("mdlg-err", "");
      document.getElementById("mdlg-path").value = "";
      document.getElementById("mdlg-alias").value = "";
      document.getElementById("mdlg-mode").value = "rw";
      openModal("mount-dialog");
      return;
    }

    if (act === "save-mount") {
      setDlgErr("mdlg-err", "");
      const path = document.getElementById("mdlg-path").value.trim();
      const alias = document.getElementById("mdlg-alias").value.trim();
      const mode = document.getElementById("mdlg-mode").value === "ro" ? "ro" : "rw";
      if (!path || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(alias)) {
        setDlgErr("mdlg-err", L.mdlgNeedBoth);
        return;
      }
      const mounts = normalizeMounts(latestData);
      if (mounts.some(m => m.alias.toLowerCase() === alias.toLowerCase())) {
        setDlgErr("mdlg-err", L.mdlgDupAlias);
        return;
      }
      mounts.push({ alias, path, mode });
      try {
        await apiPost("/_local/api/config", { extra_mounts: mounts });
        closeModal("mount-dialog");
        showToast(L.toastMountsUpdated);
        refresh(false);
      } catch (e) { setDlgErr("mdlg-err", e.message); }
      return;
    }

    if (act === "toggle-mount-mode") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).map(m =>
        m.alias === alias ? { ...m, mode: (m.mode === "ro" ? "rw" : "ro") } : m
      );
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "remove-mount") {
      const alias = actEl.dataset.alias;
      const mounts = normalizeMounts(latestData).filter(m => m.alias !== alias);
      await apiPost("/_local/api/config", { extra_mounts: mounts });
      showToast(L.toastMountsUpdated);
      refresh(false);
      return;
    }

    if (act === "hub-refresh-presets") {
      await loadHubPresets(true);
      return;
    }

    if (act === "hub-add-preset") {
      const presetId = actEl.dataset.presetId;
      if (!presetId || addingPresets.has(presetId)) return;
      addingPresets.add(presetId);
      lastSig.hubPresets = "";
      renderHubPresets();
      try {
        await apiPost("/_local/api/hub/preset", { preset_id: presetId, probe: true });
        const meta = (L.hubPresetMeta && L.hubPresetMeta[presetId]) || {};
        showToast(t("toastPresetAdded", { name: meta.label || presetId }));
        await Promise.all([refresh(false), loadHubPresets(false)]);
        setTimeout(() => refresh(false), 3000);
      } finally {
        addingPresets.delete(presetId);
        lastSig.hubPresets = "";
        renderHubPresets();
      }
      return;
    }

    if (act === "open-hub-discover") { await openHubDiscover(); return; }
    if (act === "hub-do-import") { await doHubImport(); return; }

    if (act === "open-hub-add") {
      openHubAdd({
        transport: actEl.dataset.transport || "stdio",
        scenario: actEl.dataset.scenario || "",
      });
      return;
    }
    if (act === "hub-edit") { openHubEdit(actEl.dataset.name); return; }
    if (act === "hub-do-upsert") { await doHubUpsert(); return; }
    if (act === "hub-oauth-start") { await startHubOAuth(actEl.dataset.name, actEl); return; }
    if (act === "hub-oauth-clear") { clearHubOAuth(actEl.dataset.name); return; }
    if (act === "hub-oauth-copy-url") {
      const u = pendingOAuthUrl || (document.getElementById("hol-url-input") ? document.getElementById("hol-url-input").value : "");
      if (u) {
        await copyText(u);
        showToast(L.toastHubOAuthUrlCopied);
      }
      return;
    }

    if (act === "hub-toggle-enable") {
      const name = actEl.dataset.name;
      const enabled = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { enabled });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-set-mode") {
      const name = actEl.dataset.name;
      const mode = actEl.dataset.mode === "catalog" ? "catalog" : "direct";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { mode });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-toggle-ro") {
      const name = actEl.dataset.name;
      const read_only = actEl.dataset.next === "true";
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/toggle", { read_only });
      showToast(L.toastHubUpdated);
      refresh(false);
      return;
    }
    if (act === "hub-batch") {
      const batchAct = actEl.dataset.batch || "optimize_smart";
      actEl.disabled = true;
      try {
        const res = await apiPost("/_local/api/hub/batch", { action: batchAct });
        if (batchAct === "refresh_all") {
          showToast(t("toastHubRefreshAll", { ok: res.succeeded ?? 0, tot: res.total ?? 0 }));
        } else {
          const changed = Number(res.changed_count ?? 0);
          showToast(changed > 0 ? t("toastHubOptimized", { n: changed }) : L.toastHubOptimizedNone);
        }
        refresh(false);
      } finally {
        actEl.disabled = false;
      }
      return;
    }
    if (act === "hub-refresh") {
      const name = actEl.dataset.name;
      await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/refresh", {});
      showToast(t("toastHubRefreshed", { name }));
      refresh(false);
      return;
    }
    if (act === "hub-delete") {
      const name = actEl.dataset.name;
      openConfirm(t("hubDelConfirmTitle", { name }), L.hubDelConfirmDesc, L.hubDelete, async () => {
        await apiPost("/_local/api/hub/" + encodeURIComponent(name) + "/delete", {});
        showToast(t("toastHubDeleted", { name }));
        await refresh(false);
        loadHubPresets(false);
      });
      return;
    }

    if (act === "proc-ctrlc") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: "", send_ctrl_c: true });
      showToast(L.toastProcCtrlC);
      refresh(false);
      return;
    }
    if (act === "proc-stop") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/stop", {});
      showToast(L.toastProcStopped);
      refresh(false);
      return;
    }
    if (act === "copy-snippet") {
      await copyText(buildConnectSnippet(connectTab));
      showToast(L.toastCopiedSnippet);
      return;
    }

    if (act === "job-log") {
      await openJobLog(actEl.dataset.id);
      return;
    }

    if (act === "job-log-copy") {
      const txt = document.getElementById("job-log-pre").textContent || "";
      await copyText(txt);
      showToast(L.toastCopiedLog);
      return;
    }

    if (act === "job-log-cancel" && activeJobLogId) {
      await apiPost("/_local/api/jobs/" + encodeURIComponent(activeJobLogId) + "/cancel", {});
      showToast(t("toastCancelled", { id: activeJobLogId }));
      await fetchJobLogOnce(activeJobLogId, false);
      refresh(false);
      return;
    }

    if (act === "cancel-job") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/jobs/" + encodeURIComponent(id) + "/cancel", {});
      showToast(t("toastCancelled", { id }));
      refresh(false);
      return;
    }
    if (act === "cp-diff") { await openCheckpointDiff(actEl.dataset.id); return; }
    if (act === "cp-restore") { await triggerCheckpointRestore(actEl.dataset.id); return; }
    if (act === "diff-trigger-restore" && activeDiffCpId) { await triggerCheckpointRestore(activeDiffCpId); return; }

    // OAuth Grant Alias & Single-Grant Revoke
    if (act === "grant-alias") {
      openGrantAliasDialog(actEl.dataset.familyId, actEl.dataset.alias, actEl.dataset.clientName);
      return;
    }
    if (act === "save-grant-alias") {
      await saveGrantAlias();
      return;
    }
    if (act === "grant-revoke") {
      const fid = actEl.dataset.familyId;
      const lbl = actEl.dataset.label || fid || "client";
      openConfirm(t("grantRevokeTitle", { name: lbl }), L.grantRevokeDesc, L.grantRevokeBtn, async () => {
        const res = await apiPost("/_local/api/oauth/grants/" + encodeURIComponent(fid) + "/revoke", {});
        const revCnt = Number(res.revoked ?? 0);
        showToast(revCnt > 0 ? t("toastGrantRevokedCount", { n: revCnt }) : L.toastGrantRevoked);
        refresh(false);
      });
      return;
    }

    // Built-in Memory & Collab Board Actions
    if (act === "toggle-builtin-memory" || act === "disable-builtin-memory" || act === "enable-builtin-memory") {
      const next = act === "disable-builtin-memory"
        ? false
        : (act === "enable-builtin-memory" ? true : !isBuiltinMemoryEnabled(latestData));
      await apiPost("/_local/api/config", { builtin_memory_enabled: next });
      showToast(next ? L.toastMemEnabledOn : L.toastMemEnabledOff);
      memStale = true;
      collabStale = true;
      await refresh(false);
      return;
    }
    if (act === "refresh-memory-view") {
      memStale = true;
      collabStale = true;
      await refresh(true);
      return;
    }
    if (act === "open-memory-add") {
      openMemoryDialog("create", {});
      return;
    }
    if (act === "save-memory-dialog") {
      await saveMemoryDialog();
      return;
    }
    if (act === "mem-export") {
      await exportMemoryMarkdown();
      return;
    }
    if (act === "mem-toggle-pin") {
      const id = actEl.dataset.id;
      const pinned = actEl.dataset.next === "true";
      await apiPost("/_local/api/memory/" + encodeURIComponent(id) + "/pin", { pinned });
      showToast(pinned ? L.toastMemPinned : L.toastMemUnpinned);
      await Promise.all([loadMemory(false), refresh(false)]);
      return;
    }
    if (act === "mem-promote") {
      const id = actEl.dataset.id;
      await apiPost("/_local/api/memory/" + encodeURIComponent(id) + "/promote", { pinned: true });
      showToast(L.toastMemPromoted);
      await Promise.all([loadMemory(false), refresh(false)]);
      return;
    }
    if (act === "mem-edit") {
      const id = actEl.dataset.id;
      const item = memItems.find(it => String(it.id || "") === String(id));
      if (item) openMemoryDialog("edit", item);
      return;
    }
    if (act === "mem-delete") {
      const id = actEl.dataset.id;
      const item = memItems.find(it => String(it.id || "") === String(id));
      const title = (item && item.title) || id;
      openConfirm(t("memDelConfirmTitle", { title }), L.memDelConfirmDesc, L.memDeleteBtn, async () => {
        await apiDelete("/_local/api/memory/" + encodeURIComponent(id));
        showToast(L.toastMemDeleted);
        await Promise.all([loadMemory(false), refresh(false)]);
      });
      return;
    }
    if (act === "lease-release") {
      const lid = actEl.dataset.leaseId;
      const pkey = actEl.dataset.pathKey || lid;
      const owner = actEl.dataset.owner || "";
      const desc = owner
        ? t("collabLeaseReleaseDescOwner", { path: pkey, owner })
        : t("collabLeaseReleaseDesc", { path: pkey });
      openConfirm(L.collabLeaseReleaseTitle, desc, L.collabLeaseReleaseBtn, async () => {
        await apiPost("/_local/api/collab/leases/" + encodeURIComponent(lid) + "/release", {});
        showToast(L.toastLeaseReleased);
        await Promise.all([loadCollab(false), refresh(false)]);
      });
      return;
    }
    if (act === "collab-promote") {
      const seq = Number(actEl.dataset.seq) || 0;
      const post = collabPosts.find(p => Number(p.seq) === seq);
      if (!post) return;
      const bodyStr = String(post.body || "").trim();
      const firstLine = bodyStr.split(/\r?\n/)[0].slice(0, 72);
      const suggestedKind = (post.kind === "directive") ? "rule" : ((post.kind === "finding") ? "fact" : "decision");
      openMemoryDialog("promote", {
        seq,
        scope: post.scope || "global",
        kind: suggestedKind,
        title: firstLine || ("Post #" + seq),
        summary: "",
        content: bodyStr,
        pinned: true
      });
      return;
    }
    if (act === "copy-handoff-prompt") {
      await copyText(buildHandoffPrompt());
      showToast(L.toastHandoffCopied);
      return;
    }
    if (await handleCollabWorkbenchAction(act, actEl, L)) {
      return;
    }
  } catch (e) {
    if (act === "complete-onboarding" || act === "start-hub-only") setDlgErr("ob-err", e.message);
    else showToast(t("toastErr", { msg: e.message }));
  }
});

// Input & Form Handlers
document.getElementById("audit-search").addEventListener("input", renderAuditOnly);
document.getElementById("fp-filter-input").addEventListener("input", renderFolderList);
document.getElementById("fp-path-input").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    loadFolderPath(ev.target.value.trim());
  }
});

const gaAliasInput = document.getElementById("ga-alias-input");
if (gaAliasInput) {
  gaAliasInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      saveGrantAlias();
    }
  });
}

const pairingAliasEl = document.getElementById("pairing-alias-input");
if (pairingAliasEl) pairingAliasEl.addEventListener("input", syncPairingOptionsButtonState);
const pairingProfileEl = document.getElementById("pairing-profile-select");
if (pairingProfileEl) pairingProfileEl.addEventListener("change", syncPairingOptionsButtonState);

const memSearchInput = document.getElementById("mem-search");
if (memSearchInput) {
  memSearchInput.addEventListener("input", () => {
    clearTimeout(memSearchTimer);
    memSearchTimer = setTimeout(() => { loadMemory(false); }, 250);
  });
}
["mem-filter-scope", "mem-filter-kind", "mem-filter-pinned"].forEach(id => {
  const el = document.getElementById(id);
  if (el) el.addEventListener("change", () => { loadMemory(false); });
});

const collabFilterKindEl = document.getElementById("collab-filter-kind");
if (collabFilterKindEl) {
  collabFilterKindEl.addEventListener("change", () => { loadCollab(false); });
}

// Preserve Human Overseer quick-post draft across refreshes
const collabForm = document.getElementById("collab-post-form");
if (collabForm) {
  const syncBoardDraft = () => {
    const s = document.getElementById("collab-post-scope");
    const t = document.getElementById("collab-post-thread");
    const k = document.getElementById("collab-post-kind");
    const to = document.getElementById("collab-post-to");
    const b = document.getElementById("collab-post-body");
    if (s) boardDraft.scope = s.value;
    if (t) boardDraft.thread_id = t.value;
    if (k) boardDraft.kind = k.value;
    if (to) boardDraft.to_author = to.value;
    if (b) boardDraft.body = b.value;
  };
  collabForm.addEventListener("input", syncBoardDraft);
  collabForm.addEventListener("change", syncBoardDraft);
  collabForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await submitCollabPost();
    } catch (e) {
      showToast(t("toastErr", { msg: e.message }));
    }
  });
  const bodyTa = document.getElementById("collab-post-body");
  if (bodyTa) {
    bodyTa.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        collabForm.requestSubmit();
      }
    });
  }
}

document.addEventListener("change", async (ev) => {
  if (ev.target && ev.target.id === "ws-auto-ctx-select") {
    const selEl = ev.target;
    const mode = String(selEl.value || "off").toLowerCase();
    selEl.disabled = true;
    try {
      await apiPost("/_local/api/config", { auto_load_context: mode });
      showToast(t("toastAutoCtxSaved"));
    } catch (e) {
      showToast(t("toastErr", { msg: e && e.message ? e.message : String(e) }));
    } finally {
      selEl.disabled = false;
      await refresh(false);
    }
    return;
  }
  const langSel = ev.target && ev.target.closest ? ev.target.closest("select[data-lang-select]") : null;
  if (langSel) {
    setLang(langSel.value);
    return;
  }
  const sel = ev.target && ev.target.closest ? ev.target.closest('select[data-action="grant-profile"]') : null;
  if (!sel) return;
  const fid = sel.dataset.familyId || "";
  const nextProfile = sel.value || "inherit";
  const prevProfile = sel.dataset.prevProfile || "inherit";
  if (!fid || nextProfile === prevProfile) return;
  const L = tr();
  sel.disabled = true;
  try {
    const res = await apiPost("/_local/api/oauth/grants/" + encodeURIComponent(fid) + "/profile", { max_profile: nextProfile });
    const applied = String(res.max_profile || nextProfile).trim().toLowerCase();
    sel.dataset.prevProfile = applied;
    showToast(t("toastGrantProfileSaved", { profile: grantProfileLabel(applied) }));
    if (latestData && Array.isArray(res.oauth_grants)) {
      latestData.oauth_grants = res.oauth_grants;
      lastSig.oauth = "";
      renderOverview(latestData);
    } else {
      refresh(false);
    }
  } catch (e) {
    sel.value = prevProfile;
    showToast(t("toastErr", { msg: e.message }));
  } finally {
    sel.disabled = false;
  }
});

document.addEventListener("input", (ev) => {
  const inp = ev.target.closest("[data-proc-input]");
  if (inp) setCappedMap(procDrafts, inp.dataset.procInput, inp.value, MAX_PROC_DRAFTS);
});

document.addEventListener("submit", async (ev) => {
  const form = ev.target.closest("[data-proc-form]");
  if (!form) return;
  ev.preventDefault();
  const id = form.dataset.procForm;
  const inp = form.querySelector("[data-proc-input]");
  if (!inp) return;
  const val = inp.value;
  try {
    await apiPost("/_local/api/procs/" + encodeURIComponent(id) + "/write", { input: val + "\n", send_ctrl_c: false });
    inp.value = "";
    setCappedMap(procDrafts, id, "", MAX_PROC_DRAFTS);
    showToast(tr().toastProcSent);
    refresh(false);
  } catch (e) {
    showToast(t("toastErr", { msg: e.message }));
  }
});

// Track <details> open states across polls (bounded)
document.addEventListener("toggle", (ev) => {
  const el = ev.target;
  if (!(el instanceof HTMLDetailsElement)) return;
  if (el.dataset.jobId) {
    if (el.open) addCappedSet(openJobIds, el.dataset.jobId, MAX_OPEN_JOBS);
    else openJobIds.delete(el.dataset.jobId);
  }
  if (el.dataset.auditKey) {
    if (el.open) addCappedSet(openAuditKeys, el.dataset.auditKey, MAX_OPEN_AUDIT);
    else openAuditKeys.delete(el.dataset.auditKey);
  }
  if (el.dataset.memDetailId) {
    if (el.open) addCappedSet(openMemIds, el.dataset.memDetailId, MAX_OPEN_MEM);
    else openMemIds.delete(el.dataset.memDetailId);
  }
  if (el.dataset.hubDrawer) {
    if (el.open) addCappedSet(openHubDrawers, el.dataset.hubDrawer, MAX_OPEN_HUB_DRAWERS);
    else openHubDrawers.delete(el.dataset.hubDrawer);
  }
}, true);

// Cross-tab Sync & Smart Visibility/Dialog-Aware Polling
window.addEventListener("storage", (ev) => {
  if (ev.key === "gembridge-theme") applyTheme(ev.newValue || "light", false);
  if (ev.key === "gembridge-lang") {
    currentLang = resolveSavedLang(ev.newValue) || detectBrowserLang();
    resetSigs();
    applyStaticLabels();
    if (latestData) render(latestData);
    renderHubPresets();
    renderMemoryList();
    renderCollabLeases();
    renderCollabThreads();
    renderCollabPosts();
  }
});

const POLL_MS_SSE_OPEN = 12000;
const POLL_MS_FALLBACK = 4000;
const SSE_REFRESH_DEBOUNCE_MS = 120;
let uiEventSource = null;
let uiSseConnected = false;
let uiSseRefreshTimer = null;
let uiPollTimer = null;

function scheduleUiPollTimer() {
  if (uiPollTimer) {
    clearInterval(uiPollTimer);
    uiPollTimer = null;
  }
  const intervalMs = uiSseConnected ? POLL_MS_SSE_OPEN : POLL_MS_FALLBACK;
  uiPollTimer = setInterval(() => {
    if (uiLocked || document.hidden || document.querySelector("dialog[open]")) return;
    if (pollSkipTicks > 0) {
      pollSkipTicks -= 1;
      return;
    }
    refresh(false);
  }, intervalMs);
}

function scheduleSseRefresh() {
  if (uiLocked || uiSseRefreshTimer) return;
  uiSseRefreshTimer = setTimeout(() => {
    uiSseRefreshTimer = null;
    if (uiLocked || document.hidden || document.querySelector("dialog[open]")) return;
    refresh(false);
  }, SSE_REFRESH_DEBOUNCE_MS);
}

function stopUiEventStream() {
  if (uiSseRefreshTimer) {
    clearTimeout(uiSseRefreshTimer);
    uiSseRefreshTimer = null;
  }
  if (uiEventSource) {
    try { uiEventSource.close(); } catch (e) {}
    uiEventSource = null;
  }
  if (uiSseConnected) {
    uiSseConnected = false;
    scheduleUiPollTimer();
  }
}

function startUiEventStream() {
  if (uiLocked || typeof EventSource !== "function") {
    uiSseConnected = false;
    scheduleUiPollTimer();
    return;
  }
  if (uiEventSource) return;
  try {
    const es = new EventSource("/_local/api/events", { withCredentials: true });
    uiEventSource = es;
    es.onopen = () => {
      if (uiEventSource !== es) return;
      if (!uiSseConnected) {
        uiSseConnected = true;
        scheduleUiPollTimer();
      }
    };
    es.addEventListener("refresh", () => {
      if (uiEventSource !== es || uiLocked) return;
      scheduleSseRefresh();
    });
    es.onerror = () => {
      if (uiEventSource !== es) return;
      if (uiSseConnected) {
        uiSseConnected = false;
        scheduleUiPollTimer();
      }
      if (es.readyState === EventSource.CLOSED) {
        uiEventSource = null;
      }
    };
  } catch (e) {
    uiEventSource = null;
    uiSseConnected = false;
    scheduleUiPollTimer();
  }
}

window.addEventListener("beforeunload", stopUiEventStream);
window.addEventListener("pagehide", stopUiEventStream);

document.addEventListener("visibilitychange", () => {
  if (!uiLocked && !document.hidden && !document.querySelector("dialog[open]")) {
    if (!uiEventSource) startUiEventStream();
    refresh(false);
  }
});

function syncVisionDialogFields() {
  const provEl = document.getElementById("vdlg-provider");
  const prov = provEl ? provEl.value : "off";
  const apiFields = document.getElementById("vdlg-api-fields");
  const autoWrap = document.getElementById("vdlg-auto-wrap");
  const urlEl = document.getElementById("vdlg-url");
  const modelEl = document.getElementById("vdlg-model");
  if (apiFields) apiFields.hidden = (prov !== "gemini" && prov !== "openai");
  if (autoWrap) autoWrap.hidden = (prov === "off");
  if (urlEl) {
    urlEl.placeholder = prov === "gemini"
      ? "https://generativelanguage.googleapis.com/v1beta"
      : "http://127.0.0.1:11434/v1";
  }
  if (modelEl) {
    modelEl.placeholder = prov === "gemini" ? "gemini-2.5-flash" : "qwen2.5vl:7b";
  }
}

const visionProvSelect = document.getElementById("vdlg-provider");
if (visionProvSelect) {
  visionProvSelect.addEventListener("change", syncVisionDialogFields);
}

const haUrlInput = document.getElementById("ha-url");
if (haUrlInput) {
  haUrlInput.addEventListener("input", () => syncLanHttpToggle(haEditingForceLanHttp));
}

window.addEventListener("focus", () => {
  if (uiLocked || !pendingOAuthServer) return;
  const openDlg = document.querySelector("dialog[open]");
  if (!openDlg || openDlg.id === "hub-oauth-link-dialog") {
    refresh(false);
  }
});

const uiLoginForm = document.getElementById("ui-login-form");
if (uiLoginForm) {
  uiLoginForm.addEventListener("submit", submitUiLogin);
}

wireAllDialogs();
applyTheme(document.documentElement.dataset.theme || "light", false);
applyStaticLabels();
syncAuthGateUI();
syncVisibleView();
syncMemorySubTabUI();
  if (!uiLocked) {
  refresh(false);
  startUiEventStream();
  loadCollabDag(false);
  if (currentView === "hub") {
    loadHubPresets(false);
  }
  if (currentView === "memory") {
    ensureMemoryViewLoaded();
  }
} else {
  const loginTokInit = document.getElementById("ui-login-token");
  if (loginTokInit) {
    try { loginTokInit.focus(); } catch (e) {}
  }
}
scheduleUiPollTimer();
setInterval(() => {
  if (uiLocked || document.hidden || document.querySelector("dialog[open]")) return;
  tickLeaseCountdowns();
}, 2000);
setInterval(() => {
  if (uiLocked || document.hidden) return;
  if (typeof tickCollabLiveClocks === "function") {
    tickCollabLiveClocks();
  }
}, 1000);

/* ==========================================================================
   Multi-Agent Interactive DAG Collaboration Workbench Controller (v0.13.0)
   ========================================================================== */
const CW_NODE_W = 268;
const CW_NODE_H = 116;
const CW_COL_GAP = 98;
const CW_ROW_GAP = 30;

function applyCollabWorkbenchLabels(L) {
  const C = L.cw || {};
  setText("rail-connect-agents-lbl", C.connectAgentBtn || "Connect Agent");
  setText("cw-title", (L.nav && L.nav.collab) || "Collab");
  setText("cw-repo-bar-lbl", C.repoBarLbl || "Repo");
  setText("cw-btn-browse-repo", C.browseRepoBtn || "Browse...");
  setText("cbd-repo-browse", C.browseRepoBtn || "Browse...");
  setText("cw-engine-bar-lbl", C.workerBarLbl || "Worker");
  setText("cw-autochat-lbl", C.autoChatLbl || "Auto-run chat plans");
  setText("cw-autojudge-lbl", C.autoJudgeLbl || "AI cross-review");
  setText("cw-more-btn", C.moreMenuBtn || "More \u25BE");
  setText("cw-btn-clear-merged", C.clearMergedBtn || "Clear merged tasks");
  setText("cw-btn-show-guide", C.showGuideBtn || "Show quick usage tip");
  setText("cw-howto-text", C.howToStripText || "How it works: Type a request above or tell Gemini Chat 'Send this edit to GemBridge Collab'. All edits run inside an isolated safe copy; review the green/red code diff on the right and click Merge when happy.");
  setText("cw-btn-new-batch", C.newBatchBtn || "+ Multi-step");
  setText("cw-btn-add-task", C.addNodeBtn || "+ Node");
  setText("cw-btn-seed-demo", C.seedDemoBtn || "Demo");
  setText("cw-btn-autorun-batch", C.autoRunReadyBtn || "Run ready");
  setText("cw-btn-approve-all", C.approveAllBtn || "Approve pending");
  setText("cw-tab-canvas", C.modeCanvas || "DAG");
  setText("cw-tab-list", C.modeList || "Board");
  setText("cw-btn-refresh", L.refreshNow || "Refresh");
  setText("cw-btn-del-batch", C.deleteBatchBtn || "Delete");
  const quickIn = document.getElementById("cw-quick-in");
  if (quickIn) quickIn.placeholder = C.quickDispatchPh || "Type one sentence to run in an isolated Git copy (or dispatch from Gemini Chat)...";
  setText("cw-quick-btn", C.quickDispatchBtn || "Run in background");
  setText("cw-empty-title", C.emptyTitle || "Popup-Free Background Build & Merge Cockpit");
  setText("cw-empty-desc", C.emptyDesc || "Brainstorm in Gemini Web or Alt+G and dispatch tasks here, or type a one-line instruction above.");
  setText("cw-empty-browse-btn", C.emptyBrowseBtn || "Select Git repository folder");
  setText("cw-empty-demo-btn", C.emptyDemoBtn || "Try sandbox demo");
  setText("cw-btn-fit", C.hudFit || "Fit");
  setText("cw-btn-grid", C.hudGrid || "Grid");
  setText("cw-dr-q-lbl", C.waitingAnswerTitle || "Agent is waiting for your answer");
  const ansIn = document.getElementById("cw-dr-answer-in");
  if (ansIn) ansIn.placeholder = C.answerPh || "Type your decision to resume execution...";
  setText("cw-dr-answer-btn", C.replyBtn || "Reply");
  setText("cw-dr-rw-lbl", C.reworkNoteLbl || "Latest instruction:");
  setText("cw-dr-deliv-lbl", C.deliverableLbl || "Code changes & verification");
  setText("cw-dr-crit-lbl", C.criteriaLbl || "Acceptance checks");
  setText("cw-dr-verify-lbl", C.verifyLbl || "Test / verification command");
  setText("cw-dr-run-verify", C.runVerifyBtn || "Run test");
  setText("cw-dr-diff-sub", C.diffSub || "Inline red/green diff from isolated Git worktree");
  setText("cw-dr-view-diff", C.viewDiffBtn || "Full screen");
  setText("cw-dr-goal-lbl", C.goalLbl || "Task goal");
  setText("cw-dr-open-ho", C.openHandoffBtn || "Open logs folder");
  setText("cw-dr-open-wt", C.openWorktreeBtn || "Open isolated folder");
  setText("cw-dr-hist-lbl", C.historyLbl || "Task prompt & execution history");
  setText("cad-title", C.cadTitle || "Connect Local Coding Agents");
  setText("cad-sub", C.cadSub || "Local coding agents connect directly to 127.0.0.1 loopback MCP to claim queued DAG tasks and work inside isolated Git worktrees.");
  setText("cad-close", L.done || "Done");
  setText("cbd-title-lbl", C.batchTitleLbl || "Workflow title");
  setText("cbd-repo-lbl", C.repoLbl || "Target Git repository");
  setText("cbd-nodes-lbl", C.nodesBuilderLbl || "Task nodes & dependencies");
  setText("cbd-tpl-btn", C.loadTplBtn || "Load 3-node pipeline template");
  setText("cbd-add-row-btn", C.addRowBtn || "+ Add node row");
  setText("cbd-autorun-lbl", C.autoRunOnCreateLbl || "Automatically spawn worker for ready root tasks after creation");
  setText("cbd-cancel", L.cancel || "Cancel");
  setText("crd-title", C.reworkDlgTitle || "Send back for rework");
  setText("crd-sub", C.reworkDlgSub || "Increments the round counter and revises inside the isolated worktree.");
  setText("crd-agent-lbl", C.assignedAgentLbl || "Assigned coding agent");
  setText("crd-note-lbl", C.reworkInstrLbl || "Rework instructions");
  setText("crd-cancel", L.cancel || "Cancel");
  setText("crd-submit", C.reworkSubmitBtn || "Send back (R+1)");
}

function cwFmt(tmpl, vars) {
  return String(tmpl || "").replace(/\{([A-Za-z0-9_]+)\}/g, (_, k) =>
    (vars && vars[k] !== undefined && vars[k] !== null) ? String(vars[k]) : ("{" + k + "}")
  );
}

function cwLiveElapsedSec(startedAtSec, fallbackSec) {
  const s = Number(startedAtSec) || 0;
  if (s > 1e8) {
    return Math.max(0, Math.round(Date.now() / 1000 - s));
  }
  return Math.max(0, Math.round(Number(fallbackSec) || 0));
}

function cwGetLivePhaseInfo(tk) {
  if (!tk) return null;
  const r = tk.runner;
  if (r && (r.status === "starting" || r.status === "running" || r.status === "verifying" || r.status === "reviewing")) {
    const rawPhase = String(r.phase || "").trim();
    const phase = rawPhase || (
      r.status === "starting" ? "worktree_prep" : (
        r.status === "verifying" ? "verifying" : (
          r.status === "reviewing" ? "judging" : "worker_running"
        )
      )
    );
    return {
      phase,
      status: r.status,
      startedAt: Number(r.started_at) || 0,
      phaseStartedAt: Number(r.phase_started_at) || Number(r.started_at) || 0,
      elapsedSec: Number(r.elapsed_sec) || 0,
      phaseElapsedSec: Number(r.phase_elapsed_sec) || Number(r.elapsed_sec) || 0,
      detail: String(r.phase_detail || ""),
      engineLabel: r.engine_label || cwAgentDisplayName(r.engine)
    };
  }
  const tid = tk.task_id;
  const jm = (tid && cwJudgingMap && cwJudgingMap[tid]) || null;
  if (tid && ((cwJudgingTaskId === tid) || cwJudgingTasks.includes(tid) || jm)) {
    const pStart = jm ? (Number(jm.phase_started_at) || 0) : 0;
    const pEl = jm ? (Number(jm.phase_elapsed_sec) || 0) : 0;
    return {
      phase: "judging",
      status: "reviewing",
      startedAt: pStart,
      phaseStartedAt: pStart,
      elapsedSec: pEl,
      phaseElapsedSec: pEl,
      detail: String((jm && jm.phase_detail) || ""),
      engineLabel: String((jm && jm.reviewer_label) || "AI Judge")
    };
  }
  return null;
}

function cwPhaseShortLabel(phase) {
  const C = tr().cw || {};
  if (phase === "worktree_prep") return C.phasePrep || "Preparing safe copy";
  if (phase === "verifying") return C.phaseVerify || "Running tests";
  if (phase === "self_healing") return C.phaseSelfHeal || "Auto-fixing";
  if (phase === "judging") return C.phaseJudge || "AI Judge auditing";
  return C.phaseWorker || "AI editing";
}

function cwHasAnyActiveTask() {
  const pool = cwAllTasks.length ? cwAllTasks : cwTasks;
  if (cwJudgingTaskId || cwJudgingTasks.length > 0) return true;
  return pool.some(t => cwIsActivelyRunning(t));
}

function tickCollabLiveClocks() {
  if (currentView === "collab") {
    const nodes = document.querySelectorAll("[data-cw-live-start]");
    nodes.forEach(el => {
      const startSec = Number(el.getAttribute("data-cw-live-start")) || 0;
      const fbSec = Number(el.getAttribute("data-cw-live-fallback")) || 0;
      const prefix = el.getAttribute("data-cw-live-prefix") || "";
      const sec = cwLiveElapsedSec(startSec, fbSec);
      el.textContent = prefix ? (prefix + " · " + sec + "s") : (sec + "s");
    });
  }
  if (!cwLoading && cwHasAnyActiveTask() && (Date.now() - cwLastFetchAt) >= 3000) {
    loadCollabDag(false);
    if (cwSelectedTaskId && currentView === "collab") {
      loadCollabTaskDetail(cwSelectedTaskId, false);
    }
  }
}

function cwIsActivelyRunning(tk) {
  return !!cwGetLivePhaseInfo(tk);
}

function cwEffectiveStatus(tk) {
  if (!tk) return "queued";
  if (cwIsActivelyRunning(tk)) return "running";
  if (tk.status === "running") {
    return (Number(tk.changed_count) > 0) ? "review" : "queued";
  }
  return tk.status || "queued";
}

function cwStatusLabel(st, tk) {
  const C = (tr().cw && tr().cw.statuses) || {};
  const pInfo = tk ? cwGetLivePhaseInfo(tk) : null;
  if (pInfo) {
    const sec = cwLiveElapsedSec(pInfo.startedAt || pInfo.phaseStartedAt, pInfo.elapsedSec);
    return cwPhaseShortLabel(pInfo.phase) + " · " + sec + "s";
  }
  if (tk && tk.status === "running" && !cwIsActivelyRunning(tk) && !(Number(tk.changed_count) > 0)) {
    return C.paused_ready || C.queued || "Ready to start";
  }
  const map = {
    pending_approval: C.pending_approval || "Needs approval",
    blocked_dep: C.blocked_dep || "Waiting previous step",
    queued: C.queued || "Ready to start",
    running: C.running || "Editing",
    waiting_input: C.waiting_input || "Waiting answer",
    review: C.review || "Ready to merge",
    failed: C.failed || "Needs attention",
    accepted: C.accepted || "Merged"
  };
  return map[st] || st;
}

function cwStatusLiveAttrs(tk) {
  const pInfo = tk ? cwGetLivePhaseInfo(tk) : null;
  if (!pInfo) return "";
  const stEpoch = pInfo.startedAt || pInfo.phaseStartedAt || 0;
  return ' data-cw-live-start="' + esc(stEpoch) + '" data-cw-live-fallback="' + esc(pInfo.elapsedSec || 0) + '" data-cw-live-prefix="' + esc(cwPhaseShortLabel(pInfo.phase)) + '"';
}

function cwAgentDisplayName(ag) {
  const raw = String(ag || "").trim();
  const s = raw.toLowerCase();
  const C = tr().cw || {};
  if (s === "chat-direct" || s === "any") return C.chatDirectShort || "Chat AI (Safe Copy)";
  const hitRunner = cwRunners.find(r => String(r.engine || "").toLowerCase() === s);
  if (hitRunner && hitRunner.label) return hitRunner.label;
  if (s === "claude-code") return "Claude Code";
  if (s === "codex") return "Codex CLI";
  if (s === "gemini-cli") return "Gemini CLI";
  if (s === "opencode") return "OpenCode";
  if (s === "antigravity" || s === "agy") return "Antigravity CLI (agy)";
  if (s === "cursor") return "Cursor";
  return raw || "Worker";
}

function populateCwEngineSelect(selEl, preferredEngine) {
  if (!selEl) return;
  const C = tr().cw || {};
  const installed = cwRunners.filter(r => r.installed).map(r => ({
    engine: r.engine,
    text: cwFormatRunnerOptionLabel(r)
  }));
  installed.push({
    engine: "chat-direct",
    text: C.chatDirectWorkerOpt || "Chat AI / Other Connected Window (No local CLI needed)"
  });
  selEl.disabled = false;
  const pref = String(preferredEngine || (cwPrefs && cwPrefs.default_engine) || "").trim().toLowerCase();
  const chosen = installed.some(r => String(r.engine).toLowerCase() === pref) ? pref : installed[0].engine;
  selEl.innerHTML = installed.map(r =>
    '<option value="' + esc(r.engine) + '"' + (String(r.engine).toLowerCase() === chosen ? ' selected' : '') + '>' +
      esc(r.text) +
    '</option>'
  ).join("");
}

function cwFormatRunnerOptionLabel(r) {
  const lbl = r.label || r.engine;
  if (r.quota_tag && !String(lbl).includes(r.quota_tag)) {
    return lbl + " [" + r.quota_tag + "]";
  }
  return lbl;
}

function populateCwRepoSelect(selEl, activeRepo) {
  if (!selEl) return;
  const C = tr().cw || {};
  const opts = [];
  const targetVal = String(activeRepo || (cwPrefs && cwPrefs.default_repo) || "").trim();
  let matched = false;
  cwRepos.forEach(r => {
    const val = r.repo_root || r.repo_path;
    const isSel = targetVal && (val.toLowerCase() === targetVal.toLowerCase() || String(r.repo_path).toLowerCase() === targetVal.toLowerCase());
    if (isSel) matched = true;
    opts.push(
      '<option value="' + esc(val) + '"' + (isSel ? ' selected' : '') + '>' +
        esc(r.label) + ' (' + esc(r.branch) + ')' +
      '</option>'
    );
  });
  if (targetVal && targetVal !== "_demo" && targetVal !== "." && !matched) {
    const baseName = targetVal.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || targetVal;
    opts.unshift('<option value="' + esc(targetVal) + '" selected>' + esc(baseName) + '</option>');
    matched = true;
  }
  opts.push(
    '<option value="_demo"' + (targetVal === "_demo" ? ' selected' : '') + '>' +
      esc(C.sandboxRepoOpt || "Sandbox Demo Repo (_demo)") +
    '</option>'
  );
  selEl.innerHTML = opts.join("");
}

async function saveCwCockpitPrefs(partial) {
  try {
    const res = await apiPost("/_local/api/collab/dag/batch", {
      mode: "save_prefs",
      ...partial
    });
    if (res.prefs) cwPrefs = res.prefs;
    if (Array.isArray(res.repos)) cwRepos = res.repos;
    if (res.active_repo_dirty && typeof res.active_repo_dirty === "object") {
      cwActiveRepoDirty = res.active_repo_dirty;
    }
    lastSig.cwCanvas = "";
    renderCollabWorkbench();
    return res;
  } catch (e) {
    showToast(t("toastErr", { msg: e.message }));
    return null;
  }
}

function ensureCollabDagLoaded() {
  if (!cwLoaded || cwStale) {
    loadCollabDag(false);
  } else {
    renderCollabWorkbench();
  }
}

async function loadCollabDag(showToastErr, explicitBatchId) {
  if (cwLoading && !explicitBatchId) return;
  cwLoading = true;
  try {
    const bid = explicitBatchId !== undefined
      ? explicitBatchId
      : (cwActiveBatch ? cwActiveBatch.batch_id : "");
    const qs = bid ? ("?batch_id=" + encodeURIComponent(bid)) : "";
    const r = await fetch("/_local/api/collab/dag" + qs, { cache: "no-store", credentials: "same-origin" });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    const data = await r.json();
    if (!r.ok || data.ok === false) {
      throw new Error(resolveApiError(data, r.status));
    }
    const prevBid = cwActiveBatch ? cwActiveBatch.batch_id : "";
    cwBatches = Array.isArray(data.batches) ? data.batches : [];
    cwActiveBatch = data.active_batch || null;
    cwTasks = Array.isArray(data.tasks) ? data.tasks : [];
    cwAllTasks = Array.isArray(data.all_tasks) && data.all_tasks.length ? data.all_tasks : cwTasks;
    cwRepos = Array.isArray(data.repos) ? data.repos : [];
    cwActiveRepoDirty = (data.active_repo_dirty && typeof data.active_repo_dirty === "object") ? data.active_repo_dirty : null;
    cwAgents = Array.isArray(data.agents) ? data.agents : [];
    cwRunners = Array.isArray(data.runners) ? data.runners : [];
    cwJudgingTasks = Array.isArray(data.judging_tasks) ? data.judging_tasks : [];
    cwJudgingMap = (data.judging_map && typeof data.judging_map === "object") ? data.judging_map : {};
    cwCollabToolsetEnabled = data.collab_toolset_enabled !== false;
    cwLastFetchAt = Date.now();
    if (data.prefs && typeof data.prefs === "object") {
      cwPrefs = data.prefs;
    }
    cwLoaded = true;
    cwStale = false;
    renderRailAgentChips();

    const curBid = cwActiveBatch ? cwActiveBatch.batch_id : "";
    if (curBid !== prevBid) {
      cwNeedsInitialFit = true;
    }
    const poolTasks = cwMode === "list" ? cwAllTasks : cwTasks;
    if (cwSelectedTaskId && !poolTasks.some(t => t.task_id === cwSelectedTaskId)) {
      cwSelectedTaskId = "";
      cwSelectedDetail = null;
    }
    if (!cwSelectedTaskId && poolTasks.length) {
      const autoPick = poolTasks.find(t => cwEffectiveStatus(t) === "review" || cwIsActivelyRunning(t) || t.status === "waiting_input" || t.status === "failed") || poolTasks[0];
      if (autoPick) cwSelectedTaskId = autoPick.task_id;
    }
    lastSig.cwCanvas = "";
    renderCollabWorkbench();
    if (cwSelectedTaskId) {
      await loadCollabTaskDetail(cwSelectedTaskId, false);
    }
  } catch (e) {
    if (showToastErr) showToast(t("toastErr", { msg: e.message }));
  } finally {
    cwLoading = false;
  }
}

async function loadCollabTaskDetail(taskId, refreshEv) {
  if (!taskId) return;
  try {
    const qs = refreshEv ? "?refresh=1" : "";
    const r = await fetch("/_local/api/collab/dag/tasks/" + encodeURIComponent(taskId) + qs, {
      cache: "no-store",
      credentials: "same-origin"
    });
    if (r.status === 401) {
      enterUiLoginGate(true);
      return;
    }
    const data = await r.json();
    if (!r.ok || data.ok === false) {
      throw new Error(resolveApiError(data, r.status));
    }
    if (data.task && data.task.task_id === cwSelectedTaskId) {
      cwSelectedDetail = data.task;
      lastSig.cwDrawer = "";
      renderCollabDrawer();
    }
  } catch (e) {
    showToast(t("toastErr", { msg: e.message }));
  }
}

function renderRailAgentChips() {
  const wrap = document.getElementById("rail-agent-chips");
  if (!wrap) return;
  const detected = cwAgents.filter(a => a.detected && a.role === "worker");
  if (!detected.length) {
    wrap.innerHTML = "";
    return;
  }
  wrap.innerHTML = detected.slice(0, 3).map(a => {
    const cls = a.id === "antigravity" ? "is-ag" : (a.id === "claude-code" ? "is-cc" : (a.id === "codex" ? "is-cdx" : ""));
    return '<span class="agent-mini-dot ' + cls + '">' + esc(a.short || a.name.slice(0, 3)) + '</span>';
  }).join("");
}

function computeCwNodePositions(tasks) {
  const byCol = new Map();
  tasks.forEach(tk => {
    const c = Number(tk.topo_col) || 0;
    if (!byCol.has(c)) byCol.set(c, []);
    byCol.get(c).push(tk);
  });
  let maxRows = 1;
  byCol.forEach(arr => { if (arr.length > maxRows) maxRows = arr.length; });
  const totalMaxH = maxRows * CW_NODE_H + Math.max(0, maxRows - 1) * CW_ROW_GAP;

  const pos = new Map();
  byCol.forEach((arr, colIdx) => {
    const colH = arr.length * CW_NODE_H + Math.max(0, arr.length - 1) * CW_ROW_GAP;
    const offsetY = 42 + Math.max(0, Math.round((totalMaxH - colH) / 2));
    const x = 44 + colIdx * (CW_NODE_W + CW_COL_GAP);
    arr.forEach((tk, rowIdx) => {
      pos.set(tk.task_id, {
        x,
        y: offsetY + rowIdx * (CW_NODE_H + CW_ROW_GAP)
      });
    });
  });
  return { pos, maxCols: byCol.size || 1, totalH: totalMaxH + 96 };
}

function applyCwPlaneTransform() {
  const plane = document.getElementById("cw-plane");
  if (plane) {
    plane.style.transform = "translate(" + Math.round(cwPanX) + "px," + Math.round(cwPanY) + "px) scale(" + cwZoom.toFixed(3) + ")";
  }
  setText("cw-zoom-lbl", Math.round(cwZoom * 100) + "%");
}

function fitCollabCanvas() {
  if (!cwTasks.length) {
    cwPanX = 36;
    cwPanY = 36;
    cwZoom = 1.0;
    applyCwPlaneTransform();
    return;
  }
  const vp = document.getElementById("cw-viewport");
  const rect = (vp && typeof vp.getBoundingClientRect === "function")
    ? vp.getBoundingClientRect()
    : { width: 880, height: 560 };
  const vpW = Math.max(320, rect.width || 880);
  const vpH = Math.max(260, rect.height || 560);
  const { pos } = computeCwNodePositions(cwTasks);
  let maxX = CW_NODE_W + 80;
  let maxY = CW_NODE_H + 80;
  pos.forEach(p => {
    if (p.x + CW_NODE_W + 44 > maxX) maxX = p.x + CW_NODE_W + 44;
    if (p.y + CW_NODE_H + 44 > maxY) maxY = p.y + CW_NODE_H + 44;
  });
  const scale = Math.min(1.15, Math.max(0.55, Math.min((vpW - 40) / maxX, (vpH - 40) / maxY)));
  cwZoom = scale;
  cwPanX = Math.max(20, Math.round((vpW - maxX * scale) / 2));
  cwPanY = Math.max(20, Math.round((vpH - maxY * scale) / 2));
  applyCwPlaneTransform();
}

function renderCollabWorkbench() {
  const L = tr();
  const C = L.cw || {};
  const sel = document.getElementById("cw-batch-select");
  const addBtn = document.getElementById("cw-btn-add-task");
  const delBtn = document.getElementById("cw-btn-del-batch");
  const appBtn = document.getElementById("cw-btn-approve-all");
  const metaTag = document.getElementById("cw-batch-meta");
  const emptyOverlay = document.getElementById("cw-empty-overlay");
  const vp = document.getElementById("cw-viewport");
  const feedCol = document.getElementById("cw-feed-col");
  const listView = document.getElementById("cw-list-view");
  const howtoEl = document.getElementById("cw-howto-strip");

  if (!sel || !vp || !listView) return;
  if (howtoEl) howtoEl.hidden = !!cwGuideDismissed;
  const tsWarnEl = document.getElementById("cw-toolset-warn");
  if (tsWarnEl) {
    const disabledArr = Array.isArray(latestData && latestData.disabled_toolsets) ? latestData.disabled_toolsets : [];
    const isCollabBlocked = !cwCollabToolsetEnabled || disabledArr.includes("collab");
    tsWarnEl.hidden = !isCollabBlocked;
    setText("cw-toolset-warn-txt", C.toolsetWarnTxt || "Chat dispatch tool (collab_board) is hidden by Solo Lite quota mode, so remote chat agents cannot send tasks here.");
    setText("cw-btn-enable-toolset", C.toolsetEnableBtn || "Enable collab_board for chat");
  }

  populateCwRepoSelect(document.getElementById("cw-repo-select"), cwPrefs && cwPrefs.default_repo);
  populateCwEngineSelect(document.getElementById("cw-default-engine"), cwPrefs && cwPrefs.default_engine);
  const dirtyPillEl = document.getElementById("cw-repo-dirty-pill");
  if (dirtyPillEl) {
    const repoSelEl = document.getElementById("cw-repo-select");
    const isDemoSel = repoSelEl && repoSelEl.value === "_demo";
    if (!isDemoSel && cwActiveRepoDirty && cwActiveRepoDirty.is_dirty && Number(cwActiveRepoDirty.dirty_count) > 0) {
      dirtyPillEl.hidden = false;
      dirtyPillEl.textContent = cwFmt(
        C.dirtyRepoPill || "{count} uncommitted local file(s) (auto-synced to safe copy)",
        { count: cwActiveRepoDirty.dirty_count }
      );
      const dFiles = Array.isArray(cwActiveRepoDirty.dirty_files) ? cwActiveRepoDirty.dirty_files : [];
      dirtyPillEl.title = dFiles.slice(0, 10).join("\n");
    } else {
      dirtyPillEl.hidden = true;
      dirtyPillEl.textContent = "";
      dirtyPillEl.title = "";
    }
  }
  const autoChatSw = document.getElementById("cw-autochat-switch");
  if (autoChatSw) {
    autoChatSw.setAttribute("aria-checked", String(!!(cwPrefs && cwPrefs.auto_execute_chat)));
  }
  const autoJudgeSw = document.getElementById("cw-autojudge-switch");
  if (autoJudgeSw) {
    autoJudgeSw.setAttribute("aria-checked", String(!!(cwPrefs && cwPrefs.auto_ai_review)));
  }

  const unifiedPool = cwAllTasks.length ? cwAllTasks : cwTasks;
  if (!cwBatches.length || !unifiedPool.length) {
    sel.innerHTML = '<option value="">' + esc(C.noWorkflowOpt || "No tasks yet") + '</option>';
    sel.disabled = true;
    sel.hidden = true;
    if (addBtn) addBtn.hidden = true;
    if (delBtn) delBtn.hidden = true;
    if (appBtn) appBtn.hidden = true;
    const autoBatchBtn0 = document.getElementById("cw-btn-autorun-batch");
    if (autoBatchBtn0) autoBatchBtn0.hidden = true;
    if (metaTag) metaTag.hidden = true;
    vp.hidden = true;
    if (feedCol) feedCol.hidden = true;
    listView.hidden = true;
    if (emptyOverlay) emptyOverlay.hidden = false;
    document.getElementById("cw-nodes-layer").innerHTML = "";
    document.getElementById("cw-edges-svg").innerHTML = "";
    listView.innerHTML = "";
    document.getElementById("cw-drawer").hidden = true;
    return;
  }

  sel.disabled = false;
  sel.hidden = cwMode !== "canvas";
  sel.innerHTML = cwBatches.map(b =>
    '<option value="' + esc(b.batch_id) + '"' + ((cwActiveBatch && cwActiveBatch.batch_id === b.batch_id) ? ' selected' : '') + '>' +
      esc(b.title) + ' (' + esc(b.accepted_tasks) + '/' + esc(b.total_tasks) + ')' +
    '</option>'
  ).join("");

  const activeItems = unifiedPool.filter(tk => tk.status !== "accepted");
  const mergedItems = unifiedPool.filter(tk => tk.status === "accepted");
  let filteredList = unifiedPool;
  if (cwFilter === "active") {
    filteredList = activeItems.length ? activeItems : unifiedPool;
  } else if (cwFilter === "merged") {
    filteredList = mergedItems;
  }

  const fltAct = document.getElementById("cw-flt-active");
  const fltAll = document.getElementById("cw-flt-all");
  const fltMrg = document.getElementById("cw-flt-merged");
  if (fltAct) {
    fltAct.setAttribute("aria-pressed", String(cwFilter === "active"));
    fltAct.textContent = (C.filterActiveLbl || "Active") + " (" + activeItems.length + ")";
  }
  if (fltAll) {
    fltAll.setAttribute("aria-pressed", String(cwFilter === "all"));
    fltAll.textContent = (C.filterAllLbl || "All") + " (" + unifiedPool.length + ")";
  }
  if (fltMrg) {
    fltMrg.setAttribute("aria-pressed", String(cwFilter === "merged"));
    fltMrg.textContent = (C.filterMergedLbl || "Merged") + " (" + mergedItems.length + ")";
  }

  if (emptyOverlay) emptyOverlay.hidden = true;
  if (addBtn) addBtn.hidden = !cwActiveBatch;
  if (delBtn) delBtn.hidden = !cwActiveBatch;
  const scopeTasks = cwMode === "canvas" ? cwTasks : unifiedPool;
  const pendingCnt = scopeTasks.filter(tk => tk.status === "pending_approval").length;
  const readyCnt = scopeTasks.filter(tk => (tk.status === "queued" || tk.status === "pending_approval") && !cwIsActivelyRunning(tk)).length;
  const hasInstalledCli = cwRunners.some(r => r.installed);
  const autoBatchBtn = document.getElementById("cw-btn-autorun-batch");
  if (autoBatchBtn) {
    autoBatchBtn.hidden = !(hasInstalledCli && readyCnt > 0);
    autoBatchBtn.textContent = (C.autoRunReadyBtn || "Start waiting") + " (" + readyCnt + ")";
  }
  if (appBtn) {
    appBtn.hidden = pendingCnt === 0;
    appBtn.textContent = (C.approveAllBtn || "Approve") + " (" + pendingCnt + ")";
  }
  if (metaTag) metaTag.hidden = true;

  const tabCanvas = document.getElementById("cw-tab-canvas");
  const tabList = document.getElementById("cw-tab-list");
  if (tabCanvas) tabCanvas.setAttribute("aria-pressed", String(cwMode === "canvas"));
  if (tabList) tabList.setAttribute("aria-pressed", String(cwMode === "list"));
  vp.hidden = cwMode !== "canvas";
  if (feedCol) feedCol.hidden = cwMode !== "list";
  listView.hidden = cwMode !== "list";
  vp.setAttribute("data-grid", cwGridOn ? "on" : "off");
  const gridBtn = document.getElementById("cw-btn-grid");
  if (gridBtn) gridBtn.setAttribute("aria-pressed", String(cwGridOn));

  const sig = currentLang + "|" + cwMode + "|" + cwFilter + "|" + cwSelectedTaskId + "|" + JSON.stringify(cwTasks) + "|" + JSON.stringify(unifiedPool);
  if (sig === lastSig.cwCanvas) {
    renderCollabDrawer();
    return;
  }
  lastSig.cwCanvas = sig;

  const { pos, maxCols, totalH } = computeCwNodePositions(cwTasks);
  const byId = new Map(cwTasks.map(tk => [tk.task_id, tk]));
  const svgW = maxCols * (CW_NODE_W + CW_COL_GAP) + 120;
  const svgEl = document.getElementById("cw-edges-svg");
  svgEl.setAttribute("width", String(svgW));
  svgEl.setAttribute("height", String(totalH));

  const edgePaths = [];
  cwTasks.forEach(tk => {
    const dst = pos.get(tk.task_id);
    if (!dst || !Array.isArray(tk.depends_on)) return;
    tk.depends_on.forEach(depId => {
      const src = pos.get(depId);
      const upTask = byId.get(depId);
      if (!src || !upTask) return;
      const x1 = src.x + CW_NODE_W;
      const y1 = src.y + Math.round(CW_NODE_H / 2);
      const x2 = dst.x;
      const y2 = dst.y + Math.round(CW_NODE_H / 2);
      const dx = Math.max(44, Math.round((x2 - x1) * 0.52));
      let edgeCls = "cw-edge";
      if (upTask.status === "accepted") edgeCls += " is-done";
      else if (upTask.status === "failed") edgeCls += " is-failed";
      else if (tk.status === "blocked_dep") edgeCls += " is-gated";
      edgePaths.push(
        '<path class="' + edgeCls + '" d="M ' + x1 + ' ' + y1 +
        ' C ' + (x1 + dx) + ' ' + y1 + ', ' + (x2 - dx) + ' ' + y2 + ', ' + x2 + ' ' + y2 + '"/>'
      );
    });
  });
  svgEl.innerHTML = edgePaths.join("");

  const nodesLayer = document.getElementById("cw-nodes-layer");
  nodesLayer.innerHTML = cwTasks.map(tk => {
    const p = pos.get(tk.task_id) || { x: 40, y: 40 };
    const isSel = tk.task_id === cwSelectedTaskId;
    const effSt = cwEffectiveStatus(tk);
    const agCls = "ag-" + String(tk.assigned_agent || "").toLowerCase();
    const activeRun = cwIsActivelyRunning(tk) ? tk.runner : null;
    return '<article class="cw-node st-' + esc(effSt) + (isSel ? ' is-selected' : '') + '"' +
      ' data-action="cw-select-task" data-task-id="' + esc(tk.task_id) + '" data-batch-id="' + esc(tk.batch_id) + '"' +
      ' style="left:' + p.x + 'px;top:' + p.y + 'px">' +
      '<div class="cw-node-head">' +
        '<div class="cw-node-title">' + esc(tk.title) + '</div>' +
        '<span class="cw-st-pill st-' + esc(effSt) + '"' + cwStatusLiveAttrs(tk) + '>' + esc(cwStatusLabel(effSt, tk)) + '</span>' +
      '</div>' +
      '<div class="cw-node-lineage">' +
        '<span class="cw-ag-tag ' + esc(agCls) + '">' + esc(cwAgentDisplayName(tk.claimed_by || tk.assigned_agent)) + '</span>' +
      '</div>' +
      '<div class="cw-node-foot">' +
        (activeRun ? ('<span class="cw-foot-chip is-live-run">' + esc(cwPhaseShortLabel(activeRun.phase || "worker_running")) + '</span>') : '') +
        (tk.changed_count > 0 ? ('<span class="cw-foot-chip">' + esc(tk.changed_count) + ' ' + esc(C.filesUnit || "files") + '</span>') : '') +
      '</div>' +
    '</article>';
  }).join("");

  listView.innerHTML = filteredList.length ? filteredList.map(tk => {
    const isSel = tk.task_id === cwSelectedTaskId;
    const effSt = cwEffectiveStatus(tk);
    const repoBase = tk.is_demo ? (C.demoRepoShort || "Sandbox") : (tk.repo_root ? (String(tk.repo_root).replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "") : "");
    const aiRev = tk.evidence && tk.evidence.ai_review;
    const previewTxt = ((aiRev && aiRev.headline) || tk.summary || tk.goal || "").trim();
    const showPreview = previewTxt && previewTxt !== tk.title;
    const multiStepBadge = (Number(tk.batch_total) > 1 && tk.batch_title) ? tk.batch_title : "";
    let judgeChip = "";
    if (aiRev && aiRev.verdict) {
      const vCls = aiRev.verdict === "safe" ? "is-judge-safe" : (aiRev.verdict === "reject" ? "is-judge-reject" : "is-judge-caution");
      const vTxt = aiRev.verdict === "safe"
        ? (C.judgePillSafe || "AI Judge: Safe to merge")
        : (aiRev.verdict === "reject" ? (C.judgePillReject || "AI Judge: Do not merge") : (C.judgePillCaution || "AI Judge: Minor tweak suggested"));
      judgeChip = '<span class="cw-foot-chip ' + vCls + '">' + esc(vTxt) + '</span>';
    }
    return '<div class="cw-list-row' + (isSel ? ' is-selected' : '') + '" data-action="cw-select-task" data-task-id="' + esc(tk.task_id) + '" data-batch-id="' + esc(tk.batch_id) + '">' +
      '<div class="cw-list-main">' +
        '<div class="cw-list-title">' + esc(tk.title) + '</div>' +
        '<div class="cw-list-sub">' +
          judgeChip +
          (repoBase ? ('<span class="cw-foot-chip mono">' + esc(repoBase) + '</span>') : '') +
          '<span>' + esc(cwAgentDisplayName(tk.claimed_by || tk.assigned_agent)) + '</span>' +
          (multiStepBadge ? ('<span class="cw-foot-chip">' + esc(multiStepBadge) + '</span>') : '') +
        '</div>' +
        (showPreview ? ('<div class="cw-list-preview">' + esc(previewTxt) + '</div>') : '') +
      '</div>' +
      '<div class="cw-list-right">' +
        '<span class="cw-st-pill st-' + esc(effSt) + '"' + cwStatusLiveAttrs(tk) + '>' + esc(cwStatusLabel(effSt, tk)) + '</span>' +
      '</div>' +
    '</div>';
  }).join("") : '<div class="cw-dr-lineage">' + esc(C.noFilteredTasks || "No tasks in this filter.") + '</div>';

  renderCollabDrawer();
  if (cwNeedsInitialFit && cwMode === "canvas" && currentView === "collab") {
    const vpRect = typeof vp.getBoundingClientRect === "function" ? vp.getBoundingClientRect() : { width: 880 };
    if ((vpRect.width || 0) > 120) {
      cwNeedsInitialFit = false;
      fitCollabCanvas();
    } else {
      applyCwPlaneTransform();
    }
  } else {
    applyCwPlaneTransform();
  }
}

function renderCollabDrawer() {
  const drawer = document.getElementById("cw-drawer");
  if (!drawer) return;
  const wasHidden = drawer.hidden;
  const tk = cwSelectedDetail || cwAllTasks.find(x => x.task_id === cwSelectedTaskId) || cwTasks.find(x => x.task_id === cwSelectedTaskId);
  if (!cwSelectedTaskId || !tk) {
    drawer.hidden = true;
    if (!wasHidden && cwMode === "canvas" && currentView === "collab") {
      fitCollabCanvas();
    }
    return;
  }
  drawer.hidden = false;
  if (wasHidden && cwMode === "canvas" && currentView === "collab" && !cwNeedsInitialFit) {
    fitCollabCanvas();
  }
  const L = tr();
  const C = L.cw || {};
  const sig = currentLang + "|" + JSON.stringify(tk);
  if (sig === lastSig.cwDrawer) return;
  lastSig.cwDrawer = sig;

  const effSt = cwEffectiveStatus(tk);
  const phaseInfo = cwGetLivePhaseInfo(tk);
  const isActivelyRunning = !!phaseInfo;
  const rawBaseDr = tk.repo_root ? (String(tk.repo_root).replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "") : "";
  const repoBaseDr = (tk.is_demo || rawBaseDr === "_demo_repo") ? (C.demoRepoShort || "Sandbox") : rawBaseDr;
  document.getElementById("cw-dr-badges").innerHTML =
    '<span class="cw-st-pill st-' + esc(effSt) + '"' + cwStatusLiveAttrs(tk) + '>' + esc(cwStatusLabel(effSt, tk)) + '</span>' +
    (repoBaseDr ? ('<span class="cw-foot-chip mono">' + esc(repoBaseDr) + '</span>') : '') +
    (tk.status !== "accepted" ? ('<span class="cw-foot-chip">' + esc(C.safeCopyBadge || "Safe isolated copy") + '</span>') : '');

  setText("cw-dr-title", tk.title);
  const safetyLine = tk.status === "accepted"
    ? (C.mergedSafeNote || "Merged into your project.")
    : (C.unmergedSafeNote || "Isolated safe copy: your main project files stay untouched until you click Merge.");
  setText("cw-dr-lineage", cwAgentDisplayName(tk.claimed_by || tk.assigned_agent) + " · " + safetyLine);

  const qBox = document.getElementById("cw-dr-question-box");
  if (qBox) {
    qBox.hidden = tk.status !== "waiting_input" || !tk.question;
    setText("cw-dr-q-text", tk.question || "");
  }

  const rwBox = document.getElementById("cw-dr-rework-box");
  if (rwBox) {
    rwBox.hidden = !tk.review_note;
    setText("cw-dr-rw-text", tk.review_note || "");
  }

  const ev = tk.evidence || {};
  const wsSync = (ev.workspace_sync && typeof ev.workspace_sync === "object") ? ev.workspace_sync : null;
  const syncBox = document.getElementById("cw-dr-sync-box");
  if (syncBox) {
    if (wsSync && wsSync.dirty_synced && tk.status !== "accepted") {
      const ovFiles = Array.isArray(wsSync.overlapping_dirty_files) ? wsSync.overlapping_dirty_files : [];
      const dCount = Number(wsSync.dirty_count) || (Array.isArray(wsSync.base_dirty_files) ? wsSync.base_dirty_files.length : 0);
      if (ovFiles.length > 0) {
        const shownOv = ovFiles.slice(0, 3).join(", ") + (ovFiles.length > 3 ? (" (+" + (ovFiles.length - 3) + ")") : "");
        syncBox.hidden = false;
        syncBox.textContent = cwFmt(
          C.dirtySyncOverlapNote || "Includes your uncommitted local changes in {files}. Merging will update your working folder safely without affecting your other uncommitted files.",
          { files: shownOv }
        );
      } else if (dCount > 0) {
        syncBox.hidden = false;
        syncBox.textContent = cwFmt(
          C.dirtySyncBaseNote || "Synced {count} uncommitted local file(s) into this safe copy so edits and tests run against your real current project state.",
          { count: dCount }
        );
      } else {
        syncBox.hidden = true;
      }
    } else {
      syncBox.hidden = true;
    }
  }

  const mergeSt = (ev.merge_status && typeof ev.merge_status === "object") ? ev.merge_status : null;
  const conflictBox = document.getElementById("cw-dr-conflict-box");
  if (conflictBox) {
    if (mergeSt && mergeSt.conflict && tk.status !== "accepted") {
      const cFiles = Array.isArray(mergeSt.conflict_files) ? mergeSt.conflict_files : [];
      const filesTxt = cFiles.length ? cFiles.slice(0, 3).join(", ") : "modified files";
      conflictBox.hidden = false;
      conflictBox.innerHTML =
        '<div class="cw-conflict-head">' + esc(C.mergeConflictTitle || "Merge paused safely (your main project was not touched)") + '</div>' +
        '<div class="cw-conflict-body">' + esc(mergeSt.message || "") + '</div>' +
        (cFiles.length
          ? ('<div class="cw-conflict-files">' + cFiles.map(cf => '<span class="cw-foot-chip mono">' + esc(cf) + '</span>').join("") + '</div>')
          : '') +
        '<div class="cw-conflict-hint">' + esc(cwFmt(
          C.mergeConflictHint || "Resolve or commit the overlapping edits in {files}, or send a revision instruction below so the worker adapts to your latest changes.",
          { files: filesTxt }
        )) + '</div>' +
        (tk.worktree_path
          ? ('<div class="cw-conflict-acts"><button type="button" class="btn btn-xs" data-action="cw-open-folder" data-folder="worktree">' + esc(C.openWorktreeBtn || "Open isolated folder") + '</button></div>')
          : '');
    } else {
      conflictBox.hidden = true;
      conflictBox.innerHTML = "";
    }
  }

  const stageCard = document.getElementById("cw-dr-stage-card");
  if (stageCard) {
    if (phaseInfo) {
      const ph = phaseInfo.phase;
      const stepIdx = ph === "worktree_prep" ? 0 : (ph === "worker_running" ? 1 : ((ph === "verifying" || ph === "self_healing") ? 2 : 3));
      const stepLabels = [
        C.stageStepCopy || "1. Safe copy",
        C.stageStepEdit || "2. AI edit",
        C.stageStepVerify || "3. Test & heal",
        C.stageStepJudge || "4. AI audit"
      ];
      let descTxt = C.stageDescWorker || "{engine} is reading project context and editing inside the safe copy...";
      if (ph === "worktree_prep") {
        descTxt = C.stageDescPrep || "Creating isolated Git copy and syncing your current working files...";
      } else if (ph === "verifying") {
        descTxt = (C.stageDescVerify || "Running verification checks inside the safe copy...") + (phaseInfo.detail ? (" (" + phaseInfo.detail + ")") : "");
      } else if (ph === "self_healing") {
        descTxt = C.stageDescSelfHeal || "Test check found an issue; worker is running an automatic repair pass...";
      } else if (ph === "judging") {
        descTxt = cwFmt(C.stageDescJudge || "{reviewer} is auditing the code diff in read-only mode...", { reviewer: phaseInfo.engineLabel });
      } else {
        descTxt = cwFmt(descTxt, { engine: phaseInfo.engineLabel });
      }
      const timerStart = phaseInfo.startedAt || phaseInfo.phaseStartedAt || 0;
      const timerSec = cwLiveElapsedSec(timerStart, phaseInfo.elapsedSec);
      stageCard.hidden = false;
      stageCard.innerHTML =
        '<div class="cw-stage-head">' +
          '<div class="cw-stage-title-wrap">' +
            '<span class="cw-stage-pulse" aria-hidden="true"></span>' +
            '<span class="cw-stage-title">' + esc(cwPhaseShortLabel(ph)) + '</span>' +
          '</div>' +
          '<span class="cw-stage-timer mono" data-cw-live-start="' + esc(timerStart) + '" data-cw-live-fallback="' + esc(phaseInfo.elapsedSec || 0) + '">' + esc(timerSec) + 's</span>' +
        '</div>' +
        '<p class="cw-stage-desc">' + esc(descTxt) + '</p>' +
        '<div class="cw-stage-steps">' +
          stepLabels.map((lbl, idx) => {
            const cls = idx < stepIdx ? " is-done" : (idx === stepIdx ? " is-active" : "");
            return '<span class="cw-stage-step' + cls + '">' + esc(lbl) + '</span>';
          }).join("") +
        '</div>';
    } else {
      stageCard.hidden = true;
      stageCard.innerHTML = "";
    }
  }

  const runBox = document.getElementById("cw-dr-runner-box");
  const rSnap = tk.runner || null;
  if (runBox) {
    runBox.hidden = !rSnap;
    if (rSnap) {
      if (isActivelyRunning) {
        runBox.open = true;
      } else if (tk.status === "review" || tk.status === "accepted") {
        runBox.open = false;
      }
      const rDot = document.getElementById("cw-dr-runner-dot");
      if (rDot) rDot.className = "dot " + (isActivelyRunning ? "ok" : (rSnap.status === "succeeded" ? "ok" : "warn"));
      setText("cw-dr-runner-lbl", rSnap.engine_label || cwAgentDisplayName(rSnap.engine));
      const statPrefix = isActivelyRunning ? cwPhaseShortLabel(rSnap.phase || rSnap.status) : rSnap.status;
      setText(
        "cw-dr-runner-stat",
        statPrefix + (rSnap.pid ? (" · PID " + rSnap.pid) : "") + " · " + cwLiveElapsedSec(rSnap.started_at, rSnap.elapsed_sec) + "s"
      );
      const stopBtn = document.getElementById("cw-dr-stop-runner");
      if (stopBtn) {
        stopBtn.hidden = !(rSnap.status === "running" || rSnap.status === "starting" || rSnap.status === "verifying");
        stopBtn.textContent = L.procStop || "Stop";
      }
      const rOut = document.getElementById("cw-dr-runner-out");
      if (rOut) {
        rOut.textContent = rSnap.output || rSnap.error || "...";
        try { rOut.scrollTop = rOut.scrollHeight; } catch (e) {}
      }
    }
  }

  const shaParts = [];
  if (tk.worktree_branch) shaParts.push(tk.worktree_branch);
  if (tk.short_base && (tk.short_head || tk.short_merged)) {
    shaParts.push(tk.short_base + " -> " + (tk.short_merged || tk.short_head));
  }
  setText("cw-dr-sha", shaParts.join(" · "));
  const installedRunnersForSummary = cwRunners.filter(r => r.installed);
  const isChatQueuedIdle = !isActivelyRunning && effSt === "queued" && (
    !installedRunnersForSummary.length || String(tk.assigned_agent || "").toLowerCase() === "chat-direct"
  );
  setText(
    "cw-dr-summary",
    tk.summary || (
      isActivelyRunning
        ? (C.runningSummaryHint || "Worker is editing and verifying inside the isolated Git worktree...")
        : (isChatQueuedIdle
          ? (C.chatDirectQueuedHint || "Queued for Chat AI / MCP worker: tell your connected Gemini or Claude chat to pick up this Collab task, or click Connect Agent on the left to add a local CLI.")
          : (C.noSummaryYet || "Waiting for code changes in isolated worktree."))
    )
  );

  const crits = Array.isArray(tk.criteria) ? tk.criteria : [];
  const critSec = document.getElementById("cw-dr-crit-sec");
  if (critSec) {
    critSec.hidden = crits.length === 0;
    document.getElementById("cw-dr-crit-list").innerHTML = crits.map(c =>
      '<div class="cw-crit-row">' +
        '<span class="cw-crit-ok">' + (c.passed ? "✓" : "○") + '</span>' +
        '<span>' + esc(c.text || "") + '</span>' +
      '</div>'
    ).join("");
  }

  const vIn = document.getElementById("cw-dr-verify-in");
  if (vIn && document.activeElement !== vIn) vIn.value = tk.verify_cmd || "";
  const vPill = document.getElementById("cw-dr-verify-pill");
  const vSec = document.getElementById("cw-dr-verify-sec");
  if (vPill) {
    if (tk.verify_exit_code === null || tk.verify_exit_code === undefined) {
      vPill.hidden = true;
    } else {
      vPill.hidden = false;
      const okRc = Number(tk.verify_exit_code) === 0;
      vPill.className = "pill mono " + (okRc ? "ok" : "danger");
      vPill.textContent = "exit " + tk.verify_exit_code;
      if (vSec && !okRc) vSec.open = true;
    }
  }
  const vOut = document.getElementById("cw-dr-verify-out");
  if (vOut) {
    vOut.hidden = !tk.verify_output;
    vOut.textContent = tk.verify_output || "";
  }

  const changed = Array.isArray(ev.changed_files) ? ev.changed_files : [];
  const totAdd = Number(ev.total_additions) || 0;
  const totDel = Number(ev.total_deletions) || 0;
  const installedForJudge = cwRunners.filter(r => r.installed);
  const coderLow = String(tk.claimed_by || tk.assigned_agent || "").toLowerCase();
  const distinctPeersForJudge = installedForJudge.filter(r => !String(r.engine).endsWith("-auto") && String(r.engine).toLowerCase() !== coderLow);

  // Render Hero Independent AI Cross-Review Card (Zero-Code-Reading Acceptance!)
  const judgeCard = document.getElementById("cw-dr-judge-card");
  if (judgeCard) {
    const aiRev = ev.ai_review || null;
    const isJudgingNow = !!(phaseInfo && phaseInfo.phase === "judging");
    if (!changed.length && !aiRev && !isJudgingNow) {
      judgeCard.hidden = true;
      judgeCard.innerHTML = "";
    } else {
      judgeCard.hidden = false;
      const buildJudgeSelect = () => {
        if (!installedForJudge.length) return "";
        const defPeer = distinctPeersForJudge[0] ||
          installedForJudge.find(r => String(r.engine).toLowerCase() !== coderLow) ||
          installedForJudge[0];
        const chosenJ = (cwPrefs && cwPrefs.default_reviewer && installedForJudge.some(r => r.engine === cwPrefs.default_reviewer))
          ? cwPrefs.default_reviewer
          : defPeer.engine;
        return '<select class="select cw-eng-sel" id="cw-dr-judge-sel">' +
          installedForJudge.map(r => {
            const isPeer = String(r.engine).toLowerCase() !== coderLow;
            const tagTxt = isPeer ? (" (" + (C.independentPeerTag || "cross-check") + ")") : (" (" + (C.cleanRoomBadge || "clean-room") + ")");
            return '<option value="' + esc(r.engine) + '"' + (r.engine === chosenJ ? ' selected' : '') + '>' +
              esc(r.label) + esc(tagTxt) +
            '</option>';
          }).join("") +
        '</select>';
      };

      if (isJudgingNow) {
        const jStart = (phaseInfo && (phaseInfo.phaseStartedAt || phaseInfo.startedAt)) || 0;
        const jSec = cwLiveElapsedSec(jStart, phaseInfo ? phaseInfo.phaseElapsedSec : 0);
        judgeCard.className = "cw-judge-card";
        judgeCard.innerHTML =
          '<div class="cw-judge-top">' +
            '<span class="cw-judge-verdict-pill">' + esc(C.judgeRunningTitle || "Independent AI Judge is auditing code changes...") + '</span>' +
            '<span class="cw-stage-timer mono" data-cw-live-start="' + esc(jStart) + '" data-cw-live-fallback="' + esc(jSec) + '">' + esc(jSec) + 's</span>' +
          '</div>' +
          '<p class="cw-ev-summary">' + esc(C.judgeRunningDesc || "Checking whether your goal was met and scanning for hidden bugs or unintended deletions so you do not need to read raw code.") + '</p>';
      } else if (aiRev) {
        const v = aiRev.verdict === "safe" ? "safe" : (aiRev.verdict === "reject" ? "reject" : "caution");
        judgeCard.className = "cw-judge-card is-" + v;
        const vLabel = v === "safe"
          ? (C.judgeVerdictSafe || "✓ Safe to merge")
          : (v === "reject" ? (C.judgeVerdictReject || "✕ Not recommended to merge") : (C.judgeVerdictCaution || "! Minor issue found, tweak suggested"));
        const wcList = Array.isArray(aiRev.what_changed) ? aiRev.what_changed : [];
        const rkList = Array.isArray(aiRev.risks) ? aiRev.risks : [];
        const bullets = wcList.concat(rkList);
        const fixPrompt = String(aiRev.fix_prompt || "").trim();
        const revName = aiRev.reviewer_label || aiRev.reviewer || "AI";
        const modeChip = aiRev.cross_checked
          ? ('<span class="cw-foot-chip">' + esc(C.crossCheckedBadge || "Independent cross-check") + '</span>')
          : ('<span class="cw-foot-chip is-clean-room">' + esc(C.cleanRoomBadge || "Clean-room read-only review") + '</span>');
        const singleCliExplain = !aiRev.cross_checked
          ? ('<p class="cw-judge-mode-note">' + esc(cwFmt(
              C.singleCliJudgeNote || "Only one local AI CLI ({reviewer}) is detected on this PC, so GemBridge ran a fresh zero-memory read-only audit. Install a second CLI anytime for cross-model blind review.",
              { reviewer: revName }
            )) + '</p>')
          : '';
        judgeCard.innerHTML =
          '<div class="cw-judge-top">' +
            '<div class="cw-judge-badges">' +
              '<span class="cw-judge-verdict-pill is-' + v + '">' + esc(vLabel) + '</span>' +
              '<span class="cw-foot-chip">' + esc((C.judgeByPrefix || "Judge: ") + revName) + '</span>' +
              modeChip +
            '</div>' +
            (installedForJudge.length ? ('<button type="button" class="btn btn-ghost btn-xs" data-action="cw-run-judge">' + esc(C.reJudgeBtn || "Re-check") + '</button>') : '') +
          '</div>' +
          '<p class="cw-judge-headline">' + esc(aiRev.headline || "") + '</p>' +
          (bullets.length ? ('<ul class="cw-judge-bullets">' + bullets.map(b => '<li>' + esc(b) + '</li>').join("") + '</ul>') : '') +
          singleCliExplain +
          ((fixPrompt && tk.status !== "accepted" && installedForJudge.length)
            ? ('<div class="cw-judge-fix-box">' +
                '<span class="cw-judge-fix-text"><strong>' + esc(C.judgeSuggestPrefix || "Suggested fix: ") + '</strong>' + esc(fixPrompt) + '</span>' +
                '<button type="button" class="btn btn-primary btn-xs" data-action="cw-apply-judge-fix">' + esc(C.applyJudgeFixBtn || "Auto-fix this now") + '</button>' +
              '</div>')
            : '');
      } else {
        judgeCard.className = "cw-judge-card";
        let idleDesc = C.judgeIdleDesc || "Automatically picks a different AI from the coder to inspect the underlying changes and give you a plain-language verdict.";
        if (!installedForJudge.length) {
          idleDesc = C.judgeNoCliDesc || "No local AI CLI (Codex, Claude Code, Gemini CLI, or Antigravity) is detected on this PC yet, so local one-click AI auditing is unavailable. You can still inspect the file summary below and merge safely.";
        } else if (!distinctPeersForJudge.length) {
          idleDesc = cwFmt(
            C.judgeSingleCliDesc || "Only {reviewer} is installed locally, so auditing runs a fresh zero-memory read-only session in an isolated folder (install a second CLI anytime for cross-model review).",
            { reviewer: installedForJudge[0].label || installedForJudge[0].engine }
          );
        }
        judgeCard.innerHTML =
          '<div class="cw-judge-top">' +
            '<strong>' + esc(C.judgeIdleTitle || "Skip reading code: let an independent AI audit it") + '</strong>' +
          '</div>' +
          '<p class="cw-ev-summary">' + esc(idleDesc) + '</p>' +
          (installedForJudge.length
            ? ('<div class="cw-judge-bar">' +
                buildJudgeSelect() +
                '<button type="button" class="btn btn-primary btn-xs" data-action="cw-run-judge">' + esc(C.runJudgeBtn || "Ask AI Judge to review") + '</button>' +
              '</div>')
            : '');
      }
    }
  }

  const codeAcc = document.getElementById("cw-dr-code-acc");
  if (codeAcc) codeAcc.hidden = !changed.length && !ev.diff_text;
  setText(
    "cw-dr-diff-title",
    (C.rawCodeDrawerTitle || "View underlying source code changes") + " (" + changed.length + " " + (C.filesUnit || "files") +
    (changed.length ? (", +" + totAdd + " / -" + totDel) : "") + ")"
  );
  setText("cw-dr-diff-sub", C.rawCodeFoldHint || "Collapsed by default");
  const fullDiffText = String(ev.diff_text || "");
  const viewDiffBtn = document.getElementById("cw-dr-view-diff");
  if (viewDiffBtn) viewDiffBtn.hidden = !changed.length && !fullDiffText;

  const diffSig = tk.task_id + "|" + (tk.head_commit || "") + "|" + changed.length + "|" + totAdd + "|" + totDel + "|" + fullDiffText.length;
  if (diffSig !== cwLastDiffSig) {
    cwLastDiffSig = diffSig;
    const diffChunksByPath = new Map();
    if (fullDiffText) {
      fullDiffText.split(/(?=^diff --git )/m).forEach(ch => {
        if (!ch.trim()) return;
        const mB = ch.match(/^\+\+\+\s+b\/(.+)$/m) || ch.match(/^diff --git a\/.+ b\/(.+)$/m);
        if (mB && mB[1]) {
          diffChunksByPath.set(mB[1].trim(), ch.trim());
        }
      });
    }
    const filesEl = document.getElementById("cw-dr-files-list");
    if (filesEl) {
      if (!changed.length) {
        filesEl.innerHTML = '<div class="cw-dr-lineage">' + esc(isActivelyRunning ? (C.diffRunningHint || "Diff will appear automatically once the worker finishes.") : (C.noDiffLines || "No line changes compared to base commit.")) + '</div>';
      } else {
        filesEl.innerHTML = changed.map((f, idx) => {
          const fChunk = diffChunksByPath.get(f.path) || "";
          const openAttr = idx < 4 ? " open" : "";
          return '<details class="cw-inline-file"' + openAttr + '>' +
            '<summary class="cw-file-row mono">' +
              '<span>' + esc(f.path) + '</span>' +
              '<span class="cw-file-stat">' +
                '<span class="cw-add">+' + esc(f.additions || 0) + '</span>' +
                '<span class="cw-del">-' + esc(f.deletions || 0) + '</span>' +
              '</span>' +
            '</summary>' +
            '<div class="cw-inline-diff-body">' +
              (fChunk ? renderDiffTextHtml(fChunk) : '<div class="diff-line">' + esc(C.clickFullDiffHint || "Click Full screen to view full patch") + '</div>') +
            '</div>' +
          '</details>';
        }).join("");
      }
    }
  }

  setText("cw-dr-goal", tk.goal || tk.title);
  const openWtBtn = document.getElementById("cw-dr-open-wt");
  if (openWtBtn) openWtBtn.hidden = !tk.worktree_path;
  setText("cw-dr-wt-path", tk.worktree_path ? ("Worktree: " + tk.worktree_path) : (C.worktreeCleaned || "Worktree merged / cleaned"));

  const hist = Array.isArray(tk.history) ? tk.history : [];
  setText("cw-dr-hist-cnt", String(hist.length));
  document.getElementById("cw-dr-hist-list").innerHTML = hist.slice().reverse().map(h =>
    '<div class="cw-hist-item">' +
      '<span class="mono meta-tag">' + esc(fmtTime(h.ts)) + '</span> ' +
      '<strong>' + esc(h.actor || "") + '</strong>: ' + esc(h.detail || h.event || "") +
    '</div>'
  ).join("");

  const vBar = document.getElementById("cw-dr-verdict-bar");
  const installedRunners = cwRunners.filter(r => r.installed);
  const runnersKey = installedRunners.map(r => r.engine).join(",");
  const verdictSig = currentLang + "|" + tk.task_id + "|" + tk.status + "|" + isActivelyRunning + "|" + (tk.assigned_agent || "") + "|" + changed.length + "|" + runnersKey;
  const activeInVerdict = vBar && document.activeElement && vBar.contains(document.activeElement) && document.activeElement.id === "cw-dr-steer-in";
  if (vBar && verdictSig !== cwLastVerdictSig && !activeInVerdict) {
    cwLastVerdictSig = verdictSig;
    const buildEngSelect = (prefAg) => {
      if (!installedRunners.length) return "";
      const prefLow = String(prefAg || (cwPrefs && cwPrefs.default_engine) || "").toLowerCase();
      const chosen = installedRunners.some(r => String(r.engine).toLowerCase() === prefLow)
        ? prefLow
        : String(installedRunners[0].engine).toLowerCase();
      return '<select class="select cw-eng-sel" id="cw-dr-engine-sel">' +
        installedRunners.map(r =>
          '<option value="' + esc(r.engine) + '"' + (String(r.engine).toLowerCase() === chosen ? ' selected' : '') + '>' +
            esc(r.label) +
          '</option>'
        ).join("") +
      '</select>';
    };

    const rows = [];
    if (!isActivelyRunning && tk.status !== "accepted" && tk.status !== "blocked_dep" && installedRunners.length) {
      rows.push(
        '<div class="cw-steer-row">' +
          '<input type="text" class="input cw-steer-in" id="cw-dr-steer-in" maxlength="1000" placeholder="' + esc(C.steerInputPh || "Want a tweak? Type one sentence and press Enter to revise...") + '">' +
          '<button type="button" class="btn btn-sm" data-action="cw-steer-submit">' + esc(C.steerSendBtn || "Revise") + '</button>' +
        '</div>'
      );
    }

    const primaryBtns = [];
    const secondaryBtns = [];
    const needsAgyLogin = String((rSnap && rSnap.error) || tk.review_note || "").toLowerCase().includes("sign in");
    if (needsAgyLogin) {
      primaryBtns.push('<button type="button" class="btn btn-sm" data-action="cw-copy-agy-login">' + esc(C.copyAgyLoginBtn || "Copy login cmd: agy") + '</button>');
    }
    if (isActivelyRunning) {
      primaryBtns.push('<button type="button" class="btn btn-danger btn-sm" data-action="cw-stop-runner">' + esc(C.stopRunnerBtn || "Stop") + '</button>');
    } else if (effSt === "review") {
      primaryBtns.push('<button type="button" class="btn btn-primary btn-sm" data-action="cw-task-op" data-op="accept">' + esc(C.acceptMergeBtn || "Merge into project") + '</button>');
      if (installedRunners.length) secondaryBtns.push(buildEngSelect(tk.claimed_by || tk.assigned_agent));
      secondaryBtns.push('<button type="button" class="btn btn-ghost btn-sm" data-action="cw-discard-task">' + esc(C.discardWtBtn || "Discard copy") + '</button>');
    } else if (tk.status === "pending_approval") {
      if (installedRunners.length) {
        primaryBtns.push('<button type="button" class="btn btn-primary btn-sm" data-action="cw-autorun-task">' + esc(C.approveAndAutoRunBtn || "Approve & start") + '</button>');
        secondaryBtns.push(buildEngSelect(tk.assigned_agent));
      } else {
        primaryBtns.push('<button type="button" class="btn btn-primary btn-sm" data-action="cw-task-op" data-op="approve">' + esc(C.approveDispatchBtn || "Approve") + '</button>');
      }
      secondaryBtns.push('<button type="button" class="btn btn-ghost btn-sm" data-action="cw-discard-task">' + esc(C.discardWtBtn || "Discard copy") + '</button>');
    } else if (effSt === "queued" || tk.status === "failed") {
      if (installedRunners.length) {
        primaryBtns.push('<button type="button" class="btn btn-primary btn-sm" data-action="cw-autorun-task">' + esc(C.autoRunTaskBtn || "Start now") + '</button>');
        secondaryBtns.push(buildEngSelect(tk.claimed_by || tk.assigned_agent));
      }
      secondaryBtns.push('<button type="button" class="btn btn-ghost btn-sm" data-action="cw-discard-task">' + esc(C.discardWtBtn || "Discard copy") + '</button>');
    }

    if (primaryBtns.length || secondaryBtns.length) {
      rows.push(
        '<div class="cw-verdict-acts">' +
          '<div class="cw-verdict-primary">' + primaryBtns.join("") + '</div>' +
          '<div class="cw-verdict-secondary">' + secondaryBtns.join("") + '</div>' +
        '</div>'
      );
    }
    vBar.innerHTML = rows.join("");
  }
}

function openCollabTaskDiff(filterPath) {
  const L = tr();
  const C = L.cw || {};
  const tk = cwSelectedDetail;
  if (!tk || !tk.evidence) return;
  const fullDiff = String(tk.evidence.diff_text || "");
  setText("diff-title", tk.title);
  setText("diff-sub", (tk.worktree_branch || tk.task_id) + (filterPath ? (" · " + filterPath) : ""));
  setDlgErr("diff-err", "");
  const restBtn = document.getElementById("diff-restore-btn");
  if (restBtn) restBtn.hidden = true;

  let targetDiff = fullDiff;
  if (filterPath && fullDiff) {
    const chunks = fullDiff.split(/(?=^diff --git )/m);
    const matched = chunks.filter(ch => ch.includes("b/" + filterPath));
    if (matched.length) targetDiff = matched.join("\n");
  }
  const box = document.getElementById("diff-content");
  box.innerHTML = targetDiff.trim()
    ? renderDiffTextHtml(targetDiff)
    : '<div style="color:var(--muted)">' + esc(C.noDiffLines || L.diffEmpty) + '</div>';
  openModal("diff-dialog");
}

function openConnectAgentsDialog() {
  const L = tr();
  const C = L.cw || {};
  const listEl = document.getElementById("cad-list");
  if (listEl) {
    listEl.innerHTML = cwAgents.map((ag, idx) =>
      '<div class="cad-card">' +
        '<div class="cad-head">' +
          '<div>' +
            '<span class="cad-name">' + esc(ag.name) + '</span> ' +
            '<span class="pill ' + (ag.detected ? 'ok' : '') + '">' +
              esc(ag.detected ? (C.agentDetected || "Detected on PC") : (C.agentNotDetected || "Not detected")) +
            '</span>' +
          '</div>' +
          '<span class="meta-tag mono">' + esc(ag.endpoint) + '</span>' +
        '</div>' +
        '<div class="cad-cmd mono">' + esc(ag.setup_cmd) + '</div>' +
        '<div class="cad-acts">' +
          '<button type="button" class="btn btn-xs" data-action="cad-copy-setup" data-idx="' + idx + '">' + esc(C.copySetupCmd || "Copy MCP config") + '</button>' +
          '<button type="button" class="btn btn-xs" data-action="cad-copy-prompt" data-idx="' + idx + '">' + esc(C.copyWorkerPrompt || "Copy role prompt") + '</button>' +
        '</div>' +
      '</div>'
    ).join("");
  }
  openModal("connect-agents-dialog");
}

function openCwBuilderDialog(mode) {
  const L = tr();
  const C = L.cw || {};
  cwBuilderMode = mode;
  setDlgErr("cbd-err", "");
  const batchFields = document.getElementById("cbd-batch-fields");
  const tplBtn = document.getElementById("cbd-tpl-btn");
  const addRowBtn = document.getElementById("cbd-add-row-btn");
  const autoWrap = document.getElementById("cbd-autorun-wrap");
  const hasCli = cwRunners.some(r => r.installed);
  if (batchFields) batchFields.hidden = (mode === "node");
  if (tplBtn) tplBtn.hidden = (mode === "node");
  if (addRowBtn) addRowBtn.hidden = (mode === "node");
  if (autoWrap) autoWrap.hidden = (mode === "node") || !hasCli;
  setText("cbd-title", mode === "node" ? (C.addNodeDlgTitle || "Add task node to workflow") : (C.newBatchDlgTitle || "New DAG Workflow"));
  setText("cbd-submit", mode === "node" ? (C.addNodeBtn || "+ Add node") : (C.createBatchSubmit || "Create workflow"));

  const repoSel = document.getElementById("cbd-repo-sel");
  populateCwRepoSelect(repoSel, cwPrefs && cwPrefs.default_repo);
  const titleIn = document.getElementById("cbd-title-in");
  if (titleIn && !titleIn.value) {
    titleIn.value = "";
  }

  const defAg = (cwPrefs && cwPrefs.default_engine) || (cwRunners.find(r => r.installed) || {}).engine || "codex";
  cwBuilderRows = [
    { key: "t1", title: "", agent: defAg, dep: "", goal: "", verify_cmd: "" }
  ];
  renderCwBuilderRows();
  openModal("cw-batch-dialog");
}

function renderCwBuilderRows() {
  const C = tr().cw || {};
  const wrap = document.getElementById("cbd-rows");
  if (!wrap) return;
  const upstreamChoices = cwBuilderMode === "node"
    ? cwTasks.map(tk => ({ id: tk.task_id, label: tk.title.slice(0, 26) }))
    : cwBuilderRows.map((r, i) => ({ id: r.key, label: "#" + (i + 1) + " " + (r.title || r.key).slice(0, 18) }));

  const workerChoices = cwRunners.filter(r => r.installed).map(r => ({ id: r.engine, label: r.label }));
  if (!workerChoices.length) {
    workerChoices.push(
      { id: "codex", label: "Codex CLI" },
      { id: "claude-code", label: "Claude Code" },
      { id: "gemini-cli", label: "Gemini CLI" },
      { id: "antigravity", label: "Antigravity CLI (agy)" },
      { id: "opencode", label: "OpenCode" }
    );
  }

  wrap.innerHTML = cwBuilderRows.map((row, idx) => {
    const depOpts = ['<option value="">' + esc(C.noDepOpt || "No prerequisite") + '</option>']
      .concat(
        upstreamChoices
          .filter(ch => cwBuilderMode === "node" || ch.id !== row.key)
          .map(ch => '<option value="' + esc(ch.id) + '"' + (row.dep === ch.id ? ' selected' : '') + '>' + esc(C.afterPrefix || "After: ") + esc(ch.label) + '</option>')
      ).join("");
    const agOpts = workerChoices.map(wc =>
      '<option value="' + esc(wc.id) + '"' + (row.agent === wc.id ? ' selected' : '') + '>' + esc(wc.label) + '</option>'
    ).join("");
    return '<div class="cbd-row" data-row-idx="' + idx + '">' +
      '<div class="cbd-row-top">' +
        '<span class="pill mono">#' + (idx + 1) + '</span>' +
        '<input type="text" class="input full cbd-in-title" data-idx="' + idx + '" value="' + esc(row.title) + '" placeholder="' + esc(C.nodeTitlePh || "Task title...") + '">' +
        '<select class="select cbd-in-agent" data-idx="' + idx + '">' + agOpts + '</select>' +
        '<select class="select cbd-in-dep" data-idx="' + idx + '">' + depOpts + '</select>' +
        (cwBuilderRows.length > 1
          ? ('<button type="button" class="btn btn-ghost btn-xs" data-action="cbd-remove-row" data-idx="' + idx + '">&times;</button>')
          : '<span></span>') +
      '</div>' +
      '<div class="field-row">' +
        '<input type="text" class="input full cbd-in-goal" data-idx="' + idx + '" value="' + esc(row.goal) + '" placeholder="' + esc(C.nodeGoalPh || "Concrete task goal & acceptance standard...") + '">' +
        '<input type="text" class="input mono full cbd-in-verify" data-idx="' + idx + '" value="' + esc(row.verify_cmd) + '" placeholder="' + esc(C.nodeVerifyPh || "Verify cmd (optional), e.g. pytest") + '">' +
      '</div>' +
    '</div>';
  }).join("");
}

function syncCwBuilderDomToState() {
  const wrap = document.getElementById("cbd-rows");
  if (!wrap || typeof wrap.querySelectorAll !== "function") return;
  wrap.querySelectorAll(".cbd-in-title").forEach(el => {
    const i = Number(el.dataset.idx);
    if (cwBuilderRows[i]) cwBuilderRows[i].title = el.value;
  });
  wrap.querySelectorAll(".cbd-in-agent").forEach(el => {
    const i = Number(el.dataset.idx);
    if (cwBuilderRows[i]) cwBuilderRows[i].agent = el.value;
  });
  wrap.querySelectorAll(".cbd-in-dep").forEach(el => {
    const i = Number(el.dataset.idx);
    if (cwBuilderRows[i]) cwBuilderRows[i].dep = el.value;
  });
  wrap.querySelectorAll(".cbd-in-goal").forEach(el => {
    const i = Number(el.dataset.idx);
    if (cwBuilderRows[i]) cwBuilderRows[i].goal = el.value;
  });
  wrap.querySelectorAll(".cbd-in-verify").forEach(el => {
    const i = Number(el.dataset.idx);
    if (cwBuilderRows[i]) cwBuilderRows[i].verify_cmd = el.value;
  });
}

async function handleCollabWorkbenchAction(act, actEl, L) {
  const C = L.cw || {};
  if (act === "open-connect-agents") {
    if (!cwAgents.length) await loadCollabDag(false);
    openConnectAgentsDialog();
    return true;
  }
  if (act === "cad-copy-setup") {
    const ag = cwAgents[Number(actEl.dataset.idx) || 0];
    if (ag) {
      await copyText(ag.setup_cmd);
      showToast(C.toastCopiedAgentCmd || "Copied agent MCP setup");
    }
    return true;
  }
  if (act === "cad-copy-prompt") {
    const ag = cwAgents[Number(actEl.dataset.idx) || 0];
    if (ag) {
      await copyText(ag.worker_prompt);
      showToast(C.toastCopiedPrompt || "Copied role prompt");
    }
    return true;
  }
  const moreMenu = document.getElementById("cw-more-menu");
  if (moreMenu && moreMenu.open && act.startsWith("cw-")) {
    moreMenu.open = false;
  }
  if (act === "cw-dismiss-guide") {
    cwGuideDismissed = true;
    try { localStorage.setItem("gembridge-cw-guide-dismissed", "1"); } catch (e) {}
    renderCollabWorkbench();
    return true;
  }
  if (act === "cw-show-guide") {
    cwGuideDismissed = false;
    try { localStorage.removeItem("gembridge-cw-guide-dismissed"); } catch (e) {}
    renderCollabWorkbench();
    return true;
  }
  if (act === "cw-set-filter") {
    cwFilter = actEl.dataset.cwFilter || "active";
    lastSig.cwCanvas = "";
    renderCollabWorkbench();
    return true;
  }
  if (act === "cw-clear-merged") {
    const res = await apiPost("/_local/api/collab/dag/batch", { mode: "clear_merged" });
    await Promise.all([loadCollabDag(false, ""), refresh(false)]);
    showToast((C.toastClearedMerged || "Cleared merged tasks") + " (" + (res.cleared_count || 0) + ")");
    return true;
  }
  if (act === "cw-copy-agy-login") {
    await copyText("agy");
    showToast(C.toastCopiedAgyLogin || "Copied 'agy': run it once in your terminal to sign in");
    return true;
  }
  if (act === "cw-toggle-autojudge") {
    const next = !(cwPrefs && cwPrefs.auto_ai_review);
    await saveCwCockpitPrefs({ auto_ai_review: next });
    showToast(next ? (C.toastAutoJudgeOn || "Independent AI cross-review enabled automatically after edits") : (C.toastAutoJudgeOff || "Automatic AI cross-review turned off"));
    return true;
  }
  if (act === "cw-run-judge") {
    if (!cwSelectedTaskId) return true;
    const tidJ = cwSelectedTaskId;
    const jSel = document.getElementById("cw-dr-judge-sel");
    const chosenRev = jSel ? jSel.value : "";
    cwJudgingTaskId = tidJ;
    lastSig.cwDrawer = "";
    renderCollabDrawer();
    try {
      const res = await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(tidJ) + "/action", {
        op: "ai_review",
        reviewer: chosenRev,
        lang: currentLang
      });
      if (res.task && res.task.task_id === cwSelectedTaskId) {
        cwSelectedDetail = res.task;
      }
      await loadCollabDag(false);
      showToast(C.toastJudgeDone || "Independent AI review completed");
    } catch (e) {
      showToast(t("toastErr", { msg: e.message }));
    } finally {
      cwJudgingTaskId = "";
      lastSig.cwDrawer = "";
      renderCollabDrawer();
    }
    return true;
  }
  if (act === "cw-apply-judge-fix") {
    if (!cwSelectedTaskId) return true;
    const tkCur = cwSelectedDetail || cwAllTasks.find(x => x.task_id === cwSelectedTaskId);
    const fixNote = tkCur && tkCur.evidence && tkCur.evidence.ai_review && tkCur.evidence.ai_review.fix_prompt;
    if (!fixNote) return true;
    const engEl = document.getElementById("cw-dr-engine-sel");
    const prefEng = engEl ? engEl.value : ((tkCur && (tkCur.claimed_by || tkCur.assigned_agent)) || "");
    cwLastVerdictSig = "";
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "steer",
      review_note: fixNote,
      engine: prefEng
    });
    await Promise.all([loadCollabDag(false), loadCollabTaskDetail(cwSelectedTaskId, false), refresh(false)]);
    showToast(C.toastSteerStarted || "Worker is applying the judge's suggested fix");
    return true;
  }
  if (act === "cw-enable-collab-toolset") {
    const curDis = Array.isArray(latestData && latestData.disabled_toolsets) ? latestData.disabled_toolsets : [];
    const nextDis = curDis.filter(x => x !== "collab");
    await apiPost("/_local/api/config", { disabled_toolsets: nextDis });
    cwCollabToolsetEnabled = true;
    await Promise.all([refresh(false), loadCollabDag(false)]);
    showToast(C.toastToolsetEnabled || "Enabled collab_board tool for connected chat agents");
    return true;
  }
  if (act === "cw-toggle-autochat") {
    const next = !(cwPrefs && cwPrefs.auto_execute_chat);
    const resP = await saveCwCockpitPrefs({ auto_execute_chat: next });
    if (resP && resP.collab_toolset_enabled) {
      cwCollabToolsetEnabled = true;
      refresh(false);
    }
    showToast(next ? (C.toastAutoChatOn || "Chat plans will now auto-run in isolated Git copies") : (C.toastAutoChatOff || "Chat auto-run turned off (manual approval)"));
    return true;
  }
  if (act === "cw-steer-submit") {
    if (!cwSelectedTaskId) return true;
    const steerIn = document.getElementById("cw-dr-steer-in");
    const note = (steerIn && steerIn.value.trim()) || "";
    if (!note) {
      if (steerIn) { try { steerIn.focus(); } catch (e) {} }
      return true;
    }
    const engEl = document.getElementById("cw-dr-engine-sel");
    const prefEng = engEl ? engEl.value : "";
    if (steerIn) steerIn.value = "";
    cwLastVerdictSig = "";
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "steer",
      review_note: note,
      engine: prefEng
    });
    await Promise.all([loadCollabDag(false), loadCollabTaskDetail(cwSelectedTaskId, false), refresh(false)]);
    showToast(C.toastSteerStarted || "Sent revision instruction; worker is updating isolated copy");
    return true;
  }
  if (act === "cw-discard-task") {
    if (!cwSelectedTaskId) return true;
    const tidToDiscard = cwSelectedTaskId;
    openConfirm(
      C.discardConfirmTitle || "Discard isolated copy?",
      C.discardConfirmDesc || "Deletes this temporary isolated Git worktree. Your main repository stays untouched.",
      C.discardWtBtn || "Discard copy",
      async () => {
        await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(tidToDiscard) + "/action", {
          op: "discard"
        });
        cwSelectedTaskId = "";
        cwSelectedDetail = null;
        cwLastDiffSig = "";
        cwLastVerdictSig = "";
        await Promise.all([loadCollabDag(false, ""), refresh(false)]);
        showToast(C.toastDiscarded || "Isolated copy discarded");
      }
    );
    return true;
  }
  if (act === "cw-set-mode") {
    cwMode = actEl.dataset.cwMode === "canvas" ? "canvas" : "list";
    if (cwMode === "canvas") cwNeedsInitialFit = true;
    lastSig.cwCanvas = "";
    renderCollabWorkbench();
    return true;
  }
  if (act === "cw-refresh") {
    await loadCollabDag(true);
    return true;
  }
  if (act === "cw-zoom-in") {
    cwZoom = Math.min(1.85, cwZoom + 0.15);
    applyCwPlaneTransform();
    return true;
  }
  if (act === "cw-zoom-out") {
    cwZoom = Math.max(0.45, cwZoom - 0.15);
    applyCwPlaneTransform();
    return true;
  }
  if (act === "cw-zoom-fit") {
    fitCollabCanvas();
    return true;
  }
  if (act === "cw-toggle-grid") {
    cwGridOn = !cwGridOn;
    renderCollabWorkbench();
    return true;
  }
  if (act === "cw-select-task") {
    const tid = actEl.dataset.taskId || "";
    const bid = actEl.dataset.batchId || "";
    cwSelectedTaskId = tid;
    cwSelectedDetail = cwAllTasks.find(x => x.task_id === tid) || cwTasks.find(x => x.task_id === tid) || null;
    cwLastDiffSig = "";
    cwLastVerdictSig = "";
    lastSig.cwCanvas = "";
    lastSig.cwDrawer = "";
    if (bid && (!cwActiveBatch || cwActiveBatch.batch_id !== bid)) {
      await loadCollabDag(false, bid);
    } else {
      renderCollabWorkbench();
      await loadCollabTaskDetail(tid, false);
    }
    return true;
  }
  if (act === "cw-close-drawer") {
    cwSelectedTaskId = "";
    cwSelectedDetail = null;
    lastSig.cwCanvas = "";
    renderCollabWorkbench();
    return true;
  }
  if (act === "cw-seed-demo") {
    const res = await apiPost("/_local/api/collab/dag/batch", { mode: "seed_demo", lang: currentLang });
    cwBatches = res.batches || [];
    cwActiveBatch = res.active_batch || null;
    cwTasks = res.tasks || [];
    cwAllTasks = Array.isArray(res.all_tasks) && res.all_tasks.length ? res.all_tasks : cwTasks;
    cwNeedsInitialFit = true;
    const revNode = cwTasks.find(x => x.status === "review") || cwTasks[0];
    cwSelectedTaskId = revNode ? revNode.task_id : "";
    cwSelectedDetail = null;
    lastSig.cwCanvas = "";
    renderCollabWorkbench();
    if (cwSelectedTaskId) await loadCollabTaskDetail(cwSelectedTaskId, false);
    refresh(false);
    showToast(C.toastDemoReady || "Sandbox DAG walkthrough ready");
    return true;
  }
  if (act === "cw-delete-batch") {
    if (!cwActiveBatch) return true;
    const bid = cwActiveBatch.batch_id;
    openConfirm(
      C.delBatchConfirmTitle || "Delete DAG workflow?",
      C.delBatchConfirmDesc || "This removes the workflow record and cleans up any unmerged temporary isolated worktrees.",
      L.memDeleteBtn || "Delete",
      async () => {
        await apiPost("/_local/api/collab/dag/batches/" + encodeURIComponent(bid) + "/delete", {});
        cwSelectedTaskId = "";
        cwSelectedDetail = null;
        cwActiveBatch = null;
        cwTasks = [];
        cwAllTasks = [];
        await Promise.all([loadCollabDag(false, ""), refresh(false)]);
      }
    );
    return true;
  }
  if (act === "cw-open-new-batch") {
    openCwBuilderDialog("batch");
    return true;
  }
  if (act === "cw-open-add-task") {
    openCwBuilderDialog("node");
    return true;
  }
  if (act === "cbd-add-row") {
    syncCwBuilderDomToState();
    if (cwBuilderRows.length < 12) {
      cwBuilderRows.push({
        key: "t" + (cwBuilderRows.length + 1) + "_" + Date.now().toString(36).slice(-3),
        title: "",
        agent: "codex",
        dep: cwBuilderRows[cwBuilderRows.length - 1].key,
        goal: "",
        verify_cmd: ""
      });
      renderCwBuilderRows();
    }
    return true;
  }
  if (act === "cbd-remove-row") {
    syncCwBuilderDomToState();
    const idx = Number(actEl.dataset.idx);
    if (cwBuilderRows.length > 1) {
      cwBuilderRows.splice(idx, 1);
      renderCwBuilderRows();
    }
    return true;
  }
  if (act === "cbd-fill-template") {
    const isZh = currentLang.startsWith("zh");
    const titleIn = document.getElementById("cbd-title-in");
    if (titleIn && !titleIn.value.trim()) {
      titleIn.value = isZh ? "功能模块并行开发与回归验证" : "Parallel Feature & Regression Pipeline";
    }
    cwBuilderRows = [
      {
        key: "t1",
        title: isZh ? "实现核心数据模型与接口" : "Implement core data model & API",
        agent: "claude-code",
        dep: "",
        goal: isZh ? "在独立 Worktree 完成后端接口实现并通过基础单测" : "Implement backend API in isolated worktree",
        verify_cmd: "python -m unittest"
      },
      {
        key: "t2",
        title: isZh ? "构建前端交互视图" : "Build interactive UI components",
        agent: "antigravity",
        dep: "",
        goal: isZh ? "并行实现前端界面组件，保持零外部依赖" : "Implement frontend UI components in parallel",
        verify_cmd: "node --check gateway/ui_assets/app.js"
      },
      {
        key: "t3",
        title: isZh ? "端到端联调与边界门禁验收" : "End-to-end integration & security gate",
        agent: "codex",
        dep: "t1",
        goal: isZh ? "上游接口合并后执行联调回归与安全边界测试" : "Run integration & boundary regression checks",
        verify_cmd: "python -m unittest"
      }
    ];
    renderCwBuilderRows();
    return true;
  }
  if (act === "cbd-submit") {
    setDlgErr("cbd-err", "");
    syncCwBuilderDomToState();
    try {
      if (cwBuilderMode === "node") {
        if (!cwActiveBatch) return true;
        const r0 = cwBuilderRows[0];
        if (!r0 || !r0.title.trim()) {
          setDlgErr("cbd-err", C.errNeedTaskTitle || "Enter a task title.");
          return true;
        }
        const res = await apiPost("/_local/api/collab/dag/tasks", {
          batch_id: cwActiveBatch.batch_id,
          title: r0.title.trim(),
          goal: r0.goal.trim(),
          assigned_agent: r0.agent,
          depends_on: r0.dep ? [r0.dep] : [],
          verify_cmd: r0.verify_cmd.trim()
        });
        closeModal("cw-batch-dialog");
        if (res.task) cwSelectedTaskId = res.task.task_id;
        await Promise.all([loadCollabDag(false), refresh(false)]);
      } else {
        const bTitle = (document.getElementById("cbd-title-in").value || "").trim();
        const repoHint = (document.getElementById("cbd-repo-sel").value || ".").trim();
        const validRows = cwBuilderRows.filter(r => r.title && r.title.trim());
        if (!bTitle || !validRows.length) {
          setDlgErr("cbd-err", C.errNeedBatchAndTask || "Enter a workflow title and at least one task node.");
          return true;
        }
        const tasksPayload = validRows.map(r => ({
          id: r.key,
          title: r.title.trim(),
          goal: r.goal.trim() || r.title.trim(),
          assigned_agent: r.agent,
          depends_on: r.dep ? [r.dep] : [],
          verify_cmd: r.verify_cmd.trim()
        }));
        const autoChk = document.getElementById("cbd-autorun-chk");
        const res = await apiPost("/_local/api/collab/dag/batch", {
          title: bTitle,
          repo_hint: repoHint,
          tasks: tasksPayload,
          auto_run: !!(autoChk && autoChk.checked && cwRunners.some(r => r.installed))
        });
        closeModal("cw-batch-dialog");
        cwActiveBatch = res.active_batch || null;
        cwNeedsInitialFit = true;
        await Promise.all([loadCollabDag(false, cwActiveBatch ? cwActiveBatch.batch_id : ""), refresh(false)]);
      }
    } catch (e) {
      setDlgErr("cbd-err", e.message);
    }
    return true;
  }
  if (act === "cw-approve-batch") {
    if (!cwActiveBatch) return true;
    const firstTid = cwTasks[0] ? cwTasks[0].task_id : "tsk_batch";
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(firstTid) + "/action", {
      op: "approve_batch",
      batch_id: cwActiveBatch.batch_id
    });
    await Promise.all([loadCollabDag(false), refresh(false)]);
    showToast(C.toastApproved || "Approved pending tasks");
    return true;
  }
  if (act === "cw-autorun-ready") {
    if (!cwActiveBatch) return true;
    const firstTid = cwTasks[0] ? cwTasks[0].task_id : "tsk_batch";
    const res = await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(firstTid) + "/action", {
      op: "auto_run_ready",
      batch_id: cwActiveBatch.batch_id
    });
    const cnt = (res.launched || []).length;
    if (res.launched && res.launched[0]) cwSelectedTaskId = res.launched[0];
    await Promise.all([loadCollabDag(false), refresh(false)]);
    showToast((C.toastAutoStarted || "Auto-Runner launched tasks") + " (" + cnt + ")");
    return true;
  }
  if (act === "cw-autorun-task") {
    if (!cwSelectedTaskId) return true;
    const engEl = document.getElementById("cw-dr-engine-sel");
    const prefEng = engEl ? engEl.value : "";
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "auto_run",
      engine: prefEng
    });
    await Promise.all([loadCollabDag(false), loadCollabTaskDetail(cwSelectedTaskId, false), refresh(false)]);
    showToast(C.toastAutoStarted || "Background CLI runner started");
    return true;
  }
  if (act === "cw-stop-runner") {
    if (!cwSelectedTaskId) return true;
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "stop_runner"
    });
    await Promise.all([loadCollabDag(false), loadCollabTaskDetail(cwSelectedTaskId, false)]);
    showToast(C.toastRunnerStopped || "Stopped CLI runner");
    return true;
  }
  if (act === "cw-task-op") {
    if (!cwSelectedTaskId) return true;
    const op = actEl.dataset.op;
    const tk = cwSelectedDetail || cwTasks.find(x => x.task_id === cwSelectedTaskId);
    const wasDirtySynced = !!(tk && tk.evidence && tk.evidence.workspace_sync && tk.evidence.workspace_sync.dirty_synced);
    try {
      await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
        op,
        agent: tk ? tk.assigned_agent : "local-worker"
      });
    } catch (e) {
      await Promise.all([loadCollabDag(false), loadCollabTaskDetail(cwSelectedTaskId, false)]);
      throw e;
    }
    await Promise.all([loadCollabDag(false), refresh(false)]);
    if (op === "accept") {
      showToast(wasDirtySynced
        ? (C.toastMergedWorkingTree || "Merged into your working files safely (kept your other uncommitted edits intact)")
        : (C.toastAcceptedMerged || "Accepted & merged into target branch"));
    } else if (op === "capture_evidence") {
      showToast(C.toastCaptured || "Objective Git diff captured");
    } else if (op === "start_worktree") {
      showToast(C.toastWtReady || "Isolated Git worktree provisioned");
    }
    return true;
  }
  if (act === "cw-run-verify") {
    if (!cwSelectedTaskId) return true;
    const cmd = (document.getElementById("cw-dr-verify-in").value || "").trim();
    const res = await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "verify",
      verify_cmd: cmd
    });
    if (res.task) {
      cwSelectedDetail = res.task;
      lastSig.cwDrawer = "";
      renderCollabDrawer();
    }
    await loadCollabDag(false);
    return true;
  }
  if (act === "cw-refresh-evidence") {
    if (cwSelectedTaskId) await loadCollabTaskDetail(cwSelectedTaskId, true);
    return true;
  }
  if (act === "cw-open-diff") {
    openCollabTaskDiff("");
    return true;
  }
  if (act === "cw-file-diff") {
    openCollabTaskDiff(actEl.dataset.path || "");
    return true;
  }
  if (act === "cw-submit-answer") {
    if (!cwSelectedTaskId) return true;
    const ansEl = document.getElementById("cw-dr-answer-in");
    const ans = (ansEl && ansEl.value.trim()) || "";
    if (!ans) return true;
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "answer",
      answer: ans
    });
    if (ansEl) ansEl.value = "";
    await Promise.all([loadCollabDag(false), refresh(false)]);
    showToast(C.toastAnswered || "Reply sent; task resumed");
    return true;
  }
  if (act === "cw-open-rework") {
    if (!cwSelectedTaskId) return true;
    const tk = cwSelectedDetail || cwTasks.find(x => x.task_id === cwSelectedTaskId);
    setDlgErr("crd-err", "");
    const agSel = document.getElementById("crd-agent-sel");
    if (agSel && tk) agSel.value = tk.assigned_agent || "claude-code";
    const noteIn = document.getElementById("crd-note-in");
    if (noteIn) noteIn.value = "";
    openModal("cw-rework-dialog");
    return true;
  }
  if (act === "crd-submit") {
    if (!cwSelectedTaskId) return true;
    setDlgErr("crd-err", "");
    try {
      const ag = document.getElementById("crd-agent-sel").value;
      const note = (document.getElementById("crd-note-in").value || "").trim();
      await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
        op: "rework",
        assigned_agent: ag,
        review_note: note
      });
      closeModal("cw-rework-dialog");
      await Promise.all([loadCollabDag(false), refresh(false)]);
      showToast(C.toastReworkSent || "Sent back for rework");
    } catch (e) {
      setDlgErr("crd-err", e.message);
    }
    return true;
  }
  if (act === "cw-reset-rounds") {
    if (!cwSelectedTaskId) return true;
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "rework",
      reset_rounds: true,
      review_note: "Reset round counter by Chief"
    });
    await Promise.all([loadCollabDag(false), refresh(false)]);
    return true;
  }
  if (act === "cw-open-folder") {
    if (!cwSelectedTaskId) return true;
    await apiPost("/_local/api/collab/dag/tasks/" + encodeURIComponent(cwSelectedTaskId) + "/action", {
      op: "open_folder",
      folder: actEl.dataset.folder || "handoff"
    });
    return true;
  }
  if (act === "cw-copy-claim") {
    if (!cwSelectedTaskId) return true;
    const cmd = 'collab_board(action="dag_claim", task_id="' + cwSelectedTaskId + '")';
    await copyText(cmd);
    showToast(C.toastCopiedPrompt || "Copied claim command");
    return true;
  }
  return false;
}

// Interactive Pan, Wheel Zoom, Quick Dispatch, Cockpit Prefs & Drawer Resizer Wiring
(function wireCollabCanvasInteractions() {
  const repoBarSel = document.getElementById("cw-repo-select");
  if (repoBarSel) {
    repoBarSel.addEventListener("change", () => {
      if (repoBarSel.value) {
        saveCwCockpitPrefs({ default_repo: repoBarSel.value });
      }
    });
  }
  const engBarSel = document.getElementById("cw-default-engine");
  if (engBarSel) {
    engBarSel.addEventListener("change", () => {
      if (engBarSel.value) {
        saveCwCockpitPrefs({ default_engine: engBarSel.value });
      }
    });
  }
  const quickForm = document.getElementById("cw-quick-form");
  if (quickForm) {
    quickForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const C = tr().cw || {};
      const inp = document.getElementById("cw-quick-in");
      const prompt = (inp && inp.value.trim()) || "";
      if (!prompt) {
        if (inp) { try { inp.focus(); } catch (e) {} }
        return;
      }
      const repoSel = document.getElementById("cw-repo-select");
      const engSel = document.getElementById("cw-default-engine");
      const btn = document.getElementById("cw-quick-btn");
      if (btn) btn.disabled = true;
      try {
        const res = await apiPost("/_local/api/collab/dag/batch", {
          mode: "quick_dispatch",
          prompt,
          repo_hint: repoSel ? repoSel.value : "",
          engine: engSel ? engSel.value : "",
          auto_run: true
        });
        if (inp) inp.value = "";
        cwBatches = res.batches || cwBatches;
        cwActiveBatch = res.active_batch || null;
        cwTasks = res.tasks || [];
        cwAllTasks = Array.isArray(res.all_tasks) && res.all_tasks.length ? res.all_tasks : cwTasks;
        cwNeedsInitialFit = true;
        cwSelectedTaskId = (cwTasks[0] && cwTasks[0].task_id) || "";
        cwSelectedDetail = null;
        cwLastDiffSig = "";
        cwLastVerdictSig = "";
        lastSig.cwCanvas = "";
        renderCollabWorkbench();
        if (cwSelectedTaskId) await loadCollabTaskDetail(cwSelectedTaskId, false);
        refresh(false);
        const didAutoStart = Array.isArray(res.auto_started) && res.auto_started.length > 0;
        showToast(didAutoStart
          ? (C.toastQuickDispatched || "Task dispatched to isolated Git worktree")
          : (C.toastQueuedForChat || "Task queued safely: ask your connected Chat AI to claim & submit it, or connect a local CLI worker"));
      } catch (e) {
        showToast(t("toastErr", { msg: e.message }));
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey && ev.target && ev.target.id === "cw-dr-steer-in") {
      ev.preventDefault();
      handleCollabWorkbenchAction("cw-steer-submit", ev.target, tr());
    }
  });

  const batchSel = document.getElementById("cw-batch-select");
  if (batchSel) {
    batchSel.addEventListener("change", () => {
      cwSelectedTaskId = "";
      cwSelectedDetail = null;
      cwNeedsInitialFit = true;
      loadCollabDag(true, batchSel.value);
    });
  }

  const vp = document.getElementById("cw-viewport");
  if (vp) {
    let dragging = false;
    let startX = 0;
    let startY = 0;
    let origPanX = 0;
    let origPanY = 0;
    vp.addEventListener("mousedown", (ev) => {
      if (ev.button !== 0) return;
      if (ev.target && ev.target.closest && (ev.target.closest(".cw-node") || ev.target.closest(".cw-hud") || ev.target.closest(".cw-empty-card"))) return;
      dragging = true;
      startX = ev.clientX;
      startY = ev.clientY;
      origPanX = cwPanX;
      origPanY = cwPanY;
      vp.classList.add("is-panning");
    });
    window.addEventListener("mousemove", (ev) => {
      if (!dragging) return;
      cwPanX = origPanX + (ev.clientX - startX);
      cwPanY = origPanY + (ev.clientY - startY);
      applyCwPlaneTransform();
    });
    window.addEventListener("mouseup", () => {
      if (dragging) {
        dragging = false;
        vp.classList.remove("is-panning");
      }
    });
    vp.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const delta = ev.deltaY < 0 ? 0.09 : -0.09;
      cwZoom = Math.min(1.85, Math.max(0.45, cwZoom + delta));
      applyCwPlaneTransform();
    }, { passive: false });
  }

  const resizer = document.getElementById("cw-drawer-resizer");
  const drawer = document.getElementById("cw-drawer");
  if (resizer && drawer) {
    let resizing = false;
    resizer.addEventListener("mousedown", (ev) => {
      ev.preventDefault();
      resizing = true;
    });
    window.addEventListener("mousemove", (ev) => {
      if (!resizing) return;
      const w = Math.min(780, Math.max(360, window.innerWidth - ev.clientX));
      drawer.style.width = w + "px";
    });
    window.addEventListener("mouseup", () => { resizing = false; });
  }
})();
