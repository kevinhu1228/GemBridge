function fmtTok(n) {
  const v = Math.max(0, Math.round(Number(n) || 0));
  if (v < 1000) return v + "t";
  if (v < 1000000) {
    const k = v / 1000;
    const dec = k >= 100 ? 1 : 2;
    return parseFloat(k.toFixed(dec)) + "kt";
  }
  const m = v / 1000000;
  const dec = m >= 100 ? 1 : 2;
  return parseFloat(m.toFixed(dec)) + "Mt";
}

const LANG_ORDER = ["en", "zh", "zh-TW", "ja", "es", "ko"];

const LANG_META = {
  en: { htmlLang: "en", intlLocale: "en-US", label: "English" },
  zh: { htmlLang: "zh-CN", intlLocale: "zh-CN", label: "简体中文" },
  "zh-TW": { htmlLang: "zh-TW", intlLocale: "zh-TW", label: "繁體中文" },
  ja: { htmlLang: "ja", intlLocale: "ja-JP", label: "日本語" },
  es: { htmlLang: "es", intlLocale: "es-ES", label: "Español" },
  ko: { htmlLang: "ko", intlLocale: "ko-KR", label: "한국어" }
};

function normalizeLangTag(raw) {
  if (!raw) return "";
  const s = String(raw).trim().toLowerCase().replace(/_/g, "-");
  if (!s) return "";
  if (
    s === "zh-tw" ||
    s === "zh-hk" ||
    s === "zh-mo" ||
    s.startsWith("zh-hant") ||
    /^zh-[a-z]+-(?:tw|hk|mo)(?:-|$)/.test(s)
  ) {
    return "zh-TW";
  }
  if (s === "zh" || s.startsWith("zh-")) return "zh";
  if (s === "ja" || s.startsWith("ja-")) return "ja";
  if (s === "es" || s.startsWith("es-")) return "es";
  if (s === "ko" || s.startsWith("ko-")) return "ko";
  if (s === "en" || s.startsWith("en-")) return "en";
  return "";
}

function resolveSavedLang(raw) {
  if (typeof raw === "string" && LANG_ORDER.includes(raw)) return raw;
  return normalizeLangTag(raw);
}

function detectBrowserLang() {
  try {
    if (typeof navigator === "undefined" || !navigator) return "en";
    const list = Array.isArray(navigator.languages) && navigator.languages.length
      ? navigator.languages
      : (navigator.language ? [navigator.language] : []);
    for (let i = 0; i < list.length; i++) {
      const matched = normalizeLangTag(list[i]);
      if (matched) return matched;
    }
  } catch (e) {}
  return "en";
}

function getLangMeta(lang) {
  const code = resolveSavedLang(lang) || "en";
  return LANG_META[code] || LANG_META.en;
}

function fmtNum(n, lang) {
  const num = Number(n || 0);
  try {
    return new Intl.NumberFormat(getLangMeta(lang).intlLocale).format(num);
  } catch (e) {
    return String(num);
  }
}

const I18N_BASE_EN = {
  title: "GemBridge Local Console",
  nav: {
    overview: "Overview",
    workspace: "Workspace",
    hub: "MCP Hub",
    memory: "Memory & Board",
    runtime: "Processes",
    activity: "History"
  },
  themes: { light: "Light", sage: "Paper", dark: "Dark" },
  aria: { language: "Language" },
  guideSteps: [],
  modes: [
    { id: "power", name: "Power", badge: "Default · Full workspace + shell", desc: "" },
    { id: "standard", name: "Standard", badge: "Allowlisted tools", desc: "" },
    { id: "readonly", name: "Read-only", badge: "Inspect only", desc: "" }
  ],
  wsToolsetLabels: {},
  hubPresetMeta: {},
  hubGuideCatalogDesc: "On-demand search (~200 tok/turn total). All tools stay usable (best for 6+ tools).",
  hubCatalogRec: "Catalog rec.",
  hdModeAuto: "Smart auto (rec.)",
  obHubOnlyBtn: "Skip folder (use as MCP Hub router only)",
  heroHubOnlyPill: "MCP Hub Router",
  hubOnlyWsVal: "MCP Hub Router (No local folder)",
  hubOnlyAttachBtn: "Attach Folder...",
  hubOnlyAttachAria: "Attach a local workspace folder and exit Hub-Only mode",
  wsHubOnlyTitle: "Pure MCP Hub router mode",
  wsHubOnlyBadgeOn: "Hub-Only Active",
  wsHubOnlyBadgeOff: "Workspace + Hub",
  wsHubOnlyDescOff: "Turn off local file, git, and shell tools to run strictly as an MCP Hub router. Your saved workspace path is preserved.",
  wsHubOnlyDescOn: "Local folder, mount, git, and shell controls are inactive while in Hub-Only mode. Attach or restore a folder anytime.",
  wsHubOnlyEnterBtn: "Switch to Hub-Only",
  wsHubOnlyRestoreBtn: "Restore saved workspace",
  connTabWeb: "Gemini / Claude Web",
  connTabIde: "Cursor / VS Code",
  connTabCli: "Claude Code",
  connTabCodex: "Codex CLI",
  connTabOpencode: "OpenCode",
  memKinds: {},
  collabKinds: {},
  stLabels: {},
  cpActions: { fallback: "File change" },
  audit: {},
  errors: {}
};

function _isPlainObj(v) {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function _deepMerge(base, over) {
  const out = {};
  if (_isPlainObj(base)) {
    const baseKeys = Object.keys(base);
    for (let i = 0; i < baseKeys.length; i++) {
      const k = baseKeys[i];
      out[k] = _isPlainObj(base[k]) ? _deepMerge(base[k], null) : base[k];
    }
  }
  if (_isPlainObj(over)) {
    const overKeys = Object.keys(over);
    for (let i = 0; i < overKeys.length; i++) {
      const k = overKeys[i];
      const v = over[k];
      if (v === undefined || v === null) continue;
      if (_isPlainObj(out[k]) && _isPlainObj(v)) {
        out[k] = _deepMerge(out[k], v);
      } else if (Array.isArray(v)) {
        out[k] = v.length ? v : (Array.isArray(out[k]) ? out[k] : v);
      } else {
        out[k] = v;
      }
    }
  }
  return out;
}

const _I18N_BUNDLE_CACHE = Object.create(null);

function _getRawLocales() {
  return (typeof I18N_LOCALES === "object" && I18N_LOCALES) ? I18N_LOCALES : {};
}

function getLocaleBundle(lang) {
  const code = resolveSavedLang(lang) || "en";
  if (_I18N_BUNDLE_CACHE[code]) return _I18N_BUNDLE_CACHE[code];
  const raw = _getRawLocales();
  const enBundle = _deepMerge(I18N_BASE_EN, _isPlainObj(raw.en) ? raw.en : null);
  if (!_I18N_BUNDLE_CACHE.en) _I18N_BUNDLE_CACHE.en = enBundle;
  if (code === "en") return enBundle;
  const merged = _deepMerge(enBundle, _isPlainObj(raw[code]) ? raw[code] : null);
  _I18N_BUNDLE_CACHE[code] = merged;
  return merged;
}

function _lookupKey(obj, key) {
  if (!obj || typeof key !== "string" || !key) return undefined;
  if (Object.prototype.hasOwnProperty.call(obj, key)) return obj[key];
  if (key.indexOf(".") === -1) return undefined;
  const parts = key.split(".");
  let cur = obj;
  for (let i = 0; i < parts.length; i++) {
    if (!cur || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, parts[i])) {
      return undefined;
    }
    cur = cur[parts[i]];
  }
  return cur;
}

function interpolateTemplate(tmpl, vars) {
  const s = String(tmpl ?? "");
  if (!vars || typeof vars !== "object") return s;
  return s.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
    if (!Object.prototype.hasOwnProperty.call(vars, name)) return match;
    const val = vars[name];
    return (val === undefined || val === null) ? "" : String(val);
  });
}

function tFor(lang, key, vars) {
  const bundle = getLocaleBundle(lang);
  let val = _lookupKey(bundle, key);
  if (val === undefined) {
    val = _lookupKey(getLocaleBundle("en"), key);
  }
  if (val === undefined) return String(key);
  if (typeof val === "string") return interpolateTemplate(val, vars);
  return String(val);
}

function t(key, vars) {
  const activeLang = (typeof currentLang === "string" && currentLang) ? currentLang : "en";
  return tFor(activeLang, key, vars);
}
