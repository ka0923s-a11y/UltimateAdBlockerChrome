globalThis.browser = globalThis.browser || globalThis.chrome;

// Do not synchronously import the multi-megabyte rule payloads into every
// service-worker startup. Chrome terminates MV3 workers aggressively, and the
// worker must first be able to register document_start defenses quickly. The
// payload files keep their JavaScript-assignment format because several are
// also legitimate content scripts; the worker asynchronously extracts their
// JSON value with JSON.parse instead of eval/importScripts.
let cosmeticRules = [];
let repairCssRules = [];
let scriptletRules = [];
let inlineRules = [];
let proceduralRules = [];
let cookieBlockRules = { entries: [], exceptions: [] };
let cookieRuleIndex = { exact: new Map(), regex: [], bare: [] };
let cookieExceptionIndex = { exact: new Map(), regex: [], bare: [] };
let scriptletIndex = null;
let advancedDataPromise = null;

function parsePayloadAssignment(text, symbol) {
  const packedPrefix = `globalThis.${symbol}=JSON.parse(`;
  if (text.startsWith(packedPrefix)) {
    // Payloads are emitted as a double-encoded JSON string because parsing
    // that form in every frame is roughly twice as fast as compiling the
    // same data as an object literal.
    let packed = text.slice(packedPrefix.length).trimEnd();
    if (packed.endsWith(";")) packed = packed.slice(0, -1);
    if (packed.endsWith(")")) packed = packed.slice(0, -1);
    return JSON.parse(JSON.parse(packed));
  }
  const prefix = `globalThis.${symbol} = `;
  if (!text.startsWith(prefix)) throw new Error("bad payload prefix");
  let body = text.slice(prefix.length).trimEnd();
  if (body.endsWith(";")) body = body.slice(0, -1);
  return JSON.parse(body);
}

function fetchPayload(file, symbol) {
  return fetch(chrome.runtime.getURL(file))
    .then((response) => {
      if (!response.ok) throw new Error(`payload ${file}: ${response.status}`);
      return response.text();
    })
    .then((text) => parsePayloadAssignment(text, symbol));
}

function loadAdvancedData() {
  if (!advancedDataPromise) {
    advancedDataPromise = Promise.all([
      fetchPayload("cosmetic-rules.js", "ultimateBlockerCosmeticRules"),
      fetchPayload("advanced-css-rules.js", "ultimateBlockerCssRules"),
      fetchPayload("advanced-scriptlet-rules.js", "ultimateBlockerScriptletRules"),
      fetchPayload("advanced-inline-rules.js", "ultimateBlockerInlineRules"),
      fetchPayload("advanced-procedural-rules.js", "ultimateBlockerProceduralRules"),
      fetchPayload("advanced-removeparam-rules.js", "ultimateBlockerRemoveparamRules"),
    ]).then(([cosmetic, repair, scriptlets, inline, procedural, removeparams]) => {
      cosmeticRules = cosmetic || [];
      repairCssRules = repair || [];
      scriptletRules = scriptlets || [];
      inlineRules = inline || [];
      proceduralRules = procedural || [];
      cookieBlockRules = removeparams?.cookieBlock || { entries: [], exceptions: [] };
      cookieRuleIndex = buildCookieRuleIndex(cookieBlockRules.entries);
      cookieExceptionIndex = buildCookieRuleIndex(cookieBlockRules.exceptions);
      scriptletIndex = buildDomainIndex(scriptletRules);
      return true;
    }).catch((error) => {
      advancedDataPromise = null;
      throw error;
    });
  }
  return advancedDataPromise;
}

// Background worker for the Advanced extension. Advanced rule data is loaded once
// here rather than in every frame; the worker returns only the rules a host needs.
let presenceReported = false;

function normalizeHost(host) {
  return String(host || "").toLowerCase().replace(/\.$/, "");
}

const regexDomainCache = new Map();

const organizationalPrefixes = new Set(["com", "co", "net", "org", "edu", "gov", "ac", "or", "ne", "go", "gob", "mil"]);
const platformPublicSuffixes = new Set([
  "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "amazonaws.com",
  "cloudfront.net", "netlify.app", "vercel.app", "pages.dev", "web.app",
  "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "workers.dev",
  "r2.dev", "trycloudflare.com", "appspot.com", "weebly.com", "wixsite.com",
]);

function registrableHost(host) {
  const parts = String(host || "").split(".").filter(Boolean);
  if (parts.length <= 2 || host.includes(":")) return host;
  for (let length = 2; length <= Math.min(3, parts.length - 1); length += 1) {
    if (platformPublicSuffixes.has(parts.slice(-length).join("."))) return parts.slice(-(length + 1)).join(".");
  }
  const second = parts[parts.length - 2];
  const tld = parts[parts.length - 1];
  if (tld.length === 2 && organizationalPrefixes.has(second) && parts.length >= 3) return parts.slice(-3).join(".");
  return parts.slice(-2).join(".");
}

function entityHost(host) {
  const parts = String(host || "").split(".").filter(Boolean);
  if (parts.length <= 2 || host.includes(":")) return parts[0] || host;
  for (let length = 2; length <= Math.min(3, parts.length - 1); length += 1) {
    if (platformPublicSuffixes.has(parts.slice(-length).join("."))) return parts.slice(0, -length).join(".");
  }
  const second = parts[parts.length - 2];
  const tld = parts[parts.length - 1];
  if (tld.length === 2 && organizationalPrefixes.has(second) && parts.length >= 3) return parts.slice(0, -2).join(".");
  return parts.slice(0, -1).join(".");
}

function hostMatches(host, domain, ancestorHost = "") {
  if (domain.endsWith(">>")) {
    return Boolean(ancestorHost) && hostMatches(ancestorHost, domain.slice(0, -2), "");
  }
  if (domain.length > 2 && domain.startsWith("/") && domain.endsWith("/")) {
    let regex = regexDomainCache.get(domain);
    if (regex === undefined) {
      try {
        regex = new RegExp(domain.slice(1, -1), "i");
      } catch (_) {
        regex = null;
      }
      regexDomainCache.set(domain, regex);
    }
    return regex ? regex.test(host) : false;
  }
  if (domain === "*") return true;
  if (domain.endsWith(".*")) {
    const base = domain.slice(0, -2);
    const entity = entityHost(host);
    return entity === base || entity.endsWith("." + base);
  }
  return host === domain || host.endsWith("." + domain);
}

function applicable(host, rule, ancestorHost = "") {
  if (!rule.domains?.some((domain) => hostMatches(host, domain, ancestorHost))) return false;
  return !rule.excluded?.some((domain) => hostMatches(host, domain, ancestorHost));
}

function applicablePreindexed(host, rule, ancestorHost = "") {
  // Exact/entity positive domains are deliberately omitted from preindexed
  // entries: the reverse-index hit already proves one matched. Entries that
  // keep domains are wildcard/regex/ancestor rules and still need evaluation.
  if (rule.domains?.length && !rule.domains.some((domain) => hostMatches(host, domain, ancestorHost))) return false;
  return !rule.excluded?.some((domain) => hostMatches(host, domain, ancestorHost));
}

function binarySearch(values, needle) {
  let low = 0;
  let high = values.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    if (values[middle] === needle) return middle;
    if (values[middle] < needle) low = middle + 1;
    else high = middle - 1;
  }
  return -1;
}

function preindexedMatches(payload, host, ancestorHost = "") {
  if (Array.isArray(payload)) return payload;
  const entries = payload?.e;
  if (!Array.isArray(entries)) return [];
  const found = new Set();
  const labels = host.split(".");
  const exactDomains = payload.x || [];
  const exactIndexes = payload.xi || [];
  for (let i = 0; i < labels.length; i += 1) {
    if (i === labels.length - 1 && labels.length > 1) break;
    const at = binarySearch(exactDomains, labels.slice(i).join("."));
    if (at >= 0) for (const index of exactIndexes[at] || []) found.add(index);
  }
  const entity = entityHost(host);
  const entityDomains = payload.y || [];
  const entityIndexes = payload.yi || [];
  const entityLabels = entity.split(".");
  for (let i = 0; i < entityLabels.length; i += 1) {
    const at = binarySearch(entityDomains, entityLabels.slice(i).join("."));
    if (at >= 0) for (const index of entityIndexes[at] || []) found.add(index);
  }
  for (const [domain, index] of payload.w || []) {
    if (hostMatches(host, domain, ancestorHost)) found.add(index);
  }
  return [...found].sort((a, b) => a - b).map((index) => entries[index]).filter(Boolean);
}

const packedExclusionCache = new Map();

function decodePackedExclusionList(packed, payload, key) {
  const cacheKey = key + "\n" + (typeof packed === "string" ? packed.slice(0, 32) : "n");
  const cached = packedExclusionCache.get(cacheKey);
  if (cached) return cached;
  const domains = payload?.zd || [];
  let out = [];
  if (Array.isArray(packed)) {
    out = packed.map((index) => domains[index]).filter(Boolean);
  } else if (typeof packed === "string") {
    try {
      const binary = atob(packed);
      for (let byteIndex = 0; byteIndex < binary.length; byteIndex += 1) {
        const value = binary.charCodeAt(byteIndex);
        for (let bit = 0; bit < 8; bit += 1) {
          if ((value & (1 << bit)) !== 0) {
            const domain = domains[byteIndex * 8 + bit];
            if (domain) out.push(domain);
          }
        }
      }
    } catch (_) {}
  }
  packedExclusionCache.set(cacheKey, out);
  return out;
}

function expandPackedCosmeticExclusions(rule, payload) {
  if (typeof rule?.xz !== "number") return rule;
  const packed = payload?.z?.[rule.xz];
  const copy = { ...rule, excluded: decodePackedExclusionList(packed, payload, rule.xz) };
  delete copy.xz;
  return copy;
}

function matchingPayloadRules(payload, host, ancestorHost = "") {
  return preindexedMatches(payload, host, ancestorHost)
    .map((rule) => expandPackedCosmeticExclusions(rule, payload))
    .filter((rule) => applicablePreindexed(host, rule, ancestorHost));
}

function matchingCssRules(host, ancestorHost = "") {
  return [
    ...matchingPayloadRules(cosmeticRules, host, ancestorHost),
    ...matchingPayloadRules(repairCssRules, host, ancestorHost),
  ];
}

function matchingScriptletRuleEntries(host, ancestorHost = "") {
  if (!scriptletIndex) return [];
  return indexedMatches(scriptletIndex, host, ancestorHost).filter((rule) => applicable(host, rule, ancestorHost));
}

function matchingCss(host, ancestorHost = "") {
  return matchingCssRules(host, ancestorHost).map((rule) => rule.css).join("\n");
}

function hasMatchingScriptlets(host, ancestorHost = "") {
  return matchingScriptletRuleEntries(host, ancestorHost).some((entry) =>
    (entry.scriptlets || []).some((scriptlet) =>
      !scriptlet.excluded?.some((domain) => hostMatches(host, domain, ancestorHost))));
}


function buildDomainIndex(rules) {
  const exact = new Map();
  const entity = new Map();
  const wildcard = [];
  const addIndexed = (map, domain, index) => {
    if (!map.has(domain)) map.set(domain, []);
    map.get(domain).push(index);
  };
  rules.forEach((rule, index) => {
    for (const domain of rule.domains || []) {
      if (domain.endsWith(".*")) addIndexed(entity, domain.slice(0, -2), index);
      else if (domain === "*" || domain.endsWith(">>") || (domain.startsWith("/") && domain.endsWith("/"))) wildcard.push([domain, index]);
      else addIndexed(exact, domain, index);
    }
  });
  return { exact, entity, wildcard, rules, cache: new Map() };
}

function indexedMatches(index, host, ancestorHost = "") {
  const cacheKey = host + "\n" + ancestorHost;
  const cached = index.cache.get(cacheKey);
  if (cached) return cached;
  const found = new Set();
  const labels = host.split(".");
  for (let i = 0; i < labels.length - 1; i += 1) {
    const candidate = labels.slice(i).join(".");
    for (const ruleIndex of index.exact.get(candidate) || []) found.add(ruleIndex);
  }
  const entityLabels = entityHost(host).split(".");
  for (let i = 0; i < entityLabels.length; i += 1) {
    const candidate = entityLabels.slice(i).join(".");
    for (const ruleIndex of index.entity.get(candidate) || []) found.add(ruleIndex);
  }
  for (const [domain, ruleIndex] of index.wildcard) {
    if (hostMatches(host, domain, ancestorHost)) found.add(ruleIndex);
  }
  const matches = [...found].sort((a, b) => a - b).map((ruleIndex) => index.rules[ruleIndex]);
  // Rule objects are immutable after startup, so one lookup can serve every
  // same-site iframe and SPA navigation without repeating thousands of TLD
  // wildcard checks. Bound the map because hosts are untrusted input.
  if (index.cache.size > 500) index.cache.clear();
  index.cache.set(cacheKey, matches);
  return matches;
}


function matchingInlineRuleEntries(host, ancestorHost = "") {
  return preindexedMatches(inlineRules, host, ancestorHost).filter((rule) => applicablePreindexed(host, rule, ancestorHost));
}

function matchingProceduralRuleEntries(host, ancestorHost = "") {
  return preindexedMatches(proceduralRules, host, ancestorHost).filter((rule) => applicablePreindexed(host, rule, ancestorHost));
}

function matchingProceduralCss(host, ancestorHost = "") {
  const out = [];
  for (const entry of matchingProceduralRuleEntries(host, ancestorHost)) {
    for (const rule of entry.rules || []) {
      if (!rule.excluded?.some((domain) => hostMatches(host, domain, ancestorHost))) out.push(rule.css);
    }
  }
  return out;
}

function hasMatchingInline(host, ancestorHost = "") {
  return matchingInlineRuleEntries(host, ancestorHost).some((entry) =>
    (entry.scripts || []).some((script) =>
      !script.excluded?.some((domain) => hostMatches(host, domain, ancestorHost))));
}

function matchingInlineScripts(host, ancestorHost = "") {
  const out = [];
  for (const entry of matchingInlineRuleEntries(host, ancestorHost)) {
    for (const script of entry.scripts || []) {
      if (!script.excluded?.some((domain) => hostMatches(host, domain, ancestorHost))) out.push(script.code);
    }
  }
  return out;
}

const nativeSettingsCache = new Map();
let knownAllowlistHosts = [];

async function readAllowlistSites() {
  try {
    const data = await chrome.storage.local.get("ultimateblockerSites");
    return Array.isArray(data.ultimateblockerSites) ? data.ultimateblockerSites : [];
  } catch (_) {
    return [];
  }
}

async function syncAllowlistSessionRules(sites = null) {
  if (!chrome.declarativeNetRequest?.updateSessionRules) return false;
  const list = Array.isArray(sites) ? sites : await readAllowlistSites();
  const hosts = [];
  for (const site of list) {
    const host = normalizeHost(site);
    if (host && /^[a-z0-9.-]+$/.test(host) && !hosts.includes(host)) hosts.push(host);
  }
  knownAllowlistHosts = hosts.slice();
  try {
    const existing = await chrome.declarativeNetRequest.getSessionRules();
    const addRules = hosts.length ? [{
      id: 1,
      priority: 100,
      action: { type: "allowAllRequests" },
      condition: {
        requestDomains: hosts,
        resourceTypes: ["main_frame", "sub_frame"],
      },
    }] : [];
    // The session pool holds 5,000 entries independently of the dynamic pool
    // (verified empirically). After the singleton allowlist rule, fill the rest
    // with the next overflow slice that did not fit into dynamic rules. Blocks
    // here cannot outrank curated exceptions because those carry priority 3-6.
    const overflow = await loadOverflowRules();
    const sessionBudget = 5000 - addRules.length;
    const sessionOverflow = overflow.slice(30000, 30000 + sessionBudget - 1).map((rule, index) => ({
      id: 200001 + index,
      priority: rule.priority,
      action: rule.action,
      condition: rule.condition,
    }));
    addRules.push(...sessionOverflow);
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: existing.map((rule) => rule.id),
      addRules,
    });
    return true;
  } catch (_) {
    return false;
  }
}

function hostAllowedByList(host, sites) {
  const normalized = normalizeHost(host);
  return (sites || []).some((site) => {
    const domain = normalizeHost(site);
    return domain && (normalized === domain || normalized.endsWith("." + domain));
  });
}

function nativeSettings(host) {
  const cached = nativeSettingsCache.get(host);
  if (cached && Date.now() - cached.time < 5000) return cached.promise;
  const promise = readAllowlistSites().then((sites) => ({
    ok: true,
    siteOff: hostAllowedByList(host, sites),
    sites,
  }), () => ({ ok: false, siteOff: false, sites: [] }));
  nativeSettingsCache.set(host, { time: Date.now(), promise });
  return promise;
}

function matchingScriptletEntries(host, ancestorHost = "") {
  const out = [];
  for (const entry of matchingScriptletRuleEntries(host, ancestorHost)) {
    const scriptlets = (entry.scriptlets || [])
      .filter((scriptlet) => !scriptlet.excluded?.some((domain) => hostMatches(host, domain, ancestorHost)))
      .map((scriptlet) => ({ name: scriptlet.name, args: scriptlet.args }));
    if (scriptlets.length) out.push({ scriptlets });
  }
  return out;
}

// Serialized into the page by scripting.executeScript. Keep it self-contained.
function invokeAdvancedScripts(scriptletEntries, inlineScripts) {
  const appliedScriptlets = globalThis.ultimateBlockerScriptletsApplied || new Set();
  globalThis.ultimateBlockerScriptletsApplied = appliedScriptlets;
  const library = globalThis.ultimateBlockerScriptlets;
  if (library) {
    for (const entry of scriptletEntries || []) {
      for (const scriptlet of entry.scriptlets || []) {
        const key = scriptlet.name + "\n" + JSON.stringify(scriptlet.args || []);
        if (appliedScriptlets.has(key)) continue;
        appliedScriptlets.add(key);
        const invoke = library.getScriptletFunction(scriptlet.name);
        if (typeof invoke !== "function") continue;
        try {
          invoke({
            name: scriptlet.name,
            args: scriptlet.args,
            domainName: location.hostname,
            engine: "ultimateblocker-advanced",
            ruleText: "#%#//scriptlet('" + scriptlet.name + "')",
            uniqueId: "ultimateblocker",
            verbose: false,
          }, scriptlet.args);
        } catch (_) {}
      }
    }
  }

  const appliedInline = globalThis.ultimateBlockerInlineApplied || new Set();
  globalThis.ultimateBlockerInlineApplied = appliedInline;
  for (const code of inlineScripts || []) {
    if (typeof code !== "string" || appliedInline.has(code)) continue;
    appliedInline.add(code);
    try {
      // AdGuard inline rules are supplied as complete JavaScript programs, usually IIFEs.
      (0, eval)(code);
    } catch (_) {}
  }
}

function insertCss(sender, css) {
  return browser.scripting.insertCSS({
    target: { tabId: sender.tab.id, frameIds: [sender.frameId ?? 0] },
    css,
  }).then(() => ({ ok: true }), (error) => ({ ok: false, error: String(error?.message ?? error) }));
}

function probeScriptletLibrary() {
  return typeof globalThis.ultimateBlockerScriptlets?.getScriptletFunction === "function";
}

function injectScriptletLibrary(target) {
  return browser.scripting.executeScript({
    target,
    files: ["advanced-scriptlets.js"],
    world: "MAIN",
  });
}

function invokeAdvancedScriptsInPage(target, entries, inline) {
  return browser.scripting.executeScript({
    target,
    func: invokeAdvancedScripts,
    args: [entries, inline],
    world: "MAIN",
  }).catch(() => browser.scripting.executeScript({
    // Older Safari builds may lack func/args injection. The data-driven runner is larger,
    // but only reaches pages that actually have matching scriptlets.
    target,
    files: ["advanced-scriptlet-rules.js", "advanced-inline-rules.js", "advanced-scriptlets-page.js"],
    world: "MAIN",
  }));
}

function runAdvancedScripts(sender, entries, inline) {
  const target = { tabId: sender.tab.id, frameIds: [sender.frameId ?? 0] };
  // The scriptlet library is large and persistent in the frame. Avoid reparsing
  // it for every iframe/SPA navigation when the existing copy is already live.
  return browser.scripting.executeScript({
    target,
    func: probeScriptletLibrary,
    world: "MAIN",
  }).then(
    (results) => results?.[0]?.result === true ? null : injectScriptletLibrary(target),
    () => injectScriptletLibrary(target),
  ).then(() => invokeAdvancedScriptsInPage(target, entries, inline))
    .then(() => ({ ok: true }), (error) => ({ ok: false, error: String(error?.message ?? error) }));
}

function applyScriptletsLoaded(sender, host, ancestorHost = "") {
  const entries = matchingScriptletEntries(host, ancestorHost);
  const inline = matchingInlineScripts(host, ancestorHost);
  if (!entries.length && !inline.length) return Promise.resolve({ ok: true, empty: true });
  return runAdvancedScripts(sender, entries, inline);
}

function applyScriptlets(sender, host, ancestorHost = "") {
  return loadAdvancedData().then(() => applyScriptletsLoaded(sender, host, ancestorHost));
}

const SURROGATE_SCRIPTLET_ALIASES = new Map([
  ["doubleclick_instream_ad_status.js", [{ name: "set-constant", args: ["google_ad_status", "1"] }]],
  ["nobab2.js", [{ name: "prevent-bab", args: [] }]],
]);

const ON_DEMAND_SURROGATES = new Set([
  ...SURROGATE_SCRIPTLET_ALIASES.keys(),
  "google-ima3",
  "google-ima3-dai",
  "googlesyndication_adsbygoogle.js",
  "googletagservices_gpt.js",
  "freewheel-admanager",
  "googletagmanager_gtm.js",
  "google-analytics_analytics.js",
  "google-analytics_ga.js",
  "amazon_apstag.js",
  "amazon_ads.js",
  "scorecardresearch_beacon.js",
  "sensors-analytics.js",
  "google-analytics_cx_api.js",
  "adthrive_abd.js",
  "nitropay_ads.js",
  "freestar_pubfig.js",
  "outbrain-widget.js",
  "hd-main.js",
  "fuckadblock.js-3.2.0",
  "fingerprint2.js",
  "fingerprint3.js",
  "chartbeat.js",
  "optimizely.js",
  "popads.net.js",
  "prebid",
  "prevent-bab",
]);

function applySurrogates(sender, host, names) {
  return nativeSettings(host).then((settings) => {
    if (settings.siteOff) return { ok: true, siteOff: true };
    const scriptlets = [];
    const seen = new Set();
    for (const name of new Set((Array.isArray(names) ? names : [])
      .filter((item) => ON_DEMAND_SURROGATES.has(item)))) {
      for (const scriptlet of SURROGATE_SCRIPTLET_ALIASES.get(name) || [{ name, args: [] }]) {
        const key = JSON.stringify([scriptlet.name, scriptlet.args]);
        if (seen.has(key)) continue;
        seen.add(key);
        scriptlets.push(scriptlet);
      }
    }
    if (!scriptlets.length) return { ok: true, empty: true };
    return runAdvancedScripts(sender, [{ scriptlets }], []);
  });
}

function applyImaSurrogate(sender, host, dai) {
  return applySurrogates(sender, host, dai ? ["google-ima3", "google-ima3-dai"] : ["google-ima3"]);
}

function probeVideoShield() {
  return globalThis.ultimateBlockerVideoShield === true;
}

function injectVideoShieldFiles(target) {
  return browser.scripting.executeScript({
    target,
    files: ["advanced-removeparam-rules.js", "video-shield.js"],
    world: "MAIN",
  }).then(() => ({ ok: true }), (error) => ({ ok: false, error: String(error?.message ?? error) }));
}

function applyVideoShield(sender) {
  const target = { tabId: sender.tab.id, frameIds: [sender.frameId ?? 0] };
  // Registered document_start scripts normally mean the shield is already live.
  // Probe with a tiny function first: otherwise every iframe would reparse the
  // large data file and shield only for the inner guard to discard the copy.
  return browser.scripting.executeScript({
    target,
    func: probeVideoShield,
    world: "MAIN",
  }).then((results) => {
    if (results?.[0]?.result === true) return { ok: true, already: true };
    return injectVideoShieldFiles(target);
  }, () => injectVideoShieldFiles(target));
}


function buildCookieRuleIndex(entries) {
  const index = { exact: new Map(), regex: [], bare: [] };
  for (const entry of entries || []) {
    if (entry.name) {
      const list = index.exact.get(entry.name) || [];
      list.push(entry);
      index.exact.set(entry.name, list);
    } else if (entry.regex) {
      index.regex.push(entry);
    } else if (entry.bare) {
      index.bare.push(entry);
    }
  }
  return index;
}

function indexedCookieRules(index, name) {
  return [
    ...(index.exact.get(name) || []),
    ...index.regex,
    ...index.bare,
  ];
}

const workerCookieRegexCache = new Map();

function workerCookieRegex(pattern) {
  if (!workerCookieRegexCache.has(pattern)) {
    try {
      workerCookieRegexCache.set(pattern, new RegExp(pattern));
    } catch (_) {
      workerCookieRegexCache.set(pattern, null);
    }
  }
  return workerCookieRegexCache.get(pattern);
}

function workerCookieNameMatches(entry, name) {
  if (entry.bare) return true;
  if (entry.name) return entry.name === name;
  if (!entry.regex) return false;
  const regex = workerCookieRegex(entry.regex);
  if (!regex) return false;
  regex.lastIndex = 0;
  return regex.test(name);
}

function normalizedCookieHost(domain) {
  return String(domain || "").toLowerCase().replace(/^\./, "").replace(/\.$/, "");
}

function workerCookieScopeMatches(entry, cookie) {
  const host = normalizedCookieHost(cookie.domain);
  if (!host) return false;
  if ((entry.targetHosts || []).length && !(entry.targetHosts || []).some((domain) => hostMatches(host, domain))) return false;
  if ((entry.domains || []).length && !(entry.domains || []).some((domain) => hostMatches(host, domain))) return false;
  if ((entry.notDomains || []).some((domain) => hostMatches(host, domain))) return false;
  return true;
}

function workerCookieBlocked(cookie) {
  const host = normalizedCookieHost(cookie.domain);
  if (host && knownAllowlistHosts.some((domain) => hostMatches(host, domain))) return false;
  const matches = (entry) => workerCookieNameMatches(entry, cookie.name) && workerCookieScopeMatches(entry, cookie);
  if (indexedCookieRules(cookieExceptionIndex, cookie.name).some(matches)) return false;
  return indexedCookieRules(cookieRuleIndex, cookie.name).some(matches);
}

function removeBlockedCookie(cookie) {
  try {
    const host = normalizedCookieHost(cookie.domain);
    const path = cookie.path || "/";
    const url = `${cookie.secure ? "https" : "http"}://${host}${path}`;
    const details = { name: cookie.name, url };
    if (cookie.storeId) details.storeId = cookie.storeId;
    chrome.cookies.remove(details).catch(() => {});
  } catch (_) {}
}

if (chrome.cookies?.onChanged) {
  chrome.cookies.onChanged.addListener((changeInfo) => {
    if (!changeInfo || changeInfo.removed || !changeInfo.cookie) return;
    if (workerCookieBlocked(changeInfo.cookie)) removeBlockedCookie(changeInfo.cookie);
  });
}

async function sweepBlockedCookies() {
  if (!chrome.cookies?.getAll || !(cookieBlockRules.entries || []).length) return;
  try {
    const key = "ultimateblockerCookieSweepDone:" + (cookieBlockRules.entries || []).length;
    if (chrome.storage.session) {
      const state = await chrome.storage.session.get(key);
      if (state[key]) return;
    }
    const cookies = await chrome.cookies.getAll({});
    for (const cookie of cookies || []) {
      if (workerCookieBlocked(cookie)) removeBlockedCookie(cookie);
    }
    if (chrome.storage.session) await chrome.storage.session.set({ [key]: true }).catch(() => {});
  } catch (_) {}
}

loadAdvancedData().then(sweepBlockedCookies).catch(() => {});


// Register the small video shield as a real MAIN-world document_start content
// script where Safari supports it. This closes most of the injection-timing gap
// that anti-adblock and video players exploit; the per-page executeScript path
// remains as a fallback for older Safari. Allowlisted sites are excluded from
// the registration and refreshed when the popup changes the list.
let videoShieldRegistrationPromise = null;
let videoShieldRegistrationKey = null;
let videoShieldRegistered = false;
let videoShieldRegistrationError = "";

function allowlistKey(sites) {
  const normalized = [];
  for (const site of sites || []) {
    const host = normalizeHost(site);
    if (host && !normalized.includes(host)) normalized.push(host);
  }
  return JSON.stringify(normalized.sort());
}

function nativeAllowlistSites() {
  return readAllowlistSites();
}

function videoShieldContentScriptRegistration(sites) {
  const excludeMatches = [];
  for (const site of sites || []) {
    const host = normalizeHost(site);
    // A malformed or non-ASCII manually entered host must not invalidate the
    // whole content-script registration. Native host matching remains exact;
    // registration exclusion is only the early optimization/override path.
    if (!host || !/^[a-z0-9.-]+$/.test(host)) continue;
    excludeMatches.push(`*://${host}/*`, `*://*.${host}/*`);
  }
  const registration = {
    id: "ultimateblocker-video-shield-main",
    js: ["advanced-removeparam-rules.js", "video-shield.js"],
    matches: ["http://*/*", "https://*/*"],
    allFrames: true,
    runAt: "document_start",
    world: "MAIN",
    persistAcrossSessions: true,
  };
  const proceduralRegistration = {
    id: "ultimateblocker-procedural-early",
    js: ["extended-css.js", "advanced-procedural-rules.js", "procedural-page.js"],
    matches: ["http://*/*", "https://*/*"],
    allFrames: true,
    runAt: "document_start",
    persistAcrossSessions: true,
  };
  const inlineRegistration = {
    id: "ultimateblocker-inline-early",
    js: ["advanced-inline-rules.js", "inline-page.js"],
    matches: ["http://*/*", "https://*/*"],
    allFrames: true,
    runAt: "document_start",
    world: "MAIN",
    persistAcrossSessions: true,
  };
  const scriptletCoreRegistration = {
    id: "ultimateblocker-scriptlet-core-early",
    js: ["advanced-scriptlets.js", "advanced-scriptlet-core-rules.js", "scriptlet-core-page.js"],
    matches: ["http://*/*", "https://*/*"],
    allFrames: true,
    runAt: "document_start",
    world: "MAIN",
    persistAcrossSessions: true,
  };
  if (excludeMatches.length) {
    registration.excludeMatches = excludeMatches;
    proceduralRegistration.excludeMatches = excludeMatches;
    inlineRegistration.excludeMatches = excludeMatches;
    scriptletCoreRegistration.excludeMatches = excludeMatches;
  }
  return [registration, proceduralRegistration, inlineRegistration, scriptletCoreRegistration];
}

async function writeVideoShieldContentScriptRegistration(knownSites) {
  const sites = Array.isArray(knownSites) ? knownSites : await nativeAllowlistSites();
  const key = allowlistKey(sites);
  if (key === videoShieldRegistrationKey && videoShieldRegistered) return true;
  const ids = ["ultimateblocker-video-shield-main", "ultimateblocker-procedural-early", "ultimateblocker-inline-early", "ultimateblocker-scriptlet-core-early"];
  try {
    if (typeof browser.scripting.unregisterContentScripts === "function") {
      await browser.scripting.unregisterContentScripts({ ids }).catch(() => {});
    }
    const scripts = videoShieldContentScriptRegistration(sites);
    let registered = 0;
    for (const script of scripts) {
      try {
        await browser.scripting.registerContentScripts([script]);
        registered += 1;
      } catch (error) {
        videoShieldRegistrationError = String(error && error.message ? error.message : error);
        // Some Safari builds reject persistence even though they support
        // registered document_start scripts. In-memory registration is still useful.
        const copy = { ...script };
        delete copy.persistAcrossSessions;
        try {
          await browser.scripting.registerContentScripts([copy]);
          registered += 1;
        } catch (fallbackError) {
          videoShieldRegistrationError = String(fallbackError && fallbackError.message ? fallbackError.message : fallbackError);
        }
      }
    }
    videoShieldRegistrationKey = key;
    videoShieldRegistered = registered === scripts.length;
    return videoShieldRegistered;
  } catch (error) {
    videoShieldRegistrationError = String(error && error.message ? error.message : error);
    return false;
  }
}

function syncVideoShieldContentScript(knownSites) {
  if (typeof browser.scripting?.registerContentScripts !== "function") {
    return Promise.resolve(false);
  }
  // Serialize updates. A popup toggle can arrive while startup registration is
  // still awaiting native settings; without a queue that newer allowlist would
  // be overwritten by the older in-flight registration.
  videoShieldRegistrationPromise = (videoShieldRegistrationPromise || Promise.resolve(false))
    .catch(() => false)
    .then(() => writeVideoShieldContentScriptRegistration(knownSites));
  return videoShieldRegistrationPromise;
}


const OVERFLOW_RULE_ID_BASE = 100001;
let overflowSyncPromise = null;


let overflowRulesCache = null;
function loadOverflowRules() {
  if (!overflowRulesCache) {
    overflowRulesCache = fetch(chrome.runtime.getURL("dnr/overflow.json"))
      .then((response) => (response.ok ? response.json() : []))
      .then((rules) => (Array.isArray(rules) ? rules : []))
      .catch(() => []);
  }
  return overflowRulesCache;
}

async function syncOverflowDynamicRules() {
  if (!chrome.declarativeNetRequest?.updateDynamicRules) return false;
  try {
    const overflow = (await loadOverflowRules()).slice(0, 30000);
    // Dynamic rules persist across restarts. Reinstall only when the overflow
    // generation changed, otherwise the startup cost is one storage read.
    const fingerprint = String(overflow.length) + ":" + String(overflow[0] ? JSON.stringify(overflow[0].condition).length : 0) + ":" + chrome.runtime.getManifest().version;
    const stored = await chrome.storage.local.get("ultimateblockerOverflowHash");
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    if (stored.ultimateblockerOverflowHash === fingerprint && existing.length > 0) return true;
    const removeRuleIds = existing.map((rule) => rule.id);
    const chunkSize = 5000;
    let installed = 0;
    for (let start = 0; start < overflow.length; start += chunkSize) {
      const chunk = overflow.slice(start, start + chunkSize).map((rule, index) => ({
        id: OVERFLOW_RULE_ID_BASE + start + index,
        priority: rule.priority,
        action: rule.action,
        condition: rule.condition,
      }));
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: start === 0 ? removeRuleIds : [],
          addRules: chunk,
        });
        installed += chunk.length;
      } catch (_) {
        // The dynamic pool is smaller than the overflow file: keep whatever
        // already installed and stop expanding.
        break;
      }
    }
    if (installed > 0) await chrome.storage.local.set({ ultimateblockerOverflowHash: fingerprint });
    return installed > 0;
  } catch (_) {
    return false;
  }
}

function syncOverflowDynamicRulesOnce() {
  overflowSyncPromise = (overflowSyncPromise || Promise.resolve(false))
    .catch(() => false)
    .then(() => syncOverflowDynamicRules());
  return overflowSyncPromise;
}


function hardenPrivacyNetworkSettings() {
  // Browser-level privacy surfaces that no filter list can cover. These are
  // read-mostly hardening switches; controlled-by-extension is intentional.
  try {
    chrome.privacy?.network?.webRTCIPHandlingPolicy?.set(
      { value: "default_public_interface_only" },
      () => void chrome.runtime.lastError,
    );
    chrome.privacy?.network?.networkPredictionEnabled?.set(
      { value: false },
      () => void chrome.runtime.lastError,
    );
    chrome.privacy?.websites?.hyperLinkAuditingEnabled?.set(
      { value: false },
      () => void chrome.runtime.lastError,
    );
  } catch (_) {
    // Older channels may lack individual settings; each setter is independent.
  }
}

hardenPrivacyNetworkSettings();
syncVideoShieldContentScript();
syncAllowlistSessionRules();
syncOverflowDynamicRulesOnce();
loadAdvancedData().catch(() => {});
chrome.runtime.onInstalled.addListener(() => { hardenPrivacyNetworkSettings(); syncVideoShieldContentScript(); syncAllowlistSessionRules(); syncOverflowDynamicRulesOnce(); });
chrome.runtime.onStartup.addListener(() => { syncVideoShieldContentScript(); syncAllowlistSessionRules(); syncOverflowDynamicRulesOnce(); });

function applyAdvancedLoaded(sender, host, ancestorHost = "") {
  const css = matchingCss(host, ancestorHost);
  const scriptlets = hasMatchingScriptlets(host, ancestorHost);
  const inline = hasMatchingInline(host, ancestorHost);
  const procedural = matchingProceduralCss(host, ancestorHost);
  const hasAdvanced = Boolean(css || scriptlets || inline || procedural.length);
  if (!hasAdvanced) presenceReported = true;
  return nativeSettings(host).then((settings) => {
    if (Array.isArray(settings?.sites)) syncVideoShieldContentScript(settings.sites);
    if (settings.siteOff) return { ok: true, siteOff: true, css: "", scriptlets: false, procedural: [], cssApplied: false, scriptsApplied: false, videoShield: false };
    if (!hasAdvanced) {
      return applyVideoShield(sender).then((shield) => ({
        ok: true,
        siteOff: false,
        css: "",
        scriptlets: false,
        procedural: [],
        cssApplied: false,
        scriptsApplied: false,
        videoShield: shield.ok === true,
        videoShieldRegistered,
      }));
    }
    const jobs = [applyVideoShield(sender)];
    if (css) jobs.push(insertCss(sender, css)); else jobs.push(Promise.resolve({ ok: true, empty: true }));
    if (scriptlets || inline) jobs.push(applyScriptlets(sender, host, ancestorHost)); else jobs.push(Promise.resolve({ ok: true, empty: true }));
    return Promise.all(jobs).then(([shieldResult, cssResult, scriptResult]) => ({
      ok: true,
      siteOff: false,
      css,
      scriptlets: scriptlets || inline,
      inline,
      procedural,
      cssApplied: cssResult.ok === true,
      scriptsApplied: scriptResult.ok === true,
      videoShield: shieldResult.ok === true,
      videoShieldRegistered,
    }));
  });
}

function applyAdvanced(sender, host, ancestorHost = "") {
  return loadAdvancedData().then(() => applyAdvancedLoaded(sender, host, ancestorHost));
}

async function chromeSiteState(host) {
  const sites = await readAllowlistSites();
  return { ok: true, site: normalizeHost(host), off: hostAllowedByList(host, sites), sites };
}

async function chromeSetSite(host, off) {
  const normalized = normalizeHost(host);
  const sites = await readAllowlistSites();
  const without = sites.filter((site) => normalizeHost(site) !== normalized);
  const next = off ? [...without, normalized] : without;
  await chrome.storage.local.set({ ultimateblockerSites: next });
  nativeSettingsCache.clear();
  await Promise.all([syncVideoShieldContentScript(next), syncAllowlistSessionRules(next)]);
  return { ok: true, site: normalized, off, sites: next };
}


// Per-tab blocked-request counters and toolbar badge. Uses the feedback
// permission to poll matched DNR rules; matches are deduplicated by their
// rule/tab/timestamp tuple since poll windows overlap deliberately.
const tabBlockCounts = new Map();
const seenMatchKeys = [];
const seenMatchKeySet = new Set();

function noteMatchedRules() {
  if (typeof chrome?.declarativeNetRequest?.getMatchedRules !== "function") return;
  chrome.declarativeNetRequest.getMatchedRules({}).then((result) => {
    const infos = result?.rulesMatchedInfo || [];
    for (const info of infos) {
      if (typeof info.tabId !== "number" || info.tabId < 0) continue;
      // No time-based filtering here: matches can arrive at the API a moment
      // after they happen, so a scan-window cutoff drops real blocks between
      // polls. The exact key dedupe below is the correct and sufficient guard.
      const key = `${info.timeStamp}:${info.rule?.ruleId || 0}:${info.tabId}:${info.rule?.rulesetId || ""}`;
      if (seenMatchKeySet.has(key)) continue;
      seenMatchKeySet.add(key);
      seenMatchKeys.push(key);
      tabBlockCounts.set(info.tabId, (tabBlockCounts.get(info.tabId) || 0) + 1);
    }
    while (seenMatchKeys.length > 4000) {
      seenMatchKeySet.delete(seenMatchKeys.shift());
    }
    refreshActiveBadge();
  }).catch(() => {});
}

function badgeText(count) {
  if (!count) return "";
  if (count > 999) return "999+";
  return String(count);
}

function refreshActiveBadge() {
  if (!chrome?.tabs?.query) return;
  chrome.tabs.query({ active: true, lastFocusedWindow: true }).then((tabs) => {
    const tab = tabs && tabs[0];
    if (!tab || typeof tab.id !== "number") return;
    const count = tabBlockCounts.get(tab.id) || 0;
    chrome.action.setBadgeText({ tabId: tab.id, text: badgeText(count) }).catch(() => {});
    if (count) chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#c0392b" }).catch(() => {});
  }).catch(() => {});
}

if (typeof chrome?.declarativeNetRequest?.getMatchedRules === "function") {
  if (chrome?.webNavigation?.onCommitted) {
    chrome.webNavigation.onCommitted.addListener((details) => {
      if (details.frameId === 0) {
        tabBlockCounts.delete(details.tabId);
        chrome.action.setBadgeText({ tabId: details.tabId, text: "" }).catch(() => {});
      }
    });
  }
  if (chrome?.tabs?.onActivated) {
    chrome.tabs.onActivated.addListener((active) => {
      const count = tabBlockCounts.get(active.tabId) || 0;
      chrome.action.setBadgeText({ tabId: active.tabId, text: badgeText(count) }).catch(() => {});
    });
  }
  if (chrome?.tabs?.onRemoved) {
    chrome.tabs.onRemoved.addListener((tabId) => tabBlockCounts.delete(tabId));
  }
  setInterval(noteMatchedRules, 2500);
  noteMatchedRules();
}

browser.runtime.onMessage.addListener((message, sender) => {
  if (message?.type === "apply-css" && sender.tab && typeof message.css === "string") {
    return insertCss(sender, message.css);
  }
  if (message?.type === "apply-advanced" && sender.tab) {
    return applyAdvanced(sender, normalizeHost(message.host), normalizeHost(message.ancestorHost));
  }
  if (message?.type === "clear-site-cache") {
    // Allowlist entries cover subdomains too, so one popup toggle can invalidate
    // cached siteOff answers for many sibling hosts, not only the exact tab host.
    nativeSettingsCache.clear();
    return syncVideoShieldContentScript().then(() => ({ ok: true }));
  }
  if (message?.type === "apply-scriptlets" && sender.tab) {
    return applyScriptlets(sender, normalizeHost(message.host), normalizeHost(message.ancestorHost));
  }
  if (message?.type === "apply-ima-surrogate" && sender.tab) {
    return applyImaSurrogate(sender, normalizeHost(message.host), message.dai === true);
  }
  if (message?.type === "apply-surrogates" && sender.tab) {
    return applySurrogates(sender, normalizeHost(message.host), message.names);
  }
  if (message?.type === "get-advanced-plan") {
    const host = normalizeHost(message.host);
    const ancestorHost = normalizeHost(message.ancestorHost);
    return loadAdvancedData().then(() => {
      const css = matchingCss(host, ancestorHost);
      const scriptlets = hasMatchingScriptlets(host, ancestorHost);
      const inline = hasMatchingInline(host, ancestorHost);
      const procedural = matchingProceduralCss(host, ancestorHost);
      if (!css && !scriptlets && !inline && !procedural.length) {
        if (presenceReported) return { ok: true, siteOff: false, css: "", scriptlets: false, procedural: [] };
        presenceReported = true;
        // Let the host app know the extension is alive even when this page has no advanced rules.
        return nativeSettings(host).then(() => ({ ok: true, siteOff: false, css: "", scriptlets: false, procedural: [] }));
      }
      return nativeSettings(host).then((settings) => {
        if (settings.siteOff) return { ok: true, siteOff: true, css: "", scriptlets: false, procedural: [] };
        return { ok: true, siteOff: false, css, scriptlets: scriptlets || inline, inline, procedural };
      });
    });
  }
  if (message?.type === "get-site-status") {
    return nativeSettings(normalizeHost(message.host));
  }
  if (message?.type === "chrome-get-site") {
    return chromeSiteState(normalizeHost(message.host));
  }
  if (message?.type === "chrome-set-site") {
    return chromeSetSite(normalizeHost(message.host), message.off === true);
  }
  if (message?.type === "chrome-get-count") {
    return Promise.resolve({ ok: true, count: tabBlockCounts.get(message.tabId) || 0 });
  }
  return undefined;
});
