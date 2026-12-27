// Applies advanced rules that Safari content blockers cannot express:
// repair CSS in the isolated world, plus anti-adblock scriptlets in MAIN world.
const host = location.hostname.toLowerCase().replace(/\.$/, "");
const ancestorHost = (() => {
  try {
    if (window.parent === window || !document.referrer) return "";
    return new URL(document.referrer).hostname.toLowerCase().replace(/\.$/, "");
  } catch (_) {
    return "";
  }
})();

function readPseudoAt(text, offset) {
  if (text[offset] !== ":") return null;
  const head = /^:([a-z-]+)\(/i.exec(text.slice(offset, offset + 80));
  if (!head) return null;
  const open = offset + head[0].length - 1;
  let depth = 1;
  let quote = null;
  let escaped = false;
  for (let i = open + 1; i < text.length; i += 1) {
    const ch = text[i];
    if (escaped) escaped = false;
    else if (ch === "\\") escaped = true;
    else if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (!depth) return { name: head[1].toLowerCase(), arg: text.slice(open + 1, i), end: i + 1 };
    }
  }
  return null;
}

function pathMatches(argument) {
  let arg = String(argument || "").trim();
  try {
    arg = arg.replace(/\P{ASCII}/gu, (ch) => encodeURIComponent(ch));
  } catch (_) {}
  const path = location.pathname + location.search;
  // Match uBO's regexFromString: only /body/flags is a regex; a leading
  // slash by itself is ordinary literal text.
  const regex = /^\/(.+)\/([imu]*)$/.exec(arg);
  if (regex) {
    try {
      return new RegExp(regex[1], regex[2] || undefined).test(path);
    } catch (_) {
      return false;
    }
  }
  return arg ? path.includes(arg) : false;
}

function resolvePathCondition(selector) {
  let current = selector.trim();
  for (let pass = 0; pass < 2; pass += 1) {
    const direct = readPseudoAt(current, 0);
    if (direct?.name === "matches-path") {
      if (!pathMatches(direct.arg)) return null;
      current = current.slice(direct.end).trim();
      continue;
    }
    if (direct?.name === "not") {
      const innerText = direct.arg.trim();
      const inner = readPseudoAt(innerText, 0);
      if (inner?.name === "matches-path" && inner.end === innerText.length) {
        if (pathMatches(inner.arg)) return null;
        current = current.slice(direct.end).trim();
        continue;
      }
    }
    return current;
  }
  return current;
}

function proceduralBodyStart(rule) {
  let depth = 0;
  let square = 0;
  let quote = null;
  let escaped = false;
  for (let i = 0; i < rule.length; i += 1) {
    const ch = rule[i];
    if (escaped) escaped = false;
    else if (ch === "\\") escaped = true;
    else if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(") depth += 1;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === "[") square += 1;
    else if (ch === "]") square = Math.max(0, square - 1);
    else if (ch === "{" && depth === 0 && square === 0) return i;
  }
  return -1;
}

function resolveMediaConditions(selector) {
  if (!/:matches-media\(/i.test(selector)) return selector;
  // Media pseudo-classes nested inside :not() invert the condition. None of
  // the current high-value rules use that form; skip it rather than risk
  // hiding legitimate layout.
  if (/:not\([^)]*:matches-media\(/i.test(selector)) return null;
  let out = "";
  let pos = 0;
  while (pos < selector.length) {
    const index = selector.toLowerCase().indexOf(":matches-media(", pos);
    if (index < 0) {
      out += selector.slice(pos);
      break;
    }
    const pseudo = readPseudoAt(selector, index);
    if (!pseudo || pseudo.name !== "matches-media") {
      out += selector.slice(pos);
      break;
    }
    try {
      if (!window.matchMedia(pseudo.arg).matches) return null;
    } catch (_) {
      return null;
    }
    out += selector.slice(pos, index);
    pos = pseudo.end;
  }
  return out;
}

function resolveProceduralRule(rule) {
  const body = proceduralBodyStart(rule);
  const selector = (body < 0 ? rule : rule.slice(0, body)).trim();
  const pathResolved = resolvePathCondition(selector);
  if (!pathResolved) return null;
  const resolved = resolveMediaConditions(pathResolved);
  if (!resolved) return null;
  return body < 0 ? resolved : resolved + " " + rule.slice(body).trim();
}


function applyProcedural(rules) {
  if (!Array.isArray(rules) || !rules.length || typeof ExtendedCss !== "function") return;
  let instance = null;
  const apply = () => {
    const cssRules = [];
    for (const rule of rules) {
      if (typeof rule !== "string") continue;
      const resolved = resolveProceduralRule(rule);
      if (resolved) cssRules.push(resolved);
    }
    try {
      instance?.dispose?.();
      instance = null;
      if (cssRules.length) {
        instance = new ExtendedCss({ cssRules });
        instance.apply();
      }
    } catch (_) {}
  };
  apply();
  // uBO re-evaluates matches-path on SPA navigations. Safari may not expose the
  // Navigation API, so use it when present and keep popstate as the fallback.
  try {
    window.navigation?.addEventListener?.("navigate", apply);
  } catch (_) {}
  window.addEventListener("popstate", apply);
  if (rules.some((rule) => typeof rule === "string" && /:matches-path\(/i.test(rule))) {
    // Safari versions without the Navigation API do not fire popstate for
    // history.pushState/replaceState. Poll only while such a rule is present;
    // otherwise matches-path cosmetic rules never re-evaluate on SPA routes.
    let lastPath = location.pathname + location.search;
    setInterval(() => {
      const currentPath = location.pathname + location.search;
      if (currentPath === lastPath) return;
      lastPath = currentPath;
      apply();
    }, 1000);
  }
  if (rules.some((rule) => typeof rule === "string" && /:matches-media\(/i.test(rule))) {
    // Width/orientation usually coincides with resize, but prefers-color-scheme,
    // contrast and reduced-motion do not. Listen to the exact media queries as
    // well so those cosmetic rules re-evaluate when the system setting changes.
    const attached = new Set();
    for (const rule of rules) {
      if (typeof rule !== "string") continue;
      let pos = 0;
      while (pos < rule.length) {
        const index = rule.toLowerCase().indexOf(":matches-media(", pos);
        if (index < 0) break;
        const pseudo = readPseudoAt(rule, index);
        if (!pseudo) break;
        if (!attached.has(pseudo.arg)) {
          attached.add(pseudo.arg);
          try {
            const query = window.matchMedia(pseudo.arg);
            if (typeof query.addEventListener === "function") query.addEventListener("change", apply);
            else query.addListener?.(apply);
          } catch (_) {}
        }
        pos = pseudo.end;
      }
    }
    window.addEventListener("resize", apply, { passive: true });
  }
}

function inject(css) {
  if (!css.trim() || document.getElementById("ultimateblocker-advanced-rules")) return;
  const style = document.createElement("style");
  style.id = "ultimateblocker-advanced-rules";
  style.textContent = css;
  if (document.head) {
    document.head.appendChild(style);
    return;
  }
  // At document_start a direct child of <html> can be discarded while the parser
  // is still creating the real head. This is only the compatibility fallback, so
  // prefer correctness over saving a few milliseconds.
  const attach = () => {
    if (!style.isConnected) (document.head || document.documentElement || document).appendChild(style);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", attach, { once: true });
  else attach();
}

function loadScriptletFile(file) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = browser.runtime.getURL(file);
    script.async = false;
    script.onload = () => { script.remove(); resolve(); };
    script.onerror = () => { script.remove(); reject(); };
    (document.documentElement || document).appendChild(script);
  });
}

async function fallbackScriptlets() {
  try {
    // DOM-injected scripts run in the page world, but a strict page CSP may block them.
    await loadScriptletFile("advanced-scriptlets.js");
    await loadScriptletFile("advanced-scriptlet-rules.js");
    await loadScriptletFile("advanced-inline-rules.js");
    await loadScriptletFile("advanced-scriptlets-page.js");
  } catch (_) {}
}

function fallbackVideoShield() {
  loadScriptletFile("advanced-removeparam-rules.js")
    .catch(() => {})
    .then(() => loadScriptletFile("video-shield.js"))
    .catch(() => {});
}

const requestedSurrogates = new Set();
const failedSurrogateScripts = new WeakSet();

function surrogateScriptNames(node) {
  const src = String(node?.src || "").toLowerCase();
  if (!src) return [];
  if (src.includes("imasdk.googleapis.com/") && /(?:ima3(?:_dai)?(?:_debug)?|sdkloader)\.js|sdkloader\/ima3/.test(src)) {
    return src.includes("_dai") || src.includes("/dai/") ? ["google-ima3", "google-ima3-dai"] : ["google-ima3"];
  }
  if (src.includes("fuckadblock") || src.includes("blockadblock")) return ["fuckadblock.js-3.2.0", "prevent-bab"];
  if (src.includes("instream/ad_status.js")) return ["doubleclick_instream_ad_status.js"];
  if (src.includes("nobab2.js")) return ["nobab2.js"];
  if ((src.includes("googletagservices.com") || src.includes("doubleclick.net") || src.includes("googlesyndication.com/tag/js/")) && src.includes("gpt.js")) return ["googletagservices_gpt.js"];
  if (src.includes("googlesyndication.com/") || src.includes("adsbygoogle.js")) return ["googlesyndication_adsbygoogle.js"];
  if (src.includes("fwmrm.net") || src.includes("freewheel.tv") || /(?:^|[/_.-])(?:admanager|adspeakers)(?:\.min)?\.js(?:[?#]|$)/.test(src)) return ["freewheel-admanager"];
  if (src.includes("googletagmanager.com/gtm.js") || src.includes("googletagmanager.com/gtag/js")) return ["googletagmanager_gtm.js"];
  if (src.includes("google-analytics.com/analytics.js")) return ["google-analytics_analytics.js"];
  if (src.includes("google-analytics.com/ga.js")) return ["google-analytics_ga.js"];
  if (src.includes("amazon-adsystem.com/aax2/amzn_ads.js")) return ["amazon_ads.js"];
  if (src.includes("amazon-adsystem.com")) return ["amazon_apstag.js"];
  if (src.includes("google-analytics.com/cx/api.js")) return ["google-analytics_cx_api.js"];
  if (src.includes("scorecardresearch.com/beacon.js")) return ["scorecardresearch_beacon.js"];
  if (src.includes("sensorsdata") || src.includes("sensors-analytics")) return ["sensors-analytics.js"];
  if (src.includes("ads.adthrive.com")) return ["adthrive_abd.js"];
  if (src.includes("nitropay.com/ads-")) return ["nitropay_ads.js"];
  if ((src.includes("a.pub.network") || src.includes("freestar")) && src.includes("pubfig")) return ["freestar_pubfig.js"];
  if (src.includes("widgets.outbrain.com/outbrain.js")) return ["outbrain-widget.js"];
  if (src.includes("svonm.com/hd-main.js")) return ["hd-main.js"];
  if (src.includes("fingerprint2")) return ["fingerprint2.js"];
  if (src.includes("fingerprint3")) return ["fingerprint3.js"];
  if (src.includes("chartbeat")) return ["chartbeat.js"];
  if (src.includes("optimizely")) return ["optimizely.js"];
  if (src.includes("popads.net")) return ["popads.net.js"];
  if (src.includes("prebid")) return ["prebid"];
  return [];
}

function requestSurrogates(names) {
  const missing = (names || []).filter((name) => !requestedSurrogates.has(name));
  if (!missing.length) return;
  for (const name of missing) requestedSurrogates.add(name);
  browser.runtime.sendMessage({ type: "apply-surrogates", host, names: missing }).catch(() => {
    for (const name of missing) requestedSurrogates.delete(name);
  });
}

function scanSurrogateScripts() {
  const names = [];
  for (const script of document.querySelectorAll("script[src]")) {
    if (failedSurrogateScripts.has(script)) names.push(...surrogateScriptNames(script));
  }
  if (names.length) requestSurrogates(names);
}

// Network blockers prevent these scripts from loading. Their error events and
// script elements tell us exactly when a neutered API is needed, so unrelated
// pages never pay the cost of the full compatibility library.
window.addEventListener("error", (event) => {
  const names = surrogateScriptNames(event.target);
  if (!names.length) return;
  if (event.target instanceof Element) failedSurrogateScripts.add(event.target);
  requestSurrogates(names);
}, true);

// Do not inject neutered APIs merely because a script element exists: doing so
// can replace a healthy player or tag even when the network rule did not block
// it. The error listener above is the reliable signal; scans only re-check
// scripts that already failed before a scan/timer ran.
document.addEventListener("DOMContentLoaded", scanSurrogateScripts, { once: true });
setTimeout(scanSurrogateScripts, 4000);

async function main() {
  if (!host || !/^https?:$/.test(location.protocol)) return;
  // One background round trip performs the site check, privileged CSS insertion,
  // and MAIN-world scriptlet injection together. Keeping these steps in the worker
  // matters because anti-adblock scriptlets often have to beat page scripts.
  const plan = await browser.runtime.sendMessage({ type: "apply-advanced", host, ancestorHost }).catch(() => null);
  if (!plan || plan.siteOff) return;

  // apply-advanced resolves only after the privileged MAIN-world injection has
  // completed. Re-injecting the same large scripts through DOM at that point
  // cannot beat the privileged copy; it only reparses hundreds of kilobytes in
  // every frame. Use the CSP-vulnerable DOM path solely when privileged
  // injection failed or is unavailable.
  if (!plan.videoShield) fallbackVideoShield();
  if (plan.scriptlets && !plan.scriptsApplied) fallbackScriptlets();

  if (!globalThis.ultimateBlockerProceduralEarly) applyProcedural(plan.procedural);

  const css = typeof plan.css === "string" ? plan.css : "";
  if (!css.trim() || plan.cssApplied) return;
  // scripting.insertCSS is extension-privileged and is not stopped by a page CSP.
  // Keep the style-element fallback because older Safari builds exposed scripting only partly.
  inject(css);
}

main();
