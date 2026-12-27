// Early document_start runner for procedural cosmetic and HTML-filtering rules.
// This registered isolated-world copy exists because many anti-adblock overlays
// and randomized sponsored elements must be removed before the page can react.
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

const regexDomainCache = new Map();
const organizationalPrefixes = new Set(["com", "co", "net", "org", "edu", "gov", "ac", "or", "ne", "go", "gob", "mil"]);
const platformPublicSuffixes = new Set([
  "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "amazonaws.com",
  "cloudfront.net", "netlify.app", "vercel.app", "pages.dev", "web.app",
  "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "workers.dev",
  "r2.dev", "trycloudflare.com", "appspot.com", "weebly.com", "wixsite.com",
]);

function registrableHost(value) {
  const parts = String(value || "").split(".").filter(Boolean);
  if (parts.length <= 2 || value.includes(":")) return value;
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

function hostMatchesDomain(value, domain, ancestor = "") {
  if (domain.endsWith(">>")) {
    return Boolean(ancestor) && hostMatchesDomain(ancestor, domain.slice(0, -2), "");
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
    return regex ? regex.test(value) : false;
  }
  if (domain === "*") return true;
  if (domain.endsWith(".*")) {
    const base = domain.slice(0, -2);
    const entity = entityHost(value);
    return entity === base || entity.endsWith("." + base);
  }
  return value === domain || value.endsWith("." + domain);
}

function applicableProceduralEntry(entry) {
  if (entry.domains?.length && !(entry.domains || []).some((domain) => hostMatchesDomain(host, domain, ancestorHost))) return false;
  return !(entry.excluded || []).some((domain) => hostMatchesDomain(host, domain, ancestorHost));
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

function preindexedProceduralEntries(payload) {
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
    if (hostMatchesDomain(host, domain, ancestorHost)) found.add(index);
  }
  return [...found].sort((a, b) => a - b).map((index) => entries[index]).filter(Boolean);
}

function matchingEarlyProceduralCss() {
  const rules = preindexedProceduralEntries(globalThis.ultimateBlockerProceduralRules || []);
  const out = [];
  for (const entry of rules) {
    if (!applicableProceduralEntry(entry)) continue;
    for (const rule of entry.rules || []) {
      if (!(rule.excluded || []).some((domain) => hostMatchesDomain(host, domain, ancestorHost))) out.push(rule.css);
    }
  }
  return out;
}

if (!globalThis.ultimateBlockerProceduralEarly) {
  globalThis.ultimateBlockerProceduralEarly = true;
  const earlyRules = matchingEarlyProceduralCss();
  if (earlyRules.length) applyProcedural(earlyRules);
}
