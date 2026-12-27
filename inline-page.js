// Early document_start runner for AdGuard inline JavaScript rules. These rules
// are often anti-adblock countermeasures that must win before page scripts run.
(() => {
  if (globalThis.ultimateBlockerInlineEarly === true) return;
  globalThis.ultimateBlockerInlineEarly = true;
  const host = location.hostname.toLowerCase().replace(/\.$/, "");
  const ancestorHost = (() => {
    try {
      if (window.parent === window || !document.referrer) return "";
      return new URL(document.referrer).hostname.toLowerCase().replace(/\.$/, "");
    } catch (_) {
      return "";
    }
  })();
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

  function hostMatches(domain, value = host, ancestor = ancestorHost) {
    if (domain.endsWith(">>")) {
      return Boolean(ancestor) && hostMatches(domain.slice(0, -2), ancestor, "");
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

  function matchingInlineEntries(payload) {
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
      if (hostMatches(domain)) found.add(index);
    }
    return [...found].sort((a, b) => a - b).map((index) => entries[index]).filter(Boolean);
  }

  const applied = globalThis.ultimateBlockerInlineApplied || new Set();
  globalThis.ultimateBlockerInlineApplied = applied;
  for (const entry of matchingInlineEntries(globalThis.ultimateBlockerInlineRules || [])) {
    // Positive exact/entity domains are proved by the preindex. Entries that
    // retain domains are wildcard/regex/ancestor-scoped and still need a check.
    if (entry.domains?.length && !(entry.domains || []).some((domain) => hostMatches(domain))) continue;
    if ((entry.excluded || []).some((domain) => hostMatches(domain))) continue;
    for (const script of entry.scripts || []) {
      if ((script.excluded || []).some((domain) => hostMatches(domain))) continue;
      const code = script.code;
      if (typeof code !== "string" || applied.has(code)) continue;
      applied.add(code);
      try {
        (0, eval)(code);
      } catch (_) {}
    }
  }
})();
