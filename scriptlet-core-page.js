// Early document_start runner for the time-critical subset of anti-adblock
// scriptlets. The full targeted scriptlet path still runs later for the rest.
(() => {
  if (globalThis.ultimateBlockerScriptletCoreEarly === true) return;
  globalThis.ultimateBlockerScriptletCoreEarly = true;
  const library = globalThis.ultimateBlockerScriptlets;
  const payload = globalThis.ultimateBlockerScriptletCoreRules;
  if (!library || !payload || !Array.isArray(payload.e) || !/^https?:$/.test(location.protocol)) return;
  const host = location.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return;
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
    if (domain.endsWith(">>")) return Boolean(ancestor) && hostMatches(domain.slice(0, -2), ancestor, "");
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

  const found = new Set();
  const labels = host.split(".");
  const exactDomains = payload.x || [];
  const exactIndexes = payload.xi || [];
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

  const appliedScriptlets = globalThis.ultimateBlockerScriptletsApplied || new Set();
  globalThis.ultimateBlockerScriptletsApplied = appliedScriptlets;
  function apply(scriptlet) {
    const key = scriptlet.name + "\n" + JSON.stringify(scriptlet.args || []);
    if (scriptlet.excluded?.some((domain) => hostMatches(domain)) || appliedScriptlets.has(key)) return;
    appliedScriptlets.add(key);
    const invoke = library.getScriptletFunction(scriptlet.name);
    if (typeof invoke !== "function") return;
    try {
      invoke({
        name: scriptlet.name,
        args: scriptlet.args,
        domainName: host,
        engine: "ultimateblocker-advanced",
        ruleText: "#%#//scriptlet('" + scriptlet.name + "')",
        uniqueId: "ultimateblocker",
        verbose: false,
      }, scriptlet.args);
    } catch (_) {}
  }

  const packedEntries = payload.e || [];
  const scriptlets = payload.s || [];
  const scriptletNames = payload.n || [];
  function unpackedScriptlet(packed) {
    // Current payloads store [name-table index, args, excluded?] to keep the
    // document_start payload compact. Accept plain objects as a fallback so
    // older generated data remains usable during development.
    if (!Array.isArray(packed)) return packed || {};
    return {
      name: scriptletNames[packed[0]] || "",
      args: Array.isArray(packed[1]) ? packed[1] : [],
      excluded: Array.isArray(packed[2]) ? packed[2] : undefined,
    };
  }
  for (const index of [...found].sort((a, b) => a - b)) {
    const entry = packedEntries[index];
    if (!entry || (entry.x || []).some((domain) => hostMatches(domain))) continue;
    for (const scriptletIndex of entry.s || []) apply(unpackedScriptlet(scriptlets[scriptletIndex]));
  }
})();
