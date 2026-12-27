// Lightweight MAIN-world video ad response shield. This file is intentionally
// separate from the large scriptlet library because it is injected on ordinary
// pages only after the background worker approves the site.
(() => {
  if (globalThis.ultimateBlockerVideoShield) return;
  globalThis.ultimateBlockerVideoShield = true;

  // Proxies and prototype hooks are otherwise easy anti-adblock evidence:
  // a proxied native function stringifies without its name, while replacement
  // functions expose their JavaScript source. Preserve normal toString behavior
  // for all other functions and only mask APIs replaced by this shield.
  const nativeFunctionToString = Function.prototype.toString;
  const nativeFunctionDisguises = new WeakMap();
  function disguiseNativeFunction(fn, target, updateIdentity = false) {
    if (typeof fn !== "function" || typeof target !== "function") return fn;
    nativeFunctionDisguises.set(fn, target);
    if (updateIdentity) {
      try { Object.defineProperty(fn, "name", { value: target.name || "", configurable: true }); } catch (_) {}
      try { Object.defineProperty(fn, "length", { value: target.length || 0, configurable: true }); } catch (_) {}
    }
    return fn;
  }
  function disguiseReplacedAccessors(object, property, nativeDescriptor) {
    const descriptor = Object.getOwnPropertyDescriptor(object, property);
    if (!descriptor || !nativeDescriptor) return;
    if (descriptor.get && nativeDescriptor.get) disguiseNativeFunction(descriptor.get, nativeDescriptor.get, true);
    if (descriptor.set && nativeDescriptor.set) disguiseNativeFunction(descriptor.set, nativeDescriptor.set, true);
  }
  function ultimateBlockerFunctionToString() {
    const target = nativeFunctionDisguises.get(this);
    if (target) return "function" + (target.name ? " " + target.name : "") + "() { [native code] }";
    if (this === ultimateBlockerFunctionToString) return "function toString() { [native code] }";
    return nativeFunctionToString.call(this);
  }
  try {
    Object.defineProperty(ultimateBlockerFunctionToString, "name", { value: "toString", configurable: true });
    Object.defineProperty(ultimateBlockerFunctionToString, "length", { value: 0, configurable: true });
    Function.prototype.toString = ultimateBlockerFunctionToString;
  } catch (_) {}


  // uBO `$removeparam` cannot stop Safari's first network request, but doing this
  // at document_start still prevents page scripts and later SPA state from reading
  // click ids. Activated links are cleaned before navigation, which does prevent
  // those parameters from being sent. Compact exact-name rules and scoped regex
  // rules (including SSAI/video API parameters) are compiled.
  const removeparamRules = globalThis.ultimateBlockerRemoveparamRules || { global: [], sites: [], regex: [], exceptions: [] };

  function simpleHostMatches(host, domain) {
    if (!host || !domain) return false;
    if (domain.endsWith(".*")) {
      const base = domain.slice(0, -2);
      const entity = entityHost(host);
      return entity === base || entity.endsWith("." + base);
    }
    return host === domain || host.endsWith("." + domain);
  }

  const networkBlockPayload = removeparamRules.networkBlock || {};
  const popupInfrastructureHosts = new Set(networkBlockPayload.popupInfrastructureHosts || []);
  const popupBlockHosts = new Set(networkBlockPayload.popupHosts || []);
  const popupExceptionHosts = new Set(networkBlockPayload.popupExceptionHosts || []);

  function hostSuffixSetMatches(hosts, host) {
    let current = String(host || "").toLowerCase().replace(/\.$/, "");
    while (current) {
      if (hosts.has(current)) return true;
      const dot = current.indexOf(".");
      if (dot < 0) break;
      current = current.slice(dot + 1);
    }
    return false;
  }

  function popupInfrastructureHostMatches(host) {
    return hostSuffixSetMatches(popupInfrastructureHosts, host);
  }

  function pageHost() {
    return location.hostname.toLowerCase().replace(/\.$/, "");
  }

  function contextInitiatorHost() {
    if (window === window.top) return pageHost();
    // Filter party/domain conditions are evaluated against the top-level
    // document, not the iframe's own host. Cross-origin access to top is not
    // available in MAIN world, but ancestorOrigins exposes it in WebKit when
    // the embedding chain permits it. Referrer is the next best approximation.
    try {
      const ancestors = location.ancestorOrigins;
      if (ancestors && ancestors.length) {
        return new URL(ancestors[ancestors.length - 1]).hostname.toLowerCase().replace(/\.$/, "");
      }
    } catch (_) {}
    try {
      if (document.referrer) return new URL(document.referrer).hostname.toLowerCase().replace(/\.$/, "");
    } catch (_) {}
    return pageHost();
  }

  // `$cookie` rules are enforced immediately for JavaScript-visible cookies.
  // The background worker additionally removes matching cookies from the jar;
  // hiding/filtering here is what defeats anti-adblock checks that run before
  // that asynchronous cleanup can complete.
  const cookieBlockPayload = removeparamRules.cookieBlock || {};
  const cookieRegexCache = new Map();

  function compiledCookieRegex(pattern) {
    if (!cookieRegexCache.has(pattern)) {
      try {
        cookieRegexCache.set(pattern, new RegExp(pattern));
      } catch (_) {
        cookieRegexCache.set(pattern, null);
      }
    }
    return cookieRegexCache.get(pattern);
  }

  function cookieNameRuleMatches(entry, name) {
    if (entry.bare) return true;
    if (entry.name) return entry.name === name;
    if (entry.regex) {
      const regex = compiledCookieRegex(entry.regex);
      if (!regex) return false;
      regex.lastIndex = 0;
      return regex.test(name);
    }
    return false;
  }

  function cookieScopeMatches(entry, host, contextHost) {
    if ((entry.targetHosts || []).length && !(entry.targetHosts || []).some((domain) => simpleHostMatches(host, domain))) return false;
    if ((entry.domains || []).length && !(entry.domains || []).some((domain) => simpleHostMatches(contextHost, domain))) return false;
    if ((entry.notDomains || []).some((domain) => simpleHostMatches(contextHost, domain))) return false;
    return true;
  }

  function blockedCookieName(name) {
    if (!name) return false;
    const host = pageHost();
    const contextHost = contextInitiatorHost();
    const matches = (entry) => cookieNameRuleMatches(entry, name) && cookieScopeMatches(entry, host, contextHost);
    if ((cookieBlockPayload.exceptions || []).some(matches)) return false;
    return (cookieBlockPayload.entries || []).some(matches);
  }

  function cookieAssignmentIsDeletion(text) {
    return /(?:^|;\s*)(?:max-age=0|expires=thu, 01[- ]jan[- ]1970)/i.test(String(text || ""));
  }

  function filteredDocumentCookie(value) {
    return String(value || "").split(/; */).filter((part) => {
      const name = part.split("=", 1)[0].trim();
      return name && !blockedCookieName(name);
    }).join("; ");
  }

  function installCookieBlock() {
    if (!(cookieBlockPayload.entries || []).length) return;
    let object = document;
    let descriptor = null;
    while (object && !descriptor) {
      descriptor = Object.getOwnPropertyDescriptor(object, "cookie");
      if (!descriptor) object = Object.getPrototypeOf(object);
    }
    if (!object || !descriptor || descriptor.configurable === false) return;
    const nativeGet = descriptor.get;
    const nativeSet = descriptor.set;
    try {
      Object.defineProperty(object, "cookie", {
        configurable: true,
        enumerable: descriptor.enumerable,
        get() {
          if (!nativeGet) return "";
          return filteredDocumentCookie(nativeGet.call(this));
        },
        set(value) {
          const text = String(value || "");
          const name = text.split("=", 1)[0].trim();
          if (blockedCookieName(name) && !cookieAssignmentIsDeletion(text)) return;
          if (nativeSet) nativeSet.call(this, text);
        },
      });
      disguiseReplacedAccessors(object, "cookie", descriptor);
    } catch (_) {}
  }

  installCookieBlock();

  function removeparamLegacyException(host) {
    return (removeparamRules.exceptions || []).some((domain) => simpleHostMatches(host, domain));
  }

  function removeparamNames(host) {
    const names = new Set(removeparamRules.global || []);
    for (const site of removeparamRules.sites || []) {
      if (simpleHostMatches(host, site.domain)) {
        for (const param of site.params || []) names.add(param);
      }
    }
    return names;
  }

  const removeparamRegexCache = new Map();

  function compiledRemoveparamRegex(entry) {
    const key = (entry.pattern || "") + "\n" + (entry.flags || "");
    if (!removeparamRegexCache.has(key)) {
      try {
        removeparamRegexCache.set(key, new RegExp(entry.pattern || "", entry.flags || ""));
      } catch (_) {
        removeparamRegexCache.set(key, null);
      }
    }
    return removeparamRegexCache.get(key);
  }

  function removeparamRegexRuleMatches(entry, url, kind) {
    if ((entry.types || []).length && kind && !entry.types.includes(kind)) return false;
    const targetHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const initiatorHost = kind === "document" ? navigationReferrerHost() : pageHost();
    if ((entry.domains || []).length && !entry.domains.some((domain) => simpleHostMatches(initiatorHost, domain))) return false;
    if ((entry.notDomains || []).some((domain) => simpleHostMatches(initiatorHost, domain))) return false;
    if (entry.targetHost && !simpleHostMatches(targetHost, entry.targetHost)) return false;
    if ((entry.to || []).length && !entry.to.some((domain) => simpleHostMatches(targetHost, domain))) return false;
    if (!partyMatches(entry, targetHost, initiatorHost)) return false;
    const targetRegex = compiledTargetRegex(entry);
    if (!targetRegex) return false;
    targetRegex.lastIndex = 0;
    return targetRegex.test(url.href);
  }

  function matchingRemoveparamExceptions(url, kind) {
    return (removeparamRules.exceptionEntries || []).filter((entry) => removeparamRegexRuleMatches(entry, url, kind));
  }

  function removeparamValueExcepted(exceptions, key, value) {
    if (!exceptions.length) return false;
    const text = key + "=" + value;
    return exceptions.some((entry) => {
      if (entry.bare) return true;
      const regex = compiledRemoveparamRegex(entry);
      if (!regex) return false;
      regex.lastIndex = 0;
      return regex.test(text);
    });
  }

  function stripRemoveparams(url, kind, names) {
    if (!url.search) return false;
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const exceptions = matchingRemoveparamExceptions(url, kind);
    if (removeparamLegacyException(host) || exceptions.some((entry) => entry.bare)) return false;
    const entries = (removeparamRules.regex || []).filter((entry) => removeparamRegexRuleMatches(entry, url, kind));
    if (!entries.length && !names.size) return false;
    const rawQuery = url.search.slice(1);
    if (!rawQuery) return false;
    let changed = false;
    const pairs = rawQuery.split("&").filter((pair) => {
      const equals = pair.indexOf("=");
      const key = equals < 0 ? pair : pair.slice(0, equals);
      const rawValue = equals < 0 ? "" : pair.slice(equals + 1);
      let value = rawValue;
      try { value = decodeURIComponent(rawValue); } catch (_) {}
      let remove = names.has(key);
      if (!remove) {
        for (const entry of entries) {
          const regex = compiledRemoveparamRegex(entry);
          if (!regex) continue;
          regex.lastIndex = 0;
          if (regex.test(key + "=" + value)) {
            remove = true;
            break;
          }
        }
      }
      if (remove && removeparamValueExcepted(exceptions, key, value)) remove = false;
      if (remove) changed = true;
      return !remove;
    });
    if (!changed) return false;
    url.search = pairs.length ? "?" + pairs.join("&") : "";
    return true;
  }

  function cleanedTrackingUrl(value, baseUrl, kind = "document") {
    let url;
    try {
      url = new URL(value, baseUrl || location.href);
    } catch (_) {
      return null;
    }
    if (!/^https?:$/.test(url.protocol)) return null;
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const names = removeparamNames(host);
    stripRemoveparams(url, kind, names);
    return url.href;
  }

  const urlskipRules = removeparamRules.urlskip || { entries: [], exceptions: [] };

  function urlskipException(host) {
    return (urlskipRules.exceptions || []).some((domain) => simpleHostMatches(host, domain));
  }

  function applyUrlskipSteps(input, steps) {
    let out = input;
    try {
      for (const step of steps || []) {
        if (step === "#") {
          const pos = out.indexOf("#");
          out = pos === -1 ? "" : out.slice(pos + 1);
        } else if (step.startsWith("&")) {
          const index = (parseInt(step.slice(1), 10) || 0) - 1;
          const keys = [...new URL(out).searchParams.keys()];
          if (index < 0 || index >= keys.length) return null;
          out = decodeURIComponent(keys[index]);
        } else if (step === "+https") {
          const rest = out.replace(/^https?:\/\//, "");
          if (/^[\w-]:\/\//.test(rest)) return null;
          out = "https://" + rest;
        } else if (step === "-base64") {
          out = atob(out);
        } else if (step === "-safebase64") {
          out = atob(out.replace(/[-_]/g, (ch) => ch === "-" ? "+" : "/"));
        } else if (step === "-uricomponent") {
          out = decodeURIComponent(out);
        } else if (step === "-blocked") {
          continue;
        } else if (step.startsWith("/") && step.endsWith("/")) {
          const match = new RegExp(step.slice(1, -1)).exec(out);
          if (!match || match.length <= 1) return null;
          out = match[1];
        } else if (step.startsWith("?")) {
          out = new URL(out).searchParams.get(step.slice(1));
          if (out === null) return null;
          if (out.includes(" ")) out = out.replace(/ /g, "%20");
        } else {
          return null;
        }
      }
      const finalUrl = new URL(out);
      if (!/^https?:$/.test(finalUrl.protocol)) return null;
      return finalUrl.href;
    } catch (_) {
      return null;
    }
  }

  function urlskipDestinationAllowed(host, constraints, exclusions) {
    if ((exclusions || []).some((domain) => simpleHostMatches(host, domain))) return false;
    if (!constraints || !constraints.length) return true;
    return constraints.some((domain) => simpleHostMatches(host, domain));
  }

  function skippedRedirectUrl(value, baseUrl, depth = 0, initiatorHost = "") {
    let url;
    try {
      url = new URL(value, baseUrl || location.href);
    } catch (_) {
      return null;
    }
    if (!/^https?:$/.test(url.protocol) || depth > 3) return null;
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (urlskipException(host)) return null;
    for (const entry of urlskipRules.entries || []) {
      if (entry.target) {
        const targetRegex = compiledTargetRegex(entry);
        if (!targetRegex) continue;
        targetRegex.lastIndex = 0;
        if (!targetRegex.test(url.href)) continue;
      } else {
        if (!simpleHostMatches(host, entry.domain)) continue;
        if (entry.path && entry.path !== "/" && !url.pathname.startsWith(entry.path)) continue;
        if (entry.pathSuffix && !url.pathname.endsWith(entry.pathSuffix)) continue;
        if ((entry.required || []).some((param) => !url.searchParams.has(param))) continue;
      }
      const finalUrl = applyUrlskipSteps(url.href, entry.steps);
      if (!finalUrl || finalUrl === url.href) continue;
      let finalHost = "";
      try {
        finalHost = new URL(finalUrl).hostname.toLowerCase().replace(/\.$/, "");
      } catch (_) {
        continue;
      }
      if (!partyMatches(entry, host, initiatorHost || pageHost())) continue;
      if (!urlskipDestinationAllowed(finalHost, entry.to, entry.notTo)) continue;
      return skippedRedirectUrl(finalUrl, finalUrl, depth + 1, initiatorHost) || finalUrl;
    }
    return null;
  }


  const uritransformRules = removeparamRules.uritransform || { entries: [] };
  const uritransformRegexCache = new Map();
  const targetRegexCache = new Map();

  function compiledTargetRegex(entry) {
    const key = (entry.target || ".*") + "\n" + (entry.matchCase ? "1" : "0");
    if (!targetRegexCache.has(key)) {
      try {
        targetRegexCache.set(key, new RegExp(entry.target || ".*", entry.matchCase ? "" : "i"));
      } catch (_) {
        targetRegexCache.set(key, null);
      }
    }
    return targetRegexCache.get(key);
  }

  function compiledUrtransformRegex(entry) {
    const key = entry.regex + "\n" + entry.flags;
    if (!uritransformRegexCache.has(key)) {
      try {
        uritransformRegexCache.set(key, new RegExp(entry.regex, entry.flags || ""));
      } catch (_) {
        uritransformRegexCache.set(key, null);
      }
    }
    return uritransformRegexCache.get(key);
  }

  function uritransformTypeMatches(entry, kind) {
    return !entry.types?.length || entry.types.includes(kind);
  }

  const organizationalPrefixes = new Set(["com", "co", "net", "org", "edu", "gov", "ac", "or", "ne", "go", "gob", "mil"]);
  // Compact high-traffic public-suffix exceptions. A full PSL copy would cost
  // hundreds of kilobytes in every frame, but these platforms host unrelated
  // users below one shared parent and materially affect first-party grouping.
  const platformPublicSuffixes = new Set([
    "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "amazonaws.com",
    "cloudfront.net", "netlify.app", "vercel.app", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "azurewebsites.net", "workers.dev",
    "r2.dev", "trycloudflare.com", "appspot.com", "weebly.com", "wixsite.com",
  ]);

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

  function registrableHost(host) {
    const parts = String(host || "").split(".").filter(Boolean);
    if (parts.length <= 2 || ipv4Parts(host) || host.includes(":")) return host;
    for (let length = 2; length <= Math.min(3, parts.length - 1); length += 1) {
      if (platformPublicSuffixes.has(parts.slice(-length).join("."))) {
        return parts.slice(-(length + 1)).join(".");
      }
    }
    const second = parts[parts.length - 2];
    const tld = parts[parts.length - 1];
    if (tld.length === 2 && organizationalPrefixes.has(second) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  function relatedHosts(first, second) {
    if (!first || !second) return false;
    if (first === second || first.endsWith("." + second) || second.endsWith("." + first)) return true;
    return registrableHost(first) === registrableHost(second);
  }

  function partyMatches(entry, targetHost, initiatorHost = pageHost()) {
    if (!entry.party) return true;
    // A party qualifier describes a relationship to an initiating document.
    // Direct browser navigation has no such initiator; treating the empty
    // referrer as third-party would overblock typed/bookmarked URLs.
    if (!targetHost || !initiatorHost) return false;
    const firstParty = relatedHosts(targetHost, initiatorHost);
    return String(entry.party).split("+").every((requirement) => {
      if (requirement === "strict-first") return targetHost === initiatorHost;
      if (requirement === "strict-third") return targetHost !== initiatorHost;
      if (requirement === "first") return firstParty;
      if (requirement === "third") return !firstParty;
      return true;
    });
  }

  function navigationReferrerHost() {
    try {
      return document.referrer ? new URL(document.referrer).hostname.toLowerCase().replace(/\.$/, "") : "";
    } catch (_) {
      return "";
    }
  }

  const documentScopeMatchCache = new WeakMap();

  function documentScopeMatches(entry) {
    const cached = documentScopeMatchCache.get(entry);
    if (cached !== undefined) return cached;
    // Document and top-frame host scopes are fixed for the lifetime of this
    // frame. Cache them per rule object; `to` still depends on the target host
    // and is evaluated separately for each request.
    const documentHost = pageHost();
    const topHost = contextInitiatorHost();
    const matched = !((entry.domains || []).length && !entry.domains.some((domain) => simpleHostMatches(documentHost, domain)))
      && !(entry.notDomains || []).some((domain) => simpleHostMatches(documentHost, domain))
      && !((entry.top || []).length && !entry.top.some((domain) => simpleHostMatches(topHost, domain)))
      && !(entry.notTop || []).some((domain) => simpleHostMatches(topHost, domain));
    documentScopeMatchCache.set(entry, matched);
    return matched;
  }

  function uritransformScopeMatches(entry, targetHost) {
    // uBO `from/domain` is the document that initiates the request: inside an
    // iframe that is the iframe host. `top` is distinct and means the topmost
    // browsing context, approximated through ancestorOrigins when available.
    if (!documentScopeMatches(entry)) return false;
    if ((entry.to || []).length && !entry.to.some((domain) => simpleHostMatches(targetHost, domain))) return false;
    if ((entry.notTo || []).some((domain) => simpleHostMatches(targetHost, domain))) return false;
    return true;
  }

  function transformedRequestUrl(value, baseUrl, kind) {
    let url;
    try {
      url = new URL(value, baseUrl || location.href);
    } catch (_) {
      return null;
    }
    if (!/^https?:$/.test(url.protocol)) return null;
    const targetHost = url.hostname.toLowerCase().replace(/\.$/, "");
    for (const entry of uritransformRules.entries || []) {
      if (!uritransformTypeMatches(entry, kind) || !uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) continue;
      const targetRegex = compiledTargetRegex(entry);
      if (!targetRegex) continue;
      targetRegex.lastIndex = 0;
      if (!targetRegex.test(url.href)) continue;
      const transformRegex = compiledUrtransformRegex(entry);
      if (!transformRegex) continue;
      transformRegex.lastIndex = 0;
      if (!transformRegex.test(url.href)) continue;
      transformRegex.lastIndex = 0;
      const transformed = url.href.replace(transformRegex, entry.replacement || "");
      if (!transformed || transformed === url.href) continue;
      try {
        const finalUrl = new URL(transformed);
        if (/^https?:$/.test(finalUrl.protocol)) return finalUrl.href;
      } catch (_) {}
    }
    return null;
  }

  function sanitizedNavigationUrl(value, baseUrl) {
    const transformed = transformedRequestUrl(value, baseUrl, "document");
    const skipped = skippedRedirectUrl(transformed || value, baseUrl);
    return cleanedTrackingUrl(skipped || transformed || value, baseUrl, "document");
  }


  function sanitizedSubresourceUrl(value, kind) {
    const transformed = transformedRequestUrl(value, location.href, kind);
    return cleanedTrackingUrl(transformed || value, location.href, kind);
  }

  const nativeReplaceState = history.replaceState;
  function stripLocationTrackingParams() {
    const cleaned = cleanedTrackingUrl(location.href, location.href, "document");
    if (!cleaned) return;
    try {
      const current = new URL(location.href);
      const next = new URL(cleaned);
      if (next.href !== current.href) nativeReplaceState.call(history, history.state, "", next.href);
    } catch (_) {}
  }

  function cleanUrlArgument(args, index) {
    if (typeof args[index] !== "string" && !(args[index] instanceof URL)) return;
    const cleaned = sanitizedNavigationUrl(String(args[index]), location.href);
    if (cleaned && cleaned !== String(args[index])) args[index] = cleaned;
  }


  const cspRulesData = removeparamRules.csp || { entries: [], exceptions: [] };

  function cspRuleMatches(entry) {
    const targetHost = pageHost();
    if (!uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) return false;
    const targetRegex = compiledTargetRegex(entry);
    if (!targetRegex) return false;
    targetRegex.lastIndex = 0;
    return targetRegex.test(location.href);
  }

  function effectiveCspEntries() {
    const exceptions = (cspRulesData.exceptions || []).filter(cspRuleMatches);
    return (cspRulesData.entries || []).filter((entry) => {
      if (!cspRuleMatches(entry)) return false;
      const policy = String(entry.csp || "").trim();
      // A CSP exception disables the policy it names, not every unrelated CSP
      // rule on the page. Treating one worker-src exception as a blanket
      // exception would silently drop independent script/connect restrictions.
      return !exceptions.some((exception) => String(exception.csp || "").trim() === policy);
    });
  }

  function injectCspPolicies() {
    if (!/^https?:$/.test(location.protocol)) return 0;
    const entries = effectiveCspEntries();
    if (!entries.length) return 0;
    const root = document.documentElement;
    if (!root) return 0;
    if (root.querySelector?.("meta[data-ultimate-blocker-csp='1']")) return entries.length;
    let head = document.head;
    if (!head) {
      head = document.createElement("head");
      root.prepend(head);
    }
    let inserted = 0;
    for (const entry of entries) {
      if (!entry.csp) continue;
      const meta = document.createElement("meta");
      meta.httpEquiv = "Content-Security-Policy";
      meta.content = entry.csp;
      meta.dataset.ultimateBlockerCsp = "1";
      head.insertBefore(meta, head.firstChild);
      inserted += 1;
    }
    return inserted;
  }

  function installCspPolicies() {
    const entriesAvailable = effectiveCspEntries().length > 0;
    if (!entriesAvailable || injectCspPolicies()) return;
    let cspObserver = null;
    const retry = () => {
      if (injectCspPolicies()) {
        cspObserver?.disconnect();
        cspObserver = null;
      }
    };
    if (typeof MutationObserver === "function") {
      cspObserver = new MutationObserver(retry);
      cspObserver.observe(document, { childList: true, subtree: true });
    }
    document.addEventListener("DOMContentLoaded", () => {
      retry();
      cspObserver?.disconnect();
      cspObserver = null;
    }, { once: true });
  }

  installCspPolicies();



  const navigationBlockData = removeparamRules.navigationBlock || { entries: [], exceptions: [] };
  const networkBlockData = removeparamRules.networkBlock || { entries: [], exceptions: [] };

  function navigationBlockMatches(entry) {
    const kind = window === window.top ? "document" : "subdocument";
    if ((entry.types || []).length && !entry.types.includes(kind)) return false;
    const currentHost = pageHost();
    if ((entry.to || []).length && !entry.to.some((domain) => simpleHostMatches(currentHost, domain))) return false;
    if ((entry.notTo || []).some((domain) => simpleHostMatches(currentHost, domain))) return false;
    let initiatorHost = "";
    try { initiatorHost = document.referrer ? new URL(document.referrer).hostname.toLowerCase().replace(/\.$/, "") : ""; } catch (_) {}
    if ((entry.domains || []).length && !entry.domains.some((domain) => simpleHostMatches(initiatorHost, domain))) return false;
    if ((entry.notDomains || []).some((domain) => simpleHostMatches(initiatorHost, domain))) return false;
    if (!partyMatches(entry, currentHost, initiatorHost)) return false;
    const targetRegex = compiledTargetRegex(entry);
    if (!targetRegex) return false;
    targetRegex.lastIndex = 0;
    return targetRegex.test(location.href);
  }

  function networkNavigationMatches(entry, popup = false, forcedKind = "") {
    const kind = forcedKind || (window === window.top ? "document" : "subdocument");
    if (!navigationEntryTypeMatches(entry, kind, popup)) return false;
    if ((entry.methods || []).length && !entry.methods.includes("GET")) return false;
    const currentHost = pageHost();
    if ((entry.to || []).length && !entry.to.some((domain) => simpleHostMatches(currentHost, domain))) return false;
    if ((entry.notTo || []).some((domain) => simpleHostMatches(currentHost, domain))) return false;
    const initiatorHost = navigationReferrerHost();
    if ((entry.domains || []).length && !entry.domains.some((domain) => simpleHostMatches(initiatorHost, domain))) return false;
    if ((entry.notDomains || []).some((domain) => simpleHostMatches(initiatorHost, domain))) return false;
    const topHost = window === window.top ? currentHost : contextInitiatorHost();
    if ((entry.top || []).length && !entry.top.some((domain) => simpleHostMatches(topHost, domain))) return false;
    if ((entry.notTop || []).some((domain) => simpleHostMatches(topHost, domain))) return false;
    if (!partyMatches(entry, currentHost, initiatorHost)) return false;
    if (entry.token) {
      const haystack = entry.matchCase ? location.href : location.href.toLowerCase();
      const needle = entry.matchCase ? entry.token : entry.token.toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    const targetRegex = compiledTargetRegex(entry);
    if (!targetRegex) return false;
    targetRegex.lastIndex = 0;
    return targetRegex.test(location.href);
  }

  function networkNavigationRules(popup = false, kind = "") {
    const matches = (entry) => networkNavigationMatches(entry, popup, kind);
    const positive = (networkBlockData.entries || []).filter(matches).filter((entry) => !entry.conditional);
    if (!positive.length) return [];
    const exceptions = (networkBlockData.exceptions || []).filter(matches);
    if (positive.some((entry) => entry.important)) {
      return exceptions.some((entry) => entry.important) ? [] : positive;
    }
    return exceptions.length ? [] : positive;
  }

  function blockNavigationIfNeeded() {
    if (!/^https?:$/.test(location.protocol)) return;
    const navigationPositive = (navigationBlockData.entries || []).some(navigationBlockMatches)
      && !(navigationBlockData.exceptions || []).some(navigationBlockMatches);
    if (!navigationPositive && !networkNavigationRules().length) return;
    try { window.stop(); } catch (_) {}
    try {
      document.open();
      document.write("<!doctype html><title>Blocked</title>");
      document.close();
    } catch (_) {}
    try { location.replace("about:blank"); } catch (_) {}
  }

  blockNavigationIfNeeded();

  const permissionRulesData = removeparamRules.permissions || { entries: [], exceptions: [] };

  function permissionRuleMatches(entry) {
    const targetHost = pageHost();
    if (!uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) return false;
    const targetRegex = compiledTargetRegex(entry);
    if (!targetRegex) return false;
    targetRegex.lastIndex = 0;
    return targetRegex.test(location.href);
  }

  function permissionApplies(name) {
    const exceptions = permissionRulesData.exceptions || [];
    if (exceptions.some((entry) => (entry.permissions || []).includes(name) && permissionRuleMatches(entry))) return false;
    return (permissionRulesData.entries || []).some((entry) => (entry.permissions || []).includes(name) && permissionRuleMatches(entry));
  }

  function permissionError() {
    try { return new DOMException("Permission denied by filter rule", "NotAllowedError"); } catch (_) {
      return new Error("Permission denied by filter rule");
    }
  }

  function ipv4Parts(host) {
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return null;
    const parts = host.split(".").map(Number);
    return parts.every((part) => part >= 0 && part <= 255) ? parts : null;
  }

  function loopbackHost(host) {
    const lower = String(host || "").toLowerCase();
    const ip = ipv4Parts(lower);
    return lower === "localhost" || lower.endsWith(".localhost") || lower === "::1"
      || lower === "0.0.0.0" || lower === "[::1]" || (ip && ip[0] === 127);
  }

  function privateNetworkHost(host) {
    const lower = String(host || "").toLowerCase();
    if (loopbackHost(lower) || lower.endsWith(".local") || lower.endsWith(".internal") || lower.endsWith(".home.arpa")) return true;
    const ip = ipv4Parts(lower);
    if (ip) {
      return ip[0] === 10 || ip[0] === 169 && ip[1] === 254 || ip[0] === 172 && ip[1] >= 16 && ip[1] <= 31
        || ip[0] === 192 && ip[1] === 168;
    }
    return /^(?:\[)?(?:f[cd]|fe80)/i.test(lower);
  }

  function permissionNetworkDenied(value) {
    let url;
    try { url = new URL(value, location.href); } catch (_) { return false; }
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    return (permissionApplies("loopback-network") && loopbackHost(host))
      || (permissionApplies("local-network") && privateNetworkHost(host));
  }

  function installPermissionShims() {
    const assign = (owner, name, value) => {
      try { owner[name] = value; } catch (_) {}
    };
    if (permissionApplies("geolocation") && navigator.geolocation) {
      const deny = (args) => {
        const err = { code: 1, PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3, message: "Geolocation denied by filter rule" };
        const failure = args?.[1];
        if (typeof failure === "function") setTimeout(() => failure(err), 0);
        return 0;
      };
      for (const name of ["getCurrentPosition", "watchPosition"]) {
        const original = navigator.geolocation[name];
        if (typeof original === "function") assign(navigator.geolocation, name, new Proxy(original, { apply: (t, th, args) => deny(args) }));
      }
    }
    if (permissionApplies("identity-credentials-get") && navigator.credentials?.get) {
      const original = navigator.credentials.get;
      assign(navigator.credentials, "get", new Proxy(original, {
        apply(target, thisArg, args) {
          if (args?.[0]?.identity) return Promise.reject(permissionError());
          return Reflect.apply(target, thisArg, args);
        },
      }));
    }
    for (const [rule, owner, name] of [
      ["join-ad-interest-group", navigator, "joinAdInterestGroup"],
      ["run-ad-auction", navigator, "runAdAuction"],
      ["keyboard-map", navigator.keyboard, "getLayoutMap"],
    ]) {
      if (!permissionApplies(rule) || typeof owner?.[name] !== "function") continue;
      assign(owner, name, new Proxy(owner[name], {
        apply() { return Promise.reject(permissionError()); },
      }));
    }
    if (permissionApplies("browsing-topics") && typeof document.browsingTopics === "function") {
      assign(document, "browsingTopics", () => Promise.resolve([]));
    }
    for (const name of ["hasPrivateToken", "hasTrustToken"]) {
      if ((permissionApplies("private-state-token-issuance") || permissionApplies("private-state-token-redemption"))
          && typeof document[name] === "function") {
        assign(document, name, () => Promise.resolve(false));
      }
    }
    for (const [rule, name] of [["compute-pressure", "PressureObserver"], ["idle-detection", "IdleDetector"]]) {
      if (permissionApplies(rule) && typeof window[name] === "function") {
        assign(window, name, class BlockedByFilter {
          constructor() { throw permissionError(); }
        });
      }
    }
  }

  try { installPermissionShims(); } catch (_) {}

  const initialTransformedUrl = transformedRequestUrl(location.href, location.href, "document");
  if (initialTransformedUrl && initialTransformedUrl !== location.href) {
    try { nativeReplaceState.call(history, history.state, "", initialTransformedUrl); } catch (_) {}
  }
  const initialSkippedUrl = skippedRedirectUrl(location.href, location.href, 0, navigationReferrerHost());
  if (initialSkippedUrl && initialSkippedUrl !== location.href) {
    try { location.replace(initialSkippedUrl); } catch (_) {}
  }
  stripLocationTrackingParams();
  function defaultNavigationTarget() {
    try { return document.querySelector("base[target]")?.getAttribute("target") || ""; } catch (_) { return ""; }
  }

  function namedBrowsingContext(name) {
    if (!name) return null;
    try {
      if (window.top?.name === name) return window.top;
      let scope = window;
      while (scope) {
        if (scope.frames?.[name]) return scope.frames[name];
        if (scope === scope.parent) break;
        scope = scope.parent;
      }
    } catch (_) {}
    try {
      for (const frame of document.querySelectorAll("iframe[name],frame[name]")) {
        if (frame.getAttribute("name") === name) return frame.contentWindow;
      }
    } catch (_) {}
    try {
      if (window.parent && window.parent !== window) {
        for (const frame of window.parent.document.querySelectorAll("iframe[name],frame[name]")) {
          if (frame.getAttribute("name") === name) return frame.contentWindow;
        }
      }
    } catch (_) {}
    return null;
  }

  function namedBrowsingContextExists(name) {
    return !!namedBrowsingContext(name);
  }

  function navigationKindForTarget(target) {
    const raw = String(target || "");
    const normalized = raw.toLowerCase();
    if (!raw || normalized === "_self") return window === window.top ? "document" : "subdocument";
    if (normalized === "_blank" || normalized === "_top") return "document";
    if (normalized === "_parent") {
      try { return window.parent === window.top ? "document" : "subdocument"; } catch (_) {}
    }
    try { if (window.top?.name === raw) return "document"; } catch (_) {}
    if (namedBrowsingContextExists(raw)) return "subdocument";
    return "document";
  }

  function navigationCreatesPopup(target) {
    const raw = String(target || "");
    const normalized = raw.toLowerCase();
    if (!raw || normalized === "_self" || normalized === "_top" || normalized === "_parent") return false;
    if (normalized === "_blank") return true;
    try { if (window.top?.name === raw) return false; } catch (_) {}
    return !namedBrowsingContextExists(raw);
  }

  function navigationEntryTypeMatches(entry, kind, popup) {
    const types = entry.types || [];
    if (!types.length) return true;
    if (popup) return types.includes("popup") || types.includes("document");
    return types.includes(kind);
  }

  function decodedNestedUrlCandidate(value) {
    let out = String(value || "").trim();
    if (/%u[0-9a-f]{4}/i.test(out)) {
      try { out = unescape(out); } catch (_) {}
    }
    if (/^(?:\\x[0-9a-f]{2})+$/i.test(out)) {
      let decoded = "";
      for (const part of out.match(/\\x[0-9a-f]{2}/gi) || []) decoded += String.fromCharCode(parseInt(part.slice(2), 16));
      out = decoded;
    }
    if (/^(?:\\u[0-9a-f]{4})+$/i.test(out)) {
      let decoded = "";
      for (const part of out.match(/\\u[0-9a-f]{4}/gi) || []) decoded += String.fromCharCode(parseInt(part.slice(2), 16));
      out = decoded;
    }
    for (let round = 0; round < 3; round += 1) {
      if (/^https?:\/\//i.test(out) || out.startsWith("//")) return out;
      if (!/%[0-9a-f]{2}/i.test(out)) break;
      try {
        const decoded = decodeURIComponent(out);
        if (decoded === out) break;
        out = decoded;
      } catch (_) {
        break;
      }
    }
    if (!/^https?:\/\//i.test(out) && !out.startsWith("//") && /^[a-z0-9+/_ -]{12,}={0,2}$/i.test(out)) {
      try {
        // URLSearchParams represents a literal "+" as a space. Popunder
        // wrappers often use either standard base64 or base64url here.
        const base64 = out.replace(/ /g, "+").replace(/-/g, "+").replace(/_/g, "/");
        const decoded = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
        if (/^https?:\/\//i.test(decoded) || decoded.startsWith("//")) out = decoded;
      } catch (_) {}
    }
    if (!/^https?:\/\//i.test(out) && !out.startsWith("//") && out.length >= 24 && out.length % 2 === 0 && /^[0-9a-f]+$/i.test(out)) {
      let decoded = "";
      for (let index = 0; index < out.length; index += 2) decoded += String.fromCharCode(parseInt(out.slice(index, index + 2), 16));
      if (/^https?:\/\//i.test(decoded) || decoded.startsWith("//")) out = decoded;
    }
    if (!/^https?:\/\//i.test(out) && !out.startsWith("//") && /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?(?:[/?#]|$)/i.test(out)) {
      // Many click wrappers strip the scheme before encoding the destination
      // (`u=ad.example%2Fclick`). Treat only an obvious dotted host as a nested
      // target; ordinary relative words still cannot match network rules here.
      return "//" + out;
    }
    return /^https?:\/\//i.test(out) || out.startsWith("//") ? out : "";
  }

  const nestedRedirectParameterNames = new Set([
    "url", "u", "uri", "link", "target", "dest", "destination", "redirect", "redirect_url",
    "redirecturi", "redirect_uri", "redir", "return", "returnurl", "return_url", "continue",
    "next", "to", "go", "out", "click", "clickurl", "adurl", "landing", "landingurl",
    "r", "uurl", "targeturl", "target_url", "encoded_url", "eurl", "redurl", "red_url",
    "href", "jump", "tourl", "to_url", "ad_url", "click_url", "landing_url", "outurl", "out_url",
  ]);

  function decodedNestedUrlCandidates(value) {
    const direct = decodedNestedUrlCandidate(value);
    if (direct) return [direct];
    let out = String(value || "").trim();
    const found = [];
    for (let round = 0; round < 4; round += 1) {
      const pattern = /(?:https?:\/\/|\/\/)[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?(?:\/[^\s"'<>\\\]\)}]*)?/gi;
      for (const match of out.match(pattern) || []) {
        const candidate = match.replace(/[.,;]+$/, "");
        if (!found.includes(candidate)) found.push(candidate);
      }
      if (!/%[0-9a-f]{2}/i.test(out)) break;
      try {
        const decoded = decodeURIComponent(out);
        if (decoded === out) break;
        out = decoded;
      } catch (_) {
        break;
      }
    }
    return found;
  }

  function nestedPopupRedirectUrls(value, baseUrl, depth = 0) {
    if (depth > 2) return [];
    let url;
    try {
      url = new URL(value, baseUrl || location.href);
    } catch (_) {
      return [];
    }
    if (!/^https?:$/.test(url.protocol)) return [];
    const encodedCandidates = new Set();
    // A normal player/watch popup can legitimately carry ad or measurement URLs
    // in its configuration. Only scan arbitrary values when the wrapper itself
    // looks like a redirect/pop endpoint; explicit redirect parameter names and
    // encoded path segments remain strong evidence on any popup URL.
    const redirectLikeWrapper = /(?:^|[\/._-])(?:pop|popup|popunder|smartpop|redirect|redir|out|go|jump|click|track|link|gate|away|exit|adserver|ads?)(?:[\/._?-]|$)/i.test(url.pathname);
    for (const [name, rawValue] of url.searchParams) {
      const knownRedirectName = nestedRedirectParameterNames.has(name.toLowerCase());
      if (redirectLikeWrapper && name.length > 10) encodedCandidates.add(name);
      if (rawValue && (knownRedirectName || redirectLikeWrapper)) encodedCandidates.add(rawValue);
    }
    for (const segment of url.pathname.split("/")) {
      if (segment) encodedCandidates.add(segment);
    }
    for (const piece of url.hash.slice(1).split(/[&#/]/)) {
      if (!piece) continue;
      const separator = piece.indexOf("=");
      if (separator > 0) {
        if (redirectLikeWrapper || nestedRedirectParameterNames.has(piece.slice(0, separator).toLowerCase())) encodedCandidates.add(piece.slice(separator + 1));
      } else if (redirectLikeWrapper) {
        encodedCandidates.add(piece);
      }
    }
    const found = [];
    for (const encodedCandidate of encodedCandidates) {
      for (const candidate of decodedNestedUrlCandidates(encodedCandidate)) {
        let nested;
        try {
          nested = new URL(candidate, url.href);
        } catch (_) {
          continue;
        }
        if (!/^https?:$/.test(nested.protocol) || nested.href === url.href) continue;
        if (!found.includes(nested.href)) found.push(nested.href);
        for (const recursive of nestedPopupRedirectUrls(nested.href, nested.href, depth + 1)) {
          if (!found.includes(recursive)) found.push(recursive);
        }
      }
    }
    return found;
  }

  function nestedUrlEvidenceInValue(value) {
    if (decodedNestedUrlCandidate(value)) return true;
    let out = String(value || "");
    for (let round = 0; round < 3; round += 1) {
      if (/(?:https?:\/\/|\/\/)[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/i.test(out)) return true;
      if (!/%[0-9a-f]{2}/i.test(out)) break;
      try {
        const decoded = decodeURIComponent(out);
        if (decoded === out) break;
        out = decoded;
      } catch (_) {
        break;
      }
    }
    return /(?:https?:\/\/|\/\/)[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/i.test(out);
  }

  function navigationUrlWithoutNestedValues(value) {
    let url;
    try {
      url = new URL(value, location.href);
    } catch (_) {
      return value;
    }
    const cleanParams = new URLSearchParams();
    let changed = false;
    for (const [name, rawValue] of url.searchParams) {
      if (nestedUrlEvidenceInValue(name) || (rawValue && nestedUrlEvidenceInValue(rawValue))) {
        changed = true;
        continue;
      }
      cleanParams.append(name, rawValue);
    }
    if (changed) url.search = cleanParams.toString();
    if (url.hash) {
      const hashHasNestedValue = url.hash.slice(1).split(/[&#/]/).some((piece) => {
        if (!piece) return false;
        const separator = piece.indexOf("=");
        return nestedUrlEvidenceInValue(separator > 0 ? piece.slice(separator + 1) : piece);
      });
      if (hashHasNestedValue) {
        url.hash = "";
        changed = true;
      }
    }
    return changed ? url.href : value;
  }

  function blockedDocumentNavigationUrl(value, method, target) {
    if (!value) return false;
    const kind = navigationKindForTarget(target);
    const popup = navigationCreatesPopup(target);
    const upperMethod = String(method || "GET").toUpperCase();
    // Broad popup/ad regexes must not treat every URL embedded in a player
    // popup's configuration as the popup destination itself. Remove nested
    // URL-valued query/hash pieces for the direct test; redirect-like wrappers
    // are still caught by the deliberate nested-target pass below.
    const directValue = popup ? navigationUrlWithoutNestedValues(value) : value;
    if (permissionNetworkDenied(directValue)
      || methodBlockRules(directValue, upperMethod, kind).length > 0
      || networkNavigationBlockRules(directValue, upperMethod, kind, popup).length > 0) return true;
    // Ad networks increasingly hide the real target inside a same-site popup
    // wrapper such as /pop?url=https%3A%2F%2Fad.example%2F.... Safari's popup
    // rule engine only sees the wrapper URL, so evaluate common nested redirect
    // parameters as well. This is deliberately additional evidence only: a
    // benign nested URL never makes an otherwise allowed navigation blocked.
    if (!popup) return false;
    for (const nested of nestedPopupRedirectUrls(value, location.href)) {
      if (permissionNetworkDenied(nested)
        || methodBlockRules(nested, upperMethod, "document").length > 0
        || networkNavigationBlockRules(nested, upperMethod, "document", true).length > 0) return true;
    }
    return false;
  }

  for (const type of ["click", "auxclick"]) {
    document.addEventListener(type, (event) => {
      if (event.defaultPrevented || (type === "click" && event.button !== 0)) return;
      const link = event.target?.closest?.("a[href],area[href]");
      if (!link) return;
      const href = link.getAttribute("href") || "";
      const cleaned = sanitizedNavigationUrl(href, location.href);
      const effective = cleaned || href;
      if (blockedDocumentNavigationUrl(effective, "GET", link.getAttribute("target") || defaultNavigationTarget())) {
        event.preventDefault();
        return;
      }
      if (cleaned && cleaned !== link.href) link.href = cleaned;
    }, true);
  }
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.action) return;
    const submitter = event.submitter;
    const action = submitter?.getAttribute?.("formaction") || form.getAttribute("action") || form.action;
    const method = submitter?.getAttribute?.("formmethod") || form.getAttribute("method") || "GET";
    if (String(method).toLowerCase() === "dialog") return;
    const cleaned = sanitizedNavigationUrl(action, location.href);
    if (blockedDocumentNavigationUrl(cleaned || action, method, submitter?.getAttribute?.("formtarget") || form.getAttribute("target") || defaultNavigationTarget())) {
      event.preventDefault();
      return;
    }
    if (!cleaned) return;
    if (submitter?.getAttribute?.("formaction")) {
      if (cleaned !== submitter.formAction) submitter.formAction = cleaned;
    } else if (cleaned !== form.action) form.action = cleaned;
  }, true);

  const nativeFormSubmit = HTMLFormElement.prototype.submit;
  if (typeof nativeFormSubmit === "function") {
    HTMLFormElement.prototype.submit = function ultimateBlockerFormSubmit() {
      const action = this.getAttribute("action") || this.action;
      const method = this.getAttribute("method") || "GET";
      if (String(method).toLowerCase() === "dialog") return nativeFormSubmit.call(this);
      const cleaned = sanitizedNavigationUrl(action, location.href);
      if (blockedDocumentNavigationUrl(cleaned || action, method, this.getAttribute("target") || defaultNavigationTarget())) return undefined;
      if (cleaned && cleaned !== this.action) this.action = cleaned;
      return nativeFormSubmit.call(this);
    };
    disguiseNativeFunction(HTMLFormElement.prototype.submit, nativeFormSubmit, true);
  }

  function createPopupLocationSham() {
    const locationSham = {
      assign() {},
      replace() {},
      reload() {},
      toString() { return "about:blank"; },
    };
    // Keep the decoy at about:blank even if page code assigns location.href.
    // A no-op setter preserves the normal Window behavior of not throwing while
    // never letting the advertisement URL back into the popup object.
    for (const [property, value] of [
      ["href", "about:blank"], ["origin", "null"], ["protocol", "about:"],
      ["host", ""], ["hostname", ""], ["port", ""], ["pathname", "blank"],
      ["search", ""], ["hash", ""],
    ]) {
      Object.defineProperty(locationSham, property, {
        configurable: false,
        enumerable: true,
        get: () => value,
        set() {},
      });
    }
    return locationSham;
  }

  function createPopupElementSham(tagName = "div") {
    return {
      tagName: tagName.toUpperCase(),
      nodeName: tagName.toUpperCase(),
      style: {},
      children: [],
      childNodes: [],
      attributes: {},
      innerHTML: "",
      textContent: "",
      appendChild(child) { this.children.push(child); this.childNodes.push(child); return child; },
      removeChild(child) {
        this.children = this.children.filter((item) => item !== child);
        this.childNodes = this.childNodes.filter((item) => item !== child);
        return child;
      },
      setAttribute(name, value) { this.attributes[name] = String(value); },
      getAttribute(name) { return this.attributes[name] ?? null; },
      removeAttribute(name) { delete this.attributes[name]; },
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent() { return false; },
      remove() {},
      querySelector() { return null; },
      querySelectorAll() { return []; },
      getBoundingClientRect() { return { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 }; },
    };
  }

  function createPopupDocumentSham(locationSham) {
    const documentSham = {
      URL: "about:blank",
      documentURI: "about:blank",
      baseURI: "about:blank",
      readyState: "complete",
      visibilityState: "visible",
      hidden: false,
      location: locationSham,
      open() {},
      write() {},
      writeln() {},
      close() {},
      createElement(tagName) { return createPopupElementSham(tagName); },
      createElementNS(_namespace, tagName) { return createPopupElementSham(tagName); },
      createTextNode(text) { return { textContent: String(text ?? ""), nodeValue: String(text ?? "") }; },
      getElementById() { return null; },
      getElementsByTagName() { return []; },
      getElementsByClassName() { return []; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent() { return false; },
      hasFocus() { return false; },
    };
    documentSham.documentElement = createPopupElementSham("html");
    documentSham.head = createPopupElementSham("head");
    documentSham.body = createPopupElementSham("body");
    documentSham.documentElement.appendChild(documentSham.head);
    documentSham.documentElement.appendChild(documentSham.body);
    return documentSham;
  }

  function createBlockedPopupSham(popupName = "") {
    // Last-resort synchronous popup object for document_start moments before an
    // element root exists. It is intentionally inert, but satisfies the common
    // popup.closed/opener/close/focus/location probes that otherwise treat null
    // as a failed player window and abort playback.
    let closed = false;
    const locationSham = createPopupLocationSham();
    const documentSham = createPopupDocumentSham(locationSham);
    const sham = {
      opener: window,
      length: 0,
      name: String(popupName || ""),
      status: "",
      innerWidth: window.innerWidth || 0,
      innerHeight: window.innerHeight || 0,
      outerWidth: window.outerWidth || window.innerWidth || 0,
      outerHeight: window.outerHeight || window.innerHeight || 0,
      screenX: window.screenX || 0,
      screenY: window.screenY || 0,
      screenLeft: window.screenLeft || window.screenX || 0,
      screenTop: window.screenTop || window.screenY || 0,
      devicePixelRatio: window.devicePixelRatio || 1,
      screen: {
        width: window.screen?.width || 0,
        height: window.screen?.height || 0,
        availWidth: window.screen?.availWidth || window.screen?.width || 0,
        availHeight: window.screen?.availHeight || window.screen?.height || 0,
        availLeft: window.screen?.availLeft || 0,
        availTop: window.screen?.availTop || 0,
        colorDepth: window.screen?.colorDepth || 24,
        pixelDepth: window.screen?.pixelDepth || 24,
      },
      location: locationSham,
      document: documentSham,
      close() { closed = true; },
      focus() {},
      blur() {},
      open() { return createBlockedPopupSham(); },
      postMessage() {},
      moveTo() {},
      moveBy() {},
      resizeTo() {},
      resizeBy() {},
      scrollTo() {},
      scrollBy() {},
      stop() {},
      print() {},
      alert() {},
      confirm() { return false; },
      prompt() { return null; },
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent() { return false; },
      setTimeout() { return 0; },
      clearTimeout() {},
      setInterval() { return 0; },
      clearInterval() {},
      requestAnimationFrame() { return 0; },
      cancelAnimationFrame() {},
      queueMicrotask() {},
    };
    sham.window = sham;
    sham.self = sham;
    sham.top = sham;
    sham.parent = sham;
    sham.frames = sham;
    sham.frameElement = null;
    documentSham.defaultView = sham;
    try { Object.defineProperty(sham, "closed", { configurable: true, get: () => closed }); } catch (_) {}
    return sham;
  }

  let activeBlockedPopupDecoys = 0;

  function createBlockedPopupDecoy(popupName = "") {
    // Many video sites open a first-party/player window and an ad window from
    // the same play click. A bare null is treated as "browser blocked the
    // player popup" and playback aborts even though only the ad was blocked.
    // Use a real about:blank Window object only as a typed backing object, then
    // detach it before returning. A live frame would be enumerable through
    // window.frames and could be navigated into a hidden ad iframe.
    try {
      if (activeBlockedPopupDecoys >= 8) return createBlockedPopupSham(popupName);
      const root = document.documentElement;
      if (!root) return createBlockedPopupSham(popupName);
      const frame = document.createElement("iframe");
      frame.setAttribute("aria-hidden", "true");
      if (popupName) frame.name = String(popupName);
      frame.tabIndex = -1;
      frame.src = "about:blank";
      frame.style.cssText = "position:fixed;width:1px;height:1px;top:-2px;left:-2px;border:0;opacity:0;pointer-events:none";
      root.appendChild(frame);
      const popup = frame.contentWindow;
      frame.remove();
      if (!popup) return createBlockedPopupSham(popupName);
      let closed = false;
      let expired = false;
      activeBlockedPopupDecoys += 1;
      let resourcesReleased = false;
      const releaseResources = () => {
        if (resourcesReleased) return;
        resourcesReleased = true;
        activeBlockedPopupDecoys = Math.max(0, activeBlockedPopupDecoys - 1);
      };
      const locationSham = createPopupLocationSham();
      const documentSham = createPopupDocumentSham(locationSham);
      const geometrySham = {
        innerWidth: window.innerWidth || 0,
        innerHeight: window.innerHeight || 0,
        outerWidth: window.outerWidth || window.innerWidth || 0,
        outerHeight: window.outerHeight || window.innerHeight || 0,
        screenX: window.screenX || 0,
        screenY: window.screenY || 0,
        screenLeft: window.screenLeft || window.screenX || 0,
        screenTop: window.screenTop || window.screenY || 0,
        devicePixelRatio: window.devicePixelRatio || 1,
      };
      const screenSham = {
        width: window.screen?.width || 0,
        height: window.screen?.height || 0,
        availWidth: window.screen?.availWidth || window.screen?.width || 0,
        availHeight: window.screen?.availHeight || window.screen?.height || 0,
        availLeft: window.screen?.availLeft || 0,
        availTop: window.screen?.availTop || 0,
        colorDepth: window.screen?.colorDepth || 24,
        pixelDepth: window.screen?.pixelDepth || 24,
      };
      const closePopup = () => {
        closed = true;
        releaseResources();
      };
      let proxiedPopup = null;
      try {
        proxiedPopup = new Proxy(popup, {
          get(target, property) {
            if (property === "location") return locationSham;
            if (property === "document") return documentSham;
            if (property === "close") return closePopup;
            if (property === "closed") return closed || expired;
            if (property === "name") return String(popupName || "");
            if (property in geometrySham) return geometrySham[property];
            if (property === "screen") return screenSham;
            if (property === "opener") return window;
            if (property === "frameElement") return null;
            if (property === "window" || property === "self" || property === "top" || property === "parent" || property === "frames") return proxiedPopup;
            if (property === "open") return () => createBlockedPopupSham();
            try {
              const value = Reflect.get(target, property, target);
              return typeof value === "function" && !value.prototype ? value.bind(target) : value;
            } catch (_) {
              return undefined;
            }
          },
          set(target, property, value) {
            if (property === "location") return true;
            try { return Reflect.set(target, property, value); } catch (_) { return true; }
          },
        });
        documentSham.defaultView = proxiedPopup;
        // Some engines enforce proxy invariants for unforgeable Window members.
        // Fall back to the plain sham rather than returning a navigable decoy.
        void proxiedPopup.location;
        void proxiedPopup.document;
        void proxiedPopup.window;
      } catch (_) {
        releaseResources();
        return createBlockedPopupSham(popupName);
      }
      setTimeout(() => {
        expired = true;
        releaseResources();
      }, 10000);
      return proxiedPopup;
    } catch (_) {
      return createBlockedPopupSham(popupName);
    }
  }


  function emulateNonPopupWindowOpen(url, targetName) {
    const normalized = String(targetName || "").toLowerCase();
    let targetWindow = null;
    if (normalized === "_self") targetWindow = window;
    else if (normalized === "_top") targetWindow = window.top;
    else if (normalized === "_parent") targetWindow = window.parent || window;
    else targetWindow = namedBrowsingContext(String(targetName || ""));
    if (!targetWindow) return null;
    try {
      targetWindow.location.href = url;
      return targetWindow;
    } catch (_) {
      return null;
    }
  }

  let lastUserGestureAt = 0;
  for (const type of ["pointerdown", "touchstart", "click"]) {
    try { document.addEventListener(type, () => { lastUserGestureAt = Date.now(); }, { capture: true, passive: true }); } catch (_) {}
  }

  let suppressPopupFocusEventsUntil = 0;
  function suppressTransientPopupFocusEvent(event) {
    if (Date.now() > suppressPopupFocusEventsUntil) return;
    // A blocked popunder can still produce a momentary focus/visibility flicker
    // on some WebKit versions. Video players commonly pause in those handlers;
    // that pause is collateral damage from blocking the ad, not a user action.
    try { event.stopImmediatePropagation(); } catch (_) {}
  }
  try { window.addEventListener("blur", suppressTransientPopupFocusEvent, true); } catch (_) {}
  try { document.addEventListener("blur", suppressTransientPopupFocusEvent, true); } catch (_) {}
  try { document.addEventListener("visibilitychange", suppressTransientPopupFocusEvent, true); } catch (_) {}

  function preservePlayingMediaAfterPopupInterception() {
    let allMedia = [];
    try {
      allMedia = [...document.querySelectorAll("video,audio")].filter((item) => item.isConnected && !item.ended);
    } catch (_) {}
    if (!allMedia.length) return;
    let media = allMedia.filter((item) => !item.paused);
    if (!media.length) {
      // Some popunder scripts run before the player's own click handler has had
      // time to start playback. In that ordering there is no playing element yet,
      // but the original user activation is still present. Recover only the
      // dominant visible media element so a page-wide popunder click does not
      // unexpectedly start every incidental video on the page.
      let userActive = false;
      try { userActive = navigator.userActivation?.isActive === true; } catch (_) {}
      if (!userActive && lastUserGestureAt && Date.now() - lastUserGestureAt < 1200) userActive = true;
      if (!userActive) return;
      media = allMedia
        .map((item) => {
          let area = 0;
          try {
            const rect = item.getBoundingClientRect();
            area = rect.width * rect.height;
          } catch (_) {}
          return [item, area];
        })
        .filter(([, area]) => area >= 12000)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 1)
        .map(([item]) => item);
      if (!media.length) return;
    }
    // Several video players pause on window blur/visibility loss. When an ad
    // popup is suppressed that pause is collateral damage, not a user choice;
    // retry playback briefly while the original click's user activation is
    // still available. If the page did not pause playback these calls are no-ops.
    for (const delay of [60, 300, 900, 1800]) {
      setTimeout(() => {
        for (const item of media) {
          if (!item.isConnected || !item.paused || item.ended) continue;
          try { item.play()?.catch?.(() => {}); } catch (_) {}
        }
      }, delay);
    }
  }

  function blockedPopupPlaybackResult(popupName = "") {
    suppressPopupFocusEventsUntil = Date.now() + 1500;
    preservePlayingMediaAfterPopupInterception();
    return createBlockedPopupDecoy(popupName);
  }

  const nativeWindowOpen = window.open;
  if (typeof nativeWindowOpen === "function") {
    window.open = disguiseNativeFunction(new Proxy(nativeWindowOpen, {
      apply(target, thisArg, args) {
        if (typeof args[0] === "string" || args[0] instanceof URL) {
          const original = String(args[0]);
          if (original.trim()) {
            const cleaned = sanitizedNavigationUrl(original, location.href);
            const targetName = args.length < 2 || args[1] == null || String(args[1]) === "" ? "_blank" : String(args[1]);
            if (blockedDocumentNavigationUrl(cleaned || original, "GET", targetName)) return navigationCreatesPopup(targetName) ? blockedPopupPlaybackResult(targetName) : null;
            if (!navigationCreatesPopup(targetName)) {
              const emulated = emulateNonPopupWindowOpen(cleaned || original, targetName);
              if (emulated) return emulated;
            }
            if (cleaned && cleaned !== original) {
              args = [...args];
              args[0] = cleaned;
            }
          }
        }
        const opened = Reflect.apply(target, thisArg, args);
        if (opened === null) {
          const targetName = args.length < 2 || args[1] == null || String(args[1]) === "" ? "_blank" : String(args[1]);
          const original = typeof args[0] === "string" || args[0] instanceof URL ? String(args[0]) : "";
          if (original.trim() && navigationCreatesPopup(targetName)) {
            try {
              if (/^https?:$/.test(new URL(original, location.href).protocol)) {
                // Safari's native popup resource-type blocking happens inside the
                // real window.open implementation. Convert that null result to the
                // same playback-safe decoy even when a static rule was not exported
                // to the JavaScript fallback matcher.
                return blockedPopupPlaybackResult(targetName);
              }
            } catch (_) {}
          }
        }
        return opened;
      },
    }), nativeWindowOpen);
  }
  const nativePushState = history.pushState;
  if (typeof nativePushState === "function") {
    history.pushState = disguiseNativeFunction(new Proxy(nativePushState, {
      apply(target, thisArg, args) {
        cleanUrlArgument(args, 2);
        const result = Reflect.apply(target, thisArg, args);
        stripLocationTrackingParams();
        return result;
      },
    }), nativePushState);
  }
  if (typeof nativeReplaceState === "function") {
    history.replaceState = disguiseNativeFunction(new Proxy(nativeReplaceState, {
      apply(target, thisArg, args) {
        cleanUrlArgument(args, 2);
        return Reflect.apply(target, thisArg, args);
      },
    }), nativeReplaceState);
  }

  function adXmlKind(url) {
    if (!url) return null;
    let text = String(url).toLowerCase();
    try {
      text = decodeURIComponent(text);
    } catch (_) {}
    if (/(?:^|[\/._?&=-])vast(?:[\/._?&=-]|$)/i.test(text)) return "vast";
    if (/(?:^|[\/._?&=-])vmap(?:[\/._?&=-]|$)/i.test(text)) return "vmap";
    // plrjs serves player ad XML from extensionless-looking .xml URLs that do
    // not contain a VAST token; uBO carries a dedicated replacement rule.
    if (text.includes("plrjs.org/") && text.includes(".xml")) return "vast";
    return null;
  }

  function vastVersion(value) {
    const match = /(?:^|[^0-9])([2-4])(?:\.0)?(?:[^0-9]|$)/.exec(String(value || ""));
    return match ? match[1] : "3";
  }

  function emptyXml(kind, version = "3") {
    if (kind === "vmap") {
      // VMAP is normally namespaced and prefixed. Parsers used by smaller
      // players can reject the unprefixed root even when xmlns:vmap exists.
      return '<vmap:VMAP xmlns:vmap="http://www.iab.net/videosuite/vmap" version="1.0"></vmap:VMAP>';
    }
    return `<VAST version="${/^[2-4]$/.test(String(version)) ? version : "3"}.0"></VAST>`;
  }

  function adXmlKindFromText(text) {
    const sample = String(text || "").slice(0, 4096).replace(/^\uFEFF/, "").trimStart();
    const body = sample.replace(/^<\?xml[\s\S]*?\?>\s*/i, "").replace(/^(?:<!--[\s\S]*?-->\s*)+/, "");
    const vast = /^<VAST(?:\s[^>]*)?>/i.exec(body);
    if (vast) {
      const version = /\bversion=["']?([2-4])(?:\.0)?["']?/i.exec(vast[0]);
      return { kind: "vast", version: version ? version[1] : "3" };
    }
    if (/^<(?:vmap:)?VMAP(?:\s[^>]*)?>/i.test(body)) return { kind: "vmap", version: "1" };
    return null;
  }

  function substituteUrl(kind, version) {
    const blob = new Blob([emptyXml(kind, version)], { type: "application/xml" });
    return URL.createObjectURL(blob);
  }

  function adEndpointHint(url) {
    let text = String(url || "").toLowerCase();
    try { text = decodeURIComponent(text); } catch (_) {}
    return /(?:^|[\/._?&=-])(?:ad|ads|advert|advertisement|adserver|adbreak|commercial|preroll|midroll|postroll)(?:[\/._?&=-]|$)/i.test(text)
      || /[?&](?:vast|vmap|adtag|ad_tag|adtype|ad_type)=/i.test(text);
  }

  function shouldInspectAdXml(url, contentType) {
    const target = String(url || "").toLowerCase();
    const type = String(contentType || "").toLowerCase();
    return type.includes("xml") || /\.xml(?:[?#/]|$)/.test(target) || adEndpointHint(url);
  }

  function scrubJsonAdPayload(text, url) {
    const source = String(text || "");
    const trimmed = source.trimStart();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
    // Endpoint names are only one signal. Minor players commonly load ads from
    // neutral paths such as /api/player/config, so also accept a body that
    // explicitly contains video-ad delivery keys plus an ad media/XML signal.
    // Requiring both keeps ordinary classified-ad or administrative JSON intact.
    const deliveryKeys = /"(?:vast|vasturl|vast_url|vmap|vmapurl|vmap_url|adtag|ad_tag|adtagurl|ad_tag_url|adurl|ad_url|imaadtagurl|ima_ad_tag_url|advertising|adschedule|ad_schedule|adconfig|ad_config|ima|preroll|midroll|postroll|clickthrough|click_through|impressions?)"\s*:/i.test(source);
    const adMediaSignal = /(?:\.mp4|\.webm|\.mov|\.m3u8|vast|vmap|adtag|ad_tag|clickthrough|impression)/i.test(source);
    if (!adEndpointHint(url) && !(deliveryKeys && adMediaSignal)) return null;
    if (!adMediaSignal && !/(?:preroll|midroll|postroll)/i.test(source)) return null;
    let parsed;
    try { parsed = JSON.parse(source); } catch (_) { return null; }
    const adKey = /^(?:ads?|advert(?:isement)?s?|advertising|adbreaks?|ad_breaks?|adschedule|ad_schedule|adconfig|ad_config|vastconfig|vast_config|vmapconfig|vmap_config|prerolls?|midrolls?|postrolls?|vast|vasturl|vast_url|vmap|vmapurl|vmap_url|adtag|ad_tag|adtagurl|ad_tag_url|adurl|ad_url|imaadtagurl|ima_ad_tag_url|ima|commercials?|creatives?)$/i;
    const inventoryField = /^(?:clickthrough|click_through|impressions?|vast|vasturl|vast_url|vmap|vmapurl|vmap_url|adtag|ad_tag|adtagurl|ad_tag_url|adurl|ad_url|imaadtagurl|ima_ad_tag_url|adschedule|ad_schedule|preroll|midroll|postroll)$/i;
    const adInventoryItem = (item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return false;
      if (Object.keys(item).some((key) => inventoryField.test(key))) return true;
      const kind = String(item.type || item.kind || item.breakType || item.break_type || "").toLowerCase();
      return /^(?:ad|ads|advert|advertisement|commercial|preroll|midroll|postroll)$/.test(kind);
    };
    let changed = false;
    const clean = (value) => {
      if (Array.isArray(value)) {
        const items = [];
        for (const item of value) {
          if (adInventoryItem(item)) {
            // Empty ad-inventory objects can otherwise remain in mixed
            // playlists and make small players crash while looking for src.
            changed = true;
            continue;
          }
          items.push(clean(item));
        }
        return items;
      }
      if (!value || typeof value !== "object") return value;
      const out = {};
      for (const [key, child] of Object.entries(value)) {
        if (adKey.test(key)) {
          changed = true;
          continue;
        }
        out[key] = clean(child);
      }
      return out;
    };
    const cleaned = clean(parsed);
    if (!changed && Array.isArray(parsed)) {
      // Arrays of ad inventory commonly have no top-level ad key to remove.
      // Clear them only when their objects contain explicit ad delivery fields;
      // do not wipe an ordinary media/content array merely because its endpoint
      // name happens to include an ad token.
      const adInventory = parsed.length > 0 && parsed.every((item) => item && typeof item === "object" && Object.keys(item).some((key) => inventoryField.test(key)));
      if (adInventory) return "[]";
    }
    return changed ? JSON.stringify(cleaned) : null;
  }

  function videoDataEndpointHint(url) {
    const target = String(url || "").toLowerCase();
    return /(?:^|[\/._?&=-])(?:videos?|players?|streams?|media|configs?|embeds?|watch)(?:[\/._?&=-]|$)/i.test(target);
  }

  function shouldInspectAdJson(url, contentType) {
    const target = String(url || "").toLowerCase();
    const type = String(contentType || "").toLowerCase();
    // Ad-looking endpoints are already selected for XML/playlist inspection.
    // This additionally covers neutral player/video JSON APIs without making
    // every application JSON response pay the clone-and-scan cost.
    const jsonType = type.includes("json") || /\.json(?:[?#/]|$)/.test(target);
    const genericType = !type || type.includes("octet-stream") || type.startsWith("text/plain");
    return videoDataEndpointHint(target) && (jsonType || genericType);
  }

  function inspectsPlaylist(url, contentType) {
    const target = String(url || "").toLowerCase();
    const type = String(contentType || "").toLowerCase();
    return /\.m3u8(?:[?#/]|$)/.test(target) || target.includes("ttvnw.net/v1/playlist")
      || /\.mpd(?:[?#/]|$)/.test(target) || type.includes("mpegurl") || type.includes("m3u8")
      || type.includes("dash+xml");
  }

  function twitchAdDateRanges(lines) {
    const ranges = [];
    for (const line of lines || []) {
      if (!line.startsWith("#EXT-X-DATERANGE:")) continue;
      if (!/CLASS="twitch-stitched-ad"/.test(line) && !/ID="stitched-ad-/.test(line)) continue;
      const startText = /START-DATE="([^"]+)"/.exec(line)?.[1];
      const start = startText ? Date.parse(startText) : NaN;
      if (!Number.isFinite(start)) continue;
      const durationText = /(?:^|[\s,])DURATION=([0-9.]+)/.exec(line)?.[1];
      const endText = /END-DATE="([^"]+)"/.exec(line)?.[1];
      let end = endText ? Date.parse(endText) : NaN;
      if (!Number.isFinite(end) && durationText) end = start + parseFloat(durationText) * 1000;
      if (Number.isFinite(end) && end > start) ranges.push([start, end]);
    }
    return ranges;
  }

  function dateInRanges(value, ranges) {
    if (!Number.isFinite(value)) return false;
    return ranges.some(([start, end]) => value >= start && value < end);
  }

  function scrubTwitchEmbeddedAdSegments(text) {
    const lines = text.split("\n");
    const ranges = twitchAdDateRanges(lines);
    if (!ranges.length && !/^#EXTINF:[^,]*,.*Amazon\|/im.test(text)) return text;
    const out = [];
    let pending = [];
    let programDate = NaN;
    let segmentTitle = "";
    let removed = false;
    let nextPrefetchDate = NaN;
    let nextPartDate = NaN;
    let averageSegmentDuration = 2;
    const flushSegment = (uri) => {
      const segmentDate = programDate;
      const durationText = pending.map((metaLine) => /^#EXTINF:([^,]*),/i.exec(metaLine.trim())?.[1]).find(Boolean);
      const segmentDuration = Number.isFinite(parseFloat(durationText)) ? parseFloat(durationText) : averageSegmentDuration;
      if (segmentDuration > 0) averageSegmentDuration = segmentDuration;
      const adSegment = /(?:^|\s)Amazon\|/i.test(segmentTitle)
        || dateInRanges(segmentDate, ranges);
      if (adSegment) {
        removed = true;
        // Do not simply delete SSAI segments from a live playlist: deletion
        // renumbers the sliding media sequence and can make hls.js/native
        // players lose their place across playlist polls. Preserve one segment
        // position, mark it as a standards-compliant gap, and use a valid black
        // TS only as a fallback for players that do not honor EXT-X-GAP.
        const replacementMeta = [];
        for (const metaLine of pending) {
          if (/^#EXT-X-KEY:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
          if (/^#EXT-X-PROGRAM-DATE-TIME:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
          if (/^#EXTINF:/i.test(metaLine.trim())) {
            // Keep the declared ad-slot duration. Gap-aware players skip the
            // whole slot while preserving the live timeline and media sequence.
            replacementMeta.push("#EXT-X-GAP");
            replacementMeta.push(metaLine);
          }
        }
        if (!replacementMeta.some((metaLine) => /^#EXTINF:/i.test(metaLine.trim()))) {
          replacementMeta.push("#EXT-X-GAP", "#EXTINF:1.0,");
        }
        out.push(...replacementMeta, noopHlsSegmentUrl(uri, text));
      } else {
        out.push(...pending, uri);
      }
      if (Number.isFinite(segmentDate)) {
        nextPrefetchDate = segmentDate + segmentDuration * 1000;
        nextPartDate = nextPrefetchDate;
      }
      pending = [];
      programDate = NaN;
      segmentTitle = "";
    };
    for (const line of lines) {
      const trimmed = line.trim();
      const pdt = /^#EXT-X-PROGRAM-DATE-TIME:(.+)$/i.exec(trimmed);
      if (pdt) {
        programDate = Date.parse(pdt[1]);
        pending.push(line);
        continue;
      }
      const extinf = /^#EXTINF:[^,]*,(.*)$/i.exec(trimmed);
      if (extinf) {
        segmentTitle = extinf[1] || "";
        pending.push(line);
        continue;
      }
      if (trimmed && !trimmed.startsWith("#")) {
        flushSegment(line);
        continue;
      }
      if (/^#EXT-X-PART:/i.test(trimmed)) {
        // Low-latency partial segments precede the complete segment row. Their
        // URLs are often neutral, so use the PROGRAM-DATE-TIME timeline and each
        // part's DURATION to decide whether the partial belongs to stitched ad
        // time. Parts do not own media-sequence positions; dropping only ad
        // parts cannot renumber the stream.
        const durationText = /(?:^|[\s,])DURATION=([0-9.]+)/i.exec(trimmed)?.[1];
        const partDuration = Number.isFinite(parseFloat(durationText)) ? parseFloat(durationText) : 0.5;
        if (dateInRanges(nextPartDate, ranges)) {
          removed = true;
        } else if (pending.length) {
          pending.push(line);
        } else {
          out.push(line);
        }
        if (Number.isFinite(nextPartDate)) nextPartDate += partDuration * 1000;
        continue;
      }
      if (/^#EXT-X-PRELOAD-HINT:/i.test(trimmed) && !/TYPE=MAP/i.test(trimmed)) {
        // A part preload hint is the next not-yet-published part. It has no
        // DURATION attribute, but its start is the current partial timeline cursor.
        if (dateInRanges(nextPartDate, ranges)) {
          removed = true;
        } else if (pending.length) {
          pending.push(line);
        } else {
          out.push(line);
        }
        continue;
      }
      if (/^#EXT-X-TWITCH-PREFETCH:/i.test(trimmed)) {
        // Prefetch hints have no EXTINF/PDT of their own. Twitch players
        // extrapolate them from the last dated segment; use the same timeline
        // so low-latency content hints survive while ad prefetch slots are
        // still removed.
        if (dateInRanges(nextPrefetchDate, ranges)) {
          removed = true;
        } else if (pending.length) {
          pending.push(line);
        } else {
          out.push(line);
        }
        if (Number.isFinite(nextPrefetchDate)) nextPrefetchDate += averageSegmentDuration * 1000;
        continue;
      }
      // Keep playlist-level tags in place. Twitch's ad metadata and
      // discontinuity tags are removed by the metadata scrubber below; the
      // essential per-segment timing/tags are carried in `pending`.
      if (pending.length) pending.push(line);
      else out.push(line);
    }
    out.push(...pending);
    return removed ? out.join("\n") : text;
  }

  function scrubTwitchPlaylist(text, baseUrl) {
    // Filter HLS line-by-line rather than using one greedy regular expression:
    // dropping everything until the next DATERANGE can otherwise erase ordinary
    // EXTINF/media-segment lines and break the stream. Before metadata removal,
    // use Twitch's stitched-ad DATERANGE/PROGRAM-DATE-TIME timeline exactly as
    // external players do: segments inside that range, or with Amazon ad titles,
    // are embedded SSAI media rather than content.
    const withoutEmbeddedAds = scrubTwitchEmbeddedAdSegments(text);
    const lines = withoutEmbeddedAds.split("\n");
    const out = [];
    let adMetadata = false;
    for (const line of lines) {
      if (/^#EXT-X-DATERANGE:/.test(line)) {
        adMetadata = false;
        // Attribute order is not stable in Twitch playlists. Match the ad IDs
        // and classes independently instead of requiring ID before CLASS.
        if (/ID="(?:stitched-ad|maf-ad|source|trigger)/.test(line)) continue;
        if (/CLASS="twitch-(?:stream-source|trigger|maf-ad)/.test(line)) continue;
        if (/(?:SCTE35|scte35|twitch-ad|stitched-ad|maf-ad)/.test(line)) {
          adMetadata = /CLASS="twitch-ad-quartile"/.test(line);
          continue;
        }
      }
      if (/^#EXT-X-DISCONTINUITY\s*$/.test(line)) continue;
      if (adMetadata && (/^#EXT-X-ASSET:/.test(line) || /scte35|twitch-ad|stitched-ad|maf-ad|interstitial/i.test(line))) continue;
      out.push(line);
    }
    return scrubHlsAdSegmentUrls(out.join("\n"), baseUrl);
  }

  function dashAdToken(text) {
    return /(?:\bads?\b|ad[-_]?break|advertis|preroll|midroll|postroll|\bvast\b|\bvmap\b|doubleclick|adservice|adserver|freewheel|spotx|springserve)/i.test(String(text || ""));
  }

  function dashAdaptationIsAd(adaptationText) {
    const text = String(adaptationText || "");
    // In video infrastructure "AD" can also mean audio description. Never
    // discard an accessibility adaptation on that ambiguous abbreviation
    // alone; require a stronger advertising/inventory token for those tracks.
    const accessibility = /<(?:Role|Accessibility)\b[^>]*(?:description|describes|commentary|caption|subtitle)/i.test(text)
      || /(?:audio[-_ ]?description|described[-_ ]?video)/i.test(text);
    const strongInventory = /ad[-_]?break|advertis|preroll|midroll|postroll|\bvast\b|\bvmap\b|doubleclick|adservice|adserver|freewheel|spotx|springserve/i.test(text);
    if (strongInventory) return true;
    return !accessibility && dashAdToken(text);
  }

  function isDashAdPeriod(periodText) {
    const opening = /^<Period\b[^>]*>/i.exec(periodText)?.[0] || "";
    if (dashAdToken(opening)) return true;
    // EventStream/SCTE metadata can occur in the main content period as a
    // timed-ad signal. It is not proof that the whole period is advertising;
    // deleting on that token alone can erase the video. Remove event streams
    // before looking for explicit ad inventory markers.
    const withoutEventStreams = periodText.replace(/<EventStream\b[\s\S]*?<\/EventStream>/gi, "");
    return dashAdToken(withoutEventStreams);
  }

  function parseDashDuration(value) {
    const text = String(value || "").trim();
    if (!text) return null;
    if (/^[0-9]+(?:\.[0-9]+)?$/.test(text)) return parseFloat(text);
    const match = /^PT(?:(?:([0-9.]+))H)?(?:(?:([0-9.]+))M)?(?:([0-9.]+)S)?$/i.exec(text);
    if (!match) return null;
    const hours = parseFloat(match[1] || 0);
    const minutes = parseFloat(match[2] || 0);
    const seconds = parseFloat(match[3] || 0);
    return hours * 3600 + minutes * 60 + seconds;
  }

  function dashDurationText(seconds) {
    return `PT${Number(seconds.toFixed(3))}S`;
  }

  function directDashPeriods(root) {
    return Array.from(root?.children || []).filter((element) => element.localName === "Period");
  }

  function serializedElement(element) {
    try {
      return new XMLSerializer().serializeToString(element);
    } catch (_) {
      return "";
    }
  }

  function dashEventStreamIsAd(text) {
    return /scte\W*35|scte\W*214|ad[-_ ]?break|preroll|midroll|postroll|\bvast\b|\bvmap\b|advertis/i.test(String(text || ""));
  }

  function descendantsByLocalName(root, name) {
    const out = [];
    const visit = (node) => {
      for (const child of node?.children || []) {
        if (child.localName === name) out.push(child);
        visit(child);
      }
    };
    visit(root);
    return out;
  }

  function scrubDashMpdDom(text) {
    if (typeof DOMParser !== "function" || typeof XMLSerializer !== "function") return null;
    let doc;
    try {
      doc = new DOMParser().parseFromString(text, "application/xml");
    } catch (_) {
      return null;
    }
    if (!doc || doc.querySelector("parsererror") || !doc.documentElement) return null;
    const root = doc.documentElement;
    const periods = directDashPeriods(root);
    if (!periods.length) return text;

    // SCTE/EventStream metadata is how many minor DASH players schedule CSAI
    // or client-side measurement even when the media Period itself is content.
    // Remove explicit ad/splice signaling without treating the whole Period as
    // advertising; this preserves the video while preventing ad insertion.
    let metadataRemoved = false;
    for (const eventStream of descendantsByLocalName(root, "EventStream")) {
      if (!dashEventStreamIsAd(serializedElement(eventStream))) continue;
      eventStream.remove();
      metadataRemoved = true;
    }

    // CSAI inventory can also be a separate AdaptationSet inside an otherwise
    // valid content Period. Remove that adaptation instead of treating the
    // whole Period as SSAI media; deleting the entire Period on a bare id="ad"
    // would erase the programme on minor players that mux ad and content
    // representations into one Period.
    const adaptationState = new Map();
    for (const period of periods) {
      const adaptations = descendantsByLocalName(period, "AdaptationSet");
      let removedAdaptations = 0;
      for (const adaptation of adaptations) {
        if (!dashAdaptationIsAd(serializedElement(adaptation))) continue;
        adaptation.remove();
        removedAdaptations += 1;
      }
      if (removedAdaptations) {
        metadataRemoved = true;
        adaptationState.set(period, { total: adaptations.length, removed: removedAdaptations });
      }
    }

    const presentationDuration = parseDashDuration(root.getAttribute("mediaPresentationDuration"));
    const infos = [];
    let expectedStart = 0;
    let startsKnown = true;
    for (const period of periods) {
      const explicitStart = parseDashDuration(period.getAttribute("start"));
      const start = explicitStart ?? (startsKnown ? expectedStart : null);
      const duration = parseDashDuration(period.getAttribute("duration"));
      infos.push({ element: period, start, duration, explicitStart });
      if (start !== null && duration !== null) expectedStart = start + duration;
      else startsKnown = false;
    }
    for (let i = 0; i < infos.length; i += 1) {
      const info = infos[i];
      if (info.duration !== null || info.start === null) continue;
      const next = infos.slice(i + 1).find((candidate) => candidate.explicitStart !== null);
      if (next && next.explicitStart > info.start) info.duration = next.explicitStart - info.start;
      // Only the final period can use mediaPresentationDuration as its end.
      // Using it for earlier periods would stretch them over the following
      // content and produce a falsely "continuous" repaired timeline.
      else if (i === infos.length - 1 && presentationDuration !== null && presentationDuration > info.start) info.duration = presentationDuration - info.start;
    }

    let removed = false;
    for (const info of infos) {
      const adaptation = adaptationState.get(info.element);
      const emptiedByAdaptationRemoval = adaptation && adaptation.removed === adaptation.total;
      const selectiveAdaptationRemoval = adaptation && adaptation.removed < adaptation.total;
      // Once part of a mixed Period was removed as ad inventory, the remaining
      // adaptations are content/accessibility tracks. Do not reclassify the
      // whole Period from leftover ambiguous id="ad" strings and erase it.
      if (selectiveAdaptationRemoval) continue;
      if (!emptiedByAdaptationRemoval && !isDashAdPeriod(serializedElement(info.element))) continue;
      info.element.remove();
      info.ad = true;
      removed = true;
    }
    if (!removed) return metadataRemoved ? new XMLSerializer().serializeToString(doc) : text;

    const kept = infos.filter((info) => !info.ad && info.element.isConnected);
    let cursor = 0;
    let continuous = true;
    for (const info of kept) {
      if (info.duration === null) continuous = false;
      info.repairedStart = cursor;
      if (info.duration !== null) cursor += info.duration;
    }
    const staticMpd = String(root.getAttribute("type") || "static").toLowerCase() !== "dynamic";
    if (staticMpd && continuous && kept.length) {
      for (const info of kept) {
        // Explicit starts from the original timeline leave a hole exactly where
        // the ad period was removed. Rebuild a continuous VOD timeline only
        // when every content period duration is known; otherwise start times
        // would collapse adjacent periods and corrupt playback.
        info.element.setAttribute("start", dashDurationText(info.repairedStart));
        info.element.setAttribute("duration", dashDurationText(info.duration));
      }
      root.setAttribute("mediaPresentationDuration", dashDurationText(cursor));
    } else if (staticMpd) {
      root.removeAttribute("mediaPresentationDuration");
    }
    return new XMLSerializer().serializeToString(doc);
  }

  function scrubDashMpd(text) {
    if (!text.includes("<MPD")) return text;
    const domResult = scrubDashMpdDom(text);
    if (domResult !== null) return domResult;
    return text.replace(/<Period\b[^>]*>[\s\S]*?<\/Period>/g, (period) => (
      isDashAdPeriod(period) ? "" : period
    ));
  }

  function appendHlsKeyLines(out, metaLines) {
    // Keys first encountered inside a deleted ad pod can still govern the
    // following content. Preserve them even when VOD pods are removed
    // seamlessly rather than gap-replaced.
    for (const metaLine of metaLines || []) {
      if (/^#EXT-X-KEY:/i.test(metaLine.trim())) out.push(metaLine);
    }
  }

  function pushAdBoundaryDiscontinuity(out) {
    const last = String(out[out.length - 1] || "").trim().toUpperCase();
    if (last !== "#EXT-X-DISCONTINUITY") out.push("#EXT-X-DISCONTINUITY");
  }

  function cueOutDuration(line) {
    const attribute = /(?:^|[\s,:-])DURATION=([0-9.]+)/i.exec(line);
    if (attribute) return parseFloat(attribute[1]);
    const bare = /^#EXT-X-CUE-OUT:([0-9.]+)\s*$/i.exec(line.trim());
    return bare ? parseFloat(bare[1]) : null;
  }

  function hlsCueAdBreakStart(upper) {
    return upper.startsWith("#EXT-X-CUE-OUT:") || upper === "#EXT-X-CUE-OUT"
      || (upper.startsWith("#EXT-X-VMAP-AD-BREAK") && !upper.startsWith("#EXT-X-VMAP-AD-BREAK-END"))
      || upper.startsWith("#EXT-X-AD-OUT") || upper.startsWith("#EXT-X-AD-BREAK-START");
  }

  function hlsCueAdBreakEnd(upper) {
    return upper.startsWith("#EXT-X-CUE-IN") || upper.startsWith("#EXT-X-VMAP-AD-BREAK-END")
      || upper.startsWith("#EXT-X-AD-IN") || upper.startsWith("#EXT-X-AD-BREAK-END");
  }

  function scrubCueBlocks(text) {
    if (!/EXT-X-CUE-OUT|EXT-X-VMAP-AD-BREAK|EXT-X-AD-(?:OUT|IN|BREAK)/i.test(text)) return text;
    const out = [];
    let inAd = false;
    let closedAd = false;
    let adRemaining = null;
    let pendingSegmentDuration = 0;
    let durationBasedAd = false;
    let droppedAdSegment = false;
    let usedGapReplacement = false;
    let pendingSegmentMeta = [];
    const livePlaylist = !/#EXT-X-ENDLIST/i.test(text);
    for (const line of text.split("\n")) {
      const upper = line.trim().toUpperCase();
      if (inAd && hlsCueAdBreakEnd(upper)) {
        inAd = false;
        closedAd = true;
        adRemaining = null;
        // SSAI encoders normally place discontinuities around replaced ad
        // media. The tags inside the removed break disappear with it, so keep
        // one boundary marker for players whose decoders depend on it.
        if (droppedAdSegment && !usedGapReplacement) pushAdBoundaryDiscontinuity(out);
        continue;
      }
      if (hlsCueAdBreakStart(upper)) {
        inAd = true;
        adRemaining = cueOutDuration(line);
        durationBasedAd = adRemaining !== null;
        pendingSegmentDuration = 0;
        droppedAdSegment = false;
        usedGapReplacement = false;
        pendingSegmentMeta = [];
        continue;
      }
      if (upper.startsWith("#EXT-X-CUE-OUT-CONT")) {
        continue;
      }
      if (inAd) {
        if (upper.startsWith("#EXT-X-ENDLIST")) {
          out.push(line);
          continue;
        }
        if (upper.startsWith("#EXT-X-KEY")) {
          pendingSegmentMeta.push(line);
          continue;
        }
        if (upper.startsWith("#EXT-X-PROGRAM-DATE-TIME")) {
          pendingSegmentMeta.push(line);
          continue;
        }
        const extinf = /^#EXTINF:([0-9.]+)/i.exec(line);
        if (extinf) {
          pendingSegmentDuration = parseFloat(extinf[1]) || 0;
          pendingSegmentMeta.push(line);
          continue;
        }
        if (line.trim() && !line.trimStart().startsWith("#")) {
          droppedAdSegment = true;
          if (livePlaylist) {
            const replacementMeta = [];
            for (const metaLine of pendingSegmentMeta) {
              if (/^#EXT-X-KEY:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
              if (/^#EXT-X-PROGRAM-DATE-TIME:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
              if (/^#EXTINF:/i.test(metaLine.trim())) replacementMeta.push("#EXT-X-GAP", metaLine);
            }
            if (!replacementMeta.some((metaLine) => /^#EXTINF:/i.test(metaLine.trim()))) {
              replacementMeta.push("#EXT-X-GAP", "#EXTINF:1.0,");
            }
            out.push(...replacementMeta, noopHlsSegmentUrl(line, text));
            usedGapReplacement = true;
          } else {
            appendHlsKeyLines(out, pendingSegmentMeta);
          }
        }
        if (line.trim() && !line.trimStart().startsWith("#") && adRemaining !== null) {
          adRemaining -= pendingSegmentDuration;
          pendingSegmentDuration = 0;
          if (adRemaining <= 0.001) {
            inAd = false;
            closedAd = true;
            adRemaining = null;
            if (droppedAdSegment && !usedGapReplacement) pushAdBoundaryDiscontinuity(out);
          }
        }
        if (line.trim() && !line.trimStart().startsWith("#")) pendingSegmentMeta = [];
        continue;
      }
      if (hlsCueAdBreakEnd(upper) || upper.startsWith("#EXT-X-SCTE35:") || upper.startsWith("#EXT-X-ASSET:") || upper.startsWith("#EXT-X-OATCLS-SCTE35")) continue;
      out.push(line);
    }
    // Live playlists often expose CUE-OUT before CUE-IN. Without a closed ad
    // break there is no safe boundary. An authoritative CUE-OUT duration is
    // different: even when the break continues beyond this playlist window,
    // every skipped segment is still part of the declared ad break, so the
    // tail can be dropped safely and the player can pick up content on a later poll.
    if (closedAd && !inAd) return out.join("\n");
    return durationBasedAd && droppedAdSegment ? out.join("\n") : text;
  }


  function daterangeDuration(line) {
    const duration = /(?:^|[\s,])(?:PLANNED-)?DURATION=([0-9.]+)/i.exec(line);
    return duration ? parseFloat(duration[1]) : null;
  }

  function scrubScteDaterangeBlocks(text) {
    if (!/EXT-X-DATERANGE:.*SCTE35[^\n]*(?:OUT|\bAD)/i.test(text)) return text;
    const out = [];
    let inAd = false;
    let closedAd = false;
    let remaining = null;
    let pendingSegmentDuration = 0;
    let droppedAdSegment = false;
    let usedGapReplacement = false;
    let pendingSegmentMeta = [];
    const livePlaylist = !/#EXT-X-ENDLIST/i.test(text);
    for (const line of text.split("\n")) {
      const upper = line.trim().toUpperCase();
      if (upper.startsWith("#EXT-X-DATERANGE:")) {
        // HLS interstitials reference separate ad assets; the following media
        // segments are still the main content. Drop only the ad metadata for
        // those breaks. Treating them like in-band SCTE replacement would erase
        // the video itself on tvOS-style minor-site players.
        const interstitial = /CLASS=["']?COM\.APPLE\.HLS\.INTERSTITIAL/.test(upper)
          || /X-(?:ASSET-URI|ASSET-LIST|RESUME-OFFSET)=/.test(upper);
        if (interstitial) continue;
        const scteIn = /SCTE35[^,=]*(?:IN|-IN)|SCTE35-IN/.test(upper);
        const scteOut = !scteIn && (/SCTE35[^,=]*(?:OUT|-OUT)|SCTE35-OUT/.test(upper)
          || (/SCTE35/.test(upper) && /(?:^|[,"_\-])AD(?:VERTIS|_BREAK)?(?:[,"_\-]|$)/.test(upper)));
        if (inAd && scteIn) {
          inAd = false;
          closedAd = true;
          remaining = null;
          if (droppedAdSegment && !usedGapReplacement) pushAdBoundaryDiscontinuity(out);
          continue;
        }
        if (!inAd && scteOut) {
          inAd = true;
          remaining = daterangeDuration(line);
          pendingSegmentDuration = 0;
          droppedAdSegment = false;
          usedGapReplacement = false;
          pendingSegmentMeta = [];
          continue;
        }
      }
      if (inAd) {
        if (upper.startsWith("#EXT-X-ENDLIST")) {
          out.push(line);
          continue;
        }
        if (upper.startsWith("#EXT-X-KEY")) {
          pendingSegmentMeta.push(line);
          continue;
        }
        if (upper.startsWith("#EXT-X-PROGRAM-DATE-TIME")) {
          pendingSegmentMeta.push(line);
          continue;
        }
        const extinf = /^#EXTINF:([0-9.]+)/i.exec(line);
        if (extinf) {
          pendingSegmentDuration = parseFloat(extinf[1]) || 0;
          pendingSegmentMeta.push(line);
          continue;
        }
        if (line.trim() && !line.trimStart().startsWith("#")) {
          droppedAdSegment = true;
          if (livePlaylist) {
            const replacementMeta = [];
            for (const metaLine of pendingSegmentMeta) {
              if (/^#EXT-X-KEY:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
              if (/^#EXT-X-PROGRAM-DATE-TIME:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
              if (/^#EXTINF:/i.test(metaLine.trim())) replacementMeta.push("#EXT-X-GAP", metaLine);
            }
            if (!replacementMeta.some((metaLine) => /^#EXTINF:/i.test(metaLine.trim()))) {
              replacementMeta.push("#EXT-X-GAP", "#EXTINF:1.0,");
            }
            out.push(...replacementMeta, noopHlsSegmentUrl(line, text));
            usedGapReplacement = true;
          } else {
            appendHlsKeyLines(out, pendingSegmentMeta);
          }
          if (remaining !== null) {
            remaining -= pendingSegmentDuration;
            pendingSegmentDuration = 0;
            if (remaining <= 0.001) {
              inAd = false;
              closedAd = true;
              remaining = null;
              if (droppedAdSegment && !usedGapReplacement) pushAdBoundaryDiscontinuity(out);
            }
          }
          pendingSegmentMeta = [];
        }
        continue;
      }
      out.push(line);
    }
    // Without either a declared duration or SCTE35-IN there is no safe segment
    // boundary, so keep the original playlist rather than deleting content.
    if (closedAd && !inAd) return out.join("\n");
    return remaining !== null && droppedAdSegment ? out.join("\n") : text;
  }

  function adMediaSegmentHint(value) {
    let text = String(value || "").split("#", 1)[0].split("?", 1)[0].toLowerCase();
    try { text = decodeURIComponent(text); } catch (_) {}
    // Generic query keys such as ?ad= are too ambiguous for media segments:
    // some CDNs use short unrelated parameter names. Path tokens and explicit
    // ad-break words are much stronger evidence for in-playlist SSAI media.
    return /(?:^|[\/._-])(?:ads?|advert|advertisement|adserver|adbreak|commercial|preroll|midroll|postroll)(?:[\/._-]|$)/i.test(text);
  }

  function hlsAttributeValue(line, name) {
    const match = new RegExp(`(?:^|,)${name}=("([^"]*)"|'([^']*)'|[^,]+)`, "i").exec(line);
    return match ? (match[2] ?? match[3] ?? match[1] ?? "") : "";
  }

  function removeHlsAttribute(line, name, value) {
    const colon = line.indexOf(":");
    if (colon < 0) return line;
    const prefix = line.slice(0, colon + 1);
    const parts = [];
    let current = "";
    let quote = null;
    for (const ch of line.slice(colon + 1)) {
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") quote = ch;
      if (ch === "," && !quote) {
        parts.push(current);
        current = "";
      } else current += ch;
    }
    parts.push(current);
    const wanted = String(value).toLowerCase();
    const kept = parts.filter((part) => {
      const match = new RegExp(`^\s*${name}=`, "i").exec(part);
      if (!match) return true;
      return hlsAttributeValue(`,${part.trim()}`, name).toLowerCase() !== wanted;
    });
    return prefix + kept.join(",");
  }

  function hlsAccessibilityRendition(line) {
    const upperType = hlsAttributeValue(`,${line.slice(line.indexOf(":") + 1)}`, "TYPE").toUpperCase();
    if (upperType !== "AUDIO") return false;
    const characteristics = hlsAttributeValue(`,${line.slice(line.indexOf(":") + 1)}`, "CHARACTERISTICS");
    const name = hlsAttributeValue(`,${line.slice(line.indexOf(":") + 1)}`, "NAME");
    return /(?:describes-video|audio-description)/i.test(characteristics)
      || /(?:audio[-_ ]?description|described[-_ ]?video)/i.test(name);
  }

  function scrubHlsAdSegmentUrls(text, baseUrl) {
    if (!text.includes("#EXTM3U")) return text;
    const out = [];
    let pending = [];
    let removed = false;
    const removedRenditionGroups = [];
    const removedRenditionGroupKeys = new Set();
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      const rendition = /^#EXT-X-MEDIA:[^\n]*\bURI=("([^"]+)"|'([^']+)')/i.exec(trimmed);
      if (!rendition) continue;
      const renditionUrl = absoluteHlsUrl(rendition[2] || rendition[3] || "", baseUrl);
      const renditionNetworkBlocked = networkBlockRules(renditionUrl, "GET", "media").length > 0;
      const renditionAdHint = adMediaSegmentHint(renditionUrl) && !hlsAccessibilityRendition(line);
      if (!(renditionAdHint || renditionNetworkBlocked)) continue;
      const type = hlsAttributeValue(`,${trimmed.slice(trimmed.indexOf(":") + 1)}`, "TYPE").toUpperCase();
      const group = hlsAttributeValue(`,${trimmed.slice(trimmed.indexOf(":") + 1)}`, "GROUP-ID");
      if (type && group) {
        const key = `${type}\u0000${group}`;
        if (!removedRenditionGroupKeys.has(key)) {
          removedRenditionGroupKeys.add(key);
          removedRenditionGroups.push({ type, group });
        }
      }
    }
    const flushPending = () => {
      out.push(...pending);
      pending = [];
    };
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (/^#EXT-X-(?:PART|PRELOAD-HINT|RENDITION-REPORT):/i.test(trimmed)) {
        const partialUri = /\bURI=("([^"]+)"|'([^']+)')/i.exec(trimmed);
        if (partialUri) {
          const partialUrl = absoluteHlsUrl(partialUri[2] || partialUri[3] || "", baseUrl);
          if (adMediaSegmentHint(partialUrl) || networkBlockRules(partialUrl, "GET", "media").length > 0) {
            // Low-latency PART/PRELOAD-HINT references can otherwise download
            // SSAI media even when the complete ad segment was replaced by a
            // gap. Rendition reports can likewise keep an ad variant visible.
            // These entries do not own a media-sequence position, so the ad
            // hints can be removed without renumbering the live playlist.
            removed = true;
            continue;
          }
        }
      }
      if (/^#EXTINF:/i.test(trimmed) || /^#EXT-X-STREAM-INF:/i.test(trimmed)) {
        let indexedLine = line;
        if (/^#EXT-X-STREAM-INF:/i.test(trimmed) && removedRenditionGroups.length) {
          for (const { type, group } of removedRenditionGroups) {
            indexedLine = removeHlsAttribute(indexedLine, type, group);
          }
        }
        pending.push(indexedLine);
        continue;
      }
      const mediaRendition = /^#EXT-X-MEDIA:[^\n]*\bURI=("([^"]+)"|'([^']+)')/i.exec(trimmed);
      if (mediaRendition) {
        const renditionUrl = absoluteHlsUrl(mediaRendition[2] || mediaRendition[3] || "", baseUrl);
        const renditionNetworkBlocked = networkBlockRules(renditionUrl, "GET", "media").length > 0;
        const renditionAdHint = adMediaSegmentHint(renditionUrl) && !hlsAccessibilityRendition(line);
        if (renditionAdHint || renditionNetworkBlocked) {
          removed = true;
          continue;
        }
      }
      if (trimmed && !trimmed.startsWith("#")) {
        const segmentUrl = absoluteHlsUrl(trimmed, baseUrl);
        const playlistUrl = /\.m3u8(?:[?#]|$)/i.test(segmentUrl);
        const masterPlaylist = text.includes("#EXT-X-STREAM-INF");
        const adSegment = (!playlistUrl || masterPlaylist) && (adMediaSegmentHint(segmentUrl) || networkBlockRules(segmentUrl, "GET", "media").length > 0);
        if (adSegment) {
          removed = true;
          const mediaSegment = pending.some((metaLine) => /^#EXTINF:/i.test(metaLine.trim()));
          const livePlaylist = !/#EXT-X-ENDLIST/i.test(text);
          if (mediaSegment && livePlaylist) {
            // In live/event playlists deleting a segment renumbers the sliding
            // media sequence. Preserve the slot as a gap, as with Twitch SSAI;
            // VOD playlists can still remove the pod seamlessly because their
            // sequence never shifts while the player polls.
            const replacementMeta = [];
            for (const metaLine of pending) {
              if (/^#EXT-X-KEY:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
              if (/^#EXT-X-PROGRAM-DATE-TIME:/i.test(metaLine.trim())) replacementMeta.push(metaLine);
              if (/^#EXTINF:/i.test(metaLine.trim())) replacementMeta.push("#EXT-X-GAP", metaLine);
            }
            if (!replacementMeta.some((metaLine) => /^#EXTINF:/i.test(metaLine.trim()))) {
              replacementMeta.push("#EXT-X-GAP", "#EXTINF:1.0,");
            }
            out.push(...replacementMeta, noopHlsSegmentUrl(line, text));
          } else if (mediaSegment) {
            appendHlsKeyLines(out, pending);
            pushAdBoundaryDiscontinuity(out);
          }
          pending = [];
          continue;
        }
        flushPending();
        out.push(line);
        continue;
      }
      if (pending.length) pending.push(line);
      else out.push(line);
    }
    flushPending();
    return removed ? out.join("\n") : text;
  }

  function scrubGenericHls(text, baseUrl) {
    const withoutScteAds = scrubScteDaterangeBlocks(text);
    const withoutCues = scrubCueBlocks(withoutScteAds);
    const withoutAdUrls = scrubHlsAdSegmentUrls(withoutCues, baseUrl);
    return withoutAdUrls.split("\n").filter((line) => !(
      /^#EXT-X-DATERANGE:/.test(line) && /scte35|twitch-ad|stitched-ad|maf-ad|advertis|com\.apple\.hls\.interstitial|X-ASSET-(?:URI|LIST)/i.test(line)
    )).join("\n");
  }

  function neutralizeHlsGapEncryption(text) {
    if (!text.includes("#EXT-X-GAP") || !/EXT-X-KEY:/.test(text)) return text;
    const lines = text.split("\n");
    const out = [];
    let activeKey = null;
    let restoreKey = null;
    for (const line of lines) {
      const trimmed = line.trim();
      if (/^#EXT-X-KEY:/i.test(trimmed)) {
        activeKey = /METHOD=NONE(?:\s|,|$)/i.test(trimmed) ? null : line;
        out.push(line);
        continue;
      }
      if (/^#EXT-X-GAP\s*$/i.test(trimmed)) {
        if (activeKey) {
          out.push("#EXT-X-KEY:METHOD=NONE");
          restoreKey = activeKey;
        }
        out.push(line);
        continue;
      }
      if (restoreKey && trimmed && !trimmed.startsWith("#")) {
        out.push(line, restoreKey);
        restoreKey = null;
        continue;
      }
      out.push(line);
    }
    return out.join("\n");
  }

  function scrubPlaylist(text, url) {
    if (!text || text.length > 4 * 1024 * 1024) return text;
    const target = String(url || "").toLowerCase();
    if (text.includes("#EXTM3U")) {
      const twitchPlaylist = target.includes("ttvnw.net") || target.includes("twitch")
        || /twitch-ad|stitched-ad|maf-ad|TWITCH-PREFETCH/.test(text);
      const scrubbed = twitchPlaylist ? scrubTwitchPlaylist(text, url) : scrubGenericHls(text, url);
      return neutralizeHlsGapEncryption(scrubbed);
    }
    if (target.includes(".mpd") || text.includes("<MPD")) return scrubDashMpd(text);
    return text;
  }

  function absolutePageUrl(url) {
    try {
      return new URL(url, location.href).href;
    } catch (_) {
      return String(url || "");
    }
  }

  function shadowResponseUrl(response, url) {
    try {
      Object.defineProperty(response, "url", {
        configurable: true,
        get: () => url,
      });
    } catch (_) {}
    return response;
  }



  const methodBlockData = removeparamRules.methodBlock || { entries: [], exceptions: [] };

  function methodBlockMatches(list, url, method, kind) {
    const targetHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const upperMethod = String(method || "GET").toUpperCase();
    const found = [];
    for (const entry of list || []) {
      if ((entry.methods || []).length && !entry.methods.includes(upperMethod)) continue;
      if ((entry.types || []).length && !entry.types.includes(kind)) continue;
      if (!uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) continue;
      const targetRegex = compiledTargetRegex(entry);
      if (!targetRegex) continue;
      targetRegex.lastIndex = 0;
      if (targetRegex.test(url.href)) found.push(entry);
    }
    return found;
  }

  function methodBlockRules(value, method, kind) {
    let url;
    try {
      url = new URL(value, location.href);
    } catch (_) {
      return [];
    }
    if (!/^https?:$/.test(url.protocol)) return [];
    if (methodBlockMatches(methodBlockData.exceptions, url, method, kind).length) return [];
    return methodBlockMatches(methodBlockData.entries, url, method, kind);
  }

  const networkBlockTypeCache = new Map();

  function networkBlockEntriesForKinds(list, kinds) {
    if (!Array.isArray(list)) return [];
    let byKind = networkBlockTypeCache.get(list);
    if (!byKind) {
      byKind = new Map();
      networkBlockTypeCache.set(list, byKind);
    }
    const key = kinds.join("\u0000");
    if (!byKind.has(key)) {
      byKind.set(key, list.filter((entry) => !(entry.types || []).length || kinds.some((kind) => entry.types.includes(kind))));
    }
    return byKind.get(key);
  }

  function networkBlockEntriesForKind(list, kind) {
    return networkBlockEntriesForKinds(list, [kind]);
  }

  function networkBlockMatches(list, url, method, kind, kindsOverride = null) {
    const targetHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const upperMethod = String(method || "GET").toUpperCase();
    const found = [];
    const exactUrl = url.href;
    const insensitiveUrl = exactUrl.toLowerCase();
    const entries = kindsOverride
      ? networkBlockEntriesForKinds(list, kindsOverride)
      : networkBlockEntriesForKind(list, kind);
    for (const entry of entries) {
      if ((entry.methods || []).length && !entry.methods.includes(upperMethod)) continue;
      if (entry.token) {
        const haystack = entry.matchCase ? exactUrl : insensitiveUrl;
        const needle = entry.matchCase ? entry.token : entry.token.toLowerCase();
        if (!haystack.includes(needle)) continue;
      }
      if (!uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) continue;
      if ((entry.denyallow || []).some((domain) => simpleHostMatches(targetHost, domain))) continue;
      const targetRegex = compiledTargetRegex(entry);
      if (!targetRegex) continue;
      targetRegex.lastIndex = 0;
      if (targetRegex.test(url.href)) found.push(entry);
    }
    return found;
  }

  function networkKindsIncludePopup(kind, kindsOverride) {
    return (kindsOverride || [kind]).includes("popup");
  }

  function networkActionableRules(url, method, kind, includeConditional, kindsOverride = null) {
    let positive = networkBlockMatches(networkBlockData.entries, url, method, kind, kindsOverride);
    const popupKinds = networkKindsIncludePopup(kind, kindsOverride);
    const compactPopupPositive = popupKinds && hostSuffixSetMatches(popupBlockHosts, url.hostname);
    if (popupInfrastructureHostMatches(url.hostname)) {
      // Simple unscoped host blocks are enforced by Safari and are therefore not
      // duplicated in the compact Advanced payload. Reintroduce only the small
      // popup-infrastructure subset here so proactive script/image/frame hooks
      // can neuter the resource and remove its shell even when the browser's
      // static block is invisible to the page hook. Exported simple exceptions
      // below still veto this synthetic positive exactly like a normal rule.
      positive.push({ popupInfrastructure: true });
    }
    if (compactPopupPositive) positive.push({ compactPopupHost: true });
    if (!positive.length) return [];
    const actionable = positive.filter((entry) => includeConditional || !entry.conditional);
    if (!actionable.length) return [];
    const exceptions = networkBlockMatches(networkBlockData.exceptions, url, method, kind, kindsOverride);
    const compactPopupException = popupKinds && hostSuffixSetMatches(popupExceptionHosts, url.hostname);
    const hasException = exceptions.length > 0 || compactPopupException;
    if (actionable.some((entry) => entry.important)) {
      return exceptions.some((entry) => entry.important) ? [] : actionable;
    }
    return hasException ? [] : actionable;
  }

  function networkUrlForKind(value, kind) {
    try {
      const url = new URL(value, location.href);
      if (!/^https?:$/.test(url.protocol) && !(kind === "websocket" && /^wss?:$/.test(url.protocol))) return null;
      return url;
    } catch (_) {
      return null;
    }
  }

  function networkNavigationBlockRules(value, method, kind, popup) {
    const url = networkUrlForKind(value, kind);
    if (!url) return [];
    const kinds = popup ? ["popup", "document"] : [kind];
    return networkActionableRules(url, method, kind, false, kinds);
  }

  function networkBlockRules(value, method, kind) {
    const url = networkUrlForKind(value, kind);
    return url ? networkActionableRules(url, method, kind, false) : [];
  }

  function networkRedirectRules(value, method, kind) {
    const url = networkUrlForKind(value, kind);
    return url ? networkActionableRules(url, method, kind, true).filter((entry) => entry.replacement) : [];
  }

  function preferredRedirectEntry(rules) {
    let best = null;
    let bestImportant = -1;
    let bestPriority = -Infinity;
    for (const entry of rules || []) {
      if (!entry.replacement) continue;
      const important = entry.important ? 1 : 0;
      const priority = Number(entry.redirectPriority || 0);
      if (!best || important > bestImportant || (important === bestImportant && priority > bestPriority)) {
        best = entry;
        bestImportant = important;
        bestPriority = priority;
      }
    }
    return best;
  }

  function emptyRequestReplacementUrl() {
    return URL.createObjectURL(new Blob([""], { type: "text/plain" }));
  }

  // Safari cannot compile many rotating-ad regexes into content-blocker JSON.
  // Images and media are not fetch/XHR requests, so intercept their element
  // URL setters and early parser insertions separately. This intentionally uses
  // the same exact networkBlock exception/party/type logic as request hooks.
  const transparentPixelUrl = "data:image/gif;base64,R0lGODlhAQABAIAAAP///////yH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==";
  const noopMp4Base64 = "AAAAHGZ0eXBNNFYgAAACAGlzb21pc28yYXZjMQAAAAhmcmVlAAAGF21kYXTeBAAAbGliZmFhYyAxLjI4AABCAJMgBDIARwAAArEGBf//rdxF6b3m2Ui3lizYINkj7u94MjY0IC0gY29yZSAxNDIgcjIgOTU2YzhkOCAtIEguMjY0L01QRUctNCBBVkMgY29kZWMgLSBDb3B5bGVmdCAyMDAzLTIwMTQgLSBodHRwOi8vd3d3LnZpZGVvbGFuLm9yZy94MjY0Lmh0bWwgLSBvcHRpb25zOiBjYWJhYz0wIHJlZj0zIGRlYmxvY2s9MTowOjAgYW5hbHlzZT0weDE6MHgxMTEgbWU9aGV4IHN1Ym1lPTcgcHN5PTEgcHN5X3JkPTEuMDA6MC4wMCBtaXhlZF9yZWY9MSBtZV9yYW5nZT0xNiBjaHJvbWFfbWU9MSB0cmVsbGlzPTEgOHg4ZGN0PTAgY3FtPTAgZGVhZHpvbmU9MjEsMTEgZmFzdF9wc2tpcD0xIGNocm9tYV9xcF9vZmZzZXQ9LTIgdGhyZWFkcz02IGxvb2thaGVhZF90aHJlYWRzPTEgc2xpY2VkX3RocmVhZHM9MCBucj0wIGRlY2ltYXRlPTEgaW50ZXJsYWNlZD0wIGJsdXJheV9jb21wYXQ9MCBjb25zdHJhaW5lZF9pbnRyYT0wIGJmcmFtZXM9MCB3ZWlnaHRwPTAga2V5aW50PTI1MCBrZXlpbnRfbWluPTI1IHNjZW5lY3V0PTQwIGludHJhX3JlZnJlc2g9MCByY19sb29rYWhlYWQ9NDAgcmM9Y3JmIG1idHJlZT0xIGNyZj0yMy4wIHFjb21wPTAuNjAgcXBtaW49MCBxcG1heD02OSBxcHN0ZXA9NCB2YnZfbWF4cmF0ZT03NjggdmJ2X2J1ZnNpemU9MzAwMCBjcmZfbWF4PTAuMCBuYWxfaHJkPW5vbmUgZmlsbGVyPTAgaXBfcmF0aW89MS40MCBhcT0xOjEuMDAAgAAAAFZliIQL8mKAAKvMnJycnJycnJycnXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXiEASZACGQAjgCEASZACGQAjgAAAAAdBmjgX4GSAIQBJkAIZACOAAAAAB0GaVAX4GSAhAEmQAhkAI4AhAEmQAhkAI4AAAAAGQZpgL8DJIQBJkAIZACOAIQBJkAIZACOAAAAABkGagC/AySEASZACGQAjgAAAAAZBmqAvwMkhAEmQAhkAI4AhAEmQAhkAI4AAAAAGQZrAL8DJIQBJkAIZACOAAAAABkGa4C/AySEASZACGQAjgCEASZACGQAjgAAAAAZBmwAvwMkhAEmQAhkAI4AAAAAGQZsgL8DJIQBJkAIZACOAIQBJkAIZACOAAAAABkGbQC/AySEASZACGQAjgCEASZACGQAjgAAAAAZBm2AvwMkhAEmQAhkAI4AAAAAGQZuAL8DJIQBJkAIZACOAIQBJkAIZACOAAAAABkGboC/AySEASZACGQAjgAAAAAZBm8AvwMkhAEmQAhkAI4AhAEmQAhkAI4AAAAAGQZvgL8DJIQBJkAIZACOAAAAABkGaAC/AySEASZACGQAjgCEASZACGQAjgAAAAAZBmiAvwMkhAEmQAhkAI4AhAEmQAhkAI4AAAAAGQZpAL8DJIQBJkAIZACOAAAAABkGaYC/AySEASZACGQAjgCEASZACGQAjgAAAAAZBmoAvwMkhAEmQAhkAI4AAAAAGQZqgL8DJIQBJkAIZACOAIQBJkAIZACOAAAAABkGawC/AySEASZACGQAjgAAAAAZBmuAvwMkhAEmQAhkAI4AhAEmQAhkAI4AAAAAGQZsAL8DJIQBJkAIZACOAAAAABkGbIC/AySEASZACGQAjgCEASZACGQAjgAAAAAZBm0AvwMkhAEmQAhkAI4AhAEmQAhkAI4AAAAAGQZtgL8DJIQBJkAIZACOAAAAABkGbgCvAySEASZACGQAjgCEASZACGQAjgAAAAAZBm6AnwMkhAEmQAhkAI4AhAEmQAhkAI4AhAEmQAhkAI4AhAEmQAhkAI4AAAAhubW9vdgAAAGxtdmhkAAAAAAAAAAAAAAAAAAAD6AAABDcAAQAAAQAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAzB0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAABAAAAAAAAA+kAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAALAAAACQAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAPpAAAAAAABAAAAAAKobWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAB1MAAAdU5VxAAAAAAALWhkbHIAAAAAAAAAAHZpZGUAAAAAAAAAAAAAAABWaWRlb0hhbmRsZXIAAAACU21pbmYAAAAUdm1oZAAAAAEAAAAAAAAAAAAAACRkaW5mAAAAHGRyZWYAAAAAAAAAAQAAAAx1cmwgAAAAAQAAAhNzdGJsAAAAr3N0c2QAAAAAAAAAAQAAAJ9hdmMxAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAALAAkABIAAAASAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGP//AAAALWF2Y0MBQsAN/+EAFWdCwA3ZAsTsBEAAAPpAADqYA8UKkgEABWjLg8sgAAAAHHV1aWRraEDyXyRPxbo5pRvPAyPzAAAAAAAAABhzdHRzAAAAAAAAAAEAAAAeAAAD6QAAABRzdHNzAAAAAAAAAAEAAAABAAAAHHN0c2MAAAAAAAAAAQAAAAEAAAABAAAAAQAAAIxzdHN6AAAAAAAAAAAAAAAeAAADDwAAAAsAAAALAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAACgAAAAoAAAAKAAAAiHN0Y28AAAAAAAAAHgAAAEYAAANnAAADewAAA5gAAAO0AAADxwAAA+MAAAP2AAAEEgAABCUAAARBAAAEXQAABHAAAASMAAAEnwAABLsAAATOAAAE6gAABQYAAAUZAAAFNQAABUgAAAVkAAAFdwAABZMAAAWmAAAFwgAABd4AAAXxAAAGDQAABGh0cmFrAAAAXHRraGQAAAADAAAAAAAAAAAAAAACAAAAAAAABDcAAAAAAAAAAAAAAAEBAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAkZWR0cwAAABxlbHN0AAAAAAAAAAEAAAQkAAADcAABAAAAAAPgbWRpYQAAACBtZGhkAAAAAAAAAAAAAAAAAAC7gAAAykBVxAAAAAAALWhkbHIAAAAAAAAAAHNvdW4AAAAAAAAAAAAAAABTb3VuZEhhbmRsZXIAAAADi21pbmYAAAAQc21oZAAAAAAAAAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAADT3N0YmwAAABnc3RzZAAAAAAAAAABAAAAV21wNGEAAAAAAAAAAQAAAAAAAAAAAAIAEAAAAAC7gAAAAAAAM2VzZHMAAAAAA4CAgCIAAgAEgICAFEAVBbjYAAu4AAAADcoFgICAAhGQBoCAgAECAAAAIHN0dHMAAAAAAAAAAgAAADIAAAQAAAAAAQAAAkAAAAFUc3RzYwAAAAAAAAAbAAAAAQAAAAEAAAABAAAAAgAAAAIAAAABAAAAAwAAAAEAAAABAAAABAAAAAIAAAABAAAABgAAAAEAAAABAAAABwAAAAIAAAABAAAACAAAAAEAAAABAAAACQAAAAIAAAABAAAACgAAAAEAAAABAAAACwAAAAIAAAABAAAADQAAAAEAAAABAAAADgAAAAIAAAABAAAADwAAAAEAAAABAAAAEAAAAAIAAAABAAAAEQAAAAEAAAABAAAAEgAAAAIAAAABAAAAFAAAAAEAAAABAAAAFQAAAAIAAAABAAAAFgAAAAEAAAABAAAAFwAAAAIAAAABAAAAGAAAAAEAAAABAAAAGQAAAAIAAAABAAAAGgAAAAEAAAABAAAAGwAAAAIAAAABAAAAHQAAAAEAAAABAAAAHgAAAAIAAAABAAAAHwAAAAQAAAABAAAA4HN0c3oAAAAAAAAAAAAAADMAAAAaAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAAAJAAAACQAAAAkAAACMc3RjbwAAAAAAAAAfAAAALAAAA1UAAANyAAADhgAAA6IAAAO+AAAD0QAAA+0AAAQAAAAEHAAABC8AAARLAAAEZwAABHoAAASWAAAEqQAABMUAAATYAAAE9AAABRAAAAUjAAAFPwAABVIAAAVuAAAFgQAABZ0AAAWwAAAFzAAABegAAAX7AAAGFwAAAGJ1ZHRhAAAAWm1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAALWlsc3QAAAAlqXRvbwAAAB1kYXRhAAAAAQAAAABMYXZmNTUuMzMuMTAw";
  const noopMp3Base64 = "SUQzBAAAAAAAI1RTU0UAAAAPAAADTGF2ZjU2LjQwLjEwMQAAAAAAAAAAAAAA//tUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAASW5mbwAAAA8AAAAGAAADAABgYGBgYGBgYGBgYGBgYGBggICAgICAgICAgICAgICAgICgoKCgoKCgoKCgoKCgoKCgwMDAwMDAwMDAwMDAwMDAwMDg4ODg4ODg4ODg4ODg4ODg4P////////////////////8AAAAATGF2YzU2LjYwAAAAAAAAAAAAAAAAJAAAAAAAAAAAAwDNZKlY//sUZAAP8AAAaQAAAAgAAA0gAAABAAABpAAAACAAADSAAAAETEFNRTMuOTkuNVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//sUZB4P8AAAaQAAAAgAAA0gAAABAAABpAAAACAAADSAAAAEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//sUZDwP8AAAaQAAAAgAAA0gAAABAAABpAAAACAAADSAAAAEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//sUZFoP8AAAaQAAAAgAAA0gAAABAAABpAAAACAAADSAAAAEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//sUZHgP8AAAaQAAAAgAAA0gAAABAAABpAAAACAAADSAAAAEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//sUZJYP8AAAaQAAAAgAAA0gAAABAAABpAAAACAAADSAAAAEVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV";
  const noopTsBase64 = "R0AREABC8CUAAcEAAP8B/wAB/IAUSBIBBkZGbXBlZwlTZXJ2aWNlMDF3fEPK//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////9HQAAQAACwDQABwQAAAAHwACqxBLL//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////0dQABAAArASAAHBAADhAPAAG+EA8AAVvU1W////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R0EAMAdQAAB7DH4AAAAB4AAAgIAFIQAH2GEAAAABCfAAAAABZ0LACtp7ARAAAAMAEAAAAwFI8SJqAAAAAWjOD8gAAAEGBf//UNxF6b3m2Ui3lizYINkj7u94MjY0IC0gY29yZSAxNjMgcjMwNjAgNWRiNmFhNiAtIEguMjY0L01QRUctNCBBVkMgY29kZWMgLSBDb3B5bGVmdCAyMDAzLTIwMjEgLSBodHRwOi8vd3d3LnZpZGVvbGFuLm9HAQARcmcveDI2NC5odG1sIC0gb3B0aW9uczogY2FiYWM9MCByZWY9MSBkZWJsb2NrPTA6MDowIGFuYWx5c2U9MDowIG1lPWRpYSBzdWJtZT0wIHBzeT0xIHBzeV9yZD0xLjAwOjAuMDAgbWl4ZWRfcmVmPTAgbWVfcmFuZ2U9MTYgY2hyb21hX21lPTEgdHJlbGxpcz0wIDh4OGRjdD0wIGNxbT0wIGRlYWR6b25lPTIxLDExIGZhc3RfcEcBABJza2lwPTEgY2hyb21hX3FwX29mZnNldD0wIHRocmVhZHM9MSBsb29rYWhlYWRfdGhyZWFkcz0xIHNsaWNlZF90aHJlYWRzPTAgbnI9MCBkZWNpbWF0ZT0xIGludGVybGFjZWQ9MCBibHVyYXlfY29tcGF0PTAgY29uc3RyYWluZWRfaW50cmE9MCBiZnJhbWVzPTAgd2VpZ2h0cD0wIGtleWludD0yNTAga2V5aW50X21pbj0xMCBzRwEAMz4A/////////////////////////////////////////////////////////////////////////////////2NlbmVjdXQ9MCBpbnRyYV9yZWZyZXNoPTAgcmM9Y3JmIG1idHJlZT0wIGNyZj0yMy4wIHFjb21wPTAuNjAgcXBtaW49MCBxcG1heD02OSBxcHN0ZXA9NCBpcF9yYXRpbz0xLjQwIGFxPTAAgAAAAWWIhDomKAAJAuBHQAARAACwDQABwQAAAAHwACqxBLL//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////0dQABEAArASAAHBAADhAPAAG+EA8AAVvU1W////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R0EANJoQAACMoH4A////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////AAAB4AAAgIAFIQAJHrEAAAABCfAAAAABQZogMpRHQAASAACwDQABwQAAAAHwACqxBLL//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////0dQABIAArASAAHBAADhAPAAG+EA8AAVvU1W////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R0EANZoQAACeNH4A////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////AAAB4AAAgIAFIQAJZQEAAAABCfAAAAABQZpANpRHQAATAACwDQABwQAAAAHwACqxBLL//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////0dQABMAArASAAHBAADhAPAAG+EA8AAVvU1W////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R0EANpoQAACvyH4A////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////AAAB4AAAgIAFIQAJq1EAAAABCfAAAAABQZpgNpRHQAAUAACwDQABwQAAAAHwACqxBLL//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////0dQABQAArASAAHBAADhAPAAG+EA8AAVvU1W////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R0EAN5oQAADBXH4A////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////AAAB4AAAgIAFIQAJ8aEAAAABCfAAAAABQZqANpRHQBERAELwJQABwQAA/wH/AAH8gBRIEgEGRkZtcGVnCVNlcnZpY2UwMXd8Q8r//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////0dAABUAALANAAHBAAAAAfAAKrEEsv//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R1AAFQACsBIAAcEAAOEA8AAb4QDwABW9TVb///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////9HQQA4mhAAANLwfgD///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////8AAAHgAACAgAUhAAs38QAAAAEJ8AAAAAFBmqA2lEdAABYAALANAAHBAAAAAfAAKrEEsv//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R1AAFgACsBIAAcEAAOEA8AAb4QDwABW9TVb///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////9HQQA5mhAAAOSEfgD///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////8AAAHgAACAgAUhAAt+QQAAAAEJ8AAAAAFBmsA6lEdAABcAALANAAHBAAAAAfAAKrEEsv//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R1AAFwACsBIAAcEAAOEA8AAb4QDwABW9TVb///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////9HQQA6mhAAAPYYfgD///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////8AAAHgAACAgAUhAAvEkQAAAAEJ8AAAAAFBmuA6lEdAABgAALANAAHBAAAAAfAAKrEEsv//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R1AAGAACsBIAAcEAAOEA8AAb4QDwABW9TVb///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////9HQQA7mhAAAQesfgD///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////8AAAHgAACAgAUhAA0K4QAAAAEJ8AAAAAFBmwA6lEdAABkAALANAAHBAAAAAfAAKrEEsv//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////R1AAGQACsBIAAcEAAOEA8AAb4QDwABW9TVb///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////9HQQA8mhAAARlAfgD///////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////8AAAHgAACAgAUhAA1RMQAAAAEJ8AAAAAFBmyA6lA==";
  const noopFmp4Base64 = "AAAAHGZ0eXBtcDQyAAACAG1wNDJpc282bXA0MQAAAu9tb292AAAAbG12aGQAAAAAAAAAAAAAAAAAAAPoAAAAAAABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAB8XRyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAoAAAAFoAAAAAAY1tZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAADwAAAAAAFXEAAAAAAAtaGRscgAAAAAAAAAAdmlkZQAAAAAAAAAAAAAAAFZpZGVvSGFuZGxlcgAAAAE4bWluZgAAABR2bWhkAAAAAQAAAAAAAAAAAAAAJGRpbmYAAAAcZHJlZgAAAAAAAAABAAAADHVybCAAAAABAAAA+HN0YmwAAACsc3RzZAAAAAAAAAABAAAAnGF2YzEAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAoABaAEgAAABIAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY//8AAAA2YXZjQwFkAAv/4QAZZ2QAC6zZQo35MBEAAAMAAQAAAwA8DxQplgEABmjr48siwP34+AAAAAAQcGFzcAAAAAEAAAABAAAAEHN0dHMAAAAAAAAAAAAAABBzdHNjAAAAAAAAAAAAAAAUc3RzegAAAAAAAAAAAAAAAAAAABBzdGNvAAAAAAAAAAAAAAAobXZleAAAACB0cmV4AAAAAAAAAAEAAAABAAAAAAAAAAAAAAAAAAAAYnVkdGEAAABabWV0YQAAAAAAAAAhaGRscgAAAAAAAAAAbWRpcmFwcGwAAAAAAAAAAAAAAAAtaWxzdAAAACWpdG9vAAAAHWRhdGEAAAABAAAAAExhdmY1OC43Ni4xMDAAAAFYbW9vZgAAABBtZmhkAAAAAAAAAAEAAAFAdHJhZgAAABx0ZmhkAAIAOAAAAAEAAAIAAAAC4wEBAAAAAAAUdGZkdAEAAAAAAAAAAAAAAAAAAQh0cnVuAAAKBQAAAB4AAAFgAgAAAAAAAuMAAAQAAAAADwAACgAAAAAMAAAEAAAAAAwAAAAAAAAADAAAAgAAAAAVAAAKAAAAAA4AAAQAAAAADAAAAAAAAAAMAAACAAAAABUAAAoAAAAADgAABAAAAAAMAAAAAAAAAAwAAAIAAAAAFQAACgAAAAAOAAAEAAAAAAwAAAAAAAAADAAAAgAAAAAVAAAKAAAAAA4AAAQAAAAADAAAAAAAAAAMAAACAAAAABUAAAoAAAAADgAABAAAAAAMAAAAAAAAAAwAAAIAAAAAFQAACgAAAAAOAAAEAAAAAAwAAAAAAAAADAAAAgAAAAAVAAAEAAAABJVtZGF0AAACrgYF//+q3EXpvebZSLeWLNgg2SPu73gyNjQgLSBjb3JlIDE2MyByMzA2MCA1ZGI2YWE2IC0gSC4yNjQvTVBFRy00IEFWQyBjb2RlYyAtIENvcHlsZWZ0IDIwMDMtMjAyMSAtIGh0dHA6Ly93d3cudmlkZW9sYW4ub3JnL3gyNjQuaHRtbCAtIG9wdGlvbnM6IGNhYmFjPTEgcmVmPTMgZGVibG9jaz0xOjA6MCBhbmFseXNlPTB4MzoweDExMyBtZT1oZXggc3VibWU9NyBwc3k9MSBwc3lfcmQ9MS4wMDowLjAwIG1peGVkX3JlZj0xIG1lX3JhbmdlPTE2IGNocm9tYV9tZT0xIHRyZWxsaXM9MSA4eDhkY3Q9MSBjcW09MCBkZWFkem9uZT0yMSwxMSBmYXN0X3Bza2lwPTEgY2hyb21hX3FwX29mZnNldD0tMiB0aHJlYWRzPTMgbG9va2FoZWFkX3RocmVhZHM9MSBzbGljZWRfdGhyZWFkcz0wIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2VkPTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0zIGJfcHlyYW1pZD0yIGJfYWRhcHQ9MSBiX2JpYXM9MCBkaXJlY3Q9MSB3ZWlnaHRiPTEgb3Blbl9nb3A9MCB3ZWlnaHRwPTIga2V5aW50PTI1MCBrZXlpbnRfbWluPTI1IHNjZW5lY3V0PTQwIGludHJhX3JlZnJlc2g9MCByY19sb29rYWhlYWQ9NDAgcmM9Y3JmIG1idHJlZT0xIGNyZj0yMy4wIHFjb21wPTAuNjAgcXBtaW49MCBxcG1heD02OSBxcHN0ZXA9NCBpcF9yYXRpbz0xLjQwIGFxPTE6MS4wMACAAAAALWWIhAA3//728P4FNlYEUJcRzeidMx+/Fbi9ZlP5kuArLqcCmKoAHIABOAgQuQAAAAtBmiRsQ3/+p4QBxwAAAAhBnkJ4hX8BUwAAAAgBnmF0Qn8BsQAAAAgBnmNqQn8BsQAAABFBmmhJqEFomUwIb//+p4QBxwAAAApBnoZFESwr/wFTAAAACAGepXRCfwGxAAAACAGep2pCfwGxAAAAEUGarEmoQWyZTAhv//6nhAHHAAAACkGeykUVLCv/AVMAAAAIAZ7pdEJ/AbEAAAAIAZ7rakJ/AbEAAAARQZrwSahBbJlMCG///qeEAccAAAAKQZ8ORRUsK/8BUwAAAAgBny10Qn8BsQAAAAgBny9qQn8BsQAAABFBmzRJqEFsmUwIb//+p4QBxwAAAApBn1JFFSwr/wFTAAAACAGfcXRCfwGxAAAACAGfc2pCfwGxAAAAEUGbeEmoQWyZTAhn//6eEAbNAAAACkGflkUVLCv/AVMAAAAIAZ+1dEJ/AbEAAAAIAZ+3akJ/AbEAAAARQZu8SahBbJlMCFf//jhAGjAAAAAKQZ/aRRUsK/8BUwAAAAgBn/l0Qn8BsQAAAAgBn/tqQn8BsQAAABFBm/1JqEFsmUwIT//98QA/wQAAAENtZnJhAAAAK3RmcmEBAAAAAAAAAQAAAAAAAAABAAAAAAAABAAAAAAAAAADCwEBAQAAABBtZnJvAAAAAAAAAEM=";

  const noopAacBase64 = "//FMQAO//N4EAExhdmM1OC4xMzQuMTAwAAIwQA7/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH//FMQAF//AEYIAf/8UxAAX/8ARggB//xTEABf/wBGCAH";
  const noopAudioFmp4Base64 = "AAAAHGZ0eXBpc281AAACAGlzbzVpc282bXA0MQAAAr1tb292AAAAbG12aGQAAAAAAAAAAAAAAAAAAAPoAAAAAAABAAABAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAABv3RyYWsAAABcdGtoZAAAAAMAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAQEAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAVttZGlhAAAAIG1kaGQAAAAAAAAAAAAAAAAAALuAAAAAAFXEAAAAAAAtaGRscgAAAAAAAAAAc291bgAAAAAAAAAAAAAAAFNvdW5kSGFuZGxlcgAAAAEGbWluZgAAABBzbWhkAAAAAAAAAAAAAAAkZGluZgAAABxkcmVmAAAAAAAAAAEAAAAMdXJsIAAAAAEAAADKc3RibAAAAH5zdHNkAAAAAAAAAAEAAABubXA0YQAAAAAAAAABAAAAAAAAAAAAAgAQAAAAALuAAAAAAAA2ZXNkcwAAAAADgICAJQABAASAgIAXQBUAAAAAAQ2IAAENiAWAgIAFEYhW5QAGgICAAQIAAAAUYnRydAAAAAAAAQ2IAAENiAAAABBzdHRzAAAAAAAAAAAAAAAQc3RzYwAAAAAAAAAAAAAAFHN0c3oAAAAAAAAAAAAAAAAAAAAQc3RjbwAAAAAAAAAAAAAAKG12ZXgAAAAgdHJleAAAAAAAAAABAAAAAQAAAAAAAAAAAAAAAAAAAGJ1ZHRhAAAAWm1ldGEAAAAAAAAAIWhkbHIAAAAAAAAAAG1kaXJhcHBsAAAAAAAAAAAAAAAALWlsc3QAAAAlqXRvbwAAAB1kYXRhAAAAAQAAAABMYXZmNTguNzYuMTAwAAAB5G1vb2YAAAAQbWZoZAAAAAAAAAABAAABzHRyYWYAAAAcdGZoZAACADgAAAABAAAEAAAAABYCAAAAAAAAFHRmZHQBAAAAAAAAAAAAAAAAAAGUdHJ1bgAAAwEAAAAwAAAB7AAABAAAAAAWAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAQAAAAABAAABAAAAAAEAAAEAAAAAAQAAAOAAAAABAAAANptZGF03gQATGF2YzU4LjEzNC4xMDAAAjBADgEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHARggBwEYIAcBGCAHAAAAQ21mcmEAAAArdGZyYQEAAAAAAAABAAAAAAAAAAEAAAAAAAAAAAAAAAAAAALZAQEBAAAAEG1mcm8AAAAAAAAAQw==";

  const noopMediaUrls = new Map();

  function binaryFromBase64(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }

  function redirectReplacementPayload(resource, url) {
    const name = String(resource || "").toLowerCase();
    if (!name) return { body: "", type: "text/plain" };
    if (/^(?:noopvast|noop-vast)/.test(name)) {
      const version = /(?:^|[^2-4])([2-4])(?:[^0-9]|$)/.exec(name)?.[1] || vastVersion(url);
      return { body: emptyXml("vast", version), type: "application/xml" };
    }
    if (/^(?:noopvmap|noop-vmap)/.test(name)) return { body: emptyXml("vmap", "1"), type: "application/xml" };
    if (/^(?:noopjson|noop\.json)$/.test(name)) return { body: "{}", type: "application/json" };
    if (/^(?:noopcss|noop\.css)$/.test(name)) return { body: "", type: "text/css" };
    if (/^(?:noopjs|noop\.js)$/.test(name)) return { body: "", type: "text/javascript" };
    if (/^(?:noopframe|noop\.html)$/.test(name)) return { body: "", type: "text/html" };
    if (/^(?:1x1(?:-transparent)?\.gif)$/.test(name)) {
      return { body: binaryFromBase64(transparentPixelUrl.split(",", 2)[1]), type: "image/gif" };
    }
    if (/^(?:2x2\.png|32x32\.png|3x2\.png)$/.test(name)) {
      const png = name === "2x2.png"
        ? "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAC0lEQVQI12NgQAcAABIAAe+JVKQAAAAASUVORK5CYII="
        : name === "3x2.png"
          ? "iVBORw0KGgoAAAANSUhEUgAAAAMAAAACCAYAAACddGYaAAAAC0lEQVQI12NgwAUAABoAASRETuUAAAAASUVORK5CYII="
          : "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAGklEQVRYw+3BAQEAAACCIP+vbkhAAQAAAO8GECAAAZf3V9cAAAAASUVORK5CYII=";
      return { body: binaryFromBase64(png), type: "image/png" };
    }
    if (/^(?:blank\.mp4|abp-resource:blank-mp4|noop-1s\.mp4|noopmp4-1s|noopmp4)$/.test(name)) {
      return { body: binaryFromBase64(noopMp4Base64), type: "video/mp4" };
    }
    if (/^(?:noop-0\.1s\.mp3|noopmp3-0\.1s)$/.test(name)) {
      return { body: binaryFromBase64(noopMp3Base64), type: "audio/mpeg" };
    }
    return { body: "", type: "text/plain" };
  }

  function redirectReplacementUrl(resource, url) {
    const payload = redirectReplacementPayload(resource, url);
    return URL.createObjectURL(new Blob([payload.body], { type: payload.type }));
  }

  const typedRedirectReplacementUrls = new Map();

  function typedRedirectReplacementUrl(resource, url, kind) {
    const payload = redirectReplacementPayload(resource, url);
    let type = String(payload.type || "").toLowerCase();
    const emptyText = type === "text/plain" && (!payload.body || payload.body.length === 0);
    // `none`/`empty` are generic empty-text redirect resources. An empty body
    // is also a valid no-op classic script, so do not downgrade those matches
    // to a network error merely because the original resource type was text.
    if (kind === "script" && emptyText) type = "text/javascript";
    const valid = (kind === "image" && type.startsWith("image/"))
      || (kind === "style" && type === "text/css")
      || ((kind === "subdocument" || kind === "object") && type === "text/html")
      || (kind === "media" && (type.startsWith("video/") || type.startsWith("audio/")))
      || (kind === "script" && type === "text/javascript");
    if (!valid) return "";
    const key = `${kind}\n${resource}`;
    if (!typedRedirectReplacementUrls.has(key)) {
      typedRedirectReplacementUrls.set(key, URL.createObjectURL(new Blob([payload.body], { type })));
    }
    return typedRedirectReplacementUrls.get(key);
  }

  function blockedReplacementUrl(value, kind, fallback, precomputedRules = null) {
    if (!value) return "";
    const rules = precomputedRules || networkBlockRules(value, "GET", kind);
    if (!rules.length) {
      const cleaned = sanitizedSubresourceUrl(value, kind);
      return cleaned && cleaned !== absolutePageUrl(value) ? cleaned : "";
    }
    // Once an independent hard block matched, conditional redirect-rule entries
    // are also allowed to supply their substitute. They must not decide whether
    // to block (that is why rules above excludes them), but after the block they
    // are part of uBO's replacement selection exactly like direct redirects.
    const redirectRules = networkRedirectRules(value, "GET", kind);
    const resource = preferredRedirectEntry(redirectRules)?.replacement || "";
    const fallbackValue = typeof fallback === "function" ? fallback() : fallback;
    return (resource && typedRedirectReplacementUrl(resource, value, kind)) || fallbackValue;
  }

  function noopTsSegmentUrl() {
    if (!noopMediaUrls.has("ts-segment")) {
      noopMediaUrls.set("ts-segment", URL.createObjectURL(new Blob([binaryFromBase64(noopTsBase64)], { type: "video/mp2t" })));
    }
    return noopMediaUrls.get("ts-segment");
  }

  function noopFmp4SegmentUrl() {
    if (!noopMediaUrls.has("fmp4-segment")) {
      // One second of black H.264 in a valid fragmented-MP4 stream, generated
      // locally. This is a better fallback for CMAF/fMP4 playlists than MPEG-TS.
      noopMediaUrls.set("fmp4-segment", URL.createObjectURL(new Blob([binaryFromBase64(noopFmp4Base64)], { type: "video/mp4" })));
    }
    return noopMediaUrls.get("fmp4-segment");
  }

  function cachedNoopSegment(key, base64, type) {
    if (!noopMediaUrls.has(key)) {
      noopMediaUrls.set(key, URL.createObjectURL(new Blob([binaryFromBase64(base64)], { type })));
    }
    return noopMediaUrls.get(key);
  }

  function hlsMapUsesExtension(playlistText, extensions) {
    const source = String(playlistText || "");
    return new RegExp(`EXT-X-MAP:[^\\n]*URI=["'][^"']+\\.(?:${extensions})(?:[?#][^"']*)?["']`, "i").test(source);
  }

  function noopHlsSegmentUrl(segmentUrl, playlistText) {
    const target = String(segmentUrl || "").split("#", 1)[0].split("?", 1)[0].toLowerCase();
    if (/\.mp3$/.test(target)) return cachedNoopSegment("mp3-segment", noopMp3Base64, "audio/mpeg");
    if (/\.(?:aac|adts)$/.test(target)) return cachedNoopSegment("aac-segment", noopAacBase64, "audio/aac");
    const audioFmp4 = /\.(?:m4a|cmfa)$/.test(target)
      || (/\.m4s$/.test(target) && /(?:^|[\/._-])audio(?:[\/._-]|$)/.test(target))
      || hlsMapUsesExtension(playlistText, "m4a|cmfa");
    if (audioFmp4) return cachedNoopSegment("audio-fmp4-segment", noopAudioFmp4Base64, "audio/mp4");
    const fmp4Segment = /\.(?:m4s|mp4|cmfv)$/.test(target)
      || hlsMapUsesExtension(playlistText, "m4s|mp4|cmfv");
    return fmp4Segment ? noopFmp4SegmentUrl() : noopTsSegmentUrl();
  }

  function noopMediaReplacementUrl(originalUrl) {
    const original = String(originalUrl || "");
    const hls = /\.m3u8(?:[?#/]|$)/i.test(original);
    const dash = !hls && /\.mpd(?:[?#/]|$)/i.test(original);
    const mp3 = /\.mp3(?:[?#/]|$)/i.test(original);
    const aac = /\.(?:aac|adts)(?:[?#/]|$)/i.test(original);
    const audioFmp4 = /\.m4a(?:[?#/]|$)/i.test(original);
    const key = hls ? "hls" : dash ? "dash" : mp3 ? "audio-mp3" : aac ? "audio-aac" : audioFmp4 ? "audio-fmp4" : "video";
    if (!noopMediaUrls.has(key)) {
      if (hls) {
        // A completely empty playlist often surfaces as a fatal player error.
        // This one-second black MPEG-TS asset is generated locally and gives
        // native HLS players a valid, finite stream that can end normally.
        const playlist = `#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXTINF:1.0,\n${noopTsSegmentUrl()}\n#EXT-X-ENDLIST\n`;
        noopMediaUrls.set(key, URL.createObjectURL(new Blob([playlist], { type: "application/vnd.apple.mpegurl" })));
      } else if (dash) {
        noopMediaUrls.set(key, URL.createObjectURL(new Blob(['<MPD type="static" mediaPresentationDuration="PT0S"></MPD>'], { type: "application/dash+xml" })));
      } else {
        const payload = mp3 ? [noopMp3Base64, "audio/mpeg"] : aac ? [noopAacBase64, "audio/aac"] : audioFmp4 ? [noopAudioFmp4Base64, "audio/mp4"] : [noopMp4Base64, "video/mp4"];
        const bytes = binaryFromBase64(payload[0]);
        noopMediaUrls.set(key, URL.createObjectURL(new Blob([bytes], { type: payload[1] })));
      }
    }
    return noopMediaUrls.get(key);
  }

  function blockedImageUrl(value) {
    return Boolean(value) && networkBlockRules(value, "GET", "image").length > 0;
  }

  function blockedMediaUrl(value) {
    return Boolean(value) && networkBlockRules(value, "GET", "media").length > 0;
  }

  function filteredImageSrcset(value) {
    const text = String(value || "");
    if (!text.trim() || text.includes("data:")) return null;
    let changed = false;
    const kept = [];
    for (const candidate of text.split(",")) {
      const trimmed = candidate.trim();
      if (!trimmed) continue;
      const parts = trimmed.split(/\s+/);
      const url = parts[0];
      const replacement = blockedReplacementUrl(
        url,
        "image",
        () => typedRedirectReplacementUrl("1x1.gif", url, "image") || transparentPixelUrl,
      );
      if (replacement) {
        changed = true;
        // blob: replacements are valid srcset candidates because they do not
        // contain the comma that separates candidates. A data: fallback does,
        // so removing the candidate is safer than emitting malformed srcset.
        if (!replacement.includes(",")) kept.push([replacement, ...parts.slice(1)].join(" "));
        continue;
      }
      kept.push(trimmed);
    }
    if (!changed) return null;
    return kept.join(", ");
  }

  const imageSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "src");
  const imageSrcsetDescriptor = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "srcset");
  const nativeImageSrcSet = imageSrcDescriptor?.set;
  const nativeImageSrcsetSet = imageSrcsetDescriptor?.set;

  const blockedResourceElements = new WeakSet();

  function collapseBlockedResourceShell(node, requireShell = false) {
    if (!(node instanceof Element)) return false;
    // Network blocking leaves the ad element's box and often a close button in
    // a small fixed/absolute shell. Collapse only compact shells that contain
    // no real media/control content; never walk into large page layout.
    let shell = null;
    let current = node.parentElement;
    for (let depth = 0; current && depth < 3; depth += 1, current = current.parentElement) {
      try {
        if (current.querySelector("video,audio,canvas,select,input,textarea")) continue;
        if (current.children.length > 5 || (current.textContent || "").trim().length > 40) continue;
        const style = window.getComputedStyle ? window.getComputedStyle(current) : null;
        const classTokens = typeof current.className === "string" ? current.className.split(/\s+/) : [];
        const utilityPositioned = classTokens.some((token) => token === "fixed" || token === "absolute" || token.endsWith(":fixed") || token.endsWith(":absolute"));
        if ((!style || (style.position !== "fixed" && style.position !== "absolute")) && !utilityPositioned) continue;
        const rect = current.getBoundingClientRect();
        if (rect.width > 520 || rect.height > 420) continue;
        shell = current;
        break;
      } catch (_) {}
    }
    if (requireShell && !shell) return false;
    try { node.style.setProperty("display", "none", "important"); } catch (_) {}
    if (shell) {
      try { shell.style.setProperty("display", "none", "important"); } catch (_) {}
    }
    return true;
  }

  // Safari's static blocker cannot tell the MAIN-world hook which simple
  // host rule stopped an image. Its error event is still visible, though.
  // Restrict this generic path to images: iframe/object failures can belong to
  // a legitimate video embed, while iframe ad shells are handled through the
  // much narrower popup-infrastructure host check below. Retry briefly because
  // utility CSS such as Tailwind's `fixed` class may not be loaded yet when a
  // blocked image errors at document_start.
  window.addEventListener("error", (event) => {
    const node = event.target;
    if (!(node instanceof HTMLImageElement)) return;
    for (const delay of [0, 350, 1200]) {
      setTimeout(() => {
        try { collapseBlockedResourceShell(node, true); } catch (_) {}
      }, delay);
    }
  }, true);

  function prepareImageNetworkBlock(node) {
    if (!(node instanceof HTMLImageElement)) return;
    try {
      if (blockedResourceElements.has(node)) collapseBlockedResourceShell(node);
      const src = node.getAttribute("src") || "";
      const srcRules = src ? networkBlockRules(src, "GET", "image") : [];
      const replacement = src ? blockedReplacementUrl(src, "image", transparentPixelUrl, srcRules) : "";
      if (replacement && nativeImageSrcSet) {
        nativeImageSrcSet.call(node, replacement);
        if (srcRules.length) {
          blockedResourceElements.add(node);
          collapseBlockedResourceShell(node);
        }
      }
      const srcset = node.getAttribute("srcset") || "";
      const filtered = filteredImageSrcset(srcset);
      if (filtered !== null && nativeImageSrcsetSet) nativeImageSrcsetSet.call(node, filtered);
    } catch (_) {}
  }

  if (nativeImageSrcSet && imageSrcDescriptor.configurable !== false) {
    Object.defineProperty(HTMLImageElement.prototype, "src", {
      configurable: true,
      enumerable: imageSrcDescriptor.enumerable,
      get() { return imageSrcDescriptor.get.call(this); },
      set(value) {
        const rules = networkBlockRules(value, "GET", "image");
        const replacement = blockedReplacementUrl(value, "image", transparentPixelUrl, rules);
        if (replacement) {
          if (rules.length) {
            blockedResourceElements.add(this);
            collapseBlockedResourceShell(this);
          }
          return nativeImageSrcSet.call(this, replacement);
        }
        return nativeImageSrcSet.call(this, value);
      },
    });
  }
  if (nativeImageSrcsetSet && imageSrcsetDescriptor.configurable !== false) {
    Object.defineProperty(HTMLImageElement.prototype, "srcset", {
      configurable: true,
      enumerable: imageSrcsetDescriptor.enumerable,
      get() { return imageSrcsetDescriptor.get.call(this); },
      set(value) {
        const filtered = filteredImageSrcset(value);
        return nativeImageSrcsetSet.call(this, filtered === null ? value : filtered);
      },
    });
  }
  const nativeImageSetAttribute = HTMLImageElement.prototype.setAttribute;
  HTMLImageElement.prototype.setAttribute = function ultimateBlockerImageSetAttribute(name, value) {
    const lower = String(name).toLowerCase();
    if (lower === "src") {
      const rules = networkBlockRules(value, "GET", "image");
      const replacement = blockedReplacementUrl(value, "image", transparentPixelUrl, rules);
      if (replacement) {
        if (rules.length) {
          blockedResourceElements.add(this);
          collapseBlockedResourceShell(this);
        }
        return nativeImageSetAttribute.call(this, "src", replacement);
      }
    }
    if (lower === "srcset") {
      const filtered = filteredImageSrcset(value);
      if (filtered !== null) return nativeImageSetAttribute.call(this, "srcset", filtered);
    }
    return nativeImageSetAttribute.call(this, name, value);
  };
  disguiseNativeFunction(HTMLImageElement.prototype.setAttribute, nativeImageSetAttribute, true);

  function isImageInput(node) {
    return node instanceof HTMLInputElement && String(node.getAttribute("type") || "").toLowerCase() === "image";
  }

  function prepareInputImageNetworkBlock(node) {
    if (!isImageInput(node)) return;
    try {
      const src = node.getAttribute("src") || "";
      const replacement = src ? blockedReplacementUrl(src, "image", transparentPixelUrl) : "";
      if (replacement) node.setAttribute("src", replacement);
    } catch (_) {}
  }

  const inputSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "src");
  if (inputSrcDescriptor?.set && inputSrcDescriptor.configurable !== false) {
    Object.defineProperty(HTMLInputElement.prototype, "src", {
      configurable: true,
      enumerable: inputSrcDescriptor.enumerable,
      get() { return inputSrcDescriptor.get.call(this); },
      set(value) {
        const replacement = isImageInput(this) ? blockedReplacementUrl(value, "image", transparentPixelUrl) : "";
        inputSrcDescriptor.set.call(this, replacement || value);
      },
    });
  }
  const inputTypeDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "type");
  if (inputTypeDescriptor?.set && inputTypeDescriptor.configurable !== false) {
    Object.defineProperty(HTMLInputElement.prototype, "type", {
      configurable: true,
      enumerable: inputTypeDescriptor.enumerable,
      get() { return inputTypeDescriptor.get.call(this); },
      set(value) {
        inputTypeDescriptor.set.call(this, value);
        prepareInputImageNetworkBlock(this);
      },
    });
  }

  const nativeInputSetAttribute = HTMLInputElement.prototype.setAttribute;
  if (typeof nativeInputSetAttribute === "function") {
    HTMLInputElement.prototype.setAttribute = function ultimateBlockerInputSetAttribute(name, value) {
      const lower = String(name).toLowerCase();
      if (lower === "src" && isImageInput(this)) {
        const replacement = blockedReplacementUrl(value, "image", transparentPixelUrl);
        if (replacement) return nativeInputSetAttribute.call(this, "src", replacement);
      }
      const result = nativeInputSetAttribute.apply(this, arguments);
      if (lower === "type") prepareInputImageNetworkBlock(this);
      return result;
    };
    disguiseNativeFunction(HTMLInputElement.prototype.setAttribute, nativeInputSetAttribute, true);
  }

  const sourceSrcsetDescriptor = Object.getOwnPropertyDescriptor(HTMLSourceElement.prototype, "srcset");
  const nativeSourceSrcsetSet = sourceSrcsetDescriptor?.set;
  if (nativeSourceSrcsetSet && sourceSrcsetDescriptor.configurable !== false) {
    Object.defineProperty(HTMLSourceElement.prototype, "srcset", {
      configurable: true,
      enumerable: sourceSrcsetDescriptor.enumerable,
      get() { return sourceSrcsetDescriptor.get.call(this); },
      set(value) {
        const filtered = filteredImageSrcset(value);
        return nativeSourceSrcsetSet.call(this, filtered === null ? value : filtered);
      },
    });
  }

  function isSvgImageElement(node) {
    return typeof SVGImageElement !== "undefined" && node instanceof SVGImageElement;
  }

  function prepareSvgImageNetworkBlock(node) {
    if (!isSvgImageElement(node)) return;
    try {
      for (const attr of ["href", "xlink:href"]) {
        const value = node.getAttribute(attr) || "";
        const replacement = value ? blockedReplacementUrl(value, "image", transparentPixelUrl) : "";
        if (replacement) node.setAttribute(attr, replacement);
      }
    } catch (_) {}
  }

  if (typeof SVGImageElement !== "undefined") {
    const nativeSvgImageSetAttribute = SVGImageElement.prototype.setAttribute;
    if (typeof nativeSvgImageSetAttribute === "function") {
      SVGImageElement.prototype.setAttribute = function ultimateBlockerSvgImageSetAttribute(name, value) {
        const lower = String(name).toLowerCase();
        if (lower === "href" || lower === "xlink:href") {
          const replacement = blockedReplacementUrl(value, "image", transparentPixelUrl);
          if (replacement) return nativeSvgImageSetAttribute.call(this, name, replacement);
        }
        return nativeSvgImageSetAttribute.apply(this, arguments);
      };
      disguiseNativeFunction(SVGImageElement.prototype.setAttribute, nativeSvgImageSetAttribute, true);
    }
  }

  const emptyTrackUrl = "data:text/vtt,";

  function prepareTrackNetworkBlock(node) {
    if (!(node instanceof HTMLTrackElement)) return;
    try {
      const src = node.getAttribute("src") || "";
      const replacement = src ? blockedReplacementUrl(src, "media", emptyTrackUrl) : "";
      if (replacement) node.setAttribute("src", replacement);
    } catch (_) {}
  }

  const trackSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLTrackElement.prototype, "src");
  if (trackSrcDescriptor?.set && trackSrcDescriptor.configurable !== false) {
    Object.defineProperty(HTMLTrackElement.prototype, "src", {
      configurable: true,
      enumerable: trackSrcDescriptor.enumerable,
      get() { return trackSrcDescriptor.get.call(this); },
      set(value) {
        const replacement = blockedReplacementUrl(value, "media", emptyTrackUrl);
        trackSrcDescriptor.set.call(this, replacement || value);
      },
    });
  }
  const nativeTrackSetAttribute = HTMLTrackElement.prototype.setAttribute;
  if (typeof nativeTrackSetAttribute === "function") {
    HTMLTrackElement.prototype.setAttribute = function ultimateBlockerTrackSetAttribute(name, value) {
      if (String(name).toLowerCase() === "src") {
        const replacement = blockedReplacementUrl(value, "media", emptyTrackUrl);
        if (replacement) return nativeTrackSetAttribute.call(this, "src", replacement);
      }
      return nativeTrackSetAttribute.apply(this, arguments);
    };
    disguiseNativeFunction(HTMLTrackElement.prototype.setAttribute, nativeTrackSetAttribute, true);
  }

  function blockedStyleUrl(value) {
    return Boolean(value) && networkBlockRules(value, "GET", "style").length > 0;
  }

  const emptyStylesheetUrl = "data:text/css,";

  function linkResourceKind(node) {
    // href is also used by icons, manifests, canonical links, preconnect and
    // preload hints. Treating every link as a stylesheet can replace those
    // unrelated resources with empty CSS. Stylesheets are the common case, but
    // preload/modulepreload hints also disclose their destination type through
    // `as`; enforce the matching resource kind there instead of ignoring them.
    const rel = String(node.getAttribute?.("rel") || "").toLowerCase().split(/\s+/).filter(Boolean);
    if (!rel.length) return "";
    if (rel.includes("stylesheet")) return "style";
    if (rel.includes("prerender")) return "document";
    if (!rel.includes("preload") && !rel.includes("modulepreload") && !rel.includes("prefetch")) return "";
    const as = String(node.getAttribute?.("as") || "").toLowerCase();
    if (as === "style") return "style";
    if (as === "image") return "image";
    if (as === "script" || as === "worker" || (!as && rel.includes("modulepreload"))) return "script";
    if (as === "fetch") return "fetch";
    if (as === "audio" || as === "video" || as === "track") return "media";
    if (as === "document") return "subdocument";
    if (as === "embed" || as === "object") return "object";
    return "";
  }

  let cachedEmptyPreloadUrl = "";
  function emptyPreloadReplacementUrl() {
    if (!cachedEmptyPreloadUrl) cachedEmptyPreloadUrl = URL.createObjectURL(new Blob([""], { type: "text/plain" }));
    return cachedEmptyPreloadUrl;
  }

  function linkReplacementFallback(kind, href) {
    if (kind === "image") return transparentPixelUrl;
    if (kind === "style") return emptyStylesheetUrl;
    if (kind === "media") return () => noopMediaReplacementUrl(href);
    if (kind === "script") return () => typedRedirectReplacementUrl("noopjs", href, "script");
    if (kind === "fetch") return emptyPreloadReplacementUrl;
    return "about:blank";
  }

  function resourceHintLinkKind(node) {
    const rel = String(node.getAttribute?.("rel") || "").toLowerCase().split(/\s+/).filter(Boolean);
    // dns-prefetch, preconnect and untyped prefetch are performance hints. Removing
    // a blocked hint cannot break the destination resource itself, but prevents an otherwise
    // invisible DNS/TCP connection to a tracker before any fetch occurs.
    return rel.includes("dns-prefetch") || rel.includes("preconnect") || rel.includes("prefetch");
  }

  function blockedResourceHintUrl(value) {
    return Boolean(value) && (permissionNetworkDenied(value) || networkBlockRules(value, "GET", "eventsource").length > 0);
  }

  function prepareStyleNetworkBlock(node) {
    if (!(node instanceof HTMLLinkElement)) return;
    try {
      const kind = linkResourceKind(node);
      const href = node.getAttribute("href") || "";
      if (kind) {
        const replacement = href ? blockedReplacementUrl(href, kind, linkReplacementFallback(kind, href)) : "";
        if (replacement) node.setAttribute("href", replacement);
        const imageSrcset = node.getAttribute("imagesrcset") || "";
        const filteredSrcset = imageSrcset ? filteredImageSrcset(imageSrcset) : null;
        if (filteredSrcset !== null) node.setAttribute("imagesrcset", filteredSrcset);
      } else if (resourceHintLinkKind(node) && blockedResourceHintUrl(href)) {
        node.removeAttribute("href");
      }
    } catch (_) {}
  }

  const linkHrefDescriptor = Object.getOwnPropertyDescriptor(HTMLLinkElement.prototype, "href");
  const nativeLinkHrefSet = linkHrefDescriptor?.set;
  if (nativeLinkHrefSet && linkHrefDescriptor.configurable !== false) {
    Object.defineProperty(HTMLLinkElement.prototype, "href", {
      configurable: true,
      enumerable: linkHrefDescriptor.enumerable,
      get() { return linkHrefDescriptor.get.call(this); },
      set(value) {
        if (!linkResourceKind(this) && resourceHintLinkKind(this) && blockedResourceHintUrl(value)) return nativeLinkHrefSet.call(this, "");
        const kind = linkResourceKind(this);
        const replacement = kind
          ? blockedReplacementUrl(value, kind, linkReplacementFallback(kind, String(value || "")))
          : "";
        return nativeLinkHrefSet.call(this, replacement || value);
      },
    });
  }
  const nativeLinkSetAttribute = HTMLLinkElement.prototype.setAttribute;
  if (typeof nativeLinkSetAttribute === "function") {
    HTMLLinkElement.prototype.setAttribute = function ultimateBlockerLinkSetAttribute(name, value) {
      const lower = String(name).toLowerCase();
      if (lower === "href" && !linkResourceKind(this) && resourceHintLinkKind(this) && blockedResourceHintUrl(value)) {
        return nativeLinkSetAttribute.call(this, "href", "");
      }
      if (lower === "href" && linkResourceKind(this)) {
        const kind = linkResourceKind(this);
        const replacement = blockedReplacementUrl(value, kind, linkReplacementFallback(kind, String(value || "")));
        if (replacement) return nativeLinkSetAttribute.call(this, "href", replacement);
      }
      if (lower === "imagesrcset") {
        const filtered = filteredImageSrcset(value);
        if (filtered !== null) return nativeLinkSetAttribute.call(this, "imagesrcset", filtered);
      }
      const result = nativeLinkSetAttribute.apply(this, arguments);
      // Pages sometimes assign href before rel/as. Re-check when those decisive
      // attributes arrive, while the browser is still preparing the load.
      if (lower === "rel" || lower === "as") prepareStyleNetworkBlock(this);
      return result;
    };
    disguiseNativeFunction(HTMLLinkElement.prototype.setAttribute, nativeLinkSetAttribute, true);
  }

  for (const property of ["rel", "as"]) {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLLinkElement.prototype, property);
    const nativeSet = descriptor?.set;
    if (!nativeSet || descriptor.configurable === false) continue;
    Object.defineProperty(HTMLLinkElement.prototype, property, {
      configurable: true,
      enumerable: descriptor.enumerable,
      get() { return descriptor.get.call(this); },
      set(value) {
        nativeSet.call(this, value);
        prepareStyleNetworkBlock(this);
      },
    });
  }

  const linkImageSrcsetDescriptor = Object.getOwnPropertyDescriptor(HTMLLinkElement.prototype, "imageSrcset");
  if (linkImageSrcsetDescriptor?.set && linkImageSrcsetDescriptor.configurable !== false) {
    Object.defineProperty(HTMLLinkElement.prototype, "imageSrcset", {
      configurable: true,
      enumerable: linkImageSrcsetDescriptor.enumerable,
      get() { return linkImageSrcsetDescriptor.get.call(this); },
      set(value) {
        const filtered = filteredImageSrcset(value);
        linkImageSrcsetDescriptor.set.call(this, filtered === null ? value : filtered);
      },
    });
  }

  function blockedObjectUrl(value) {
    return Boolean(value) && networkBlockRules(value, "GET", "object").length > 0;
  }

  function prepareObjectNetworkBlock(node) {
    const isObject = node instanceof HTMLObjectElement;
    const isEmbed = node instanceof HTMLEmbedElement;
    if (!isObject && !isEmbed) return;
    try {
      const attr = isObject ? "data" : "src";
      const value = node.getAttribute(attr) || "";
      const replacement = value ? blockedReplacementUrl(value, "object", "about:blank") : "";
      if (replacement) node.setAttribute(attr, replacement);
    } catch (_) {}
  }

  function hookObjectUrlProperty(prototype, property) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, property);
    const nativeSet = descriptor?.set;
    if (!nativeSet || descriptor.configurable === false) return;
    Object.defineProperty(prototype, property, {
      configurable: true,
      enumerable: descriptor.enumerable,
      get() { return descriptor.get.call(this); },
      set(value) {
        const replacement = blockedReplacementUrl(value, "object", "about:blank");
        return nativeSet.call(this, replacement || value);
      },
    });
  }
  hookObjectUrlProperty(HTMLObjectElement.prototype, "data");
  hookObjectUrlProperty(HTMLEmbedElement.prototype, "src");
  for (const [prototype, attribute] of [[HTMLObjectElement.prototype, "data"], [HTMLEmbedElement.prototype, "src"]]) {
    const nativeSetAttribute = prototype.setAttribute;
    if (typeof nativeSetAttribute !== "function") continue;
    prototype.setAttribute = function ultimateBlockerObjectSetAttribute(name, value) {
      if (String(name).toLowerCase() === attribute) {
        const replacement = blockedReplacementUrl(value, "object", "about:blank");
        if (replacement) return nativeSetAttribute.call(this, attribute, replacement);
      }
      return nativeSetAttribute.apply(this, arguments);
    };
    disguiseNativeFunction(prototype.setAttribute, nativeSetAttribute, true);
  }

  function blockedIframeUrl(value) {
    return Boolean(value) && networkBlockRules(value, "GET", "subdocument").length > 0;
  }

  const frameElementPrototypes = [HTMLIFrameElement.prototype];
  if (typeof HTMLFrameElement !== "undefined") frameElementPrototypes.push(HTMLFrameElement.prototype);
  function isFrameElement(node) {
    return frameElementPrototypes.some((prototype) => node instanceof prototype.constructor);
  }

  const popupInfrastructureFrameChecks = new WeakSet();

  function popupInfrastructureUrl(value) {
    try {
      const url = new URL(String(value || ""), location.href);
      return /^https?:$/.test(url.protocol) && popupInfrastructureHostMatches(url.hostname);
    } catch (_) {
      return false;
    }
  }

  function popupInfrastructureBlockedUrl(value, kind) {
    return popupInfrastructureUrl(value) && networkBlockRules(value, "GET", kind).some((entry) => entry.popupInfrastructure);
  }

  function frameStillHasInitialEmptyDocument(node) {
    try {
      const frameDocument = node.contentDocument;
      if (!frameDocument || frameDocument.URL !== "about:blank") return false;
      const body = frameDocument.body;
      return !body || (!(body.textContent || "").trim() && !body.children.length);
    } catch (_) {
      return false;
    }
  }

  function collapsePopupInfrastructureElementShell(node) {
    try { node.style.setProperty("display", "none", "important"); } catch (_) {}
    try { collapseBlockedResourceShell(node); } catch (_) {}
    // These hosts are unscoped popup/ad infrastructure, so even a successful or
    // cached load is still an ad embed. Hide its immediate compact placeholder as
    // well; otherwise a 300x250/under-player blank space remains when the Cosmetic
    // blocker extension is disabled or the selector arrives too late.
    let current = node.parentElement;
    for (let depth = 0; current && depth < 2; depth += 1, current = current.parentElement) {
      try {
        if (current.querySelector("video,audio,canvas,select,input,textarea")) continue;
        if (current.children.length > 3 || (current.textContent || "").trim().length > 40) continue;
        const rect = current.getBoundingClientRect();
        if (rect.width > 1100 || rect.height > 500) continue;
        current.style.setProperty("display", "none", "important");
        break;
      } catch (_) {}
    }
  }

  function schedulePopupInfrastructureFrameShellCheck(node) {
    if (!isFrameElement(node) || popupInfrastructureFrameChecks.has(node)) return;
    const src = node.getAttribute("src") || "";
    if (!popupInfrastructureBlockedUrl(src, "subdocument")) return;
    popupInfrastructureFrameChecks.add(node);
    collapsePopupInfrastructureElementShell(node);
    // Popup-infrastructure iframes blocked by Safari often fire neither error
    // nor load in WebKit. Their browsing context remains the initial empty
    // about:blank document, while a successfully loaded cross-origin document
    // is inaccessible from the opener page. The compact host list is limited
    // to unscoped popup-ad hosts, so a delayed empty-document check is a
    // strong signal rather than a generic slow-frame heuristic.
    setTimeout(() => {
      try {
        if (!node.isConnected || !frameStillHasInitialEmptyDocument(node)) return;
        collapseBlockedResourceShell(node, true);
      } catch (_) {}
    }, 1800);
  }

  function prepareIframeNetworkBlock(node) {
    if (!isFrameElement(node)) return;
    try {
      if (blockedResourceElements.has(node)) collapseBlockedResourceShell(node);
      const src = node.getAttribute("src") || "";
      schedulePopupInfrastructureFrameShellCheck(node);
      const srcRules = src ? networkBlockRules(src, "GET", "subdocument") : [];
      const replacement = src ? blockedReplacementUrl(src, "subdocument", "about:blank", srcRules) : "";
      if (replacement) {
        node.setAttribute("src", replacement);
        if (srcRules.length) {
          blockedResourceElements.add(node);
          collapseBlockedResourceShell(node);
        }
      }
    } catch (_) {}
  }

  for (const prototype of frameElementPrototypes) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, "src");
    const nativeSet = descriptor?.set;
    if (nativeSet && descriptor.configurable !== false) {
      Object.defineProperty(prototype, "src", {
        configurable: true,
        enumerable: descriptor.enumerable,
        get() { return descriptor.get.call(this); },
        set(value) {
          const rules = networkBlockRules(value, "GET", "subdocument");
          const replacement = blockedReplacementUrl(value, "subdocument", "about:blank", rules);
          if (replacement && rules.length) {
            blockedResourceElements.add(this);
            collapseBlockedResourceShell(this);
          }
          const result = nativeSet.call(this, replacement || value);
          schedulePopupInfrastructureFrameShellCheck(this);
          return result;
        },
      });
    }
    const nativeSetAttribute = prototype.setAttribute;
    if (typeof nativeSetAttribute === "function") {
      prototype.setAttribute = function ultimateBlockerFrameSetAttribute(name, value) {
        const lower = String(name).toLowerCase();
        let result;
        if (lower === "src") {
          const rules = networkBlockRules(value, "GET", "subdocument");
          const replacement = blockedReplacementUrl(value, "subdocument", "about:blank", rules);
          if (replacement) {
            if (rules.length) {
              blockedResourceElements.add(this);
              collapseBlockedResourceShell(this);
            }
            result = nativeSetAttribute.call(this, "src", replacement);
          } else {
            result = nativeSetAttribute.apply(this, arguments);
          }
          schedulePopupInfrastructureFrameShellCheck(this);
          return result;
        }
        return nativeSetAttribute.apply(this, arguments);
      };
      disguiseNativeFunction(prototype.setAttribute, nativeSetAttribute, true);
    }
  }

  function prepareMediaNetworkBlock(node) {
    try {
      const mediaUrl = node.getAttribute("src") || "";
      const mediaReplacement = mediaUrl ? blockedReplacementUrl(mediaUrl, "media", () => noopMediaReplacementUrl(mediaUrl)) : "";
      if ((node instanceof HTMLMediaElement || node instanceof HTMLSourceElement) && mediaReplacement) {
        node.setAttribute("src", mediaReplacement);
      }
      if (node instanceof HTMLSourceElement) {
        const filtered = filteredImageSrcset(node.getAttribute("srcset") || "");
        if (filtered !== null && nativeSourceSrcsetSet) nativeSourceSrcsetSet.call(node, filtered);
      }
    } catch (_) {}
  }

  const videoPosterDescriptor = Object.getOwnPropertyDescriptor(HTMLVideoElement.prototype, "poster");
  if (videoPosterDescriptor?.set && videoPosterDescriptor.configurable !== false) {
    const nativePosterSet = videoPosterDescriptor.set;
    Object.defineProperty(HTMLVideoElement.prototype, "poster", {
      configurable: true,
      enumerable: videoPosterDescriptor.enumerable,
      get() { return videoPosterDescriptor.get.call(this); },
      set(value) {
        const replacement = blockedReplacementUrl(value, "image", transparentPixelUrl);
        return nativePosterSet.call(this, replacement || value);
      },
    });
  }

  const replaceRulesData = removeparamRules.replace || { entries: [] };

  function responseReplaceRules(value, method = "GET", kind = "fetch") {
    let url;
    try {
      url = new URL(value, location.href);
    } catch (_) {
      return [];
    }
    if (!/^https?:$/.test(url.protocol)) return [];
    const targetHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const upperMethod = String(method || "GET").toUpperCase();
    const found = [];
    for (const entry of replaceRulesData.entries || []) {
      if ((entry.methods || []).length && !entry.methods.includes(upperMethod)) continue;
      if ((entry.types || []).length && !entry.types.includes(kind)) continue;
      if (!uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) continue;
      const targetRegex = compiledTargetRegex(entry);
      if (!targetRegex) continue;
      targetRegex.lastIndex = 0;
      if (targetRegex.test(url.href)) found.push(entry);
    }
    return found;
  }

  function applyResponseReplacement(text, entries) {
    let out = text;
    for (const entry of entries || []) {
      const regex = compiledUrtransformRegex(entry);
      if (!regex) continue;
      regex.lastIndex = 0;
      if (!regex.test(out)) continue;
      regex.lastIndex = 0;
      out = out.replace(regex, entry.replacement || "");
    }
    return out;
  }

  async function filterPlaylistResponse(response, url, method = "GET") {
    if (!response || !response.ok) return response;
    const replaceRules = responseReplaceRules(url, method);
    const playlist = inspectsPlaylist(url, response.headers.get("content-type"));
    const xmlCandidate = shouldInspectAdXml(url, response.headers.get("content-type"));
    const jsonCandidate = shouldInspectAdJson(url, response.headers.get("content-type"));
    if (!replaceRules.length && !playlist && !xmlCandidate && !jsonCandidate) return response;
    let text;
    try {
      text = await response.clone().text();
    } catch (_) {
      return response;
    }
    if (text.length > 4 * 1024 * 1024) return response;
    const adXml = adXmlKindFromText(text);
    // Manifests on minor sites are often served from extensionless PHP/player
    // endpoints with generic XML types. Once a response was already selected
    // for inspection, trust the document body as well as URL/MIME hints.
    const bodyLooksPlaylist = /^\uFEFF?\s*#EXTM3U/i.test(text)
      || /^\uFEFF?\s*(?:<\?xml[\s\S]*?\?>)?\s*<MPD\b/i.test(text);
    const inspectAsPlaylist = playlist || (!adXml && xmlCandidate && bodyLooksPlaylist);
    const scrubbedJson = adXml ? null : scrubJsonAdPayload(text, url);
    const replaced = applyResponseReplacement(scrubbedJson || text, replaceRules);
    const cleaned = adXml ? emptyXml(adXml.kind, adXml.version) : inspectAsPlaylist ? scrubPlaylist(replaced, url) : replaced;
    if (cleaned === text) return response;
    const headers = new Headers(response.headers);
    headers.delete("content-length");
    headers.delete("content-encoding");
    if (adXml) headers.set("content-type", "application/xml");
    // Players disagree about whether a constructed Response exposes a usable
    // final URL. Make both HLS and DASH references absolute so rewritten
    // manifests keep working even when response.url cannot be shadowed.
    const finalText = cleaned.includes("#EXTM3U")
      ? absolutizeHls(cleaned, response.url || absolutePageUrl(url))
      : cleaned.includes("<MPD")
        ? absolutizeMpdUrls(cleaned, response.url || absolutePageUrl(url))
        : cleaned;
    const replacement = new Response(finalText, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
    // A constructed Response normally exposes an empty `url`. hls.js and DASH
    // players use that field to resolve relative segment URLs, so shadow it
    // with the original final response URL when the platform permits it.
    return shadowResponseUrl(replacement, response.url || absolutePageUrl(url));
  }

  function requestUrl(input) {
    if (typeof input === "string") return input;
    if (input && typeof input.url === "string") return input.url;
    if (input && typeof input.href === "string") return input.href;
    return input == null ? "" : String(input);
  }

  const nativeFetch = window.fetch;
  if (typeof nativeFetch === "function") {
    window.fetch = disguiseNativeFunction(new Proxy(nativeFetch, {
      apply(target, thisArg, args) {
        let url = requestUrl(args[0]);
        const method = args[1]?.method || (typeof args[0] === "object" ? args[0]?.method : "") || "GET";
        const blockedFetchRules = networkBlockRules(url, method, "fetch");
        if (permissionNetworkDenied(url) || methodBlockRules(url, method, "fetch").length || blockedFetchRules.length) {
          const replacementResource = blockedFetchRules.length
            ? preferredRedirectEntry(networkRedirectRules(url, method, "fetch"))?.replacement || ""
            : "";
          const blockedXmlKind = adXmlKind(url);
          const payload = replacementResource
            ? redirectReplacementPayload(replacementResource, url)
            : blockedXmlKind
              ? { body: emptyXml(blockedXmlKind, vastVersion(url)), type: "application/xml" }
              : { body: "", type: "text/plain" };
          return Promise.resolve(shadowResponseUrl(new Response(payload.body, {
            status: 200,
            headers: { "Content-Type": payload.type },
          }), absolutePageUrl(url)));
        }
        const rewritten = sanitizedSubresourceUrl(url, "fetch");
        if (rewritten && rewritten !== absolutePageUrl(url)) {
          args = [...args];
          if (typeof args[0] === "string" || args[0] instanceof URL) {
            args[0] = rewritten;
          } else {
            try { args[0] = new Request(rewritten, args[0]); } catch (_) {}
          }
          url = rewritten;
        }
        const kind = adXmlKind(url);
        if (kind) {
          return Promise.resolve(shadowResponseUrl(new Response(emptyXml(kind, vastVersion(url)), {
            status: 200,
            headers: { "Content-Type": "application/xml" },
          }), absolutePageUrl(url)));
        }
        const headerRules = headerBlockRules(url, method, "fetch");
        const conditionalRedirect = preferredRedirectEntry(networkRedirectRules(url, method, "fetch").filter((entry) => entry.conditional));
        const request = Promise.resolve(Reflect.apply(target, thisArg, args)).catch((error) => {
          // redirect-rule is conditional and cannot be known until Safari's
          // static blocker (or another hard block) makes the real request
          // fail. Once that happened, expose the intended successful empty
          // resource instead of a network error. Non-blocked requests are
          // still sent normally above.
          if (!conditionalRedirect) throw error;
          const payload = redirectReplacementPayload(conditionalRedirect.replacement, url);
          return shadowResponseUrl(new Response(payload.body, {
            status: 200,
            headers: { "Content-Type": payload.type },
          }), absolutePageUrl(url));
        });
        return request.then((response) => {
          if (responseHeaderMatches(headerRules, response.headers)) {
            return shadowResponseUrl(new Response("", {
              status: 200,
              headers: { "Content-Type": "text/plain" },
            }), absolutePageUrl(url));
          }
          return filterPlaylistResponse(response, url, method);
        });
      },
    }), nativeFetch);
  }


  const headerBlockData = removeparamRules.headerBlock || { entries: [], exceptions: [] };
  const headerValueRegexCache = new Map();

  function headerValueRegex(entry) {
    const value = entry.value || "";
    if (!value.startsWith("/")) return null;
    const last = value.lastIndexOf("/");
    if (last <= 0) return null;
    const key = value;
    if (!headerValueRegexCache.has(key)) {
      try {
        headerValueRegexCache.set(key, new RegExp(value.slice(1, last), value.slice(last + 1) || ""));
      } catch (_) {
        headerValueRegexCache.set(key, null);
      }
    }
    return headerValueRegexCache.get(key);
  }

  function headerBlockMatches(list, value, method, kind) {
    let url;
    try { url = new URL(value, location.href); } catch (_) { return []; }
    if (!/^https?:$/.test(url.protocol)) return [];
    const targetHost = url.hostname.toLowerCase().replace(/\.$/, "");
    const upperMethod = String(method || "GET").toUpperCase();
    const out = [];
    for (const entry of list || []) {
      if ((entry.methods || []).length && !entry.methods.includes(upperMethod)) continue;
      if ((entry.types || []).length && !entry.types.includes(kind)) continue;
      if (!uritransformScopeMatches(entry, targetHost) || !partyMatches(entry, targetHost)) continue;
      const targetRegex = compiledTargetRegex(entry);
      if (!targetRegex) continue;
      targetRegex.lastIndex = 0;
      if (targetRegex.test(url.href)) out.push(entry);
    }
    return out;
  }

  function headerBlockRules(value, method, kind) {
    if (headerBlockMatches(headerBlockData.exceptions, value, method, kind).length) return [];
    return headerBlockMatches(headerBlockData.entries, value, method, kind);
  }

  function headerPlainPatternRegex(value) {
    const key = "plain\n" + value;
    if (!headerValueRegexCache.has(key)) {
      let source = "";
      const specials = "\\^$.|()[]{}+";
      for (let index = 0; index < value.length; index += 1) {
        const ch = value[index];
        if (ch === "\\" && index + 1 < value.length && "*?".includes(value[index + 1])) {
          source += "\\" + value[index + 1];
          index += 1;
        } else if (ch === "*") {
          source += ".*";
        } else if (ch === "?") {
          source += ".?";
        } else if (specials.includes(ch)) {
          source += "\\" + ch;
        } else {
          source += ch;
        }
      }
      try {
        headerValueRegexCache.set(key, new RegExp(source, "i"));
      } catch (_) {
        headerValueRegexCache.set(key, null);
      }
    }
    return headerValueRegexCache.get(key);
  }

  function responseHeaderMatches(entries, headers) {
    for (const entry of entries || []) {
      let value = null;
      try { value = headers?.get(entry.header); } catch (_) {}
      if (value === null || value === undefined) {
        if (entry.not) return true;
        continue;
      }
      const expected = entry.value || "";
      if (!expected) {
        if (!entry.not) return true;
        continue;
      }
      const regex = headerValueRegex(entry) || headerPlainPatternRegex(expected);
      let matched = false;
      if (regex) {
        regex.lastIndex = 0;
        matched = regex.test(value);
      }
      if (matched !== Boolean(entry.not)) return true;
    }
    return false;
  }


  function scriptReplaceRules(value) {
    return responseReplaceRules(value, "GET", "script");
  }

  function adInventoryConfigKey(key) {
    const text = String(key || "");
    return /^(?:ads?|adverts?|advertising(?:[-_]?config|[-_]?settings|[-_]?options)?|ad[-_]?schedule|ads?[-_]?config|ad[-_]?settings|ad[-_]?options|ad[-_]?breaks?|commercials?|prerolls?|midrolls?|postrolls?|ima|ima[-_]?config|ima[-_]?settings|ima[-_]?ad[-_]?tag[-_]?url|vast|vast[-_]?config|vast[-_]?settings|vast[-_]?url|vast[-_]?tag(?:[-_]?url)?|vmap|vmap[-_]?config|vmap[-_]?settings|vmap[-_]?url|ad[-_]?tag(?:[-_]?url)?|ad[-_]?url)$/i.test(text);
  }

  function scrubFlowplayerOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
  }

  const flowplayerFactoryPatches = new WeakMap();
  function patchFlowplayerFactory(factory) {
    if (typeof factory !== "function") return factory;
    const existingPatch = flowplayerFactoryPatches.get(factory);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(factory, {
        apply(target, thisArg, args) {
          try { scrubFlowplayerOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
      flowplayerFactoryPatches.set(factory, proxied);
      flowplayerFactoryPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return factory;
    }
  }

  let flowplayerShieldInstalled = false;
  let flowplayerHadOwnValue = false;
  let flowplayerCurrent;
  function ultimateFlowplayerLoadingShim() {}
  function installFlowplayerAdvertisingShield() {
    if (flowplayerShieldInstalled) return;
    flowplayerShieldInstalled = true;
    flowplayerCurrent = window.flowplayer;
    const existing = Object.getOwnPropertyDescriptor(window, "flowplayer");
    flowplayerHadOwnValue = !!existing;
    if (existing && existing.configurable === false) {
      try { window.flowplayer = patchFlowplayerFactory(flowplayerCurrent); } catch (_) {}
      return;
    }
    // Flowplayer's own plugin bootstrap checks `"flowplayer" in window`. If the
    // property exists but reads undefined, the released player aborts before it
    // can assign its real factory. While the library script is loading, expose
    // a callable shim; its bootstrap calls it harmlessly, then the outer UMD
    // assignment replaces it with the real factory through the setter below.
    if (!flowplayerCurrent) flowplayerCurrent = ultimateFlowplayerLoadingShim;
    try {
      Object.defineProperty(window, "flowplayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return flowplayerCurrent;
        },
        set(value) {
          flowplayerCurrent = patchFlowplayerFactory(value);
        },
      });
      if (flowplayerCurrent !== ultimateFlowplayerLoadingShim) window.flowplayer = flowplayerCurrent;
    } catch (_) {}
  }

  function preparePlayerLibraryScript(node) {
    if (!(node instanceof HTMLScriptElement)) return;
    let src = "";
    try { src = node.src || node.getAttribute("src") || ""; } catch (_) {}
    if (/(?:^|[/_.-])flowplayer(?:\.min|\.async|\.esm)?\.js(?:[?#]|$)/i.test(src)) {
      installFlowplayerAdvertisingShield();
      node.addEventListener?.("error", () => {
        if (!flowplayerHadOwnValue && flowplayerCurrent === ultimateFlowplayerLoadingShim) {
          try { delete window.flowplayer; } catch (_) {}
          // A later retry must be able to install the loading shim again;
          // otherwise the hook would stay permanently disabled after one
          // blocked or failed player download.
          flowplayerShieldInstalled = false;
          flowplayerCurrent = undefined;
        }
      }, { once: true });
    }
  }

  // `$replace` normally rewrites script bytes before the parser sees them.
  // Safari cannot intercept parser-created script requests, but most hostile
  // video/ad scripts are inserted dynamically. For those, hold back the src,
  // fetch the same bytes when CORS permits, apply the curated replacement, and
  // execute a same-origin blob. Every failure restores the original script URL.
  const scriptRewriteStates = new WeakMap();
  const noopScriptCompletionArmed = new WeakMap();
  const scriptSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, "src");
  const nativeScriptSrcSet = scriptSrcDescriptor?.set;
  const nativeScriptSrcGet = scriptSrcDescriptor?.get;

  function cleanedScriptSubresourceUrl(value) {
    const cleaned = sanitizedSubresourceUrl(value, "script");
    return cleaned && cleaned !== absolutePageUrl(value) ? cleaned : "";
  }

  function scriptRewriteStateFor(node, value) {
    const url = absolutePageUrl(value);
    if (!/^https?:/.test(url)) return null;
    const rules = scriptReplaceRules(url);
    const allHeaderRules = headerBlockRules(url, "GET", "script");
    // Generic random-domain header rules otherwise match ordinary CDN hostnames
    // too. Preflighting those parser-created player scripts changes defer into
    // async execution and can race page initialization before the header check
    // even fails. Keep preflight for host-specific header rules, where the cost
    // is confined to the intended service.
    const headerRules = allHeaderRules.filter((entry) => /[a-z0-9][a-z0-9-]{1,}\\[.][a-z0-9][a-z0-9-]{1,}/i.test(String(entry?.target || "")));
    const blockedRules = networkBlockRules(url, "GET", "script");
    const popupInfrastructure = popupInfrastructureUrl(url) && blockedRules.some((entry) => entry.popupInfrastructure);
    const blocked = blockedRules.length > 0 || popupInfrastructure;
    if (!rules.length && !headerRules.length && !blocked) return null;
    const redirectReplacement = preferredRedirectEntry(networkRedirectRules(url, "GET", "script"))?.replacement || "";
    const replacement = popupInfrastructure ? redirectReplacement || "noopjs" : redirectReplacement;
    const orderedDefer = node?.hasAttribute?.("defer") && !node?.hasAttribute?.("async");
    return { url, original: String(value), rules, headerRules, blocked, replacement, popupInfrastructure, orderedDefer, started: false, running: false, finished: false };
  }

  function restoreScriptExecutionOrder(node, state) {
    if (!state?.orderedDefer) return;
    // Removing and restoring a parser script's src makes its force-async flag
    // visible through `.async`. Explicitly clearing it preserves the original
    // defer ordering so deferred player libraries still run before
    // DOMContentLoaded instead of racing the page's inline bootstrap.
    try { node.async = false; } catch (_) {}
  }

  function restoreScriptNode(node, state) {
    if (!state || state.finished) return;
    state.finished = true;
    restoreScriptExecutionOrder(node, state);
    try { nativeScriptSrcSet.call(node, state.original); } catch (_) {}
  }

  function installPopupInfrastructureScriptSurrogate(value) {
    try {
      const url = new URL(String(value || ""), location.href);
      if (!popupInfrastructureUrl(url)) return;
      const path = url.pathname.toLowerCase();
      if (popupInfrastructureHostMatches(url.hostname) && url.hostname.endsWith("myavlive.com") && path.endsWith("/widgets/spot/lib.js") && typeof window.StripchatSpot === "undefined") {
        // The inpage loader polls forever when this library never installs its
        // constructor. A successful no-op API preserves the page's completion
        // path without mounting the advertisement.
        window.StripchatSpot = class {
          constructor() {}
          mount() { return this; }
          unmount() {}
          close() {}
          destroy() {}
        };
      }
    } catch (_) {}
  }

  async function rewriteScriptNode(node, state) {
    if (state.running || state.finished) return;
    state.running = true;
    const finishAsFailedLoad = () => {
      state.finished = true;
      state.failedWithoutNativeSrc = true;
      // A real network-level block produces an error event. Mirror that event
      // so player loaders and fallback code do not wait forever for a script
      // that was intentionally never requested.
      queueMicrotask(() => {
        try { node.dispatchEvent(new Event("error")); } catch (_) {}
      });
    };
    if (state.blocked) {
      if (state.popupInfrastructure) installPopupInfrastructureScriptSurrogate(state.url);
      const surrogate = surrogateForRedirectResource(state.replacement);
      if (surrogate) {
        // A JavaScript redirect resource is a successful neutered response, not
        // a network failure. Install the equivalent API before the substitute
        // empty script completes so player/ad loaders do not enter their error
        // fallback path.
        invokeMainScriptlet(surrogate.name, surrogate.args);
      }
      if (surrogate || /^(?:noopjs|noop\.js|none|empty|noop\.txt|nooptext)$/i.test(String(state.replacement || ""))) {
        state.finished = true;
        if (noopScriptCompletionArmed.get(node) === state.url) return;
        noopScriptCompletionArmed.set(node, state.url);
        const blobUrl = redirectReplacementUrl("noopjs", state.url);
        node.addEventListener("load", () => URL.revokeObjectURL(blobUrl), { once: true });
        node.addEventListener("error", () => URL.revokeObjectURL(blobUrl), { once: true });
        restoreScriptExecutionOrder(node, state);
        try { nativeScriptSrcSet.call(node, blobUrl); } catch (_) {}
        return;
      }
      finishAsFailedLoad();
      return;
    }
    try {
      if (/^module$/i.test((node.type || "").trim())) throw new Error("module");
      const credentials = node.crossOrigin === "use-credentials" ? "include" : node.crossOrigin ? "omit" : "same-origin";
      const response = await nativeFetch(state.url, { credentials, cache: "default" });
      if (!response?.ok) throw new Error("fetch");
      if (responseHeaderMatches(state.headerRules, response.headers)) {
        try { response.body?.cancel?.(); } catch (_) {}
        finishAsFailedLoad();
        return;
      }
      if (!state.rules.length) throw new Error("header-only");
      const originalText = await response.text();
      if (originalText.length > 8 * 1024 * 1024) throw new Error("size");
      const rewritten = applyResponseReplacement(originalText, state.rules);
      if (rewritten === originalText) throw new Error("unchanged");
      const type = response.headers.get("content-type") || "text/javascript";
      const blobUrl = URL.createObjectURL(new Blob([rewritten], { type }));
      state.finished = true;
      node.addEventListener("load", () => URL.revokeObjectURL(blobUrl), { once: true });
      node.addEventListener("error", () => URL.revokeObjectURL(blobUrl), { once: true });
      restoreScriptExecutionOrder(node, state);
      nativeScriptSrcSet.call(node, blobUrl);
    } catch (_) {
      restoreScriptNode(node, state);
    }
  }

  function prepareScriptRewrite(node) {
    preparePlayerLibraryScript(node);
    if (!(node instanceof HTMLScriptElement) || typeof nativeFetch !== "function" || !nativeScriptSrcSet) return;
    let state = scriptRewriteStates.get(node);
    if (!state) {
      let current = "";
      try { current = nativeScriptSrcGet?.call(node) || node.getAttribute("src") || ""; } catch (_) {}
      state = scriptRewriteStateFor(node, current);
      if (!state) {
        const cleaned = cleanedScriptSubresourceUrl(current);
        if (cleaned) {
          try { nativeScriptSrcSet.call(node, cleaned); } catch (_) {}
        }
        return;
      }
      scriptRewriteStates.set(node, state);
    }
    if (state.popupInfrastructure) collapsePopupInfrastructureElementShell(node);
    if (state.started || state.finished) return;
    state.started = true;
    try { node.removeAttribute("src"); } catch (_) {}
    queueMicrotask(() => rewriteScriptNode(node, state));
  }

  if (nativeScriptSrcSet && scriptSrcDescriptor.configurable !== false) {
    Object.defineProperty(HTMLScriptElement.prototype, "src", {
      configurable: true,
      enumerable: scriptSrcDescriptor.enumerable,
      get() {
        const state = scriptRewriteStates.get(this);
        const nativeValue = nativeScriptSrcGet ? nativeScriptSrcGet.call(this) : "";
        // A redirected or rewritten script should remain indistinguishable from
        // the original request. Browsers expose the pre-redirect script URL, not
        // the internal blob URL used to execute the substitute bytes.
        return state ? absolutePageUrl(state.original) : nativeValue;
      },
      set(value) {
        const state = scriptRewriteStateFor(this, value);
        if (state) {
          scriptRewriteStates.set(this, state);
          if (state.popupInfrastructure) collapsePopupInfrastructureElementShell(this);
          if (this.isConnected) {
            state.started = true;
            queueMicrotask(() => rewriteScriptNode(this, state));
            return;
          }
        } else {
          scriptRewriteStates.delete(this);
        }
        nativeScriptSrcSet.call(this, state ? value : cleanedScriptSubresourceUrl(value) || value);
      },
    });
    disguiseReplacedAccessors(HTMLScriptElement.prototype, "src", scriptSrcDescriptor);

    const hookInsertion = (object, name, collect) => {
      const original = object?.[name];
      if (typeof original !== "function") return;
      try {
        object[name] = new Proxy(original, {
          apply(target, thisArg, args) {
            try { collect(args); } catch (_) {}
            return Reflect.apply(target, thisArg, args);
          },
        });
        disguiseNativeFunction(object[name], original);
      } catch (_) {}
    };
    hookInsertion(Node.prototype, "appendChild", (args) => scanScripts(args[0]));
    hookInsertion(Node.prototype, "insertBefore", (args) => scanScripts(args[0]));
    hookInsertion(Node.prototype, "replaceChild", (args) => scanScripts(args[0]));
    for (const name of ["append", "prepend", "before", "after", "replaceWith"]) {
      hookInsertion(Element.prototype, name, (args) => {
        for (const item of args) scanScripts(item);
      });
    }
    hookInsertion(Element.prototype, "insertAdjacentElement", (args) => scanScripts(args[1]));

    const nativeSetAttribute = Element.prototype.setAttribute;
    if (typeof nativeSetAttribute === "function") {
      Element.prototype.setAttribute = function ultimateBlockerScriptSetAttribute(name, value) {
        if (this instanceof HTMLScriptElement && String(name).toLowerCase() === "src") {
          const state = scriptRewriteStateFor(this, value);
          if (state) {
            scriptRewriteStates.set(this, state);
            if (state.popupInfrastructure) collapsePopupInfrastructureElementShell(this);
            if (this.isConnected) {
              state.started = true;
              queueMicrotask(() => rewriteScriptNode(this, state));
              return undefined;
            }
          } else {
            scriptRewriteStates.delete(this);
            const cleaned = cleanedScriptSubresourceUrl(value);
            if (cleaned) return nativeSetAttribute.call(this, name, cleaned);
          }
        }
        return nativeSetAttribute.apply(this, arguments);
      };
      disguiseNativeFunction(Element.prototype.setAttribute, nativeSetAttribute, true);
    }

  }

  function filteredPingAttribute(value) {
    const text = String(value || "");
    if (!text.trim()) return null;
    let changed = false;
    const kept = [];
    for (const url of text.split(/\s+/).filter(Boolean)) {
      // HTML hyperlink auditing pings are POST requests made outside fetch/XHR.
      // They cannot be redirected usefully, so remove regex-blocked ping targets
      // from the attribute before the browser queues them.
      if (networkBlockRules(url, "POST", "ping").length || permissionNetworkDenied(url) || methodBlockRules(url, "POST", "ping").length) {
        changed = true;
        continue;
      }
      kept.push(url);
    }
    return changed ? kept.join(" ") : null;
  }

  function isPingElement(node) {
    return node instanceof HTMLAnchorElement
      || (typeof HTMLAreaElement !== "undefined" && node instanceof HTMLAreaElement);
  }

  function preparePingNetworkBlock(node) {
    if (!isPingElement(node)) return;
    try {
      const filtered = filteredPingAttribute(node.getAttribute("ping") || "");
      if (filtered !== null) node.setAttribute("ping", filtered);
    } catch (_) {}
  }

  for (const prototype of [HTMLAnchorElement.prototype, typeof HTMLAreaElement !== "undefined" ? HTMLAreaElement.prototype : null]) {
    if (!prototype) continue;
    const descriptor = Object.getOwnPropertyDescriptor(prototype, "ping");
    if (descriptor?.set && descriptor.configurable !== false) {
      Object.defineProperty(prototype, "ping", {
        configurable: true,
        enumerable: descriptor.enumerable,
        get() { return descriptor.get.call(this); },
        set(value) {
          const filtered = filteredPingAttribute(value);
          descriptor.set.call(this, filtered === null ? value : filtered);
        },
      });
    }
    const nativeSetAttribute = prototype.setAttribute;
    if (typeof nativeSetAttribute === "function") {
      prototype.setAttribute = function ultimateBlockerPingSetAttribute(name, value) {
        if (String(name).toLowerCase() === "ping") {
          const filtered = filteredPingAttribute(value);
          if (filtered !== null) return nativeSetAttribute.call(this, "ping", filtered);
        }
        return nativeSetAttribute.apply(this, arguments);
      };
      disguiseNativeFunction(prototype.setAttribute, nativeSetAttribute, true);
    }
  }

  function metaRefreshTarget(node) {
    if (!(node instanceof HTMLMetaElement) || String(node.getAttribute("http-equiv") || "").toLowerCase() !== "refresh") return "";
    const content = String(node.getAttribute("content") || "");
    const match = /(?:^|;)\s*url\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;]*))\s*;?\s*$/i.exec(content);
    return match ? String(match[1] || match[2] || match[3] || "").trim() : "";
  }

  function prepareMetaRefreshBlock(node) {
    const target = metaRefreshTarget(node);
    if (!target) return;
    try {
      const cleaned = sanitizedNavigationUrl(target, location.href);
      if (blockedDocumentNavigationUrl(cleaned || target, "GET")) {
        node.removeAttribute("content");
        return;
      }
      if (cleaned && cleaned !== target) {
        const content = String(node.getAttribute("content") || "");
        const updated = content.replace(target, cleaned);
        if (updated !== content) node.setAttribute("content", updated);
      }
    } catch (_) {}
  }

  const nativeMetaSetAttribute = HTMLMetaElement.prototype.setAttribute;
  if (typeof nativeMetaSetAttribute === "function") {
    HTMLMetaElement.prototype.setAttribute = function ultimateBlockerMetaSetAttribute(name, value) {
      const result = nativeMetaSetAttribute.apply(this, arguments);
      const lower = String(name).toLowerCase();
      if (lower === "content" || lower === "http-equiv") prepareMetaRefreshBlock(this);
      return result;
    };
    disguiseNativeFunction(HTMLMetaElement.prototype.setAttribute, nativeMetaSetAttribute, true);
  }
  for (const property of ["content", "httpEquiv"]) {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLMetaElement.prototype, property);
    if (!descriptor?.set || descriptor.configurable === false) continue;
    Object.defineProperty(HTMLMetaElement.prototype, property, {
      configurable: true,
      enumerable: descriptor.enumerable,
      get() { return descriptor.get.call(this); },
      set(value) {
        descriptor.set.call(this, value);
        prepareMetaRefreshBlock(this);
      },
    });
  }

  function scanScripts(root) {
    if (!root) return;
    if (root instanceof HTMLScriptElement) prepareScriptRewrite(root);
    if (root instanceof HTMLImageElement) prepareImageNetworkBlock(root);
    if (isImageInput(root)) prepareInputImageNetworkBlock(root);
    if (isSvgImageElement(root)) prepareSvgImageNetworkBlock(root);
    if (root instanceof HTMLMediaElement || root instanceof HTMLSourceElement) prepareMediaNetworkBlock(root);
    if (root instanceof HTMLTrackElement) prepareTrackNetworkBlock(root);
    if (isFrameElement(root)) prepareIframeNetworkBlock(root);
    if (root instanceof HTMLLinkElement) prepareStyleNetworkBlock(root);
    if (root instanceof HTMLObjectElement || root instanceof HTMLEmbedElement) prepareObjectNetworkBlock(root);
    if (isPingElement(root)) preparePingNetworkBlock(root);
    if (root instanceof HTMLMetaElement) prepareMetaRefreshBlock(root);
    if (root.shadowRoot) scanScripts(root.shadowRoot);
    for (const node of root.querySelectorAll?.("script[src],img[src],img[srcset],input[type=image][src],image,iframe[src],frame[src],link[href],link[imagesrcset],object[data],embed[src],video[src],audio[src],track[src],source[src],source[srcset],a[ping],area[ping],meta[http-equiv]") || []) {
      if (node instanceof HTMLScriptElement) prepareScriptRewrite(node);
      else if (node instanceof HTMLImageElement) prepareImageNetworkBlock(node);
      else if (isImageInput(node)) prepareInputImageNetworkBlock(node);
      else if (isSvgImageElement(node)) prepareSvgImageNetworkBlock(node);
      else if (isFrameElement(node)) prepareIframeNetworkBlock(node);
      else if (node instanceof HTMLLinkElement) prepareStyleNetworkBlock(node);
      else if (node instanceof HTMLObjectElement || node instanceof HTMLEmbedElement) prepareObjectNetworkBlock(node);
      else if (isPingElement(node)) preparePingNetworkBlock(node);
      else if (node instanceof HTMLTrackElement) prepareTrackNetworkBlock(node);
      else if (node instanceof HTMLMetaElement) prepareMetaRefreshBlock(node);
      else prepareMediaNetworkBlock(node);
      if (node.shadowRoot) scanScripts(node.shadowRoot);
    }
  }
  scanScripts(document);
  if (typeof MutationObserver === "function") {
    // Keep watching after DOMContentLoaded as well. Scripts inserted through
    // innerHTML do not execute, but image/media nodes inserted that way do load;
    // stopping the observer left a permanent post-load bypass on minor players.
    const resourceInsertionObservers = new Set();
    const observeResourceInsertions = (root) => {
      const scriptObserver = new MutationObserver((records) => {
        for (const record of records) {
          // DOMTokenList (`link.relList.add`) mutates attributes without going
          // through the rel property or setAttribute hooks. Attribute records
          // are asynchronous, but still catch those stylesheet loads before
          // most lazy/preload-aware fetch paths complete.
          if (record.type === "attributes" && record.target instanceof HTMLLinkElement) prepareStyleNetworkBlock(record.target);
          if (record.type === "attributes" && isPingElement(record.target)) preparePingNetworkBlock(record.target);
          if (record.type === "attributes" && isSvgImageElement(record.target)) prepareSvgImageNetworkBlock(record.target);
          if (record.type === "attributes" && isImageInput(record.target)) prepareInputImageNetworkBlock(record.target);
          if (record.type === "attributes" && record.target instanceof HTMLMetaElement) prepareMetaRefreshBlock(record.target);
          for (const node of record.addedNodes || []) scanScripts(node);
        }
      });
      scriptObserver.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ["rel", "as", "href", "imagesrcset", "ping", "content", "http-equiv"] });
      // Keep a strong reference for the lifetime of the frame; some engines may
      // otherwise collect an observer that is only referenced by its target.
      resourceInsertionObservers.add(scriptObserver);
    };
    observeResourceInsertions(document);
    const observeExistingShadowRoots = (root) => {
      for (const element of root.querySelectorAll?.("*") || []) {
        if (!element.shadowRoot) continue;
        observeResourceInsertions(element.shadowRoot);
        observeExistingShadowRoots(element.shadowRoot);
      }
    };
    observeExistingShadowRoots(document);
    const nativeAttachShadow = Element.prototype.attachShadow;
    if (typeof nativeAttachShadow === "function") {
      Element.prototype.attachShadow = function ultimateBlockerAttachShadow(init) {
        const root = nativeAttachShadow.call(this, init);
        // Open shadow roots are not covered by the document mutation observer.
        // Minor video players increasingly place media and tracking elements
        // there, so scan and watch each open root as it is created. Closed
        // roots remain inaccessible to every content blocker.
        scanScripts(root);
        observeResourceInsertions(root);
        return root;
      };
      disguiseNativeFunction(Element.prototype.attachShadow, nativeAttachShadow, true);
    }
  }


  function hlsUri(value) {
    const text = String(value || "");
    return /\.m3u8(?:[?#]|$)/i.test(text) || text.toLowerCase().includes("ttvnw.net/v1/playlist");
  }

  function absoluteHlsUrl(value, baseUrl) {
    const text = String(value || "").trim();
    // HLS playlists can use `{$variable}` substitution. URL encoding would
    // turn the braces into percent escapes before the player performs that
    // substitution, so resolve the static parts around temporary tokens and
    // restore the placeholders verbatim.
    const variables = [];
    const protectedText = text.replace(/\{\$[^}]+\}/g, (match) => {
      const token = `ultimatehlsvariable${variables.length}`;
      variables.push([token, match]);
      return token;
    });
    try {
      let resolved = new URL(protectedText, baseUrl).href;
      for (const [token, match] of variables) resolved = resolved.split(token).join(match);
      return resolved;
    } catch (_) {
      return text;
    }
  }

  function absolutizeHls(text, baseUrl) {
    return text.split("\n").map((line) => {
      const trimmed = line.trim();
      if (!trimmed) return line;
      if (!trimmed.startsWith("#")) return absoluteHlsUrl(trimmed, baseUrl);
      const prefetch = /^(#EXT-X-TWITCH-PREFETCH:)(.+)$/i.exec(trimmed);
      if (prefetch) return prefetch[1] + absoluteHlsUrl(prefetch[2].trim(), baseUrl);
      return line.replace(/URI=("[^"]+"|'[^']+')/gi, (whole, quoted) => {
        const quote = quoted[0];
        const value = quoted.slice(1, -1);
        return `URI=${quote}${absoluteHlsUrl(value, baseUrl)}${quote}`;
      });
    }).join("\n");
  }

  function absoluteDashUrl(value, baseUrl) {
    const text = String(value || "").trim();
    if (!text || /^(?:https?|blob|data):/i.test(text)) return text;
    // DOMParser has already decoded XML entities such as &amp;, so resolving
    // here is safe; XMLSerializer escapes them again on output.
    return absoluteHlsUrl(text, baseUrl);
  }

  function absolutizeMpdUrls(text, baseUrl) {
    if (typeof DOMParser !== "function" || typeof XMLSerializer !== "function") return text;
    try {
      const doc = new DOMParser().parseFromString(text, "application/xml");
      if (doc.querySelector("parsererror") || !doc.documentElement) return text;
      const urlAttributes = ["media", "initialization", "index", "sourceURL", "xlink:href"];
      const walk = (element, inheritedBase) => {
        let effectiveBase = inheritedBase;
        if (element.localName === "Location" || element.localName === "PatchLocation") {
          element.textContent = absoluteDashUrl(element.textContent, inheritedBase);
        }
        const baseElements = [...(element.children || [])].filter((child) => child.localName === "BaseURL");
        baseElements.forEach((baseElement, index) => {
          // Sibling BaseURL alternatives are resolved against the parent
          // context, not against the first sibling's rewritten URL.
          const resolved = absoluteDashUrl(baseElement.textContent, inheritedBase);
          baseElement.textContent = resolved;
          // DASH permits multiple redundant BaseURL entries. Absolutize every
          // one, but use the first as the inherited resolution context just as
          // a player would when choosing the primary base URL.
          if (index === 0 && resolved) effectiveBase = resolved;
        });
        for (const name of urlAttributes) {
          const value = element.getAttribute(name);
          if (value) element.setAttribute(name, absoluteDashUrl(value, effectiveBase));
        }
        for (const child of element.children || []) {
          if (!baseElements.includes(child)) walk(child, effectiveBase);
        }
      };
      walk(doc.documentElement, baseUrl);
      return new XMLSerializer().serializeToString(doc);
    } catch (_) {
      return text;
    }
  }

  function replaceHlsUriAttribute(line, replacementUrl) {
    return line.replace(/URI=("[^"]+"|'[^']+')/i, (whole, quoted) => {
      const quote = quoted[0];
      return `URI=${quote}${replacementUrl}${quote}`;
    });
  }

  function hlsBlobUrl(text) {
    return URL.createObjectURL(new Blob([text], { type: "application/vnd.apple.mpegurl" }));
  }

  async function fetchNativeHlsPlaylist(url, credentials) {
    // Do not retry cross-origin scans with credentials: a media element in its
    // default anonymous mode would not send them, and probing arbitrary CDNs
    // with cookies can leak account state. `use-credentials` media already
    // arrives here with `include`; otherwise omit/same-origin is the safe mode.
    try {
      const response = await nativeFetch(url, { credentials: credentials || "same-origin", cache: "no-cache" });
      if (response?.ok) return response;
    } catch (_) {}
    return null;
  }

  async function rewriteHlsPlaylistUrl(url, depth, state, credentials) {
    if (depth > 3) return null;
    const response = await fetchNativeHlsPlaylist(url, credentials);
    if (!response?.ok) return null;
    let text;
    try {
      text = await response.text();
    } catch (_) {
      return null;
    }
    if (!text.includes("#EXTM3U") || text.length > 4 * 1024 * 1024) return null;

    const cleaned = scrubPlaylist(text, url);
    if (cleaned !== text) state.pruned = true;
    if (cleaned.includes("#EXT-X-ENDLIST")) state.endlist = true;
    else if (cleaned.includes("#EXTINF")) state.live = true;
    const absolute = absolutizeHls(cleaned, url);
    const out = [];
    for (const line of absolute.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) {
        out.push(line);
        continue;
      }
      if (!trimmed.startsWith("#")) {
        if (!hlsUri(trimmed)) {
          out.push(line);
          continue;
        }
        const childUrl = absoluteHlsUrl(trimmed, url);
        const childState = { pruned: false, endlist: false, live: false };
        const child = await rewriteHlsPlaylistUrl(childUrl, depth + 1, childState, credentials);
        if (child === null) {
          // Native playback can sometimes reach a child rendition even when the
          // extension's CORS/Auth fetch cannot. Keep that child instead of
          // abandoning filtering for every other rendition in the master.
          out.push(line);
          continue;
        }
        state.endlist = state.endlist || childState.endlist;
        state.live = state.live || childState.live;
        if (childState.pruned) state.pruned = true;
        out.push(childState.pruned ? hlsBlobUrl(child) : childUrl);
        continue;
      }
      const uriMatch = /URI=("[^"]+"|'[^']+')/i.exec(line);
      if (!uriMatch || !hlsUri(uriMatch[1].slice(1, -1))) {
        out.push(line);
        continue;
      }
      const childUrl = absoluteHlsUrl(uriMatch[1].slice(1, -1), url);
      const childState = { pruned: false, endlist: false, live: false };
      const child = await rewriteHlsPlaylistUrl(childUrl, depth + 1, childState, credentials);
      if (child === null) {
        out.push(line);
        continue;
      }
      state.endlist = state.endlist || childState.endlist;
      state.live = state.live || childState.live;
      if (childState.pruned) state.pruned = true;
      out.push(replaceHlsUriAttribute(line, childState.pruned ? hlsBlobUrl(child) : childUrl));
    }
    return out.join("\n");
  }

  async function rewrittenNativeHlsUrl(url, credentials) {
    const state = { pruned: false, endlist: false };
    const rewritten = await rewriteHlsPlaylistUrl(url, 0, state, credentials);
    // A blob playlist is a snapshot. Only substitute finite VOD playlists;
    // live HLS must keep polling its real URL, where network rules remain the
    // protection because Safari does not expose native media traffic to JS.
    if (rewritten === null || !state.pruned || !state.endlist || state.live) return null;
    return hlsBlobUrl(rewritten);
  }

  const mediaShieldState = new WeakMap();
  let nativeMediaSrcSetter = null;

  function mediaPlaylistUrl(media) {
    if (!(media instanceof HTMLMediaElement)) return null;
    const own = media.currentSrc || media.src || media.getAttribute?.("src") || "";
    if (hlsUri(own)) return absoluteHlsUrl(own, location.href);
    for (const source of media.querySelectorAll?.("source[src]") || []) {
      const src = source.getAttribute("src") || "";
      if (hlsUri(src)) return absoluteHlsUrl(src, location.href);
    }
    return null;
  }

  function restoreNativeMediaSource(media, state) {
    if (!state || state.restored) return;
    state.restored = true;
    try {
      if (state.nativeSrcSetter) state.nativeSrcSetter.call(media, state.originalUrl);
      else media.setAttribute("src", state.originalUrl);
      media.load?.();
    } catch (_) {}
  }

  function substituteNativeMediaPlaylist(media, state, replacement) {
    state.rewritten = true;
    const previousTime = media.currentTime || 0;
    const wasPaused = media.paused;
    const errorHandler = () => restoreNativeMediaSource(media, state);
    media.addEventListener("error", errorHandler, { once: true });
    const stopWatching = () => media.removeEventListener("error", errorHandler);
    media.addEventListener("loadedmetadata", () => {
      stopWatching();
      if (previousTime > 0.5 && Number.isFinite(media.duration)) {
        try { media.currentTime = Math.min(previousTime, Math.max(0, media.duration - 0.25)); } catch (_) {}
      }
      if (!wasPaused) media.play?.().catch?.(() => {});
    }, { once: true });
    setTimeout(stopWatching, 8000);
    try {
      if (state.nativeSrcSetter) state.nativeSrcSetter.call(media, replacement);
      else media.setAttribute("src", replacement);
      media.load?.();
    } catch (_) {
      restoreNativeMediaSource(media, state);
    }
  }

  function adMediaRecoveryUrl(value) {
    if (!value || String(value).startsWith("blob:") || String(value).startsWith("data:")) return false;
    if (blockedMediaUrl(value) || adEndpointHint(value)) return true;
    try {
      const host = new URL(value, location.href).hostname.toLowerCase();
      return /(?:^|\.)(?:doubleclick|googlesyndication|adservice|amazon-adsystem|adserver|freewheel|spotx|spotxchange|springserve|aniview|vidazoo|vdo\.ai|admanmedia|undertone|vidoomy|outstream)/i.test(host)
        || /(?:^|\.)ads?\./i.test(host);
    } catch (_) {
      return false;
    }
  }

  function redirectReplacementFor(value, kind) {
    return preferredRedirectEntry(networkRedirectRules(value, "GET", kind))?.replacement || "";
  }

  const redirectedRecoveryKeys = new WeakMap();

  function recoverRedirectedElement(node) {
    let attribute = "";
    let kind = "";
    let replacement = "";
    if (node instanceof HTMLImageElement || isImageInput(node)) {
      attribute = "src"; kind = "image"; replacement = transparentPixelUrl;
    } else if (isSvgImageElement(node)) {
      attribute = node.getAttribute("href") ? "href" : "xlink:href";
      kind = "image"; replacement = transparentPixelUrl;
    } else if (node instanceof HTMLTrackElement) {
      attribute = "src"; kind = "media"; replacement = emptyTrackUrl;
    } else if (node instanceof HTMLLinkElement) {
      attribute = "href"; kind = "style"; replacement = emptyStylesheetUrl;
    } else if (isFrameElement(node)) {
      attribute = "src"; kind = "subdocument"; replacement = "about:blank";
    } else if (node instanceof HTMLObjectElement) {
      attribute = "data"; kind = "object"; replacement = "about:blank";
    } else if (node instanceof HTMLEmbedElement) {
      attribute = "src"; kind = "object"; replacement = "about:blank";
    } else {
      return false;
    }
    const current = node.getAttribute?.(attribute) || "";
    if (!current || current === replacement || current.startsWith("data:") || current === "about:blank") return false;
    const resource = redirectReplacementFor(current, kind);
    if (!resource) return false;
    const redirectedUrl = typedRedirectReplacementUrl(resource, current, kind) || replacement;
    if (redirectedRecoveryKeys.get(node) === current) return false;
    redirectedRecoveryKeys.set(node, current);
    try {
      node.setAttribute(attribute, redirectedUrl);
      return true;
    } catch (_) {
      return false;
    }
  }

  function recoverFailedAdMedia(node) {
    let media = node instanceof HTMLMediaElement ? node : null;
    let source = node instanceof HTMLSourceElement ? node : null;
    if (!media && source) media = source.closest?.("video,audio");
    const target = source || media;
    if (!target) return;
    const current = source?.getAttribute("src") || media?.currentSrc || media?.getAttribute?.("src") || "";
    if (!adMediaRecoveryUrl(current)) return;
    if (target.dataset.ultimateBlockerMediaRecovered === current) return;
    target.dataset.ultimateBlockerMediaRecovered = current;
    const redirectResource = redirectReplacementFor(current, "media");
    const replacement = (redirectResource && typedRedirectReplacementUrl(redirectResource, current, "media"))
      || noopMediaReplacementUrl(current);
    try {
      target.setAttribute("src", replacement);
      media?.load?.();
      // Ad playback was already requested by the page. Replaying the one-second
      // neutral media lets ended/error-driven integrations reach their normal
      // completion path instead of waiting forever; autoplay rejection is safe.
      media?.play?.().catch?.(() => {});
    } catch (_) {}
  }

  const pendingMainScriptlets = new Set();

  function invokeMainScriptlet(name, args = []) {
    const key = name + "\n" + JSON.stringify(args);
    const library = globalThis.ultimateBlockerScriptlets;
    if (!library || typeof library.getScriptletFunction !== "function") {
      // The surrogate library is registered as a separate document_start MAIN
      // world script. Script execution order between registrations is not a
      // reliable API contract, so a very early blocked script can need its API
      // a few milliseconds before the library finishes evaluating. Retry only
      // that small startup window; without this the neutered script succeeds as
      // noopjs and there is no later error event to trigger the surrogate.
      if (!pendingMainScriptlets.has(key)) {
        pendingMainScriptlets.add(key);
        let attempts = 0;
        const retry = () => {
          attempts += 1;
          if (!globalThis.ultimateBlockerScriptlets && attempts < 200) {
            setTimeout(retry, 10);
            return;
          }
          pendingMainScriptlets.delete(key);
          if (globalThis.ultimateBlockerScriptlets) invokeMainScriptlet(name, args);
        };
        setTimeout(retry, 0);
      }
      return false;
    }
    const applied = globalThis.ultimateBlockerScriptletsApplied || new Set();
    globalThis.ultimateBlockerScriptletsApplied = applied;
    if (applied.has(key)) return true;
    const invoke = library.getScriptletFunction(name);
    if (typeof invoke !== "function") return false;
    applied.add(key);
    try {
      invoke({
        name,
        args,
        domainName: location.hostname.toLowerCase().replace(/\.$/, ""),
        engine: "ultimateblocker-advanced",
        ruleText: "#%#//scriptlet('" + name + "')",
        uniqueId: "ultimateblocker",
        verbose: false,
      }, args);
      return true;
    } catch (_) {
      return false;
    }
  }

  function surrogateForRedirectResource(resource) {
    const key = String(resource || "").trim().toLowerCase().replace(/:-?\d+$/, "");
    if (!key) return null;
    const entry = removeparamRules.surrogateRedirects?.[key];
    if (!Array.isArray(entry) || typeof entry[0] !== "string") return null;
    return { name: entry[0], args: Array.isArray(entry[1]) ? entry[1] : [] };
  }

  function applyRedirectedScriptSurrogate(src) {
    const resource = preferredRedirectEntry(networkRedirectRules(src, "GET", "script"))?.replacement || "";
    const surrogate = surrogateForRedirectResource(resource);
    if (!surrogate) return null;
    invokeMainScriptlet(surrogate.name, surrogate.args);
    return surrogate;
  }

  function applyBlockedScriptSurrogate(src) {
    const url = String(src || "").toLowerCase();
    if (!url) return;
    if (url.includes("adsbygoogle.js") || url.includes("googlesyndication.com/pagead/")) invokeMainScriptlet("googlesyndication_adsbygoogle.js");
    if ((url.includes("googletagservices.com") || url.includes("doubleclick.net") || url.includes("googlesyndication.com/tag/js/")) && url.includes("gpt.js")) invokeMainScriptlet("googletagservices_gpt.js");
    if (url.includes("googletagmanager.com/gtm.js") || url.includes("googletagmanager.com/gtag/js")) invokeMainScriptlet("googletagmanager_gtm.js");
    if (url.includes("amazon-adsystem.com") && url.includes("apstag")) invokeMainScriptlet("amazon_apstag.js");
    if (url.includes("instream/ad_status.js")) invokeMainScriptlet("set-constant", ["google_ad_status", "1"]);
    if (url.includes("nobab2.js") || url.includes("fuckadblock") || url.includes("blockadblock")) invokeMainScriptlet("prevent-bab");
  }

  document.addEventListener("error", (event) => {
    if (recoverRedirectedElement(event.target)) {
      // The original static-block network error is an implementation detail.
      // Redirect resources are supposed to be successful empty responses.
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    if (event.target instanceof HTMLMediaElement || event.target instanceof HTMLSourceElement) {
      queueMicrotask(() => recoverFailedAdMedia(event.target));
    }
  }, true);

  function scanNativeMedia(media) {
    const url = mediaPlaylistUrl(media);
    if (!url) return;
    let state = mediaShieldState.get(media);
    if (state?.url === url && (state.scanning || state.rewritten)) return;
    if (!state || state.url !== url) {
      state = { url, originalUrl: url, scanning: false, rewritten: false, restored: false, nativeSrcSetter: nativeMediaSrcSetter };
      mediaShieldState.set(media, state);
    }
    state.scanning = true;
    const credentials = media.crossOrigin === "use-credentials" ? "include" : media.crossOrigin ? "omit" : "same-origin";
    rewrittenNativeHlsUrl(url, credentials).then((replacement) => {
      state.scanning = false;
      if (!replacement || state.restored || state.rewritten) return;
      if ((mediaShieldState.get(media) !== state) || mediaPlaylistUrl(media) !== url) return;
      substituteNativeMediaPlaylist(media, state, replacement);
    }).catch(() => {
      state.scanning = false;
    });
  }

  function scheduleNativeMediaScan(media) {
    if (!(media instanceof HTMLMediaElement)) {
      if (media instanceof HTMLSourceElement) media = media.closest?.("video,audio");
      else return;
    }
    if (!media) return;
    queueMicrotask(() => scanNativeMedia(media));
  }

  const mediaSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLMediaElement.prototype, "src");
  if (mediaSrcDescriptor?.set?.call && mediaSrcDescriptor.configurable !== false) {
    nativeMediaSrcSetter = mediaSrcDescriptor.set;
    Object.defineProperty(HTMLMediaElement.prototype, "src", {
      configurable: true,
      enumerable: mediaSrcDescriptor.enumerable,
      get() { return mediaSrcDescriptor.get.call(this); },
      set(value) {
        const replacement = blockedReplacementUrl(value, "media", () => noopMediaReplacementUrl(value));
        mediaSrcDescriptor.set.call(this, replacement || value);
        scheduleNativeMediaScan(this);
      },
    });
  }

  const sourceSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLSourceElement.prototype, "src");
  if (sourceSrcDescriptor?.set?.call && sourceSrcDescriptor.configurable !== false) {
    Object.defineProperty(HTMLSourceElement.prototype, "src", {
      configurable: true,
      enumerable: sourceSrcDescriptor.enumerable,
      get() { return sourceSrcDescriptor.get.call(this); },
      set(value) {
        const replacement = blockedReplacementUrl(value, "media", () => noopMediaReplacementUrl(value));
        sourceSrcDescriptor.set.call(this, replacement || value);
        scheduleNativeMediaScan(this);
      },
    });
  }

  const nativeMediaSetAttribute = HTMLMediaElement.prototype.setAttribute;
  HTMLMediaElement.prototype.setAttribute = function ultimateBlockerMediaSetAttribute(name, value) {
    const lower = String(name).toLowerCase();
    if (lower === "src") {
      const replacement = blockedReplacementUrl(value, "media", () => noopMediaReplacementUrl(value));
      if (replacement) value = replacement;
    }
    if (lower === "poster" && this instanceof HTMLVideoElement) {
      const replacement = blockedReplacementUrl(value, "image", transparentPixelUrl);
      if (replacement) value = replacement;
    }
    const result = nativeMediaSetAttribute.call(this, name, value);
    if (lower === "src") scheduleNativeMediaScan(this);
    return result;
  };
  disguiseNativeFunction(HTMLMediaElement.prototype.setAttribute, nativeMediaSetAttribute, true);
  const nativeSourceSetAttribute = HTMLSourceElement.prototype.setAttribute;
  HTMLSourceElement.prototype.setAttribute = function ultimateBlockerSourceSetAttribute(name, value) {
    const lower = String(name).toLowerCase();
    if (lower === "src") {
      const replacement = blockedReplacementUrl(value, "media", () => noopMediaReplacementUrl(value));
      if (replacement) value = replacement;
    }
    if (lower === "srcset") {
      const filtered = filteredImageSrcset(value);
      if (filtered !== null) return nativeSourceSetAttribute.call(this, "srcset", filtered);
    }
    const result = nativeSourceSetAttribute.call(this, name, value);
    if (lower === "src") scheduleNativeMediaScan(this);
    return result;
  };
  disguiseNativeFunction(HTMLSourceElement.prototype.setAttribute, nativeSourceSetAttribute, true);

  // Do not observe the whole DOM permanently: large dynamic pages would pay a
  // MutationObserver cost only to discover rare media elements. Media events do
  // not bubble, but capture listeners still see them during the capture phase.
  // Existing markup is scanned once below; later src assignments are caught by
  // the property/setAttribute hooks even before playback begins.
  for (const type of ["loadstart", "play", "playing", "durationchange"]) {
    document.addEventListener(type, (event) => scheduleNativeMediaScan(event.target), true);
  }
  for (const media of document.querySelectorAll("video,audio")) scheduleNativeMediaScan(media);

  const nativeOpen = XMLHttpRequest.prototype.open;
  const nativeSend = XMLHttpRequest.prototype.send;
  const nativeAbort = XMLHttpRequest.prototype.abort;
  const nativeSetRequestHeader = XMLHttpRequest.prototype.setRequestHeader;
  const nativeOverrideMimeType = XMLHttpRequest.prototype.overrideMimeType;
  const xhrStates = new WeakMap();

  function playlistRequestUrl(url, method = "GET") {
    return inspectsPlaylist(url, "") || shouldInspectAdXml(url, "") || videoDataEndpointHint(url) || responseReplaceRules(url, method).length > 0
      || headerBlockRules(url, method, "fetch").length > 0;
  }

  function xhrExpectsJson(xhr, state) {
    if ((xhr.responseType || "") === "json") return true;
    if (/json/i.test(state.mimeType || "")) return true;
    return (state.headers || []).some(([name, value]) => name.toLowerCase() === "accept" && /json/i.test(value));
  }

  function shadowXhrResponseUrl(xhr, url) {
    try {
      Object.defineProperty(xhr, "responseURL", {
        configurable: true,
        get() {
          try { return new URL(String(url || ""), location.href).href; } catch (_) { return String(url || ""); }
        },
      });
    } catch (_) {}
  }

  function shadowXhrResponseHeaders(xhr, headerEntries, contentType) {
    try {
      const values = new Map();
      for (const [name, value] of headerEntries || []) {
        const lower = String(name).toLowerCase();
        if (lower === "content-length" || lower === "content-encoding") continue;
        if (!values.has(lower)) values.set(lower, []);
        values.get(lower).push(String(value));
      }
      if (contentType) values.set("content-type", [String(contentType)]);
      const find = (name) => values.get(String(name || "").toLowerCase()) || [];
      Object.defineProperty(xhr, "getResponseHeader", {
        configurable: true,
        value(name) {
          const found = find(name);
          return found.length ? found.join(", ") : null;
        },
      });
      Object.defineProperty(xhr, "getAllResponseHeaders", {
        configurable: true,
        value() {
          return [...values.entries()].map(([name, items]) => `${name}: ${items.join(", ")}\r\n`).join("");
        },
      });
    } catch (_) {}
  }

  function openNativeXhr(xhr, state, url, headers, methodOverride = "", sendBody = true, responseUrlOverride = "") {
    nativeOpen.call(xhr, methodOverride || state.method, url, ...state.args);
    if (responseUrlOverride) shadowXhrResponseUrl(xhr, responseUrlOverride);
    if (state.mimeType) nativeOverrideMimeType.call(xhr, state.mimeType);
    if (headers) {
      for (const [name, value] of state.headers) {
        try {
          nativeSetRequestHeader.call(xhr, name, value);
        } catch (_) {}
      }
    }
    state.nativeOpened = true;
    xhr.addEventListener("loadend", () => {
      if (xhrStates.get(xhr) === state) xhrStates.delete(xhr);
    }, { once: true });
    nativeSend.call(xhr, sendBody ? state.body : null);
  }

  XMLHttpRequest.prototype.open = function ultimateBlockerVideoXhrOpen(method, url) {
    const rest = Array.prototype.slice.call(arguments, 2);
    // Replacement responses shadow responseURL so players can resolve relative
    // resources against the original endpoint. XHR objects are reusable, so do
    // not let that per-response shadow leak into a later unrelated open().
    try {
      if (Object.prototype.hasOwnProperty.call(this, "responseURL")) delete this.responseURL;
      if (Object.prototype.hasOwnProperty.call(this, "getResponseHeader")) delete this.getResponseHeader;
      if (Object.prototype.hasOwnProperty.call(this, "getAllResponseHeaders")) delete this.getAllResponseHeaders;
    } catch (_) {}
    const blockedXhrRules = networkBlockRules(url, method, "fetch");
    if (permissionNetworkDenied(url) || methodBlockRules(url, method, "fetch").length || blockedXhrRules.length) {
      const replacementResource = blockedXhrRules.length
        ? preferredRedirectEntry(networkRedirectRules(url, method, "fetch"))?.replacement || ""
        : "";
      const blockedXmlKind = adXmlKind(url);
      const replacement = replacementResource
        ? redirectReplacementUrl(replacementResource, url)
        : blockedXmlKind ? substituteUrl(blockedXmlKind, vastVersion(url)) : emptyRequestReplacementUrl();
      this.addEventListener("loadend", () => URL.revokeObjectURL(replacement), { once: true });
      // Blob URLs only accept GET-like XHRs. The request is already blocked,
      // so the method seen by the page does not need to reach the network.
      const result = nativeOpen.call(this, "GET", replacement, ...rest);
      shadowXhrResponseUrl(this, url);
      return result;
    }
    const rewritten = sanitizedSubresourceUrl(url, "fetch");
    if (rewritten && rewritten !== absolutePageUrl(url)) url = rewritten;
    const kind = adXmlKind(url);
    if (kind) {
      const replacement = substituteUrl(kind, vastVersion(url));
      this.addEventListener("loadend", () => URL.revokeObjectURL(replacement), { once: true });
      const result = nativeOpen.call(this, "GET", replacement, ...rest);
      shadowXhrResponseUrl(this, url);
      return result;
    }
    // Playlist responses cannot be rewritten after a native XHR completes. For
    // simple asynchronous GET/HEAD playlist requests, delay opening the native
    // XHR, fetch/scrub the manifest first, then make this same XHR object load
    // a same-origin blob containing the cleaned playlist. Fallback paths open
    // the original URL unchanged, so players keep working when a request shape
    // is too unusual to clone safely.
    // Username/password XHRs cannot be reproduced by the inspection fetch;
    // leave those on the native path instead of risking a missing-auth response.
    if (playlistRequestUrl(url, method) && rest[0] !== false && rest.length <= 1 && typeof nativeFetch === "function") {
      xhrStates.set(this, {
        method: String(method || "GET").toUpperCase(),
        url: String(url),
        args: rest,
        headers: [],
        body: null,
        mimeType: "",
        nativeOpened: false,
        aborted: false,
      });
      return undefined;
    }
    return nativeOpen.call(this, method, url, ...rest);
  };

  XMLHttpRequest.prototype.setRequestHeader = function ultimateBlockerVideoXhrSetRequestHeader(name, value) {
    const state = xhrStates.get(this);
    if (state && !state.nativeOpened) {
      state.headers.push([String(name), String(value)]);
      return undefined;
    }
    return nativeSetRequestHeader.call(this, name, value);
  };

  XMLHttpRequest.prototype.overrideMimeType = function ultimateBlockerVideoXhrOverrideMimeType(mimeType) {
    const state = xhrStates.get(this);
    if (state && !state.nativeOpened) {
      state.mimeType = String(mimeType);
      return undefined;
    }
    return nativeOverrideMimeType.call(this, mimeType);
  };

  XMLHttpRequest.prototype.abort = function ultimateBlockerVideoXhrAbort() {
    const state = xhrStates.get(this);
    if (state && !state.nativeOpened) {
      state.aborted = true;
      state.controller?.abort();
      return undefined;
    }
    return nativeAbort.call(this);
  };

  XMLHttpRequest.prototype.send = function ultimateBlockerVideoXhrSend(body) {
    const state = xhrStates.get(this);
    if (!state || state.nativeOpened) {
      return nativeSend.call(this, body);
    }
    state.body = body ?? null;

    const current = () => xhrStates.get(this) === state;
    const originalOpen = () => {
      if (!state.aborted && !state.nativeOpened && current()) openNativeXhr(this, state, state.url, true);
    };
    const wantsPlaylist = inspectsPlaylist(state.url, "");
    const wantsReplace = responseReplaceRules(state.url, state.method).length > 0;
    const wantsHeader = headerBlockRules(state.url, state.method, "fetch").length > 0;
    const responseType = this.responseType || "";
    // Generic .xml XHRs are delayed at open() only because VAST/VMAP sometimes
    // hide behind extensionless player endpoints. Do not duplicate ordinary XML
    // traffic: inspect only strong ad-looking endpoints, or document requests
    // where VAST parsing is the likely purpose.
    const explicitXmlUrl = /\.xml(?:[?#/]|$)/i.test(state.url);
    const wantsXml = shouldInspectAdXml(state.url, "") && (adEndpointHint(state.url) || adXmlKind(state.url) || responseType === "document"
      // VAST/VMAP endpoints on smaller SSPs are often POST-only extensionless
      // XML services. POST XML XHRs are uncommon enough that content inspection
      // is worth the duplicate request when the body can be replayed safely.
      || (state.method === "POST" && explicitXmlUrl));
    // Neutral player JSON endpoints cannot be identified from the XHR method
    // alone. Inspect them only when the requester explicitly expects JSON;
    // ordinary/binary video segment XHRs are immediately restored below and
    // therefore are not fetched twice.
    const wantsJson = videoDataEndpointHint(state.url) && xhrExpectsJson(this, state);
    if (!wantsPlaylist && !wantsReplace && !wantsHeader && !wantsXml && !wantsJson) {
      originalOpen();
      return undefined;
    }
    // A Blob-backed XHR can still expose text manifests as text, Blob, or
    // ArrayBuffer. Those shapes are used by smaller/custom HLS and DASH
    // players, so they are safe to inspect rather than leaving unfiltered.
    const playlistTypeOk = !responseType || responseType === "text" || responseType === "arraybuffer" || responseType === "blob";
    const replaceTypeOk = !responseType || responseType === "text" || responseType === "json" || responseType === "document" || responseType === "arraybuffer" || responseType === "blob";
    const duplicableBody = (body) => body === null
      || typeof body === "string"
      || body instanceof URLSearchParams
      || body instanceof Blob
      || body instanceof FormData
      || body instanceof ArrayBuffer
      || ArrayBuffer.isView(body);
    const inspectableMethod = /^(?:GET|HEAD)$/.test(state.method)
      || (state.method === "POST" && duplicableBody(state.body));
    if (!inspectableMethod || (!/^(?:GET|HEAD)$/.test(state.method) && state.body !== null && !duplicableBody(state.body))
        || (wantsPlaylist && !playlistTypeOk) || (wantsReplace && !replaceTypeOk)) {
      originalOpen();
      return undefined;
    }

    const controller = new AbortController();
    state.controller = controller;
    const headers = new Headers();
    let headerFailure = false;
    for (const [name, value] of state.headers) {
      try {
        headers.append(name, value);
      } catch (_) {
        headerFailure = true;
        break;
      }
    }
    if (headerFailure) {
      originalOpen();
      return undefined;
    }

    const fetchInit = {
      method: state.method,
      headers,
      credentials: this.withCredentials ? "include" : "same-origin",
      signal: controller.signal,
    };
    if (!/^(?:GET|HEAD)$/.test(state.method) && state.body !== null) fetchInit.body = state.body;
    nativeFetch(state.url, fetchInit).then(async (response) => {
      // Blob replay always reports status 200. Preserve unusual 2xx statuses
      // (and all errors) by falling back to the native request instead of
      // changing API-visible semantics.
      if (!response.ok || response.status !== 200) return null;
      if (responseHeaderMatches(headerBlockRules(state.url, state.method, "fetch"), response.headers)) {
        return { text: "", type: "text/plain" };
      }
      const originalText = await response.text();
      if (originalText.length > 4 * 1024 * 1024) return null;
      const scrubbedJson = scrubJsonAdPayload(originalText, state.url);
      const text = applyResponseReplacement(scrubbedJson || originalText, responseReplaceRules(state.url, state.method));
      const adXml = adXmlKindFromText(originalText);
      const isHls = !adXml && text.includes("#EXTM3U");
      const isMpd = !adXml && !isHls && text.includes("<MPD");
      const cleaned = adXml ? emptyXml(adXml.kind, adXml.version) : isHls || isMpd ? scrubPlaylist(text, state.url) : text;
      // HLS and DASH are safe to serve from the already fetched body because
      // segment, key, BaseURL, template, and nested-playlist references are
      // made absolute below. This avoids a second manifest request on live
      // polls; other unchanged XML/JSON falls back to the original native XHR
      // so ordinary API traffic is not duplicated.
      if (cleaned === originalText && !isHls && !isMpd && state.method !== "POST") return null;
      const finalText = isHls
        ? absolutizeHls(cleaned, response.url || absolutePageUrl(state.url))
        : isMpd
          ? absolutizeMpdUrls(cleaned, response.url || absolutePageUrl(state.url))
          : cleaned;
      return {
        text: finalText,
        type: response.headers.get("content-type")
          || (isMpd ? "application/dash+xml" : isHls ? "application/vnd.apple.mpegurl" : "text/plain"),
        url: response.url || state.url,
        headers: [...response.headers.entries()],
      };
    }).then((cleaned) => {
      if (state.aborted || state.nativeOpened || !current()) return;
      if (!cleaned || typeof cleaned.text !== "string") {
        originalOpen();
        return;
      }
      const xmlText = /^\uFEFF?\s*(?:<\?xml[\s\S]*?\?>)?\s*<(?:vmap:)?(?:VAST|VMAP)\b/i.test(cleaned.text);
      const jsonText = /^\uFEFF?\s*[\[{]/.test(cleaned.text);
      const headerType = String(cleaned.type || "").toLowerCase().split(";", 1)[0].trim();
      const genericType = !headerType || headerType === "application/octet-stream" || headerType === "binary/octet-stream";
      const playlistType = (!genericType && cleaned.type)
        || (xmlText ? "application/xml"
          : jsonText ? "application/json"
            : cleaned.text.includes("<MPD") && !cleaned.text.includes("#EXTM3U")
              ? "application/dash+xml"
              : "application/vnd.apple.mpegurl");
      const blob = new Blob([cleaned.text], { type: playlistType });
      const replacement = URL.createObjectURL(blob);
      this.addEventListener("loadend", () => URL.revokeObjectURL(replacement), { once: true });
      try {
        Object.defineProperty(this, "responseURL", {
          configurable: true,
          get: () => new URL(cleaned.url || state.url, location.href).href,
        });
      } catch (_) {}
      // Custom request headers do not apply to the local blob response. They
      // were already sent on the real playlist fetch above. Blob-backed XHRs
      // do not accept POST on all Safari builds, so inspected POST responses
      // are replayed locally as GET; the request already reached the server
      // with the original method/body and the page only observes the XHR result.
      shadowXhrResponseHeaders(this, cleaned.headers, playlistType);
      openNativeXhr(this, state, replacement, false, state.method === "POST" ? "GET" : "", false, cleaned.url || state.url);
    }).catch(() => {
      originalOpen();
    });
    return undefined;
  };
  disguiseNativeFunction(XMLHttpRequest.prototype.open, nativeOpen, true);
  disguiseNativeFunction(XMLHttpRequest.prototype.setRequestHeader, nativeSetRequestHeader, true);
  disguiseNativeFunction(XMLHttpRequest.prototype.overrideMimeType, nativeOverrideMimeType, true);
  disguiseNativeFunction(XMLHttpRequest.prototype.abort, nativeAbort, true);
  disguiseNativeFunction(XMLHttpRequest.prototype.send, nativeSend, true);

  // Dedicated and shared worker scripts are network requests outside the normal
  // fetch/XHR pipeline. Safari often compiles simple worker-tracker rules, but
  // regex-only rules need this MAIN-world guard. A blocked worker receives an
  // empty successful script rather than a constructor exception so startup code
  // that depends on the object does not stall the page.
  for (const constructorName of ["Worker", "SharedWorker"]) {
    const NativeWorkerConstructor = window[constructorName];
    if (typeof NativeWorkerConstructor !== "function") continue;
    window[constructorName] = new Proxy(NativeWorkerConstructor, {
      construct(target, args) {
        const value = args[0];
        const blockedWorkerRules = networkBlockRules(value, "GET", "script");
        if (permissionNetworkDenied(value) || methodBlockRules(value, "GET", "script").length || blockedWorkerRules.length) {
          const resource = blockedWorkerRules.length
            ? preferredRedirectEntry(networkRedirectRules(value, "GET", "script"))?.replacement || "noopjs"
            : "noopjs";
          const replacement = typedRedirectReplacementUrl(resource, value, "script")
            || typedRedirectReplacementUrl("noopjs", value, "script");
          if (replacement) {
            args = [...args];
            args[0] = replacement;
          }
        }
        const rewrittenWorkerUrl = sanitizedSubresourceUrl(args[0], "script");
        if (rewrittenWorkerUrl && rewrittenWorkerUrl !== absolutePageUrl(args[0])) {
          args = [...args];
          args[0] = rewrittenWorkerUrl;
        }
        return Reflect.construct(target, args);
      },
    });
    disguiseNativeFunction(window[constructorName], NativeWorkerConstructor);
  }

  // Service workers are another script loading path outside fetch/XHR. They are
  // sometimes used for tracker persistence or anti-adblock heartbeat logic. The
  // platform does not allow a useful same-origin dummy registration, so a rule
  // hit rejects registration while ordinary workers receive URL cleaning.
  const serviceWorkerContainer = navigator.serviceWorker;
  if (serviceWorkerContainer && typeof serviceWorkerContainer.register === "function") {
    const nativeRegister = serviceWorkerContainer.register;
    try {
      serviceWorkerContainer.register = new Proxy(nativeRegister, {
        apply(target, thisArg, args) {
          const value = args[0];
          if (permissionNetworkDenied(value) || methodBlockRules(value, "GET", "script").length || networkBlockRules(value, "GET", "script").length) {
            return Promise.reject(permissionError());
          }
          const rewritten = sanitizedSubresourceUrl(value, "script");
          if (rewritten && rewritten !== absolutePageUrl(value)) {
            args = [...args];
            args[0] = rewritten;
          }
          return Reflect.apply(target, thisArg, args);
        },
      });
      disguiseNativeFunction(serviceWorkerContainer.register, nativeRegister);
    } catch (_) {}
  }

  const NativeWebSocket = window.WebSocket;
  if (typeof NativeWebSocket === "function") {
    window.WebSocket = disguiseNativeFunction(new Proxy(NativeWebSocket, {
      construct(target, args) {
        if (permissionNetworkDenied(args[0]) || methodBlockRules(args[0], "GET", "websocket").length || networkBlockRules(args[0], "GET", "websocket").length) throw permissionError();
        return Reflect.construct(target, args);
      },
    }), NativeWebSocket);
  }
  const NativeEventSource = window.EventSource;
  if (typeof NativeEventSource === "function") {
    window.EventSource = disguiseNativeFunction(new Proxy(NativeEventSource, {
      construct(target, args) {
        if (permissionNetworkDenied(args[0]) || methodBlockRules(args[0], "GET", "eventsource").length || networkBlockRules(args[0], "GET", "eventsource").length) throw permissionError();
        const rewritten = sanitizedSubresourceUrl(args[0], "eventsource");
        if (rewritten && rewritten !== absolutePageUrl(args[0])) {
          args = [...args];
          args[0] = rewritten;
        }
        return Reflect.construct(target, args);
      },
    }), NativeEventSource);
  }

  // JW Player is common on independent video sites. Its advertising schedule is
  // normally declared in player.setup(), so network blocking alone can leave the
  // player waiting for a VAST response. Remove only advertising-shaped setup
  // fields while preserving the content playlist and all normal player options.
  function scrubJwplayerConfig(config) {
    if (!config || typeof config !== "object") return;
    if (config.advertising && typeof config.advertising === "object") delete config.advertising;
    for (const key of Object.keys(config)) {
      if (adInventoryConfigKey(key)) delete config[key];
    }
    const scrubPlaylistItem = (item) => {
      if (!item || typeof item !== "object") return;
      for (const key of Object.keys(item)) {
        if (adInventoryConfigKey(key)) delete item[key];
      }
    };
    if (Array.isArray(config.playlist)) config.playlist.forEach(scrubPlaylistItem);
    else scrubPlaylistItem(config.playlist);
  }

  const jwplayerPatchedInstances = new WeakSet();
  function patchJwplayerInstance(player) {
    if (!player || typeof player !== "object" || jwplayerPatchedInstances.has(player)) return player;
    const setup = player.setup;
    if (typeof setup !== "function") return player;
    try {
      jwplayerPatchedInstances.add(player);
      player.setup = new Proxy(setup, {
        apply(target, thisArg, args) {
          try { scrubJwplayerConfig(args[0]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
    } catch (_) {}
    return player;
  }

  const jwplayerFactoryPatches = new WeakMap();
  function patchJwplayerFactory(factory) {
    if (typeof factory !== "function") return factory;
    const existingPatch = jwplayerFactoryPatches.get(factory);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(factory, {
        apply(target, thisArg, args) {
          return patchJwplayerInstance(Reflect.apply(target, thisArg, args));
        },
      });
      jwplayerFactoryPatches.set(factory, proxied);
      jwplayerFactoryPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return factory;
    }
  }

  function installJwplayerAdvertisingShield() {
    let current = window.jwplayer;
    const existing = Object.getOwnPropertyDescriptor(window, "jwplayer");
    if (existing && existing.configurable === false) {
      try { window.jwplayer = patchJwplayerFactory(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "jwplayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchJwplayerFactory(value);
        },
      });
      if (current) window.jwplayer = current;
    } catch (_) {}
  }
  installJwplayerAdvertisingShield();

  function adVideoPluginKey(key) {
    const text = String(key || "");
    return adInventoryConfigKey(text)
      // Ad SDK names are often camel-cased (`bcIma`, `videojsVastPlugin`).
      // Match those case-aware boundaries without treating unrelated plugin
      // names such as `animation` as IMA merely because they contain "ima".
      || /(?:^|[-_.])(?:ima|vast|vmap|vpaid|freewheel)(?:[-_.]|$)/i.test(text)
      || /(?:^|[a-z0-9])(?:Ima|Vast|Vmap|Vpaid|Freewheel|Ads?|AdBreak|Commercial)(?:$|[A-Z])/.test(text)
      || /advertis/i.test(text)
      || /(?:^|[-_.])(?:ads?|adbreak|commercial)(?:[-_.]|$)/i.test(text);
  }

  function scrubNestedAdInventory(value, depth = 0) {
    if (!value || typeof value !== "object" || depth > 3) return;
    for (const key of Object.keys(value)) {
      if (adInventoryConfigKey(key)) {
        delete value[key];
      } else {
        scrubNestedAdInventory(value[key], depth + 1);
      }
    }
  }

  function adPluginLike(value) {
    if (!value || (typeof value !== "object" && typeof value !== "function")) return false;
    const names = [
      typeof value === "function" ? value.name : "",
      value.name,
      value.pluginName,
      value.constructor?.name,
    ];
    return names.some((name) => name && (adVideoPluginKey(name) || /advertis/i.test(String(name))));
  }

  // Several players common on independent Asian and niche streaming sites pass
  // advertising inventory in their constructor options rather than through a
  // recognizable player-specific setup method. The scrub intentionally uses the
  // strict inventory-key matcher above: generic constructor options often also
  // contain `autoplay`, `muted`, or plugin configuration that must be preserved.
  function scrubGenericPlayerOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
    if (Array.isArray(options.plugins)) {
      options.plugins = options.plugins.filter((plugin) => !adPluginLike(plugin));
    } else if (options.plugins && typeof options.plugins === "object") {
      for (const key of Object.keys(options.plugins)) {
        if (adVideoPluginKey(key)) delete options.plugins[key];
      }
    }
    for (const nestedKey of ["video", "media", "source", "sources", "config", "player"]) {
      const nested = options[nestedKey];
      if (!nested || typeof nested !== "object" || Array.isArray(nested)) continue;
      for (const key of Object.keys(nested)) {
        if (adInventoryConfigKey(key)) delete nested[key];
      }
    }
  }

  const genericPlayerConstructorPatches = new WeakMap();
  function patchGenericPlayerConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = genericPlayerConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          try { scrubGenericPlayerOptions(args[0]); scrubGenericPlayerOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
        construct(target, args, newTarget) {
          try { scrubGenericPlayerOptions(args[0]); scrubGenericPlayerOptions(args[1]); } catch (_) {}
          return Reflect.construct(target, args, newTarget);
        },
      });
      genericPlayerConstructorPatches.set(playerConstructor, proxied);
      genericPlayerConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function installGlobalObjectShield(name, patcher) {
    let current = window[name];
    const existing = Object.getOwnPropertyDescriptor(window, name);
    if (existing && existing.configurable === false) {
      try { window[name] = patcher(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, name, {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patcher(value);
        },
      });
      if (current) window[name] = current;
    } catch (_) {}
  }

  for (const constructorName of ["DPlayer", "Artplayer", "Aliplayer", "Player", "XGPlayer", "CKPlayer", "ckplayer", "TCPlayer"]) {
    installGlobalObjectShield(constructorName, patchGenericPlayerConstructor);
  }

  function scrubYoutubeAdInventory(value, depth = 0, seen = new WeakSet()) {
    if (!value || typeof value !== "object" || depth > 5 || seen.has(value)) return value;
    seen.add(value);
    for (const key of Object.keys(value)) {
      if (/^(?:adPlacements|playerAds|adSlots|adBreaks|adSlotRenderer|instreamVideoAdRenderer)$/i.test(key)) {
        delete value[key];
        continue;
      }
      scrubYoutubeAdInventory(value[key], depth + 1, seen);
    }
    return value;
  }

  function installYoutubePlayerResponseShield() {
    const host = location.hostname.toLowerCase();
    if (!/(?:^|\.)(?:youtube|youtube-nocookie|youtubekids)\.com$/.test(host)) return;
    try {
      if (!("google_ad_status" in window)) {
        Object.defineProperty(window, "google_ad_status", {
          configurable: true,
          writable: true,
          value: 1,
        });
      }
    } catch (_) {}
    for (const name of ["ytInitialPlayerResponse", "playerResponse"]) {
      installGlobalObjectShield(name, scrubYoutubeAdInventory);
    }
  }

  const shakaPlayerConstructorPatches = new WeakMap();
  const shakaConfiguredInstances = new WeakSet();
  function patchShakaInstance(instance) {
    if (!instance || typeof instance !== "object" || shakaConfiguredInstances.has(instance)) return instance;
    const configure = instance.configure;
    if (typeof configure !== "function") return instance;
    try {
      shakaConfiguredInstances.add(instance);
      instance.configure = new Proxy(configure, {
        apply(target, thisArg, args) {
          try { scrubGenericPlayerOptions(args[0]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
    } catch (_) {}
    return instance;
  }

  function patchShakaPlayerConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = shakaPlayerConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          return patchShakaInstance(Reflect.apply(target, thisArg, args));
        },
        construct(target, args, newTarget) {
          return patchShakaInstance(Reflect.construct(target, args, newTarget));
        },
      });
      shakaPlayerConstructorPatches.set(playerConstructor, proxied);
      shakaPlayerConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function patchShakaNamespace(namespace) {
    if (!namespace || typeof namespace !== "object") return namespace;
    try {
      if (typeof namespace.Player === "function") namespace.Player = patchShakaPlayerConstructor(namespace.Player);
    } catch (_) {}
    return namespace;
  }
  installGlobalObjectShield("shaka", patchShakaNamespace);

  installYoutubePlayerResponseShield();

  function scrubVideojsOptions(options) {
    if (!options || typeof options !== "object") return;
    if (options.plugins && typeof options.plugins === "object") {
      for (const key of Object.keys(options.plugins)) {
        if (adVideoPluginKey(key)) {
          delete options.plugins[key];
        } else {
          scrubNestedAdInventory(options.plugins[key]);
        }
      }
    }
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
  }

  const videojsFactoryPatches = new WeakMap();
  function patchVideojsFactory(factory) {
    if (typeof factory !== "function") return factory;
    const existingPatch = videojsFactoryPatches.get(factory);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(factory, {
        apply(target, thisArg, args) {
          try { scrubVideojsOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
      videojsFactoryPatches.set(factory, proxied);
      videojsFactoryPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return factory;
    }
  }

  function installVideojsAdvertisingShield() {
    let current = window.videojs;
    const existing = Object.getOwnPropertyDescriptor(window, "videojs");
    if (existing && existing.configurable === false) {
      try { window.videojs = patchVideojsFactory(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "videojs", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchVideojsFactory(value);
        },
      });
      if (current) window.videojs = current;
    } catch (_) {}
  }
  installVideojsAdvertisingShield();


  // Fluid Player is widespread on small independent sites and normally receives
  // its VAST inventory in the second constructor/factory argument as
  // vastOptions. Remove that object without touching layout or content playback.
  function scrubFluidPlayerOptions(options) {
    if (!options || typeof options !== "object") return;
    delete options.vastOptions;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
  }

  const fluidPlayerFactoryPatches = new WeakMap();
  function patchFluidPlayerFactory(factory) {
    if (typeof factory !== "function") return factory;
    const existingPatch = fluidPlayerFactoryPatches.get(factory);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(factory, {
        apply(target, thisArg, args) {
          try { scrubFluidPlayerOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
        construct(target, args, newTarget) {
          try { scrubFluidPlayerOptions(args[1]); } catch (_) {}
          return Reflect.construct(target, args, newTarget);
        },
      });
      fluidPlayerFactoryPatches.set(factory, proxied);
      fluidPlayerFactoryPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return factory;
    }
  }

  function installFluidPlayerAdvertisingShield() {
    let current = window.fluidPlayer;
    const existing = Object.getOwnPropertyDescriptor(window, "fluidPlayer");
    if (existing && existing.configurable === false) {
      try { window.fluidPlayer = patchFluidPlayerFactory(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "fluidPlayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchFluidPlayerFactory(value);
        },
      });
      if (current) window.fluidPlayer = current;
    } catch (_) {}
  }
  installFluidPlayerAdvertisingShield();

  // Kaltura's embed player is common on regional broadcaster and enterprise
  // video sites. Its IMA inventory normally lives in plugins.ima passed to
  // KalturaPlayer.setup(); remove only ad plugins/inventory while preserving
  // playback, targetId, and unrelated plugins.
  function scrubKalturaConfig(config) {
    if (!config || typeof config !== "object") return;
    for (const key of Object.keys(config)) {
      if (adInventoryConfigKey(key)) delete config[key];
    }
    if (!config.plugins || typeof config.plugins !== "object") return;
    for (const key of Object.keys(config.plugins)) {
      if (adVideoPluginKey(key)) {
        delete config.plugins[key];
      } else {
        scrubNestedAdInventory(config.plugins[key]);
      }
    }
  }

  const kalturaSetupPatches = new WeakMap();
  function patchKalturaNamespace(namespace) {
    if (!namespace || (typeof namespace !== "object" && typeof namespace !== "function")) return namespace;
    const setup = namespace.setup;
    if (typeof setup !== "function") return namespace;
    const existingPatch = kalturaSetupPatches.get(setup);
    if (existingPatch) {
      try { namespace.setup = existingPatch; } catch (_) {}
      return namespace;
    }
    try {
      const proxied = new Proxy(setup, {
        apply(target, thisArg, args) {
          try { scrubKalturaConfig(args[0]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
      kalturaSetupPatches.set(setup, proxied);
      kalturaSetupPatches.set(proxied, proxied);
      try { namespace.setup = proxied; } catch (_) {}
    } catch (_) {}
    return namespace;
  }

  function installKalturaAdvertisingShield() {
    let current = window.KalturaPlayer;
    const existing = Object.getOwnPropertyDescriptor(window, "KalturaPlayer");
    if (existing && existing.configurable === false) {
      patchKalturaNamespace(current);
      return;
    }
    try {
      Object.defineProperty(window, "KalturaPlayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchKalturaNamespace(value);
        },
      });
      if (current) window.KalturaPlayer = current;
    } catch (_) {}
  }
  installKalturaAdvertisingShield();


  // OpenPlayerJS v2 commonly puts its Google-IMA/VAST inventory in the second
  // constructor argument as `ads`. Removing only that branch lets the normal
  // HTML5/HLS playback configuration initialize without a blocked ad break.
  function scrubOpenPlayerOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
  }

  const openPlayerConstructorPatches = new WeakMap();
  function patchOpenPlayerConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = openPlayerConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          try { scrubOpenPlayerOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
        construct(target, args, newTarget) {
          try { scrubOpenPlayerOptions(args[1]); } catch (_) {}
          return Reflect.construct(target, args, newTarget);
        },
      });
      openPlayerConstructorPatches.set(playerConstructor, proxied);
      openPlayerConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function installOpenPlayerAdvertisingShield() {
    let current = window.OpenPlayerJS;
    const existing = Object.getOwnPropertyDescriptor(window, "OpenPlayerJS");
    if (existing && existing.configurable === false) {
      try { window.OpenPlayerJS = patchOpenPlayerConstructor(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "OpenPlayerJS", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchOpenPlayerConstructor(value);
        },
      });
      if (current) window.OpenPlayerJS = current;
    } catch (_) {}
  }
  installOpenPlayerAdvertisingShield();

  // Plyr's built-in IMA integration is configured as the second constructor
  // argument (`ads.tagUrl`/`publisherId`). Its static setup() instantiates the
  // original class internally, so patch both construction and setup.
  function scrubPlyrOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
  }

  const plyrConstructorPatches = new WeakMap();
  const plyrSetupPatches = new WeakMap();
  function patchPlyrSetup(setup) {
    if (typeof setup !== "function") return setup;
    const existingPatch = plyrSetupPatches.get(setup);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(setup, {
        apply(target, thisArg, args) {
          try { scrubPlyrOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
      plyrSetupPatches.set(setup, proxied);
      plyrSetupPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return setup;
    }
  }

  function patchPlyrConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = plyrConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          try { scrubPlyrOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
        construct(target, args, newTarget) {
          try { scrubPlyrOptions(args[1]); } catch (_) {}
          return Reflect.construct(target, args, newTarget);
        },
        get(target, property, receiver) {
          const value = Reflect.get(target, property, receiver);
          return property === "setup" ? patchPlyrSetup(value) : value;
        },
      });
      plyrConstructorPatches.set(playerConstructor, proxied);
      plyrConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function installPlyrAdvertisingShield() {
    let current = window.Plyr;
    const existing = Object.getOwnPropertyDescriptor(window, "Plyr");
    if (existing && existing.configurable === false) {
      try { window.Plyr = patchPlyrConstructor(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "Plyr", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchPlyrConstructor(value);
        },
      });
      if (current) window.Plyr = current;
    } catch (_) {}
  }
  installPlyrAdvertisingShield();

  // Radiant Media Player receives VAST/IMA inventory in player.init({...})
  // under `advertising`. Patch init on the instance instead of proxying the
  // whole player object, preserving private fields and ordinary methods.
  function scrubRadiantConfig(config) {
    if (!config || typeof config !== "object") return;
    for (const key of Object.keys(config)) {
      if (adInventoryConfigKey(key)) delete config[key];
    }
  }

  const radiantPatchedInstances = new WeakSet();
  function patchRadiantInstance(player) {
    if (!player || typeof player !== "object" || radiantPatchedInstances.has(player)) return player;
    const init = player.init;
    if (typeof init !== "function") return player;
    try {
      radiantPatchedInstances.add(player);
      player.init = new Proxy(init, {
        apply(target, thisArg, args) {
          try { scrubRadiantConfig(args[0]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
    } catch (_) {}
    return player;
  }

  const radiantConstructorPatches = new WeakMap();
  function patchRadiantConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = radiantConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          return patchRadiantInstance(Reflect.apply(target, thisArg, args));
        },
        construct(target, args, newTarget) {
          return patchRadiantInstance(Reflect.construct(target, args, newTarget));
        },
      });
      radiantConstructorPatches.set(playerConstructor, proxied);
      radiantConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function installRadiantAdvertisingShield() {
    let current = window.RadiantMP;
    const existing = Object.getOwnPropertyDescriptor(window, "RadiantMP");
    if (existing && existing.configurable === false) {
      try { window.RadiantMP = patchRadiantConstructor(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "RadiantMP", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchRadiantConstructor(value);
        },
      });
      if (current) window.RadiantMP = current;
    } catch (_) {}
  }
  installRadiantAdvertisingShield();

  // OvenPlayer uses OvenPlayer.create(container, config) and feeds IMA/VAST
  // through the top-level adTagUrl. Patch the create method rather than the
  // player instance because the configuration is consumed during creation.
  const ovenPlayerNamespaces = new WeakSet();
  function patchOvenPlayerNamespace(namespace) {
    if (!namespace || typeof namespace !== "object" || ovenPlayerNamespaces.has(namespace)) return namespace;
    const create = namespace.create;
    if (typeof create !== "function") return namespace;
    try {
      ovenPlayerNamespaces.add(namespace);
      namespace.create = new Proxy(create, {
        apply(target, thisArg, args) {
          try {
            const options = args[1];
            if (options && typeof options === "object") {
              for (const key of Object.keys(options)) {
                if (adInventoryConfigKey(key)) delete options[key];
              }
            }
          } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
      });
    } catch (_) {}
    return namespace;
  }

  function installOvenPlayerAdvertisingShield() {
    let current = window.OvenPlayer;
    const existing = Object.getOwnPropertyDescriptor(window, "OvenPlayer");
    if (existing && existing.configurable === false) {
      patchOvenPlayerNamespace(current);
      return;
    }
    try {
      Object.defineProperty(window, "OvenPlayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() {
          return current;
        },
        set(value) {
          current = patchOvenPlayerNamespace(value);
        },
      });
      if (current) window.OvenPlayer = current;
    } catch (_) {}
  }
  installOvenPlayerAdvertisingShield();

  // Clappr remains common on smaller/embed-driven video sites. Its IMA/VAST
  // plugins are usually passed explicitly while the tag URL lives in the
  // constructor options, so remove both without touching ordinary playback
  // plugins or the content source.
  function scrubClapprOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
    if (!Array.isArray(options.plugins)) return;
    const filtered = options.plugins.filter((plugin) => {
      const name = String(plugin?.name || plugin?.prototype?.name || "");
      const lower = name.toLowerCase();
      return !(/imaplugin|vast|vmap|adserver|advertis/.test(lower) || /^(?:ima|ads?)(?:[^a-z]|$)/.test(lower));
    });
    if (filtered.length !== options.plugins.length) options.plugins = filtered;
  }

  const clapprConstructorPatches = new WeakMap();
  function patchClapprPlayerConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = clapprConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const scrubFirstArgument = (args) => {
        try { scrubClapprOptions(args[0]); } catch (_) {}
        return args;
      };
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          return Reflect.apply(target, thisArg, scrubFirstArgument(args));
        },
        construct(target, args, newTarget) {
          return Reflect.construct(target, scrubFirstArgument(args), newTarget);
        },
      });
      clapprConstructorPatches.set(playerConstructor, proxied);
      clapprConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function patchClapprNamespace(namespace) {
    if (!namespace || typeof namespace !== "object" || namespace.__ultimateBlockerClapprPatched) return namespace;
    try {
      const descriptor = Object.getOwnPropertyDescriptor(namespace, "Player");
      if (!descriptor || typeof descriptor.value !== "function") {
        if (descriptor && descriptor.configurable === false && !descriptor.writable) return namespace;
        let current = descriptor?.value;
        Object.defineProperty(namespace, "Player", {
          configurable: true,
          enumerable: descriptor ? descriptor.enumerable : true,
          get() { return current; },
          set(value) { current = patchClapprPlayerConstructor(value); },
        });
        if (current) namespace.Player = current;
        Object.defineProperty(namespace, "__ultimateBlockerClapprPatched", { value: true, configurable: true });
        return namespace;
      }
      const patched = patchClapprPlayerConstructor(descriptor.value);
      if (descriptor.configurable !== false) {
        Object.defineProperty(namespace, "Player", { ...descriptor, value: patched });
      } else if (descriptor.writable) {
        namespace.Player = patched;
      } else {
        return namespace;
      }
      Object.defineProperty(namespace, "__ultimateBlockerClapprPatched", { value: true, configurable: true });
    } catch (_) {}
    return namespace;
  }

  function installClapprAdvertisingShield() {
    let current = window.Clappr;
    const existing = Object.getOwnPropertyDescriptor(window, "Clappr");
    if (existing && existing.configurable === false) {
      try { patchClapprNamespace(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "Clappr", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() { return current; },
        set(value) { current = patchClapprNamespace(value); },
      });
      if (current) window.Clappr = current;
    } catch (_) {}
  }
  installClapprAdvertisingShield();

  // THEOplayer normally receives CSAI inventory later through player.source
  // rather than in the constructor. Return a transparent instance proxy that
  // removes only explicit ad inventory while preserving every content source.
  function scrubTheoplayerSource(source) {
    if (!source || typeof source !== "object") return;
    const scrubOne = (item) => {
      if (!item || typeof item !== "object") return;
      for (const key of Object.keys(item)) {
        if (adInventoryConfigKey(key)) delete item[key];
      }
    };
    if (Array.isArray(source)) source.forEach(scrubOne);
    else scrubOne(source);
  }

  function scrubTheoplayerOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key)) delete options[key];
    }
    try { scrubTheoplayerSource(options.source); } catch (_) {}
  }

  const theoplayerWrappedInstances = new WeakSet();
  function wrapTheoplayerInstance(instance) {
    if (!instance || typeof instance !== "object" || theoplayerWrappedInstances.has(instance)) return instance;
    theoplayerWrappedInstances.add(instance);
    try {
      let owner = instance;
      let descriptor;
      while (owner && !descriptor) {
        descriptor = Object.getOwnPropertyDescriptor(owner, "source");
        if (!descriptor) owner = Object.getPrototypeOf(owner);
      }
      if (descriptor?.configurable === false) return instance;
      if (descriptor && typeof descriptor.set !== "function" && typeof descriptor.get !== "function" && !descriptor.writable) return instance;
      let current = descriptor && "value" in descriptor ? descriptor.value : undefined;
      try { scrubTheoplayerSource(current); } catch (_) {}
      Object.defineProperty(instance, "source", {
        configurable: true,
        enumerable: descriptor ? descriptor.enumerable : true,
        get() {
          return descriptor?.get ? descriptor.get.call(this) : current;
        },
        set(value) {
          try { scrubTheoplayerSource(value); } catch (_) {}
          if (descriptor?.set) descriptor.set.call(this, value);
          else current = value;
        },
      });
    } catch (_) {}
    return instance;
  }

  const theoplayerConstructorPatches = new WeakMap();
  function patchTheoplayerConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = theoplayerConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const scrubOptions = (args) => {
        try { scrubTheoplayerOptions(args[1]); } catch (_) {}
        return args;
      };
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          return wrapTheoplayerInstance(Reflect.apply(target, thisArg, scrubOptions(args)));
        },
        construct(target, args, newTarget) {
          return wrapTheoplayerInstance(Reflect.construct(target, scrubOptions(args), newTarget));
        },
      });
      theoplayerConstructorPatches.set(playerConstructor, proxied);
      theoplayerConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function patchTheoplayerNamespace(namespace) {
    if (!namespace || typeof namespace !== "object" || namespace.__ultimateBlockerTheoPatched) return namespace;
    try {
      const descriptor = Object.getOwnPropertyDescriptor(namespace, "Player");
      if (!descriptor || typeof descriptor.value !== "function") {
        if (descriptor && descriptor.configurable === false && !descriptor.writable) return namespace;
        let current = descriptor?.value;
        Object.defineProperty(namespace, "Player", {
          configurable: true,
          enumerable: descriptor ? descriptor.enumerable : true,
          get() { return current; },
          set(value) { current = patchTheoplayerConstructor(value); },
        });
        if (current) namespace.Player = current;
        Object.defineProperty(namespace, "__ultimateBlockerTheoPatched", { value: true, configurable: true });
        return namespace;
      }
      const patched = patchTheoplayerConstructor(descriptor.value);
      if (descriptor.configurable !== false) Object.defineProperty(namespace, "Player", { ...descriptor, value: patched });
      else if (descriptor.writable) namespace.Player = patched;
      else return namespace;
      Object.defineProperty(namespace, "__ultimateBlockerTheoPatched", { value: true, configurable: true });
    } catch (_) {}
    return namespace;
  }

  function installTheoplayerAdvertisingShield() {
    let current = window.THEOplayer;
    const existing = Object.getOwnPropertyDescriptor(window, "THEOplayer");
    if (existing && existing.configurable === false) {
      try { patchTheoplayerNamespace(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "THEOplayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() { return current; },
        set(value) { current = patchTheoplayerNamespace(value); },
      });
      if (current) window.THEOplayer = current;
    } catch (_) {}
  }
  installTheoplayerAdvertisingShield();

  // Bitmovin is common on smaller commercial streaming sites. Its VAST/IMA
  // inventory is normally declared in the constructor configuration, so a
  // transparent constructor patch can remove it without touching player methods.
  function scrubBitmovinConfig(config) {
    if (!config || typeof config !== "object") return;
    for (const key of Object.keys(config)) {
      if (adInventoryConfigKey(key)) delete config[key];
    }
    try { scrubTheoplayerSource(config.source); } catch (_) {}
  }

  const bitmovinConstructorPatches = new WeakMap();
  function patchBitmovinConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = bitmovinConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          try { scrubBitmovinConfig(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
        construct(target, args, newTarget) {
          try { scrubBitmovinConfig(args[1]); } catch (_) {}
          return Reflect.construct(target, args, newTarget);
        },
      });
      bitmovinConstructorPatches.set(playerConstructor, proxied);
      bitmovinConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function patchBitmovinPlayerNamespace(namespace) {
    if (!namespace || typeof namespace !== "object" || namespace.__ultimateBlockerBitmovinPatched) return namespace;
    try {
      const descriptor = Object.getOwnPropertyDescriptor(namespace, "Player");
      if (!descriptor || typeof descriptor.value !== "function") {
        // Some Bitmovin bundles create bitmovin.player first and only later
        // assign Player onto it. Hook the property itself rather than missing
        // that two-stage initialization.
        if (descriptor && descriptor.configurable === false && !descriptor.writable) return namespace;
        let current = descriptor?.value;
        Object.defineProperty(namespace, "Player", {
          configurable: true,
          enumerable: descriptor ? descriptor.enumerable : true,
          get() { return current; },
          set(value) { current = patchBitmovinConstructor(value); },
        });
        if (current) namespace.Player = current;
        Object.defineProperty(namespace, "__ultimateBlockerBitmovinPatched", { value: true, configurable: true });
        return namespace;
      }
      const patched = patchBitmovinConstructor(descriptor.value);
      if (descriptor.configurable !== false) Object.defineProperty(namespace, "Player", { ...descriptor, value: patched });
      else if (descriptor.writable) namespace.Player = patched;
      else return namespace;
      Object.defineProperty(namespace, "__ultimateBlockerBitmovinPatched", { value: true, configurable: true });
    } catch (_) {}
    return namespace;
  }

  function patchBitmovinRoot(root) {
    if (!root || (typeof root !== "object" && typeof root !== "function") || root.__ultimateBlockerBitmovinRoot) return root;
    try {
      const existing = Object.getOwnPropertyDescriptor(root, "player");
      if (existing && existing.configurable === false) {
        patchBitmovinPlayerNamespace(root.player);
      } else {
        let playerNamespace = root.player;
        Object.defineProperty(root, "player", {
          configurable: true,
          enumerable: existing ? existing.enumerable : true,
          get() { return playerNamespace; },
          set(value) { playerNamespace = patchBitmovinPlayerNamespace(value); },
        });
        if (playerNamespace) root.player = playerNamespace;
      }
      Object.defineProperty(root, "__ultimateBlockerBitmovinRoot", { value: true, configurable: true });
    } catch (_) {}
    return root;
  }

  function installBitmovinAdvertisingShield() {
    let current = window.bitmovin;
    const existing = Object.getOwnPropertyDescriptor(window, "bitmovin");
    if (existing && existing.configurable === false) {
      try { patchBitmovinRoot(current); } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "bitmovin", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() { return current; },
        set(value) { current = patchBitmovinRoot(value); },
      });
      if (current) window.bitmovin = current;
    } catch (_) {}
  }
  installBitmovinAdvertisingShield();

  // MediaElement.js is common on long-tail sites. Its ads plugin receives
  // preroll/midroll/postroll media and click-through URLs as plain option keys,
  // so constructor-time scrubbing is both effective and low risk.
  function scrubMediaElementOptions(options) {
    if (!options || typeof options !== "object") return;
    for (const key of Object.keys(options)) {
      if (adInventoryConfigKey(key) || /^ads?(?:pre|mid|post)roll.*$/i.test(key)) delete options[key];
    }
  }

  const mediaElementConstructorPatches = new WeakMap();
  function patchMediaElementConstructor(playerConstructor) {
    if (typeof playerConstructor !== "function") return playerConstructor;
    const existingPatch = mediaElementConstructorPatches.get(playerConstructor);
    if (existingPatch) return existingPatch;
    try {
      const proxied = new Proxy(playerConstructor, {
        apply(target, thisArg, args) {
          try { scrubMediaElementOptions(args[1]); } catch (_) {}
          return Reflect.apply(target, thisArg, args);
        },
        construct(target, args, newTarget) {
          try { scrubMediaElementOptions(args[1]); } catch (_) {}
          return Reflect.construct(target, args, newTarget);
        },
      });
      mediaElementConstructorPatches.set(playerConstructor, proxied);
      mediaElementConstructorPatches.set(proxied, proxied);
      return proxied;
    } catch (_) {
      return playerConstructor;
    }
  }

  function installMediaElementAdvertisingShield() {
    let current = window.MediaElementPlayer;
    const existing = Object.getOwnPropertyDescriptor(window, "MediaElementPlayer");
    if (existing && existing.configurable === false) {
      try {
        const patched = patchMediaElementConstructor(current);
        if (existing.writable) window.MediaElementPlayer = patched;
      } catch (_) {}
      return;
    }
    try {
      Object.defineProperty(window, "MediaElementPlayer", {
        configurable: true,
        enumerable: existing ? existing.enumerable : true,
        get() { return current; },
        set(value) { current = patchMediaElementConstructor(value); },
      });
      if (current) window.MediaElementPlayer = current;
    } catch (_) {}
  }
  installMediaElementAdvertisingShield();

  // Smaller bespoke players often keep a visible "Skip Ad" control even when
  // their ad network script was removed. YouTube already has a dedicated
  // skipper; this deliberately stricter generic passer only clicks explicit ad
  // labels, or a bare Skip control inside an obviously ad-related player UI.
  const clickedAdSkipButtons = new WeakSet();

  function adSkipLabel(element) {
    const label = String(element.getAttribute?.("aria-label") || element.textContent || "").trim();
    if (/^(?:skip|close)(?:\s+the)?\s+(?:ad|ads|advertisement)s?\s*[▶›>⏭]?$/i.test(label)
      || /^(?:動画)?広告を(?:スキップ(?:する)?|閉じる)(?:[▶›>⏭])?$/u.test(label)
      || /^(?:跳过广告|跳過廣告|광고\s*건너뛰기)\s*[▶›>⏭]?$/u.test(label)) return true;
    if (!/^(?:skip|スキップ|跳过|跳過|건너뛰기)\s*[▶›>⏭]?$/i.test(label)) return false;
    let node = element;
    for (let depth = 0; node && depth < 5; depth += 1, node = node.parentElement || node.getRootNode?.().host) {
      const identity = `${node.id || ""} ${typeof node.className === "string" ? node.className : ""}`;
      if (/(?:^|[^a-z])(?:ad|ads|advert|advertisement|commercial)(?:[^a-z]|$)/i.test(identity)) return true;
    }
    return false;
  }

  function visibleControl(element) {
    if (!(element instanceof Element)) return false;
    if (element.disabled || element.getAttribute("aria-disabled") === "true") return false;
    const style = getComputedStyle(element);
    if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") return false;
    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function pressGenericControl(element) {
    const rect = element.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 };
    const init = {
      bubbles: true,
      cancelable: true,
      composed: true,
      clientX: rect.left + rect.width / 2,
      clientY: rect.top + rect.height / 2,
    };
    for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup"]) {
      const Ctor = type.startsWith("pointer") && typeof PointerEvent === "function" ? PointerEvent : MouseEvent;
      try { element.dispatchEvent(new Ctor(type, init)); } catch (_) {}
    }
    let suppressingClick = true;
    const suppressNavigation = (event) => {
      if (suppressingClick) event.preventDefault();
    };
    try { document.addEventListener("click", suppressNavigation, { capture: true, once: true }); } catch (_) {}
    try { element.click(); } catch (_) {}
    // If a detached/hostile control throws before dispatching click, do not
    // leave a one-shot listener behind to cancel the user's next unrelated click.
    queueMicrotask(() => {
      suppressingClick = false;
      try { document.removeEventListener("click", suppressNavigation, { capture: true }); } catch (_) {}
    });
  }

  function scanGenericAdSkipButtons(rootNode = document) {
    if (!document.querySelector?.("video,audio")) return 0;
    let clicked = 0;
    const visit = (node, depth = 0) => {
      if (!node || depth > 5) return;
      for (const element of node.querySelectorAll?.("button,[role='button'],a") || []) {
        if (clickedAdSkipButtons.has(element) || !adSkipLabel(element) || !visibleControl(element)) continue;
        clickedAdSkipButtons.add(element);
        pressGenericControl(element);
        clicked += 1;
      }
      // Embedded players often put the skip control in a shadow root. Traverse
      // open shadow trees with a hard element budget so minor players work
      // without turning the periodic scan into a whole-page walk.
      if (depth >= 5 || typeof node.querySelectorAll !== "function") return;
      let inspected = 0;
      const pending = [node];
      while (pending.length && inspected < 1000) {
        const current = pending.shift();
        for (const host of current?.children || []) {
          if (inspected >= 1000) break;
          inspected += 1;
          if (host.shadowRoot) visit(host.shadowRoot, depth + 1);
          if (host.children?.length) pending.push(host);
        }
      }
    };
    visit(rootNode);
    return clicked;
  }

  let genericAdSkipScanQueued = false;
  function queueGenericAdSkipScan() {
    if (genericAdSkipScanQueued) return;
    genericAdSkipScanQueued = true;
    setTimeout(() => {
      genericAdSkipScanQueued = false;
      scanGenericAdSkipButtons();
    }, 250);
  }
  document.addEventListener("play", (event) => {
    if (event.target instanceof HTMLMediaElement) queueGenericAdSkipScan();
  }, true);
  setInterval(() => {
    if (document.querySelector?.("video,audio")) scanGenericAdSkipButtons();
  }, 1500);


  // Direct Google IMA integrations are common on minor video sites. When the
  // SDK script is blocked, the player otherwise waits forever for a preroll
  // that can never arrive. Install a compact no-ad IMA facade only after that
  // script actually fails; a healthy SDK is never replaced. The facade completes
  // every requested break immediately and reports no cue points, so content
  // resumes through the same events integrations already use.
  function installGoogleImaCompat() {
    try {
      const google = window.google = window.google || {};
      if (google.ima?.AdsLoader && !google.ima.__ultimateBlockerCompat) return true;
      const ima = google.ima = google.ima || {};
      if (ima.__ultimateBlockerCompat) return true;
      const addListener = (owner, type, listener) => {
        if (typeof listener !== "function") return;
        if (!owner.__listeners.has(type)) owner.__listeners.set(type, new Set());
        owner.__listeners.get(type).add(listener);
      };
      const removeListener = (owner, type, listener) => {
        owner.__listeners.get(type)?.delete(listener);
      };
      const emit = (owner, type, event = {}) => {
        if (!event.type) event.type = type;
        for (const listener of [...(owner.__listeners.get(type) || [])]) {
          try { listener(event); } catch (_) {}
        }
      };
      class UltimateImaAdsManager {
        constructor() {
          this.__listeners = new Map();
          this.volume = 1;
          this.width = 0;
          this.height = 0;
        }
        addEventListener(type, listener) { addListener(this, type, listener); }
        removeEventListener(type, listener) { removeListener(this, type, listener); }
        collapse() {}
        configureAdsManager() {}
        destroy() { this.__listeners.clear(); }
        discardAdBreak() {}
        expand() {}
        focus() {}
        getAdSkippableState() { return false; }
        getCuePoints() { return [0]; }
        getCurrentAd() { return null; }
        getCurrentAdCuePoints() { return []; }
        getRemainingTime() { return 0; }
        getVolume() { return this.volume; }
        init(width, height, viewMode) {
          this.width = width || 0;
          this.height = height || 0;
          this.viewMode = viewMode;
        }
        isCustomClickTrackingUsed() { return false; }
        isCustomPlaybackUsed() { return false; }
        pause() {}
        requestNextAdBreak() {}
        resize() {}
        resume() {}
        setVolume(volume) { this.volume = Number(volume) || 0; }
        skip() {}
        start() {
          setTimeout(() => {
            emit(this, ima.AdEvent.Type.ALL_ADS_COMPLETED);
            emit(this, ima.AdEvent.Type.CONTENT_RESUME_REQUESTED);
          }, 0);
        }
        stop() {}
        updateAdsRenderingSettings() {}
      }
      class UltimateImaAdsLoader {
        constructor(settings) {
          this.__listeners = new Map();
          this.settings = settings || null;
        }
        addEventListener(type, listener) { addListener(this, type, listener); }
        removeEventListener(type, listener) { removeListener(this, type, listener); }
        contentComplete() {}
        destroy() { this.__listeners.clear(); }
        getSettings() { return this.settings || ima.settings || null; }
        getVersion() { return ima.VERSION; }
        requestAds(request, userRequestContext) {
          setTimeout(() => {
            const manager = new UltimateImaAdsManager();
            emit(this, ima.AdsManagerLoadedEvent.Type.ADS_MANAGER_LOADED, {
              getAdsManager: () => manager,
              getUserRequestContext: () => userRequestContext,
            });
          }, 0);
        }
      }
      class UltimateImaAdDisplayContainer {
        constructor(containerElement, videoElement, clickElement) {
          this.containerElement = containerElement || null;
          this.videoElement = videoElement || null;
          this.clickElement = clickElement || null;
        }
        destroy() {}
        initialize() {}
      }
      class UltimateImaAdsRequest {}
      class UltimateImaAdsRenderingSettings {}
      class UltimateImaSdkSettings {
        constructor() { this.companionBackfillMode = "always"; this.vpaidMode = 1; }
        getCompanionBackfill() { return this.companionBackfillMode; }
        getDisableCustomPlaybackForIOS10Plus() { return false; }
        getFeatureFlags() { return {}; }
        getLocale() { return this.locale || ""; }
        getNumRedirects() { return this.numRedirects || 4; }
        getPlayerType() { return this.playerType || ""; }
        getPlayerVersion() { return this.playerVersion || ""; }
        getPpid() { return this.ppid || ""; }
        getSessionId() { return this.sessionId || ""; }
        getVpaidMode() { return this.vpaidMode; }
        isCookiesEnabled() { return false; }
        setAutoPlayAdBreaks() {}
        setCompanionBackfill(mode) { this.companionBackfillMode = mode; }
        setCookiesEnabled() {}
        setDisableCustomPlaybackForIOS10Plus() {}
        setFeatureFlags(flags) { this.featureFlags = flags || {}; }
        setLocale(locale) { this.locale = locale; }
        setNumRedirects(value) { this.numRedirects = value; }
        setPlayerType(value) { this.playerType = value; }
        setPlayerVersion(value) { this.playerVersion = value; }
        setPpid(value) { this.ppid = value; }
        setSessionId(value) { this.sessionId = value; }
        setVpaidMode(value) { this.vpaidMode = value; }
      }
      class UltimateImaAdError {
        constructor(message, code, type) {
          this.message = message || "";
          this.code = code || 0;
          this.type = type || "adLoadError";
        }
        getErrorCode() { return this.code; }
        getInnerError() { return null; }
        getMessage() { return this.message; }
        getType() { return this.type; }
        getVastErrorCode() { return 0; }
      }
      ima.AdDisplayContainer = ima.AdDisplayContainer || UltimateImaAdDisplayContainer;
      ima.AdsLoader = ima.AdsLoader || UltimateImaAdsLoader;
      ima.AdsRequest = ima.AdsRequest || UltimateImaAdsRequest;
      ima.AdsRenderingSettings = ima.AdsRenderingSettings || UltimateImaAdsRenderingSettings;
      ima.ImaSdkSettings = ima.ImaSdkSettings || UltimateImaSdkSettings;
      ima.settings = ima.settings || new ima.ImaSdkSettings();
      ima.AdError = ima.AdError || UltimateImaAdError;
      ima.AdError.Type = ima.AdError.Type || { AD_LOAD_ERROR: "adLoadError", AD_PLAY_ERROR: "adPlayError" };
      ima.AdError.ErrorCode = ima.AdError.ErrorCode || {
        VAST_MALFORMED_RESPONSE: 1012,
        UNKNOWN_AD_RESPONSE: 1010,
        VAST_LOAD_TIMEOUT: 1011,
      };
      ima.AdErrorEvent = ima.AdErrorEvent || function UltimateImaAdErrorEvent(error) {
        this.type = ima.AdErrorEvent.Type.AD_ERROR;
        this.error = error;
        this.getError = () => error;
        this.getUserRequestContext = () => undefined;
      };
      ima.AdErrorEvent.Type = ima.AdErrorEvent.Type || { AD_ERROR: "adError" };
      ima.AdsManagerLoadedEvent = ima.AdsManagerLoadedEvent || function UltimateImaAdsManagerLoadedEvent() {};
      ima.AdsManagerLoadedEvent.Type = ima.AdsManagerLoadedEvent.Type || { ADS_MANAGER_LOADED: "adsManagerLoaded" };
      ima.ViewMode = ima.ViewMode || { NORMAL: "normal", FULLSCREEN: "fullscreen" };
      ima.AdEvent = ima.AdEvent || function UltimateImaAdEvent(type) { this.type = type; };
      ima.AdEvent.Type = Object.assign({
        AD_BREAK_READY: "adBreakReady",
        AD_BUFFERING: "adBuffering",
        AD_METADATA: "adMetadata",
        AD_PROGRESS: "adProgress",
        ALL_ADS_COMPLETED: "allAdsCompleted",
        CLICK: "click",
        COMPLETE: "complete",
        CONTENT_PAUSE_REQUESTED: "contentPauseRequested",
        CONTENT_RESUME_REQUESTED: "contentResumeRequested",
        DURATION_CHANGE: "durationChange",
        FIRST_QUARTILE: "firstQuartile",
        IMPRESSION: "impression",
        INTERACTION: "interaction",
        LINEAR_CHANGED: "linearChanged",
        LOADED: "loaded",
        LOG: "log",
        MIDPOINT: "midpoint",
        PAUSED: "pause",
        RESUMED: "resume",
        SKIPPABLE_STATE_CHANGED: "skippableStateChanged",
        SKIPPED: "skip",
        STARTED: "start",
        THIRD_QUARTILE: "thirdQuartile",
        USER_CLOSE: "userClose",
        VIDEO_CLICKED: "videoClicked",
        VIDEO_ICON_CLICKED: "videoIconClicked",
        VOLUME_CHANGED: "volumeChange",
        VOLUME_MUTED: "mute",
      }, ima.AdEvent.Type || {});
      ima.VERSION = ima.VERSION || "3.0.0-ultimateblocker";
      Object.defineProperty(ima, "__ultimateBlockerCompat", { configurable: true, value: true });
      return true;
    } catch (_) {
      return false;
    }
  }

  // Many independent video sites use video.js plus videojs-contrib-ads. When
  // the ad plugin itself is blocked, the core player survives but integrations
  // can stall or throw because player.ads() no longer exists. Install a compact
  // compatibility plugin only after that plugin script actually failed; healthy
  // contrib-ads installs are never replaced.
  function installVideojsAdsCompat() {
    const videojs = window.videojs;
    if (!videojs || videojs.__ultimateBlockerAdsCompat) return Boolean(videojs?.__ultimateBlockerAdsCompat);
    const registerPlugin = videojs.registerPlugin || videojs.plugin;
    if (typeof registerPlugin !== "function") return false;
    try {
      if (typeof videojs.getPlugin === "function" && videojs.getPlugin("ads")) {
        videojs.__ultimateBlockerAdsCompat = true;
        return true;
      }
      registerPlugin.call(videojs, "ads", function ultimateBlockerVideojsAds() {
        const player = this;
        let inAd = false;
        const api = {
          VERSION: "ultimateblocker-compat",
          disableNextSnapshotRestore: false,
          adType: null,
          settings: { stitchedAds: false },
          reset() {
            inAd = false;
            this.disableNextSnapshotRestore = false;
            this.adType = null;
          },
          stitchedAds(arg) {
            if (arg !== undefined) this.settings.stitchedAds = Boolean(arg);
            return Boolean(this.settings.stitchedAds);
          },
          startLinearAdMode() {
            if (inAd) return;
            inAd = true;
            this.adType = "linear";
            try { player.trigger?.("contentpaused"); } catch (_) {}
            try { player.trigger?.("ads-ad-started"); } catch (_) {}
            // The ad payload is absent or blocked. Finish the break immediately
            // rather than leaving the player in linear-ad mode forever.
            setTimeout(() => api.endLinearAdMode(), 0);
          },
          endLinearAdMode() {
            if (!inAd) return;
            inAd = false;
            this.adType = null;
            for (const type of ["ads-ad-ended", "adended", "contentresumed"]) {
              try { player.trigger?.(type); } catch (_) {}
            }
          },
          skipLinearAdMode() {
            inAd = false;
            this.adType = null;
            for (const type of ["adscanceled", "contentresumed"]) {
              try { player.trigger?.(type); } catch (_) {}
            }
          },
          isInAdMode() { return inAd; },
          isAdPlaying() { return inAd; },
          inAdBreak() { return inAd; },
          isWaitingForAdBreak() { return false; },
          isContentResuming() { return false; },
          shouldPlayContentBehindAd() { return false; },
          videoElementRecycled() { return false; },
          cancelContentPlay() {},
          debug() {},
          cueTextTracks: {},
          adMacroReplacement(value) { return value; },
        };
        player.ads = api;
        setTimeout(() => {
          try { player.trigger?.("adsready"); } catch (_) {}
        }, 0);
      });
      videojs.__ultimateBlockerAdsCompat = true;
      return true;
    } catch (_) {
      return false;
    }
  }

  function installVideojsImaCompat() {
    const videojs = window.videojs;
    if (!videojs || videojs.__ultimateBlockerImaCompat) return Boolean(videojs?.__ultimateBlockerImaCompat);
    const registerPlugin = videojs.registerPlugin || videojs.plugin;
    if (typeof registerPlugin !== "function") return false;
    try {
      if (typeof videojs.getPlugin === "function" && videojs.getPlugin("ima")) {
        videojs.__ultimateBlockerImaCompat = true;
        installVideojsAdsCompat();
        return true;
      }
      registerPlugin.call(videojs, "ima", function ultimateBlockerVideojsIma() {
        const player = this;
        const endedListeners = new Set();
        const eventListeners = new Map();
        this.ima = {
          addContentAndAdsEndedListener(listener) { if (typeof listener === "function") endedListeners.add(listener); },
          addContentEndedListener(listener) { if (typeof listener === "function") endedListeners.add(listener); },
          addEventListener(event, callback) {
            if (typeof callback !== "function") return;
            if (!eventListeners.has(event)) eventListeners.set(event, new Set());
            eventListeners.get(event).add(callback);
          },
          changeAdTag() {},
          getAdsManager() { return null; },
          initializeAdDisplayContainer() {},
          pauseAd() {},
          playAdBreak() {},
          requestAds() {
            // The real IMA ad stack is absent. Signal the no-preroll path so
            // contrib-ads style integrations do not keep content playback gated.
            setTimeout(() => {
              try { player.trigger?.("nopreroll"); } catch (_) {}
              try { player.trigger?.("contentresumed"); } catch (_) {}
            }, 0);
          },
          resumeAd() {},
          setAdBreakReadyListener() {},
          setContentWithAdTag(contentSrc) { if (contentSrc) player.src?.(contentSrc); },
          setContentWithAdsResponse(contentSrc) { if (contentSrc) player.src?.(contentSrc); },
          setContentWithAdsRequest(contentSrc) { if (contentSrc) player.src?.(contentSrc); },
          setShowCountdown() {},
          streamEndedListener() {},
        };
      });
      videojs.__ultimateBlockerImaCompat = true;
      installVideojsAdsCompat();
      return true;
    } catch (_) {
      return false;
    }
  }

  function ensureVideojsImaCompat(attempt = 0) {
    if (installVideojsImaCompat() || attempt >= 40) return;
    setTimeout(() => ensureVideojsImaCompat(attempt + 1), 250);
  }

  function ensureVideojsAdsCompat(attempt = 0) {
    if (installVideojsAdsCompat() || attempt >= 40) return;
    setTimeout(() => ensureVideojsAdsCompat(attempt + 1), 250);
  }

  // Google PAL is increasingly used beside IMA on minor video sites. If the
  // PAL loader itself is blocked, integrations often await a nonce before
  // starting content. Provide the real `goog.pal` shape with an inert nonce;
  // no network state or identifiers are generated beyond a random local token.
  function installGooglePalCompat() {
    try {
      const goog = window.goog = window.goog || {};
      if (goog.pal?.NonceLoader && !goog.pal.__ultimateBlockerCompat) return true;
      const pal = goog.pal = goog.pal || {};
      if (pal.__ultimateBlockerCompat) return true;
      class UltimatePalNonceRequest {
        constructor() {
          this.continuousPlayback = null;
          this.adWillPlayMuted = null;
          this.adWillAutoPlay = null;
          this.descriptionUrl = "";
          this.iconsSupported = false;
          this.nonceLengthLimit = Number.MAX_SAFE_INTEGER;
          this.omidPartnerName = "";
          this.omidPartnerVersion = "";
          this.playerType = "";
          this.playerVersion = "";
          this.ppid = "";
          this.sessionId = "";
          this.skippablesSupported = false;
          this.supportedApiFrameworks = [];
          this.videoHeight = -1;
          this.videoWidth = -1;
          this.url = "";
        }
      }
      class UltimatePalNonceManager {
        constructor(nonce, request) {
          this.nonce = nonce;
          this.request = request || null;
        }
        getNonce() { return this.nonce; }
        sendAdClick() {}
        sendAdImpression() {}
        sendAdTouch() {}
        sendPlaybackEnd() { return Promise.resolve(); }
        sendPlaybackStart() { return Promise.resolve(); }
      }
      class UltimatePalNonceLoader {
        loadNonceManager(request) {
          const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
          let nonce = "";
          const cryptoObject = window.crypto || window.msCrypto;
          if (cryptoObject?.getRandomValues) {
            const bytes = new Uint8Array(48);
            cryptoObject.getRandomValues(bytes);
            for (const byte of bytes) nonce += alphabet[byte & 63];
          } else {
            for (let index = 0; index < 48; index += 1) nonce += alphabet[Math.floor(Math.random() * alphabet.length)];
          }
          return Promise.resolve(new UltimatePalNonceManager(nonce, request));
        }
      }
      class UltimatePalConsentSettings {}
      class UltimatePalGoogleAdManagerSettings {
        constructor() {
          this.disableLimitedAdsStorage = false;
          this.disableFirstPartyIdentifiers = false;
        }
      }
      pal.ConsentSettings = pal.ConsentSettings || UltimatePalConsentSettings;
      pal.GoogleAdManagerSettings = pal.GoogleAdManagerSettings || UltimatePalGoogleAdManagerSettings;
      pal.NonceLoader = pal.NonceLoader || UltimatePalNonceLoader;
      pal.NonceManager = pal.NonceManager || UltimatePalNonceManager;
      pal.NonceRequest = pal.NonceRequest || UltimatePalNonceRequest;
      Object.defineProperty(pal, "__ultimateBlockerCompat", { value: true, configurable: true });
      return true;
    } catch (_) {
      return false;
    }
  }

  document.addEventListener("error", (event) => {
    const node = event.target;
    if (!(node instanceof HTMLScriptElement)) return;
    const src = String(node.src || "");
    const redirectEntries = networkRedirectRules(src, "GET", "script");
    const redirectResource = preferredRedirectEntry(redirectEntries)?.replacement || "";
    const redirectSurrogate = surrogateForRedirectResource(redirectResource);
    if (redirectSurrogate) invokeMainScriptlet(redirectSurrogate.name, redirectSurrogate.args);
    applyBlockedScriptSurrogate(src);
    const noopScriptRedirect = redirectSurrogate || redirectEntries
      .some((entry) => /^(?:noopjs|noop\.js|noop\.txt|nooptext|empty|none)$/i.test(String(entry.replacement || "")));
    if (noopScriptRedirect) {
      // Safari's static blocker can only make parser-created scripts fail at
      // the network layer. A noop.js redirect is supposed to be a successful
      // empty script, so hide the network error from page-level detectors and
      // complete the element as an empty successful load.
      event.preventDefault();
      event.stopImmediatePropagation();
      const completionKey = absolutePageUrl(src);
      if (noopScriptCompletionArmed.get(node) !== completionKey) {
        noopScriptCompletionArmed.set(node, completionKey);
        queueMicrotask(() => {
          try { node.dispatchEvent(new Event("load")); } catch (_) {}
        });
      }
      return;
    }
    if (/(?:videojs[.-](?:contrib[.-])?ads|videojs\.ads|contrib-ads)/i.test(src)) ensureVideojsAdsCompat();
    if (/(?:videojs[.-]ima|videojs\.ima)/i.test(src)) ensureVideojsImaCompat();
    if (/imasdk\.googleapis\.com\/js\/sdkloader\/ima3(?:_dai)?(?:_debug)?(?:\.js|[?#])/i.test(src)) installGoogleImaCompat();
    if (/imasdk\.googleapis\.com\/pal\/sdkloader\/pal(?:_debug)?(?:\.js|[?#])/i.test(src)) installGooglePalCompat();
  }, true);


  // Generic anti-adblock scripts often insert a small bait element with an
  // obvious ad name, then treat zero measurements as proof that a content
  // blocker hid it. Only spoof measurements for such clearly ad-labelled
  // elements, and only when they really collapsed; normal page layout and
  // non-ad widgets keep their real values.
  function adMeasurementBait(element) {
    if (!(element instanceof Element)) return false;
    const className = typeof element.className === "string" ? element.className : "";
    const identity = `${element.id || ""} ${className}`.toLowerCase();
    if (!identity.trim()) return false;
    return /(?:^|[\s_-])(?:ad|ads|adsbox|adbox|adsbygoogle|ad-banner|ad-container|ad-wrapper|ad-slot|ad-unit|ad-placeholder|adslot|adunit|adcontainer|adwrapper|adplaceholder|adbanner|adspace|adframe|adsense|doubleclick|bannerad|banner-ad|adspot|ad-spot|[0-9]{2,4}x[0-9]{2,4}|advertisement|advertising|advert|sponsored|sponsor|sponsoredcontent|text-ad|textad)(?:$|[\s_-])/i.test(identity);
  }

  function visibleBaitRect(rect) {
    const left = Number(rect.left ?? rect.x ?? 0);
    const top = Number(rect.top ?? rect.y ?? 0);
    const width = 300;
    const height = 250;
    try {
      if (typeof DOMRect === "function") return new DOMRect(left, top, width, height);
    } catch (_) {}
    return {
      x: left,
      y: top,
      left,
      top,
      width,
      height,
      right: left + width,
      bottom: top + height,
      toJSON() {
        return { x: this.x, y: this.y, left: this.left, top: this.top, width: this.width, height: this.height, right: this.right, bottom: this.bottom };
      },
    };
  }

  function collapsedRect(rect) {
    const width = Number(rect.width ?? ((rect.right ?? 0) - (rect.left ?? 0)));
    const height = Number(rect.height ?? ((rect.bottom ?? 0) - (rect.top ?? 0)));
    return width === 0 && height === 0;
  }

  function installAdMeasurementShield() {
    if (globalThis.ultimateBlockerAdMeasurementShield === true) return;
    globalThis.ultimateBlockerAdMeasurementShield = true;
    for (const [property, fallback] of [["offsetWidth", 300], ["offsetHeight", 250], ["clientWidth", 300], ["clientHeight", 250]]) {
      const descriptor = Object.getOwnPropertyDescriptor(HTMLElement.prototype, property);
      if (!descriptor?.get) continue;
      try {
        Object.defineProperty(HTMLElement.prototype, property, {
          configurable: true,
          enumerable: descriptor.enumerable,
          get() {
            const value = Reflect.apply(descriptor.get, this, []);
            return value === 0 && adMeasurementBait(this) ? fallback : value;
          },
        });
        disguiseReplacedAccessors(HTMLElement.prototype, property, descriptor);
      } catch (_) {}
    }
    const offsetParentDescriptor = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "offsetParent");
    if (offsetParentDescriptor?.get) {
      try {
        Object.defineProperty(HTMLElement.prototype, "offsetParent", {
          configurable: true,
          enumerable: offsetParentDescriptor.enumerable,
          get() {
            const value = Reflect.apply(offsetParentDescriptor.get, this, []);
            return value === null && adMeasurementBait(this) ? (this.parentElement || document.body) : value;
          },
        });
        disguiseReplacedAccessors(HTMLElement.prototype, "offsetParent", offsetParentDescriptor);
      } catch (_) {}
    }
    const originalGetComputedStyle = typeof window.getComputedStyle === "function" ? window.getComputedStyle : null;
    if (originalGetComputedStyle) {
      try {
        window.getComputedStyle = function patchedAdBaitComputedStyle(element, pseudoElement) {
          const style = Reflect.apply(originalGetComputedStyle, window, [element, pseudoElement]);
          if (pseudoElement || !adMeasurementBait(element)) return style;
          const hidden = () => style.display === "none" || style.visibility === "hidden" || style.opacity === "0";
          return new Proxy(style, {
            get(target, property) {
              if (property === "display" && target.display === "none") return "block";
              if (property === "visibility" && target.visibility === "hidden") return "visible";
              if (property === "opacity" && target.opacity === "0") return "1";
              if (property === "width" && hidden()) return "300px";
              if (property === "height" && hidden()) return "250px";
              if (property === "getPropertyValue") {
                const getPropertyValue = (name) => {
                  const key = String(name || "").toLowerCase();
                  if (key === "display" && target.display === "none") return "block";
                  if (key === "visibility" && target.visibility === "hidden") return "visible";
                  if (key === "opacity" && target.opacity === "0") return "1";
                  if (key === "width" && hidden()) return "300px";
                  if (key === "height" && hidden()) return "250px";
                  return target.getPropertyValue(key);
                };
                return disguiseNativeFunction(getPropertyValue, target.getPropertyValue, true);
              }
              const value = Reflect.get(target, property);
              return typeof value === "function" ? value.bind(target) : value;
            },
          });
        };
        disguiseNativeFunction(window.getComputedStyle, originalGetComputedStyle, true);
      } catch (_) {}
    }
    for (const method of ["getBoundingClientRect", "getClientRects"]) {
      const original = Element.prototype[method];
      if (typeof original !== "function") continue;
      try {
        Element.prototype[method] = function patchedAdBaitMeasurement(...args) {
          const result = Reflect.apply(original, this, args);
          if (!adMeasurementBait(this)) return result;
          if (method === "getBoundingClientRect") return collapsedRect(result) ? visibleBaitRect(result) : result;
          const first = result[0];
          if (!result.length) return [visibleBaitRect({ left: 0, top: 0 })];
          return first && collapsedRect(first) ? [visibleBaitRect(first)] : result;
        };
        disguiseNativeFunction(Element.prototype[method], original, true);
      } catch (_) {}
    }
  }
  installAdMeasurementShield();

  const nativeSendBeacon = navigator.sendBeacon;
  if (typeof nativeSendBeacon === "function") {
    navigator.sendBeacon = disguiseNativeFunction(new Proxy(nativeSendBeacon, {
      apply(target, thisArg, args) {
        if (permissionNetworkDenied(args[0]) || methodBlockRules(args[0], "POST", "ping").length || networkBlockRules(args[0], "POST", "ping").length) return true;
        const rewritten = sanitizedSubresourceUrl(args[0], "ping");
        if (rewritten && rewritten !== absolutePageUrl(args[0])) {
          args = [...args];
          args[0] = rewritten;
        }
        return Reflect.apply(target, thisArg, args);
      },
    }), nativeSendBeacon);
  }
})();
