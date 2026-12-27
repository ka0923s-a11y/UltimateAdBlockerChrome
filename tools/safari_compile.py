#!/usr/bin/env python3
"""Compile Adblock Plus / EasyList filters into Safari content-blocker JSON.

Supports the subset Safari can express:
  network:  ||host^, bare DNS-style hosts, |anchors|, *, ^, @@exceptions, $third-party,
            $domain=, resource types, $match-case, $document/$popup navigation blocks,
            $denyallow expansion, $badfilter removal, empty $redirect resources as blocks,
            conditional $redirect-rule substitutions exported only to Advanced,
            @@...$document (site allowlist)
  cosmetic: ##selector, domain##selector, ~domain, domain.* (TLD wildcard), #@# exceptions,
            ordinary #?# extended CSS (including :-abp-has → :has and display:none styles),
            @@...$elemhide (no hiding at all)
A blocker with network rules only also lets the user open any address: a rule without a type
would otherwise block the page itself (a blank tab after tapping a link), which Adblock Plus
syntax never means unless the rule says $document.
Everything else (unsupported regex rules, unknown functional $redirect resources,
and network-only modifiers Safari lacks) is skipped and counted in the report.
Scriptlets, inline JavaScript, procedural cosmetics, approximate HTML filtering,
recognized JavaScript redirect surrogates, and conservative $removeparam/$urlskip/
$uritransform/$replace/$method/$csp/$header/$permissions/network-only rules are
compiled into the Advanced web extension instead. Exact duplicate rules and rules
already covered by a bare host block are removed so more list coverage fits the budget.

Usage: python3 tools/filters/compile.py   (reads filters/sources.json, writes each blocker's blockerList.json)
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# ABP type option → Safari resource-type. `css`/`frame` are common aliases;
# SafariConverterLib accepts the same spellings.
TYPE_MAP = {
    "script": "script", "image": "image", "stylesheet": "style-sheet", "css": "style-sheet", "font": "font",
    "media": "media", "xmlhttprequest": "fetch", "xhr": "fetch", "fetch": "fetch", "ping": "ping", "beacon": "ping",
    "websocket": "websocket", "other": "other", "object": "other", "object_subrequest": "other",
    "subdocument": "document", "frame": "document",
}

ALL_TYPES = sorted(set(TYPE_MAP.values()) | {"svg-document", "popup"})
# Empty substitute resources are semantically close enough to simply blocking the request.
SAFE_REDIRECTS = {
    "noop.js", "noopjs", "noop.txt", "nooptext", "noop.html", "noop.json", "noopjson",
    "noop.css", "noopframe", "none", "empty",
    "1x1.gif", "1x1-transparent.gif", "2x2.png", "32x32.png", "3x2.png",
    "blank.mp4", "abp-resource:blank-mp4", "noop-1s.mp4", "noopmp4-1s", "noopmp4",
    "noop-0.1s.mp3", "noopmp3-0.1s",
    "noopvast-2.0", "noopvast-3.0", "noop-vast-2.0", "noop-vast-3.0", "noop-vast-4.0",
    "noop-vast.xml", "noop-vast2.xml", "noop-vast3.xml",
    "noopvmap-1.0", "noop-vmap.xml", "noop-vmap1.xml",
}

REDIRECT_PRIORITY_SUFFIX = re.compile(r":-?\d+$")


def normalize_redirect_resource(name: str) -> str:
    """uBO may add a priority after a redirect resource (`noopjs:10`)."""
    return REDIRECT_PRIORITY_SUFFIX.sub("", name.strip().lower())


def redirect_resource_priority(name: str) -> int:
    match = re.search(r":(-?\d+)\s*$", name.strip())
    return int(match.group(1)) if match else 0


# Functional JavaScript redirect resources that the Advanced extension can replace
# with the corresponding neutered implementation. Safari cannot redirect the request
# itself, so the compiler blocks it and injects the surrogate on matching pages.
# google-ima.js is especially important for non-YouTube HTML5 video ads.
SURROGATE_REDIRECTS = {
    "google-ima.js": ("google-ima.js", []),
    "google-ima3": ("google-ima3", []),
    "google-ima3-dai": ("google-ima3-dai", []),
    "google-ima-dai.js": ("google-ima3-dai", []),
    "googlesyndication_adsbygoogle.js": ("googlesyndication_adsbygoogle.js", []),
    "googletagservices_gpt.js": ("googletagservices_gpt.js", []),
    "freewheel-admanager": ("freewheel-admanager", []),
    "freewheel-admanager.js": ("freewheel-admanager", []),
    "googletagservices.com/gpt.js": ("googletagservices_gpt.js", []),
    "googletagmanager_gtm.js": ("googletagmanager_gtm.js", []),
    "googletagmanager.com/gtm.js": ("googletagmanager_gtm.js", []),
    "google-analytics_analytics.js": ("google-analytics_analytics.js", []),
    "google-analytics.com/analytics.js": ("google-analytics_analytics.js", []),
    "google-analytics.com/ga.js": ("google-analytics_ga.js", []),
    "google-analytics.com/cx/api.js": ("google-analytics_cx_api.js", []),
    "google-analytics_cx_api.js": ("google-analytics_cx_api.js", []),
    "amazon_apstag.js": ("amazon_apstag.js", []),
    "amazon-adsystem.com/aax2/amzn_ads.js": ("amazon_ads.js", []),
    "amazon_ads.js": ("amazon_ads.js", []),
    "scorecardresearch.com/beacon.js": ("scorecardresearch_beacon.js", []),
    "scorecardresearch_beacon.js": ("scorecardresearch_beacon.js", []),
    "sensors-analytics.js": ("sensors-analytics.js", []),
    "adthrive_abd.js": ("adthrive_abd.js", []),
    "nitropay_ads.js": ("nitropay_ads.js", []),
    "freestar_pubfig.js": ("freestar_pubfig.js", []),
    "outbrain-widget.js": ("outbrain-widget.js", []),
    "widgets.outbrain.com/outbrain.js": ("outbrain-widget.js", []),
    "hd-main.js": ("hd-main.js", []),
    "fuckadblock.js-3.2.0": ("fuckadblock.js-3.2.0", []),
    "fingerprint2.js": ("fingerprint2.js", []),
    "fingerprint3.js": ("fingerprint3.js", []),
    "chartbeat.js": ("chartbeat.js", []),
    "optimizely.js": ("optimizely.js", []),
    "popads.net.js": ("popads.net.js", []),
    "prebid-ads.js": ("prebid", []),
    "nobab2.js": ("prevent-bab", []),
    "doubleclick_instream_ad_status.js": ("set-constant", ["google_ad_status", "1"]),
}

# Options that don't change what Safari can do with the rule.
IGNORED_OPTIONS = {"all", "~match-case"}

DISPLAY_NONE_STYLE = re.compile(r":style\(\s*display\s*:\s*none\s*(?:!important\s*)?;?\s*\)", re.I)
CSS_DISPLAY_NONE_INJECTION = re.compile(
    r"^(.*?)\s*\{\s*display\s*:\s*none\s*(?:!important\s*)?\s*;?\s*\}$", re.I | re.S
)
CSS_INJECTION_MARKERS = ("#@$?#", "#$?#", "#@$#", "#$#")
PROCEDURAL = re.compile(
    r":(-abp-|abp-|has-text|contains|xpath|matches-css|matches-attr|matches-path|upward|remove|style|"
    r"watch-attr|min-text-length|others|if\b|if-not|nth-ancestor|matches-property|matches-media|shadow)"
)
COSMETIC = re.compile(r"^([^#]*?)(##|#@#)(.+)$")
EXTENDED_COSMETIC = re.compile(r"^([^#]*?)(#@?\?#)(.+)$")
UNSUPPORTED_COSMETIC = re.compile(r"#@?(\?|\$\??|%)#|#@?#\+js|#@?#\^")
# DNS-style blocklists often contain one bare host per line. Treat those as whole-host rules
# instead of Safari substring rules. Underscores are accepted because phishing lists use them.
PLAIN_HOST = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$",
    re.I,
)
# @@ exceptions that turn element hiding off on a site, instead of unblocking a request.
HIDE_OFF = re.compile(r"^@@.*\$(?:.*,)?(generichide|ghide|elemhide|ehide)(?:,|$)", re.I)
# Last rule of a network-only blocker: opening a page is never blocked (see the module docstring).
ALLOW_NAVIGATION = {"trigger": {"url-filter": ".*", "resource-type": ["document"], "load-context": ["top-frame"]},
                    "action": {"type": "ignore-previous-rules"}}
REGEX_SPECIALS = set(".+?()[]{}\\$|")
SELECTORS_PER_RULE = 250


class Skip(Exception):
    """A filter Safari cannot express; the message is the reason, for the report."""


def host_prefix() -> str:
    return r"^[^:]+://+([^:/]+\.)*"


def safari_regex_supported(pattern: str) -> bool:
    """Conservative port of SafariConverterLib's regex validator.

    Safari's content-blocker regex engine is much smaller than JavaScript's:
    no digit ranges, alternation, or escape classes like \\d. Rejecting those is
    essential because one invalid regex can make WebKit reject a whole rule list.
    """
    if not pattern.isascii():
        return False
    stack = []
    can_quantify = False
    i = 0
    in_class = lambda: bool(stack and stack[-1] == "[")
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= len(pattern) or pattern[i + 1] not in ".*+?/[]()|{}^$\\":
                return False
            i += 2
            can_quantify = True
            continue
        if ch == "(" and not in_class():
            stack.append(ch)
            can_quantify = False
        elif ch == "[":
            stack.append(ch)
            can_quantify = False
        elif ch == ")" and not in_class():
            if not stack or stack.pop() != "(":
                return False
            can_quantify = True
        elif ch == "]":
            if not stack or stack.pop() != "[":
                return False
            can_quantify = True
        elif ch == "^":
            if i != 0 and not in_class():
                return False
            can_quantify = False
        elif ch == "$":
            if i + 1 < len(pattern) and not in_class():
                return False
            can_quantify = False
        elif ch == "|" and not in_class():
            return False
        elif ch in "{}":
            if not in_class():
                return False
        elif ch in "*+?":
            if not can_quantify and not in_class():
                return False
            can_quantify = False
        else:
            can_quantify = True
        i += 1
    return not stack


SEPARATOR_REGEX = "[/:&?]"
END_SEPARATOR_REGEX = SEPARATOR_REGEX + "?"
DOMAIN_SEPARATOR_REGEX = "[/:]"


def pattern_to_regex(pattern: str) -> str:
    if pattern.startswith("/") and pattern.endswith("/") and len(pattern) > 2:
        regex = pattern[1:-1]
        if not safari_regex_supported(regex):
            raise Skip("regex")
        return regex
    if not pattern.isascii():
        raise Skip("non-ascii")
    out = ""
    use_domain_separator = False
    if pattern.startswith("||"):
        out, pattern = host_prefix(), pattern[2:]
        use_domain_separator = True
    elif pattern.startswith("|"):
        out, pattern = "^", pattern[1:]
    end = ""
    if pattern.endswith("|"):
        pattern, end = pattern[:-1], "$"
    for index, ch in enumerate(pattern):
        if ch == "*":
            out += ".*"
            use_domain_separator = False
        elif ch == "^":
            if use_domain_separator:
                # For an origin rule the URL serialized by WebKit includes the trailing slash
                # after a bare host, so [/:] is enough and does not need a second end-of-URL rule.
                out += DOMAIN_SEPARATOR_REGEX
                use_domain_separator = False
            elif index == len(pattern) - 1:
                out += END_SEPARATOR_REGEX
            else:
                out += SEPARATOR_REGEX
        elif ch in REGEX_SPECIALS:
            out += "\\" + ch
            if ch != ".":
                use_domain_separator = False
        else:
            if ch in ":/":
                use_domain_separator = False
            out += ch
    out += end
    if out in ("", ".*"):
        return ".*"
    return out


def split_end_separator_variants(rule: dict) -> list[dict]:
    """Make an ABP trailing separator exact without unsupported regex alternation.

    `foo^` also matches end-of-URL. A single Safari regex cannot express
    `([/:&?]|$)`, so SafariConverterLib emits one rule for the separator and one
    for end-of-string. The optional-separator intermediate must never be shipped:
    because url-filter is unanchored, `foo[/:&?]?` would also match `foobar`.
    """
    import copy
    url_filter = rule["trigger"]["url-filter"]
    if not url_filter.endswith(END_SEPARATOR_REGEX):
        return [rule]
    prefix = url_filter[:-len(END_SEPARATOR_REGEX)]
    variants = []
    for suffix in (SEPARATOR_REGEX, "$"):
        clone = copy.deepcopy(rule)
        clone["trigger"]["url-filter"] = prefix + suffix
        variants.append(clone)
    return variants


def normalize_domain(d: str) -> str:
    d = d.strip().lower()
    if not d.isascii():
        d = d.encode("idna").decode()
    return d


@dataclass
class Rules:
    block: list = field(default_factory=list)
    allow: list = field(default_factory=list)
    document_allow: list = field(default_factory=list)        # @@...$document, strongest exceptions
    generic_hide: list = field(default_factory=list)          # selectors
    hide_exceptions: dict = field(default_factory=lambda: defaultdict(set))  # selector → positive exception domains
    hide_exception_exclusions: dict = field(default_factory=lambda: defaultdict(set))  # selector → negative exception domains
    global_hide_exceptions: set = field(default_factory=set)  # selectors disabled everywhere by bare `#@#`
    generic_hide_off: list = field(default_factory=list)      # triggers: no generic selectors here
    all_hide_off: list = field(default_factory=list)          # triggers: no element hiding here
    domain_hide: dict = field(default_factory=lambda: defaultdict(list))     # (kind, domains) → selectors
    block_hosts: list = field(default_factory=list)          # host aligned with block, or None
    block_is_bare: list = field(default_factory=list)        # whether block is exactly ||host^
    bare_hosts: set = field(default_factory=set)
    skipped: Counter = field(default_factory=Counter)


def escape_regex_literal(text: str) -> str:
    # Python escapes hyphens conservatively, but WebKit's URL-filter parser only
    # accepts escapes for punctuation it treats specially. Hyphen is literal here.
    return re.escape(text).replace("\\-", "-")


PLAIN_DOMAIN = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


def is_plain_domain(domain: str) -> bool:
    return bool(PLAIN_DOMAIN.fullmatch(domain))


def regex_domain_url_condition(domain: str) -> str:
    """Convert a `/host-regex/` cosmetic domain to a top-url regex.

    Cosmetic regex domains are matched against a hostname, while if-top-url is
    matched against the whole top document URL. Strip the customary host anchors
    before adding the protocol prefix; otherwise a `^` after that prefix is
    rejected by WebKit and one rule can make the entire blocker unloadable.
    """
    body = domain[1:-1]
    if body.startswith("^"):
        body = body[1:]
    if body.endswith("$") and not body.endswith(r"\$"):
        body = body[:-1]
    if not body:
        raise Skip("invalid-domain")
    regex = r"^[^:]+://+" + body + DOMAIN_SEPARATOR_REGEX
    if not safari_regex_supported(regex):
        raise Skip("unsupported-regex-domain")
    return regex


def domain_url_conditions(domain: str) -> list[str]:
    """Safari regexes for top-url matching of a domain and its subdomains.

    Plain domains use the normal host prefix. Entity wildcards use conservative
    public-suffix approximations. Regex domains, literal paths, and unusual
    literals such as bracketed IP addresses are represented as top-url regexes;
    values Safari cannot represent are rejected instead of being emitted as an
    invalid if-domain entry that makes WebKit reject the whole rule list.
    """
    domain = normalize_domain(domain)
    if domain == "*":
        return [".*"]
    if domain.startswith("/") and domain.endswith("/") and len(domain) > 2:
        return [regex_domain_url_condition(domain)]
    if "/" in domain:
        host, path = domain.split("/", 1)
        if not host or not is_plain_domain(host):
            raise Skip("invalid-domain")
        escaped_path = escape_regex_literal("/" + path) if path else DOMAIN_SEPARATOR_REGEX
        regex = host_prefix() + escape_regex_literal(host) + escaped_path
        if not safari_regex_supported(regex):
            raise Skip("invalid-domain")
        return [regex]
    if domain.endswith(".*"):
        entity = normalize_domain(domain[:-2])
        if not is_plain_domain(entity):
            raise Skip("invalid-domain")
        base = host_prefix() + escape_regex_literal(entity) + r"\."
        return [
            base + r"[^/.:]+[/:]",
            base + r"[cnoegam][a-z][a-z]?\.[a-z][a-z][/:]",
        ]
    if not is_plain_domain(domain) and not (domain.startswith("[") and domain.endswith("]")):
        raise Skip("invalid-domain")
    regex = host_prefix() + escape_regex_literal(domain) + DOMAIN_SEPARATOR_REGEX
    if not safari_regex_supported(regex):
        raise Skip("invalid-domain")
    return [regex]


def positive_domain_condition(domains) -> dict:
    """Safari trigger for “one of these page domains”, including non-plain forms."""
    values = sorted({normalize_domain(d) for d in domains if d})
    if not values:
        return {}
    if all(is_plain_domain(d) for d in values):
        return {"if-domain": ["*" + d for d in values]}
    regexes = [regex for d in values for regex in domain_url_conditions(d)]
    return {"if-top-url": sorted(set(regexes))}


def domain_url_condition(domain: str) -> str:
    return domain_url_conditions(domain)[0]


def parse_options(text: str) -> dict:
    opts = {"types": set(), "not_types": set(), "domains": [], "not_domains": [], "load": None,
            "case": False, "document": False, "popup": False, "important": False, "redirect": None, "redirect_option": "redirect", "hide_off": None,
            "strict": None, "weak_party": False}
    for raw in text.split(","):
        o = raw.strip().lower()
        neg = o.startswith("~")
        name = o[1:] if neg else o
        if not o or o in IGNORED_OPTIONS or (name and set(name) == {"_"}):
            # `_` is a documented no-op used to make long filter options readable.
            continue
        if name in ("third-party", "3p"):
            opts["load"] = "first-party" if neg else "third-party"
            opts["weak_party"] = True
        elif name in ("first-party", "1p"):
            opts["load"] = "third-party" if neg else "first-party"
            opts["weak_party"] = True
        elif name in ("strict1p", "strict-first-party", "strict3p", "strict-third-party"):
            opts["strict"] = "strict-first" if "1p" in name or "first" in name else "strict-third"
        elif name.startswith(("domain=", "from=")):
            for d in raw.split("=", 1)[1].split("|"):
                d = d.strip()
                bare = d.lstrip("~")
                if bare.startswith("/") and bare.endswith("/"):
                    raise Skip("regex-domain-option")
                target = opts["not_domains"] if d.startswith("~") else opts["domains"]
                target.append(normalize_domain(bare))
        elif name in TYPE_MAP:
            (opts["not_types"] if neg else opts["types"]).add(TYPE_MAP[name])
        elif o == "match-case":
            opts["case"] = True
        elif o == "important":
            opts["important"] = True
        elif name.startswith(("redirect=", "redirect-rule=", "rewrite=")) or o.startswith(("redirect=", "redirect-rule=", "rewrite=")):
            opts["redirect"] = normalize_redirect_resource(raw.split("=", 1)[1])
            opts["redirect_option"] = name.split("=", 1)[0]
        elif name in ("document", "doc"):
            if neg:
                opts["not_types"].add("document")
            else:
                opts["document"] = True
        elif name in ("popup", "popunder"):
            # WebKit exposes a distinct popup resource type for window.open.
            # Popup and popunder share that closest available approximation.
            if neg:
                opts["not_types"].add("popup")
            else:
                opts["popup"] = True
        elif o in ("generichide", "ghide"):
            opts["hide_off"] = opts["hide_off"] or "generic"
        elif o in ("elemhide", "ehide"):
            opts["hide_off"] = "all"
        else:
            raise Skip(f"option:{name.split('=')[0]}")
    return opts


def split_raw_options(line: str) -> tuple[str, str]:
    # Options start at a $ followed by an option name. Scan right-to-left because a
    # regexp pattern itself can end in $/ (for example $domain=/^example\d+$/) —
    # that trailing $ is part of the regexp, not the option separator.
    for idx in range(len(line) - 1, -1, -1):
        if line[idx] == "$" and re.match(r"~?[a-z0-9_-]+(=|,|$)", line[idx + 1:], re.I):
            return line[:idx], line[idx + 1:]
    return line, ""


def split_modifier_options(text: str) -> list[str]:
    """Split comma-separated network options without breaking regex replacements.

    `$replace`/`$uritransform` values use `/regex/replacement/flags`; their
    regex or replacement may contain commas (for example `{9,11}` or a leading
    comma being removed). Once the slash-delimited value starts, commas are
    data until the closing replacement delimiter.
    """
    parts, current = [], []
    slash_count = 0
    delimited_end_count = 3
    in_delimited_value = False
    index = 0
    while index < len(text):
        ch = text[index]
        if not in_delimited_value and ch == ",":
            parts.append("".join(current).strip())
            current = []
            index += 1
            continue
        current.append(ch)
        if not in_delimited_value:
            token = "".join(current).strip().lower()
            if (token.endswith("replace=") or token.endswith("uritransform=")) and ch == "=":
                if index + 1 < len(text) and text[index + 1] == "/":
                    in_delimited_value = True
                    slash_count = 0
                    delimited_end_count = 3
            elif token.startswith("header=") and token.endswith(":/") and ch == "/":
                # `header=name:/regex,with,commas/` has one closing slash.
                in_delimited_value = True
                slash_count = 1
                delimited_end_count = 2
        elif ch == "/":
            slashes = 0
            back = len(current) - 2
            while back >= 0 and current[back] == "\\":
                slashes += 1
                back -= 1
            if slashes % 2 == 0:
                slash_count += 1
                if slash_count >= delimited_end_count:
                    in_delimited_value = False
        index += 1
    parts.append("".join(current).strip())
    return parts


def split_options(line: str) -> tuple[str, dict]:
    pattern, opts_text = split_raw_options(line)
    return pattern, parse_options(opts_text)


def badfilter_target(line: str) -> str | None:
    """The rule disabled by a $badfilter directive, with only that option removed."""
    prefix = line[:2] if line.startswith("@@") else ""
    body = line[2:] if prefix else line
    pattern, opts_text = split_raw_options(body)
    if not opts_text:
        return None
    parts = [p.strip() for p in split_modifier_options(opts_text)]
    if "badfilter" not in [p.lower() for p in parts]:
        return None
    kept = [p for p in parts if p.lower() != "badfilter"]
    return prefix + pattern + ("$" + ",".join(kept) if kept else "")


UBO_ENVIRONMENT = {
    # Advanced approximates HTML filtering with document-start procedural removal,
    # so retain uBO rules guarded behind cap_html_filtering instead of dropping
    # the accompanying cosmetic/scriptlet rules (notably the Twitch video-ad fix).
    "cap_html_filtering": True,
    "ext_ubol": False,
    "env_mobile": True,
    "env_safari": True,
    "env_firefox": False,
    "env_chromium": False,
}


def select_environment_lines(text: str) -> str:
    """Apply uBO `!#if` preprocessing for an iOS Safari web-extension target."""
    out = []
    stack = []
    def active() -> bool:
        return all(frame["active"] for frame in stack)
    for line in text.splitlines():
        stripped = line.strip()
        opening = re.match(r"^!#if\s+(\S+)\s*$", stripped)
        if opening:
            condition = opening.group(1)
            negated = condition.startswith("!")
            name = condition[1:] if negated else condition
            value = UBO_ENVIRONMENT.get(name, False)
            if negated:
                value = not value
            parent = active()
            stack.append({"parent": parent, "condition": value, "active": parent and value, "else": False})
            continue
        if stripped == "!#else" and stack:
            frame = stack[-1]
            frame["else"] = True
            frame["active"] = frame["parent"] and not frame["condition"]
            continue
        if stripped == "!#endif" and stack:
            stack.pop()
            continue
        if active():
            out.append(line)
    return "\n".join(out)


AFFINITY_OPEN = re.compile(r"^!#safari_cb_affinity\(([^)]*)\)\s*$")
AFFINITY_CLOSE = "!#safari_cb_affinity"
KNOWN_AFFINITIES = {"general", "privacy", "social", "other", "custom", "security", "all"}


def select_affinity_lines(text: str, targets: set[str], include_unaffiliated: bool = True) -> str:
    """Apply AdGuard's `!#safari_cb_affinity(...)` routing directives.

    The iOS filter builds use these blocks when an exception must be compiled
    into a different Safari content blocker than the file it textually lives in.
    Unknown keywords ignore the whole nested block, as in AffinityRulesGrouper.
    """
    out = []
    stack: list[set[str] | None] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == AFFINITY_CLOSE:
            if stack:
                stack.pop()
            continue
        opening = AFFINITY_OPEN.match(stripped)
        if opening:
            if stack and stack[-1] is None:
                stack.append(None)
                continue
            names = {part.strip() for part in opening.group(1).split(",") if part.strip()}
            stack.append(names if names and names <= KNOWN_AFFINITIES else None)
            continue
        if stack:
            active = stack[-1]
            if active is None:
                continue
            include = "all" in active or bool(active & targets)
        else:
            include = include_unaffiliated
        if include:
            out.append(line)
    return "\n".join(out)


def apply_badfilters(texts: list[str]) -> list[str]:
    """A $badfilter line is metadata about another rule, not a rule itself."""
    targets, directives = set(), set()
    for text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("!"):
                continue
            target = badfilter_target(line)
            if target:
                directives.add(line)
                targets.add(target)
    return [
        "\n".join(raw for raw in text.splitlines() if raw.strip() not in targets and raw.strip() not in directives)
        for text in texts
    ]


def expand_denyallow(line: str) -> list[str]:
    """Expand AdGuard $denyallow into its documented block + per-host exceptions form."""
    if line.startswith("@@"):
        return [line]
    pattern, opts_text = split_raw_options(line)
    if not opts_text or "denyallow=" not in opts_text.lower():
        return [line]
    parts = [p.strip() for p in opts_text.split(",")]
    deny, kept, has_domain = [], [], False
    for part in parts:
        low = part.lower()
        if low.startswith("denyallow="):
            deny.extend(d.strip() for d in part.split("=", 1)[1].split("|") if d.strip())
        else:
            has_domain |= low.startswith("domain=")
            kept.append(part)
    # denyallow entries are usually hostnames, but AdGuard also permits bare TLDs
    # such as `jp` or `uk`; `||jp^` then matches every one-label host under it.
    domain_token = re.compile(r"^[a-z0-9_][a-z0-9_.-]*$", re.I)
    if not deny or not has_domain or not all(domain_token.match(d) for d in deny):
        return [line]
    options = ",".join(kept)
    return [pattern + "$" + options] + ["@@||" + normalize_domain(d) + "^$" + options for d in deny]


def add_hide_exception(rules: Rules, line: str) -> None:
    """@@||site^$generichide / $elemhide: a trigger for the pages where hiding is turned off."""
    pattern, opts = split_options(line[2:])
    host = re.match(r"^\|\|([a-z0-9.-]+)\^?$", pattern)
    if opts["domains"]:
        trigger = {"url-filter": pattern_to_regex(pattern)}
        trigger.update(positive_domain_condition(opts["domains"]))
    elif host:
        trigger = {"url-filter": ".*", "if-domain": ["*" + normalize_domain(host.group(1))]}
    else:
        trigger = {"url-filter": pattern_to_regex(pattern)}
        if trigger["url-filter"] == ".*":
            raise Skip("too-generic")
    # These exceptions only govern element hiding in a document. Without the
    # resource-type constraint a same-URL media/frame request could also use
    # them to ignore unrelated network blocks.
    trigger["resource-type"] = ["document"]
    (rules.all_hide_off if opts["hide_off"] == "all" else rules.generic_hide_off).append(trigger)


def network_rule(line: str) -> tuple[bool, dict]:
    allow = line.startswith("@@")
    if allow:
        line = line[2:]
    pattern, opts = split_options(line)

    trigger: dict = {"url-filter": pattern_to_regex(pattern)}
    if opts["document"] and allow:
        # @@||site^$document allowlists a whole site: ignore every earlier rule on that page.
        host = re.match(r"^\|\|([a-z0-9.-]+)\^?$", pattern)
        if not host:
            raise Skip("document-pattern")
        return True, {"trigger": {"url-filter": ".*", "if-domain": ["*" + normalize_domain(host.group(1))]},
                      "action": {"type": "ignore-previous-rules"}}
    if opts["redirect"] and opts["redirect_option"] == "redirect-rule":
        # redirect-rule is conditional: it supplies a substitute only when an
        # independent block rule matches. Compiling the modifier itself as a
        # Safari block would block every matching script/image/frame on the
        # scoped site, which is the opposite of its breakage-reduction purpose.
        raise Skip("conditional-redirect-rule")
    if opts["redirect"] and opts["redirect"] not in SAFE_REDIRECTS and opts["redirect"] not in SURROGATE_REDIRECTS:
        raise Skip(f"option:{opts['redirect_option']}")
    if trigger["url-filter"] == ".*" and not opts["domains"]:
        raise Skip("too-generic")
    if opts["case"]:
        trigger["url-filter-is-case-sensitive"] = True
    if opts["document"] or opts["popup"]:
        # WebKit has a distinct `popup` resource type evaluated in the opener
        # before window.open creates the browsing context. Using it avoids the
        # old SafariConverterLib approximation that treated every popup rule as
        # a same-tab document block and broke legitimate video/navigations.
        types = set(opts["types"])
        if opts["not_types"] and not types:
            types = set(ALL_TYPES) - opts["not_types"]
        if opts["document"]:
            types.add("document")
        if opts["popup"]:
            types.add("popup")
        if types:
            trigger["resource-type"] = sorted(types)
        if types and types <= {"document", "popup"}:
            trigger["load-context"] = ["top-frame"]
    else:
        types = opts["types"] or (set(ALL_TYPES) - opts["not_types"] if opts["not_types"] else set())
        if types:
            trigger["resource-type"] = sorted(types)
            if opts["types"] & {"document"} and len(opts["types"]) == 1:
                trigger["load-context"] = ["child-frame"]
    if opts["strict"]:
        # Weak third-party is a subset of strict third-party, so using it for a
        # block rule never blocks more than upstream intended (it only misses
        # same-registrable-domain subdomain cases Safari cannot distinguish).
        # Do not approximate exceptions or combinations with weak party options:
        # those would invert or broaden the curated semantics.
        if allow or opts["strict"] != "strict-third" or opts["weak_party"]:
            raise Skip("option:" + opts["strict"])
        opts["load"] = "third-party"
    if opts["load"]:
        trigger["load-type"] = [opts["load"]]
    if opts["domains"] and opts["not_domains"]:
        # Safari's legacy trigger cannot combine if-domain and unless-domain. Like
        # SafariConverterLib, skip it rather than silently ignoring the exclusions.
        raise Skip("mixed-domain-option")
    if opts["domains"]:
        trigger.update(positive_domain_condition(opts["domains"]))
    elif opts["not_domains"]:
        trigger.update(negative_domain_condition(opts["not_domains"]))
    action = {"type": "ignore-previous-rules" if allow else "block"}
    return allow, {"trigger": trigger, "action": action}


# Selectors WebKit rejects (from tools/filters/check-selectors.swift). One bad selector would
# drop every other selector batched into the same rule.
INVALID_FILE = ROOT / "filters/invalid-selectors.txt"
INVALID = set(INVALID_FILE.read_text().splitlines()) if INVALID_FILE.exists() else set()
ALL_SELECTORS: set = set()


def has_nested_has(selector: str) -> bool:
    """CSS forbids :has inside another :has; WebKit rejects the whole selector batch."""
    stack = []
    quote = None
    escaped = False
    i = 0
    lower = selector.lower()
    while i < len(selector):
        ch = selector[i]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif lower.startswith(":has(", i):
            if "has" in stack:
                return True
            stack.append("has")
            i += 4
        elif ch == "(":
            stack.append("paren")
        elif ch == ")" and stack:
            stack.pop()
        i += 1
    return False


def normalize_css_injection(line: str) -> str:
    """Turn a pure `display:none` CSS-injection rule into ordinary element hiding.

    AdGuard's iOS filter builds use `#$#`/`#$?#` for many rules that Safari can
    express exactly once the injected declaration is only `display: none`.
    Other declarations (notably overflow repairs) still require advanced JS/CSS
    injection and remain unsupported.
    """
    for marker in CSS_INJECTION_MARKERS:
        if marker not in line:
            continue
        domains, css_rule = line.split(marker, 1)
        match = CSS_DISPLAY_NONE_INJECTION.match(css_rule.strip())
        if not match:
            return line
        separator = "#@#" if marker.startswith("#@") else "##"
        return domains + separator + match.group(1).strip()
    return line


def normalize_extended_cosmetic(line: str) -> str:
    """AdGuard's #?# marker means "extended CSS". Selectors using only ordinary CSS
    (including Safari's native :has) can be treated as normal hiding rules."""
    m = EXTENDED_COSMETIC.match(line)
    if not m:
        return line
    sep = "#@#" if m.group(2).startswith("#@") else "##"
    return m.group(1) + sep + m.group(3)


def add_cosmetic(rules: Rules, domains_text: str, sep: str, selector: str) -> None:
    selector = selector.strip().replace(":-abp-has(", ":has(")
    selector = DISPLAY_NONE_STYLE.sub("", selector)
    if selector in INVALID:
        raise Skip("invalid-selector")
    # "selector {css}" injects a style, which a content blocker can't do. It isn't a selector
    # either: left in, WebKit would drop the whole batch it is joined with.
    if "{" in selector:
        raise Skip("style-injection")
    ALL_SELECTORS.add(selector)
    if has_nested_has(selector):
        raise Skip("nested-has-selector")
    if PROCEDURAL.search(selector):
        raise Skip("procedural-selector")
    if not selector.isascii():
        raise Skip("non-ascii-selector")
    domains = [d.strip() for d in domains_text.split(",") if d.strip()]
    if sep == "#@#":
        if not domains:
            # AdGuard/uBO define a bare cosmetic exception as global: it disables
            # every matching hiding rule on every site rather than merely being
            # a generic-rule-only exception.
            rules.global_hide_exceptions.add(selector)
            return
        for d in domains:
            # Positive exact, regex, path, IP-literal, and entity-wildcard exception
            # domains are representable as top-url conditions. Validate them while
            # parsing so an unrepresentable value cannot escape into a trigger and
            # make WebKit reject the whole blocker list.
            bare = normalize_domain(d[1:] if d.startswith("~") else d)
            if bare != "*" and not is_plain_domain(bare):
                domain_url_conditions(bare)
            if bare == "*" and not d.startswith("~"):
                rules.global_hide_exceptions.add(selector)
                break
            if d.startswith("~"):
                rules.hide_exception_exclusions[selector].add(bare)
            else:
                rules.hide_exceptions[selector].add(bare)
        return
    if not domains:
        rules.generic_hide.append(selector)
        return
    pos = [normalize_domain(d) for d in domains if not d.startswith("~")]
    neg = [normalize_domain(d[1:]) for d in domains if d.startswith("~")]
    # `*` is a global cosmetic domain, not a literal hostname. Emitting it as
    # `**` in if-domain previously produced a rule WebKit could not interpret
    # as intended. With exclusions it means “everywhere except these domains”.
    pos = [d for d in pos if d != "*"]
    for domain in pos + neg:
        if not is_plain_domain(domain):
            domain_url_conditions(domain)
    if not pos and not neg:
        rules.generic_hide.append(selector)
        return
    if not pos:
        rules.domain_hide[("unless", tuple(sorted(set(neg))))].append(selector)
        return
    exact = sorted({d for d in pos if not d.endswith(".*")})
    wildcards = sorted({d for d in pos if d.endswith(".*")})
    if pos and neg:
        # Positive page hosts can be encoded in url-filter, leaving the single
        # negative condition slot for exact and wildcard exclusions alike.
        exclusions = tuple(sorted(set(neg)))
        for domain in sorted(set(pos)):
            rules.domain_hide[("mixed", (domain, exclusions))].append(selector)
        return
    if exact:
        rules.domain_hide[("if", tuple(exact))].append(selector)
    for d in wildcards:
        rules.domain_hide[("tld", d)].append(selector)


NETWORK_HOST = re.compile(r"^\|\|([a-z0-9_.-]+)(?=\^|/|\||$)", re.I)
BARE_HOST_RULE = re.compile(r"^\|\|([a-z0-9_.-]+)\^?$", re.I)


def network_host(pattern: str) -> str | None:
    m = NETWORK_HOST.match(pattern)
    return normalize_domain(m.group(1)) if m else None


def prune_subsumed_host_rules(rules: Rules) -> None:
    """A bare ||host^ block already covers subdomains, paths and type/load-specific rules
    for that host. Removing those redundant duplicates matters when several large lists
    are combined into Safari's fixed per-extension rule budget."""
    if not rules.bare_hosts:
        return
    kept, hosts, bare_flags = [], [], []
    for rule, host, is_bare in zip(rules.block, rules.block_hosts, rules.block_is_bare):
        if is_navigation_block(rule):
            kept.append(rule)
            hosts.append(host)
            bare_flags.append(is_bare)
            continue
        exact = bool(host and host in rules.bare_hosts)
        parent_covered = False
        if host:
            labels = host.split(".")
            parent_covered = any(".".join(labels[i:]) in rules.bare_hosts for i in range(1, len(labels)))
        covered = exact or parent_covered
        if covered and not is_bare:
            rules.skipped["subsumed-by-host-rule"] += 1
            continue
        # A bare subdomain rule is redundant when a bare parent domain is present.
        if parent_covered and is_bare:
            rules.skipped["subsumed-by-host-rule"] += 1
            continue
        kept.append(rule)
        hosts.append(host)
        bare_flags.append(is_bare)
    rules.block, rules.block_hosts, rules.block_is_bare = kept, hosts, bare_flags


def parse_list(text: str, rules: Rules, want_network: bool, want_cosmetic: bool,
               exceptions_only: bool = False) -> None:
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        try:
            line = normalize_css_injection(line)
            line = normalize_extended_cosmetic(line)
            if UNSUPPORTED_COSMETIC.search(line):
                raise Skip("unsupported-cosmetic")
            m = COSMETIC.match(line)
            if m:
                if want_cosmetic:
                    add_cosmetic(rules, m.group(1), m.group(2), m.group(3))
                continue
            if HIDE_OFF.match(line):
                # Says nothing about requests, so a network-only blocker has no use for it.
                if want_cosmetic:
                    add_hide_exception(rules, line)
                continue
            if not want_network:
                continue
            expanded = expand_denyallow(line)
            if len(expanded) > 1:
                for item in expanded:
                    parse_list(item, rules, want_network, want_cosmetic, exceptions_only)
                continue
            if PLAIN_HOST.match(line):
                line = "||" + line + "^"
            effective = line[2:] if line.startswith("@@") else line
            pattern, parsed_options = split_options(effective)
            host = network_host(pattern)
            is_bare = not line.startswith("@@") and "$" not in effective and bool(BARE_HOST_RULE.match(effective))
            allow, rule = network_rule(line)
            if exceptions_only and not allow:
                continue
            if parsed_options["important"]:
                rule["_important"] = True
            variants = split_end_separator_variants(rule)
            # Do not expand simple host popup rules into broad embedded-host
            # regexes. Legitimate player popups can carry ad/measurement URLs
            # in arbitrary configuration keys; the MAIN-world navigation hook
            # decodes redirect-like wrappers and judges the nested target with
            # normal exception semantics instead.
            if allow:
                if parsed_options["document"]:
                    rules.document_allow.extend(variants)
                else:
                    rules.allow.extend(variants)
            else:
                all_variants = variants
                rules.block.extend(all_variants)
                rules.block_hosts.extend([host] * len(all_variants))
                rules.block_is_bare.extend([is_bare] * len(all_variants))
                if is_bare and host:
                    rules.bare_hosts.add(host)
        except Skip as e:
            rules.skipped[str(e)] += 1


def chunks(items: list, n: int):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def hide_rule(selectors: list, trigger: dict) -> dict:
    return {"trigger": trigger, "action": {"type": "css-display-none", "selector": ", ".join(selectors)}}


def negative_domain_condition(domains) -> dict:
    """Safari trigger for “none of these page domains”, including entity wildcards.

    Exact-only lists are smaller and faster as unless-domain. Once any `example.*`
    entity is present, exact entries are converted to equivalent top-url regexes
    because Safari permits only one positive/negative condition key per rule.
    """
    values = sorted({d for d in domains if d})
    if not values:
        return {}
    if all(is_plain_domain(d) for d in values):
        return {"unless-domain": ["*" + d for d in values]}
    regexes = [regex for d in values for regex in domain_url_conditions(d)]
    return {"unless-top-url": sorted(set(regexes))}


def append_cosmetic_groups(cosmetic_out: list, rules: Rules, selectors: list,
                           positive_domains: tuple = (), negative_domains: tuple = ()) -> None:
    """Emit selector batches grouped by their exact positive-exception signature.

    The former batch-level `all(...)` test dropped a positive domain only when every
    selector in a 250-selector batch shared the same exception, so almost all #@#
    exceptions on domain-specific rules were lost. Grouping first preserves the
    exception semantics without creating one rule per selector. Positive base
    domains are encoded in url-filter whenever exceptions or exclusions need the
    single negative condition slot.
    """
    exception_groups = defaultdict(list)
    for selector in dict.fromkeys(selectors):
        exceptions = tuple(sorted(rules.hide_exceptions.get(selector, ())))
        exclusions = tuple(sorted(rules.hide_exception_exclusions.get(selector, ())))
        exception_groups[(exceptions, exclusions)].append(selector)
    for (exceptions, exclusions), group_selectors in exception_groups.items():
        for group in chunks(group_selectors, SELECTORS_PER_RULE):
            negative = tuple(sorted(set(negative_domains) | set(exceptions)))
            if positive_domains and not negative and all(is_plain_domain(d) for d in positive_domains):
                trigger = {"url-filter": ".*"}
                trigger.update(positive_domain_condition(positive_domains))
                cosmetic_out.append(hide_rule(group, trigger))
            else:
                for positive in positive_domains or (None,):
                    url_filters = domain_url_conditions(positive) if positive else [".*"]
                    for url_filter in url_filters:
                        trigger = {"url-filter": url_filter}
                        trigger.update(negative_domain_condition(negative))
                        cosmetic_out.append(hide_rule(group, trigger))
            # A negative exception domain subtracts part of a positive #@#
            # exception (`foo.com,~bar.foo.com#@#sel`). Safari cannot express
            # that boolean subtraction in one trigger, but it is equivalent to
            # the broad exclusion above plus a narrower rule that restores the
            # selector on the subtracted subdomain scope.
            for exclusion in exclusions:
                if exclusion.endswith(".*"):
                    continue
                targets = []
                if not positive_domains:
                    targets = [exclusion]
                else:
                    for positive in positive_domains:
                        if positive.endswith(".*"):
                            continue
                        if exclusion == positive or exclusion.endswith("." + positive):
                            targets.append(exclusion)
                        elif positive.endswith("." + exclusion):
                            targets.append(positive)
                for target in sorted(set(targets)):
                    for url_filter in domain_url_conditions(target):
                        trigger = {"url-filter": url_filter}
                        trigger.update(negative_domain_condition(negative_domains))
                        cosmetic_out.append(hide_rule(group, trigger))


def ignore_rules(triggers: list) -> list:
    unique = {json.dumps(t, sort_keys=True): t for t in triggers}
    return [{"trigger": t, "action": {"type": "ignore-previous-rules"}} for t in unique.values()]


def unique_rules(items: list) -> list:
    """Drop byte-identical rules while keeping the first occurrence."""
    unique = {json.dumps(rule, sort_keys=True, separators=(",", ":")): rule for rule in items}
    return list(unique.values())


def split_important(items: list) -> tuple[list, list]:
    normal, important = [], []
    for original in unique_rules(items):
        rule = dict(original)
        (important if rule.pop("_important", False) else normal).append(rule)
    return normal, important


def is_navigation_block(rule: dict) -> bool:
    trigger = rule["trigger"]
    types = set(trigger.get("resource-type") or [])
    return (rule["action"]["type"] == "block" and bool(types) and types <= {"document", "popup"}
            and trigger.get("load-context") == ["top-frame"])


def emit(rules: Rules, allow_navigation: bool = False) -> list:
    """Emit actions in an order that respects Safari's global ignore-previous-rules.

    Safari has no network-only or cosmetic-only exception action. An ignore rule
    cancels every earlier matching action for the resource being evaluated, so
    cosmetic rules must come after network exceptions; otherwise an ordinary
    network exception can accidentally unhide a page. Document exceptions are
    deliberately last because they disable both network filtering and hiding.
    """
    if rules.global_hide_exceptions:
        rules.generic_hide = [s for s in rules.generic_hide if s not in rules.global_hide_exceptions]
        rules.domain_hide = {
            key: [s for s in selectors if s not in rules.global_hide_exceptions]
            for key, selectors in rules.domain_hide.items()
        }

    blocks, important_blocks = split_important(rules.block)
    navigation_blocks = [r for r in blocks if is_navigation_block(r)] if allow_navigation else []
    if navigation_blocks:
        blocks = [r for r in blocks if not is_navigation_block(r)]
    important_navigation = [r for r in important_blocks if is_navigation_block(r)] if allow_navigation else []
    if important_navigation:
        important_blocks = [r for r in important_blocks if not is_navigation_block(r)]

    network_out = list(blocks)
    if allow_navigation:
        network_out.append(ALLOW_NAVIGATION)
        # Explicit $document/$popup blocks are meant to stop navigation, unlike
        # ordinary ad/tracker network rules. They follow the navigation safety
        # rule but remain before exceptions so @@ rules can disable them.
        network_out.extend(navigation_blocks)
    normal_allow, important_allow = split_important(rules.allow)
    network_out.extend(normal_allow)
    network_out.extend(important_blocks)
    network_out.extend(important_navigation)
    network_out.extend(important_allow)

    cosmetic_out = []
    # Generic selectors are global base rules; exceptions are grouped by exact
    # signature and represented as negative top-page conditions.
    append_cosmetic_groups(cosmetic_out, rules, rules.generic_hide)
    # generichide cancels only the generic rules before it; domain-specific
    # repairs still apply. elemhide/all-hiding exceptions are emitted after all
    # selectors below.
    # Negative-only rules (`~site##...`) are generic rules in filter semantics,
    # so generichide must still be able to cancel them.
    for (kind, value), sels in list(rules.domain_hide.items()):
        if kind == "unless":
            append_cosmetic_groups(cosmetic_out, rules, sels, (), tuple(value))
    cosmetic_out.extend(ignore_rules(rules.generic_hide_off))
    for (kind, value), sels in rules.domain_hide.items():
        if kind == "unless":
            continue
        if kind == "if":
            positive, negative = tuple(value), ()
        elif kind == "mixed":
            domain, exclusions = value
            positive, negative = (domain,), tuple(exclusions)
        else:  # tld wildcard: example.* → match the page URL itself
            positive, negative = (value,), ()
        append_cosmetic_groups(cosmetic_out, rules, sels, positive, negative)
    # elemhide turns off every kind of element hiding, so it must be last.
    cosmetic_out.extend(ignore_rules(rules.all_hide_off))

    # Document-level exceptions are deliberately stronger than even $important
    # blocks, matching SafariConverterLib's documentExceptions group. They are
    # also how filter lists disable filtering on broken/banking sites.
    document_normal, document_important = split_important(rules.document_allow)
    combined = network_out + cosmetic_out + document_normal + document_important
    # Large cosmetic groups can converge on identical trigger/action pairs after
    # domain compression or end-separator expansion. Exact duplicates cost scarce
    # Safari budget without changing semantics; keep the first occurrence so rule
    # priority and exception ordering are unchanged.
    deduped = []
    last_seen: dict[str, int] = {}
    ignore_positions = []
    for position, rule in enumerate(combined):
        key = json.dumps(rule, sort_keys=True, separators=(",", ":"))
        previous = last_seen.get(key)
        if previous is not None and not any(previous < ignore < position for ignore in ignore_positions):
            continue
        last_seen[key] = position
        if rule["action"]["type"] == "ignore-previous-rules":
            ignore_positions.append(position)
        deduped.append(rule)
    return deduped

def enforce_rule_budget(out: list[dict], limit: int) -> tuple[list[dict], int]:
    """Drop the lowest-priority normal network blocks when a list grows past Safari's cap.

    emit() places normal blocks in one contiguous prefix, ordered by filter source.
    Later entries are the safest lossless-in-order trimming point; all exceptions,
    important rules, selectors and navigation-safety rules are preserved.
    """
    excess = len(out) - limit
    if excess <= 0:
        return out, 0
    prefix_end = 0
    while prefix_end < len(out) and out[prefix_end]["action"]["type"] == "block":
        prefix_end += 1
    remove = min(excess, prefix_end)
    start = prefix_end - remove
    return out[:start] + out[prefix_end:], remove


def privacy_exclusion_terms() -> list[str]:
    path = ROOT / "filters/.privacy-exclusions"
    try:
        return [
            line.strip().lower()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    except OSError:
        return []


def apply_privacy_exclusions(text: str) -> str:
    terms = privacy_exclusion_terms()
    # Entity rules such as example.* do not contain the exact public-suffix
    # domain listed in a privacy exclusion. Remove the first label as well;
    # these exclusions are intentionally narrow operator-controlled secrets.
    terms = sorted(set(terms + [term.split(".", 1)[0] for term in terms if len(term.split(".", 1)[0]) >= 3]))
    if not terms:
        return text
    return "".join(
        line for line in text.splitlines(keepends=True)
        if not any(term in line.lower() for term in terms)
    )


def compile_blocker(sources: list[dict], cache: Path, navigation_safety: bool = True,
                    affinity_targets: set[str] | None = None) -> tuple[list, Counter]:
    rules = Rules()
    targets = affinity_targets or {"general"}
    loaded = []
    for src in sources:
        path = cache / src["file"]
        if not path.exists():  # our own lists live next to sources.json
            path = ROOT / "filters" / src["file"]
        text = path.read_text(encoding="utf-8", errors="replace")
        text = apply_privacy_exclusions(text)
        text = select_environment_lines(text)
        text = select_affinity_lines(text, targets, include_unaffiliated=not src.get("onlyAffinity", False))
        loaded.append((src, text))
    for (src, text), filtered in zip(loaded, apply_badfilters([text for _, text in loaded])):
        parse_list(filtered, rules, src.get("network", True), src.get("cosmetic", True),
                   src.get("exceptionsOnly", False))
    prune_subsumed_host_rules(rules)
    # Cosmetic actions are emitted after the navigation safety exception, so the
    # exception can protect top-level pages from typeless network rules without
    # accidentally disabling element hiding.
    return emit(rules, allow_navigation=navigation_safety), rules.skipped


def split_advanced_domains(domains_text: str) -> list[str]:
    """Split uBO/AdGuard domain lists without breaking commas inside /regex/ domains."""
    parts, cur = [], []
    in_regex = False
    in_class = False
    escaped = False
    token_start = True
    for ch in domains_text:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            cur.append(ch)
            escaped = True
        elif in_regex:
            cur.append(ch)
            if ch == "[":
                in_class = True
            elif ch == "]":
                in_class = False
            elif ch == "/" and not in_class:
                in_regex = False
                token_start = False
        elif ch == "/" and (token_start or "".join(cur).strip() in ("", "~")):
            in_regex = True
            token_start = False
            cur.append(ch)
        elif ch == "," and not in_regex:
            parts.append("".join(cur).strip())
            cur = []
            token_start = True
        else:
            cur.append(ch)
            if not ch.isspace():
                token_start = False
    parts.append("".join(cur).strip())
    return parts


def advanced_domain_list(domains_text: str) -> tuple[list[str], list[str]] | None:
    positive, negative = [], []
    for raw in split_advanced_domains(domains_text):
        raw = raw.strip()
        if not raw:
            continue
        excluded = raw.startswith("~")
        domain = raw[1:] if excluded else raw
        # uBO's `example.com>>` scriptlet domains match frames whose ancestor is
        # example.com. Embedded video players use this form heavily, so preserve
        # the marker for the extension instead of discarding those rules.
        ancestor = domain.endswith(">>")
        if ancestor:
            domain = domain[:-2]
        is_regex = len(domain) > 2 and domain.startswith("/") and domain.endswith("/")
        if not is_regex:
            domain = normalize_domain(domain)
            if domain != "*":
                if "*" in domain and not domain.endswith(".*"):
                    continue
                check = domain[:-2] if domain.endswith(".*") else domain
                if not re.fullmatch(r"[a-z0-9.-]+", check):
                    continue
        if ancestor:
            domain += ">>"
        (negative if excluded else positive).append(domain)
    # `#%#` without domains and `~site#%#` are global rules in AdGuard/uBO.
    # Keep them global instead of silently dropping the anti-adblock coverage.
    if not positive:
        positive = ["*"]
    return sorted(set(positive)), sorted(set(negative))


_ADVANCED_FILTER_TEXTS: dict[tuple[str, tuple[str, ...]], dict[Path, str]] = {}


def advanced_filter_lines(path: Path, cache: Path, list_order: list[str] | None = None) -> list[str]:
    """Read an advanced-rule source after cross-list `$badfilter` removal.

    Advanced rules are compiled outside the per-blocker pipeline, but upstream
    badfilter metadata still applies to them. Cache the cross-list view because
    every advanced compiler walks the same large inputs.
    """
    key = (str(cache), tuple(list_order or []))
    if key not in _ADVANCED_FILTER_TEXTS:
        ordered = [cache / name for name in (list_order or [])]
        ordered += sorted(item for item in cache.glob("*.txt") if item not in ordered)
        paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
        texts = []
        existing = []
        for item in paths:
            if not item.exists():
                continue
            existing.append(item)
            texts.append(select_environment_lines(apply_privacy_exclusions(item.read_text(encoding="utf-8", errors="replace"))))
        _ADVANCED_FILTER_TEXTS[key] = dict(zip(existing, apply_badfilters(texts)))
    return _ADVANCED_FILTER_TEXTS[key].get(path, "").splitlines()


def compile_advanced_injections(cache: Path, list_order: list[str] | None = None) -> list[dict]:
    """Compile AdGuard CSS-injection rules for the optional Advanced web extension.

    Pure display:none injections are already compiled into native content blockers.
    The remaining injections are mostly scroll/layout repairs and anti-adblock
    cleanup that Safari content blockers cannot express because they cannot add CSS.
    """
    entries: dict[tuple[tuple[str, ...], str], dict] = {}
    exceptions: dict[str, set[str]] = defaultdict(set)
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            marker = next((m for m in CSS_INJECTION_MARKERS if m in line), None)
            if not marker:
                continue
            domains_text, css = line.split(marker, 1)
            css = css.strip()
            if CSS_DISPLAY_NONE_INJECTION.match(css):
                continue
            if "{" not in css or "}" not in css or PROCEDURAL.search(css):
                continue
            if re.search(r"(?:^|[{;])\s*(?:remove|debug|protect)\s*:", css, re.I):
                continue
            domains = advanced_domain_list(domains_text)
            if not domains:
                continue
            positive, negative = domains
            key = " ".join(css.split())
            if marker.startswith("#@"):
                exceptions[key].update(positive)
                continue
            entry_key = (tuple(positive), tuple(negative), key)
            entry = entries.setdefault(entry_key, {"domains": positive, "excluded": set(), "css": css})
            entry["excluded"].update(negative)
    out = []
    for entry in entries.values():
        key = " ".join(entry["css"].split())
        excluded = set(entry["excluded"]) | exceptions.get(key, set())
        item = {"domains": entry["domains"], "css": entry["css"]}
        if excluded:
            item["excluded"] = sorted(excluded)
        out.append(item)
    return out


def split_scriptlet_args(text: str) -> list[str] | None:
    args, cur, quote, escaped = [], [], None, False
    for ch in text:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            cur.append(ch)
            escaped = True
        elif quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == ",":
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if quote:
        return None
    args.append("".join(cur).strip())
    return args


def unquote_scriptlet_arg(token: str) -> str | None:
    if len(token) < 2 or token[0] not in "'\"" or token[-1] != token[0]:
        return None
    quote = token[0]
    body = token[1:-1]
    out, escaped = [], False
    for ch in body:
        if escaped:
            if ch in (quote, "\\"):
                out.append(ch)
            elif ch == "n":
                out.append("\n")
            elif ch == "r":
                out.append("\r")
            elif ch == "t":
                out.append("\t")
            else:
                # Regex-oriented scriptlet arguments depend on unknown escapes such as \(.
                out.append("\\" + ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        else:
            out.append(ch)
    if escaped:
        out.append("\\")
    return "".join(out)


def parse_scriptlet_call(js: str) -> tuple[str, list[str]] | None:
    """Parse the usual `#%#//scriptlet('name', 'arg', ...)` payload."""
    js = js.strip()
    if not js.startswith("//scriptlet(") or not js.endswith(")"):
        return None
    tokens = split_scriptlet_args(js[len("//scriptlet("):-1])
    if not tokens or not tokens[0]:
        return None
    values = [unquote_scriptlet_arg(token) for token in tokens]
    if not values[0] or any(value is None for value in values):
        return None
    return values[0], values[1:]


def split_ubo_scriptlet_args(text: str) -> list[str] | None:
    args, cur = [], []
    quote = None
    in_regex = False
    in_class = False
    escaped = False
    for ch in text:
        if escaped:
            cur.append(ch)
            escaped = False
        elif ch == "\\":
            cur.append(ch)
            escaped = True
        elif quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif in_regex:
            cur.append(ch)
            if ch == "[":
                in_class = True
            elif ch == "]":
                in_class = False
            elif ch == "/" and not in_class:
                in_regex = False
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == "/" and "".join(cur).strip() == "":
            in_regex = True
            cur.append(ch)
        elif ch == ",":
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    args.append("".join(cur).strip())
    return args


def normalize_ubo_arg(token: str) -> str | None:
    if len(token) >= 2 and token[0] in "'\"" and token[-1] == token[0]:
        return unquote_scriptlet_arg(token)
    if token.startswith("/"):
        escaped = False
        for ch in token[1:]:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "/":
                return token
        return token + "/"
    # uBO escapes literal commas in non-regex arguments.
    return token.replace("\\,", ",")


def supported_scriptlet_names() -> set[str]:
    path = ROOT / "Extensions/Advanced/Resources/advanced-scriptlets.js"
    try:
        text = path.read_text()
    except OSError:
        return set()
    map_start = re.search(r"var\s+scriptletsMap\s*=\s*\{", text)
    end = text.find("};", map_start.end() if map_start else -1)
    if not map_start or end <= map_start.end():
        return set()
    names = set()
    segment = text[map_start.end():end]
    for match in re.finditer(r'(?:^|,)\s*(?:"([^"]+)"|([A-Za-z0-9_$-]+))\s*:', segment):
        names.add(match.group(1) or match.group(2))
    return names


UBO_EXTRA_ALIASES = {
    "nobab": "prevent-bab",
    "rpnt": "trusted-replace-node-text",
    "trusted-rpnt": "trusted-replace-node-text",
    "trusted-rpfr": "trusted-replace-fetch-response",
    "trusted-set": "trusted-set-constant",
    "trusted-prevent-fetch": "prevent-fetch",
    "trusted-json-edit": "json-edit",
    "trusted-json-edit-fetch-response": "json-edit-fetch-response",
    "trusted-json-edit-xhr-response": "json-edit-xhr-response",
}


def canonical_scriptlet_name(name: str, supported: set[str]) -> str | None:
    for candidate in (name, UBO_EXTRA_ALIASES.get(name), f"ubo-{name}", f"ubo-{name}.js", f"{name}.js"):
        if candidate and candidate in supported:
            return candidate
    return None


def parse_ubo_scriptlet_call(js: str, supported: set[str]) -> tuple[str, list[str]] | None:
    """Parse uBO `name, arg, arg` content after `##+js(`."""
    js = js.strip()
    if not js.endswith(")"):
        return None
    tokens = split_ubo_scriptlet_args(js[:-1])
    if not tokens or not tokens[0]:
        return None
    name = canonical_scriptlet_name(tokens[0], supported)
    if not name:
        return None
    args = [normalize_ubo_arg(token) for token in tokens[1:]]
    if any(arg is None for arg in args):
        return None
    return name, args


def compile_advanced_scriptlets(cache: Path, list_order: list[str] | None = None, include_builtin: bool = True) -> list[dict]:
    """Compile domain-scoped AdGuard scriptlet rules for the Advanced extension."""
    supported = supported_scriptlet_names()
    groups: dict[tuple[tuple[str, ...], tuple[str, ...]], list[dict]] = {}
    seen: dict[tuple[tuple[str, ...], tuple[str, ...]], set[tuple[str, tuple[str, ...]]]] = defaultdict(set)
    exceptions: dict[tuple[str, tuple[str, ...]], set[str]] = defaultdict(set)
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + ([ROOT / "filters/ultimateblocker.txt"] if include_builtin else [])
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            if "#@#+js(" in line:
                marker = "#@#+js("
            elif "##+js(" in line:
                marker = "##+js("
            else:
                marker = "#@%#" if "#@%#" in line else "#%#" if "#%#" in line else None
            if not marker:
                continue
            domains_text, js = line.split(marker, 1)
            parsed = parse_ubo_scriptlet_call(js, supported) if marker.endswith("+js(") else parse_scriptlet_call(js)
            if not parsed:
                continue
            domains = advanced_domain_list(domains_text)
            if not domains:
                continue
            positive, negative = domains
            key = (parsed[0], tuple(parsed[1]))
            if marker in ("#@%#", "#@#+js("):
                exceptions[key].update(positive)
                continue
            group_key = (tuple(positive), tuple(negative))
            if key not in seen[group_key]:
                seen[group_key].add(key)
                groups.setdefault(group_key, []).append({"name": parsed[0], "args": parsed[1]})
    out = []
    for (positive, negative), scriptlets in groups.items():
        item = {"domains": list(positive), "scriptlets": scriptlets}
        if negative:
            item["excluded"] = sorted(negative)
        for scriptlet in scriptlets:
            excluded = exceptions.get((scriptlet["name"], tuple(scriptlet["args"])), set())
            if excluded:
                scriptlet["excluded"] = sorted(excluded)
        out.append(item)
    return out


def compile_advanced_inline(cache: Path, list_order: list[str] | None = None) -> list[dict]:
    """Compile domain-scoped inline JavaScript advanced rules.

    These are standard AdGuard `#%#` rules that are not scriptlet calls. They are
    powerful anti-adblock repairs, so they remain isolated in a separately named
    payload and are never confused with the audited scriptlet library.
    """
    groups: dict[tuple[tuple[str, ...], tuple[str, ...]], list[dict]] = {}
    seen: dict[tuple[tuple[str, ...], tuple[str, ...]], set[str]] = defaultdict(set)
    exceptions: dict[str, set[str]] = defaultdict(set)
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            marker = "#@%#" if "#@%#" in line else "#%#" if "#%#" in line else None
            if not marker:
                continue
            domains_text, js = line.split(marker, 1)
            js = js.strip()
            if not js or js.startswith("//scriptlet("):
                continue
            domains = advanced_domain_list(domains_text)
            if not domains:
                continue
            positive, negative = domains
            if marker in ("#@%#", "#@#+js("):
                exceptions[js].update(positive)
                continue
            group_key = (tuple(positive), tuple(negative))
            if js not in seen[group_key]:
                seen[group_key].add(js)
                groups.setdefault(group_key, []).append({"code": js})
    out = []
    for (positive, negative), scripts in groups.items():
        item = {"domains": list(positive), "scripts": scripts}
        if negative:
            item["excluded"] = sorted(negative)
        for script in scripts:
            excluded = exceptions.get(script["code"], set())
            if excluded:
                script["excluded"] = sorted(excluded)
        out.append(item)
    return out


def compile_advanced_surrogates(cache: Path, list_order: list[str] | None = None) -> list[dict]:
    """Compile functional redirect resources into surrogate scriptlet injections.

    Safari content blockers cannot rewrite a JavaScript response. For resources such
    as Google IMA, blocking without a surrogate often breaks the video player while
    doing nothing leaves the ads intact. The network rule is therefore emitted as a
    block, and these domain-scoped entries install the same neutered API that uBO or
    AdGuard would have supplied through the redirect resource.
    """
    groups: dict[tuple[tuple[str, ...], tuple[str, ...]], dict[tuple[str, tuple[str, ...]], dict]] = defaultdict(dict)
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[", "@@")) or "redirect" not in line:
                continue
            try:
                _, opts = split_options(line)
            except Skip:
                continue
            surrogate = SURROGATE_REDIRECTS.get(normalize_redirect_resource(opts.get("redirect") or ""))
            if not surrogate:
                continue
            positive = sorted(set(opts["domains"]))
            # A global redirect applies only when that resource is requested. Injecting
            # its large compatibility library on every unrelated page would be costly,
            # so global surrogates are instead detected on demand by content.js.
            if not positive:
                continue
            negative = sorted(set(opts["not_domains"]))
            group_key = (tuple(positive), tuple(negative))
            name, args = surrogate
            groups[group_key][(name, tuple(args))] = {"name": name, "args": list(args)}
    out = []
    for (positive, negative), scriptlets in groups.items():
        item = {"domains": list(positive), "scriptlets": list(scriptlets.values())}
        if negative:
            item["excluded"] = list(negative)
        out.append(item)
    return out



def compile_advanced_removeparams(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile uBO `$removeparam` rules for the Advanced extension.

    Simple global/host rules use compact name lists. Regex values, path-scoped
    targets, type/party constraints, and initiating-site scopes are exported as
    scoped entries because they include several video/SSAI tracking rules that
    would otherwise be dropped.
    """
    global_params: set[str] = set()
    site_params: dict[str, set[str]] = defaultdict(set)
    regex_params: list[dict] = []
    regex_seen: set[tuple] = set()
    exception_params: list[dict] = []
    exception_seen: set[tuple] = set()
    exception_hosts: set[str] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    host_pattern = re.compile(r"^\|\|([a-z0-9.*-]+)\^$", re.I)
    exception_host_pattern = re.compile(r"^\|\|([a-z0-9.*-]+)(?:[\^/]|$)", re.I)
    type_alias = {
        "script": "script", "xhr": "fetch", "xmlhttprequest": "fetch", "fetch": "fetch",
        "doc": "document", "document": "document", "popup": "document", "popunder": "document",
        "image": "image", "media": "media", "css": "style", "stylesheet": "style",
        "frame": "subdocument", "subdocument": "subdocument", "ping": "ping", "beacon": "ping",
        "websocket": "websocket", "eventsource": "eventsource", "object": "object",
        "object_subrequest": "object", "other": "eventsource",
    }

    def parse_scope(parts: list[str]) -> dict | None:
        kinds: set[str] = set()
        domains: list[str] = []
        not_domains: list[str] = []
        to_values: list[str] = []
        party = None
        first_keys = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
        for part in parts:
            lower = part.lower()
            key = lower.split("=", 1)[0]
            bare_key = key.lstrip("~")
            negated_option = key.startswith("~")
            if bare_key in type_alias:
                if negated_option:
                    return None
                kinds.add(type_alias[bare_key])
                continue
            if bare_key == "all":
                continue
            if bare_key == "method":
                # Method-scoped query stripping is uncommon and the runtime does
                # not know the method in every URL-cleaning path.
                return None
            if "=" not in part:
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                continue
            if bare_key in ("domain", "from"):
                for domain in part.split("=", 1)[1].split("|"):
                    domain = domain.strip()
                    if not domain:
                        continue
                    if domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/"):
                        return None
                    if domain.startswith("~"):
                        not_domains.append(normalize_domain(domain[1:]))
                    else:
                        domains.append(normalize_domain(domain))
            elif bare_key == "to":
                for target in part.split("=", 1)[1].split("|"):
                    target = target.strip()
                    if not target:
                        continue
                    if target.startswith("~"):
                        return None
                    to_values.append(normalize_domain(target))
        return {
            "domains": sorted(set(domains)),
            "notDomains": sorted(set(not_domains)),
            "to": sorted(set(to_values)),
            "party": combine_party_requirements(party, first_keys),
            "types": sorted(kinds),
        }

    def append_scoped(body: str, flags: str, pattern: str, parts: list[str], entries: list[dict], seen: set[tuple], bare: bool = False) -> bool:
        scope = parse_scope(parts)
        if scope is None:
            return False
        try:
            target_regex = pattern_to_javascript_regex(pattern.strip() or "*")
        except Skip:
            return False
        host_match = re.match(r"^\|\|([a-z0-9.*-]+)(?=[/\^]|$)", pattern.strip(), re.I)
        target_host = normalize_domain(host_match.group(1)) if host_match and ( "*" not in host_match.group(1) or host_match.group(1).endswith(".*") ) else ""
        match_case = any(part.lower() == "match-case" for part in parts)
        key = (
            body, flags, target_regex, match_case, tuple(scope["domains"]), tuple(scope["notDomains"]),
            tuple(scope["to"]), tuple(scope["types"]), scope["party"],
        )
        if key in seen:
            return True
        seen.add(key)
        entry = {
            "pattern": body,
            "flags": flags,
            "target": target_regex,
            "targetHost": target_host,
            "matchCase": match_case,
            "domains": scope["domains"],
            "notDomains": scope["notDomains"],
            "to": scope["to"],
            "party": scope["party"],
            "types": scope["types"],
        }
        if bare:
            entry["bare"] = True
        entries.append(entry)
        return True

    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")) or "removeparam" not in line.lower():
                continue
            effective = line[2:] if line.startswith("@@") else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            removeparam = next((part.split("=", 1)[1].strip() for part in parts if part.lower().startswith("removeparam=")), "")
            bare_exception = any(part.lower() == "removeparam" for part in parts)
            if not removeparam and not bare_exception:
                continue
            host_match = host_pattern.match(pattern.strip())
            regex_value = re.fullmatch(r"/(.+)/([a-z]*)", removeparam, re.I | re.S)
            if line.startswith("@@"):
                body, flags, bare = "", "", False
                valid = False
                if regex_value:
                    body, flags = regex_value.group(1), regex_value.group(2).lower()
                    if flags in ("", "i") and not body.startswith("~"):
                        try:
                            re.compile(body, re.I if "i" in flags else 0)
                            valid = True
                        except re.error:
                            pass
                elif bare_exception:
                    bare = True
                    valid = True
                elif re.fullmatch(r"[A-Za-z0-9_%-]{1,80}", removeparam or ""):
                    body = "^" + re.escape(removeparam) + "="
                    valid = True
                if not valid or not append_scoped(body, flags, pattern, parts, exception_params, exception_seen, bare):
                    exception_host_match = host_match or exception_host_pattern.match(pattern.strip())
                    if exception_host_match:
                        exception_hosts.add(normalize_domain(exception_host_match.group(1)))
                continue

            if regex_value:
                body, flags = regex_value.group(1), regex_value.group(2).lower()
                if flags not in ("", "i") or body.startswith("~"):
                    continue
                try:
                    re.compile(body, re.I if "i" in flags else 0)
                except re.error:
                    continue
                append_scoped(body, flags, pattern, parts, regex_params, regex_seen)
                continue
            if removeparam.startswith("/") or "=" in removeparam or "*" in removeparam:
                continue
            param = removeparam
            if not re.fullmatch(r"[A-Za-z0-9_%-]{1,80}", param):
                continue

            scope = parse_scope(parts)
            if scope is None:
                continue
            # Keep the frequent global and host-only cases compact. Everything
            # with a path, type, party, or initiating-domain constraint remains
            # available through the scoped runtime representation instead of
            # being dropped or incorrectly globalized.
            if not pattern.strip() and not scope["domains"] and not scope["notDomains"] and not scope["party"] and not scope["types"]:
                if scope["to"]:
                    for target in scope["to"]:
                        site_params[target].add(param)
                else:
                    global_params.add(param)
            elif host_match and not scope["domains"] and not scope["notDomains"] and not scope["to"] and not scope["party"] and not scope["types"]:
                site_params[normalize_domain(host_match.group(1))].add(param)
            else:
                append_scoped("^" + re.escape(param) + "=", "", pattern, parts, regex_params, regex_seen)
    return {
        "global": sorted(global_params),
        "sites": [
            {"domain": domain, "params": sorted(params)}
            for domain, params in sorted(site_params.items()) if params
        ],
        "regex": regex_params,
        "exceptionEntries": exception_params,
        "exceptions": sorted(exception_hosts),
    }


def combine_party_requirements(weak_party: str | None, first: set[str]) -> str | None:
    """Compose weak (`1p`/`3p`) and strict (`strict1p`/`strict3p`) party tests.

    uBO permits combinations such as `$1p,strict3p`: same registrable domain,
    but not the exact same hostname. Represent that conjunction instead of
    letting the strict test overwrite the weak one.
    """
    strict = None
    if "strict1p" in first or "strict-first-party" in first:
        strict = "strict-first"
    elif "strict3p" in first or "strict-third-party" in first:
        strict = "strict-third"
    if not strict:
        return weak_party
    return (weak_party + "+" + strict) if weak_party else strict


def compile_advanced_urlskips(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile conservative host/path-scoped uBO `$urlskip` redirect rules."""
    entries: list[dict] = []
    seen: set[tuple] = set()
    exception_hosts: set[str] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    target_pattern = re.compile(r"^\|\|([a-z0-9.*-]+)(?=[/\^]|$)(.*)$", re.I)
    exception_host_pattern = re.compile(r"^\|\|([a-z0-9.*-]+)(?:[\^/]|$)", re.I)
    supported_step = re.compile(r"^(?:\?[^/\s]+|&\d+|#|/[^\x00]+/|\+https|-base64|-safebase64|-uricomponent|-blocked)$")
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "doc", "document", "css", "frame"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")) or "urlskip" not in line.lower():
                continue
            effective = line[2:] if line.startswith("@@") else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            urlskip_part = next((part for part in parts if part.lower().startswith("urlskip=")), "")
            if line.startswith("@@"):
                host_match = exception_host_pattern.match(pattern.strip())
                if host_match:
                    exception_hosts.add(normalize_domain(host_match.group(1)))
                continue
            if not urlskip_part:
                continue
            steps_text = urlskip_part.split("=", 1)[1].strip()
            steps = [step for step in steps_text.split() if step]
            if not steps or not all(supported_step.match(step) for step in steps):
                continue
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            typed = (first & type_names) - {"doc", "document", "all"}
            if typed and not ({"doc", "document", "all"} & first):
                continue
            if "from" in first or "domain" in first:
                continue
            target = target_pattern.match(pattern.strip())
            target_regex = ""
            domain, path_prefix, path_suffix, required = "", "", "", []
            if target:
                domain, rest = target.group(1).lower(), target.group(2) or ""
                if "*" in domain and not domain.endswith(".*"):
                    continue
                if "?" in rest:
                    before_query, _query_text = rest.split("?", 1)
                else:
                    before_query = rest
                path_part = before_query.split("^", 1)[0]
                if "*" in path_part:
                    path_prefix = path_part.split("*", 1)[0]
                    path_suffix = path_part.rsplit("*", 1)[1]
                else:
                    path_prefix = path_part.rstrip("^")
                if not path_prefix.startswith("/"):
                    path_prefix = "/" + path_prefix if path_prefix else "/"
                if path_prefix == "/*":
                    path_prefix = "/"
                if any(ch in path_prefix for ch in "()[]{}\\"):
                    try:
                        target_regex = pattern_to_javascript_regex(pattern.strip())
                    except Skip:
                        continue
                required = sorted({
                    match.group(1) for match in re.finditer(r"[?&^]([A-Za-z0-9_%-]{1,80})=", rest)
                })
            else:
                try:
                    target_regex = pattern_to_javascript_regex(pattern.strip())
                except Skip:
                    continue
            if target_regex:
                domain, path_prefix, path_suffix, required = "", "", "", []
            to_values: list[str] = []
            not_to_values: list[str] = []
            party = None
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
            party = combine_party_requirements(party, first)
            key = (domain, path_prefix, path_suffix, tuple(required), tuple(steps), tuple(to_values), tuple(not_to_values), target_regex, "match-case" in first, party)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "domain": normalize_domain(domain),
                "path": path_prefix,
                "pathSuffix": path_suffix,
                "required": required,
                "steps": steps,
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "party": party,
            }
            if target_regex:
                entry["target"] = target_regex
                entry["matchCase"] = "match-case" in first
            entries.append(entry)
    return {"entries": [compact_advanced_rule_entry(entry) for entry in entries], "exceptions": sorted(exception_hosts)}



def pattern_to_javascript_regex(pattern: str) -> str:
    """Convert a network-rule target for MAIN-world JavaScript matching.

    Unlike Safari content-blocker JSON, JavaScript RegExp supports the full
    filter-regex syntax used by uBO. Invalid expressions are inert at runtime,
    so preserving them here is safer than dropping curated rules.
    """
    if pattern.startswith("/") and pattern.endswith("/") and len(pattern) > 2:
        return pattern[1:-1]
    return pattern_to_regex(pattern)


def parse_transform_regex_value(value: str) -> tuple[str, str, str] | None:
    """Parse uBO/AdGuard `/regex/replacement/flags` without executing it."""
    if not value.startswith("/"):
        return None
    def separator(pos: int) -> int:
        while pos < len(value):
            if value[pos] == "/":
                slashes = 0
                idx = pos - 1
                while idx >= 0 and value[idx] == "\\":
                    slashes += 1
                    idx -= 1
                if slashes % 2 == 0:
                    return pos
            pos += 1
        return -1
    first = separator(1)
    if first < 0:
        return None
    second = separator(first + 1)
    if second < 0:
        return None
    pattern = value[1:first]
    replacement = value[first + 1:second]
    flags = value[second + 1:]
    if not pattern or not re.fullmatch(r"[gimsuy]*", flags):
        return None
    replacement = replacement.replace("\\/", "/").replace("\\$", "$").replace("\\,", ",")
    return pattern, replacement, flags


def compile_advanced_uritransforms(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile conservative `$uritransform` rules for MAIN-world request hooks.

    These rules are especially valuable for video playback (for example removing
    cuepoint playlist requests) and for stripping Amazon-style `/ref=` tracking
    paths before link navigation. Target matching uses the ordinary AdGuard URL
    pattern compiled to a JavaScript regex; complex regex-target rules are left
    unsupported if they do not survive the existing conservative converter.
    """
    entries: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "doc", "document", "css", "frame"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[", "@@")) or "uritransform" not in line.lower():
                continue
            pattern, opts_text = split_raw_options(line)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            transform_part = next((part for part in parts if part.lower().startswith("uritransform=")), "")
            if not transform_part:
                continue
            parsed = parse_transform_regex_value(transform_part.split("=", 1)[1].strip())
            if not parsed:
                continue
            regex, replacement, flags = parsed
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            raw_types = (first & type_names) - {"all"}
            types = sorted({TYPE_MAP.get(name, "document" if name in {"doc", "document"} else name) for name in raw_types})
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
            party = combine_party_requirements(party, first)
            if bad_scope:
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            key = (target_regex, "match-case" in first, tuple(types), tuple(domains), tuple(to_values), tuple(not_to_values), tuple(not_domains), party, regex, replacement, flags)
            if key in seen:
                continue
            seen.add(key)
            entries.append({
                "target": target_regex,
                "matchCase": "match-case" in first,
                "types": types,
                "domains": sorted(set(domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "notDomains": sorted(set(not_domains)),
                "party": party,
                "regex": regex,
                "replacement": replacement,
                "flags": flags,
            })
    return {"entries": entries}



def compile_advanced_replaces(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile the fetch/XHR/script-applicable subset of `$replace` rules.

    XHR/fetch replacement covers video manifests and ad-filled API responses.
    Script replacement is additionally attempted by the MAIN-world script
    loader hook when the source can be fetched with CORS permission. Document
    HTML and native parser-inserted scripts remain best-effort exclusions.
    """
    entries: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "doc", "document", "css", "frame"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[", "@@")) or "replace=" not in line.lower():
                continue
            pattern, opts_text = split_raw_options(line)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            replace_part = next((part for part in parts if part.lower().startswith("replace=")), "")
            if not replace_part:
                continue
            parsed = parse_transform_regex_value(replace_part.split("=", 1)[1].strip())
            if not parsed:
                continue
            regex, replacement, flags = parsed
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            if "header" in first or "ipaddress" in first:
                continue
            raw_types = (first & type_names) - {"all"}
            normalized_types = set()
            if raw_types:
                normalized_types = {TYPE_MAP.get(name, "document" if name in {"doc", "document"} else name) for name in raw_types}
                if not ({"fetch", "script"} & normalized_types):
                    continue
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            methods: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
                elif lower.startswith("method="):
                    methods.extend(
                        x.strip().upper() for x in part.split("=", 1)[1].split("|") if x.strip()
                    )
            party = combine_party_requirements(party, first)
            if bad_scope:
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            key = (target_regex, "match-case" in first, tuple(domains), tuple(to_values), tuple(not_to_values), tuple(not_domains), tuple(methods), tuple(normalized_types), party, regex, replacement, flags)
            if key in seen:
                continue
            seen.add(key)
            entries.append({
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "notDomains": sorted(set(not_domains)),
                "methods": sorted(set(methods)),
                "types": sorted(normalized_types),
                "party": party,
                "regex": regex,
                "replacement": replacement,
                "flags": flags,
            })
    return {"entries": [compact_advanced_rule_entry(entry) for entry in entries]}



def compile_advanced_method_blocks(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile method-qualified xhr/ping blocking rules for JS request hooks.

    Safari content-blocker triggers cannot express HTTP methods. These rules are
    high-value tracker/telemetry blocks and are small enough for the MAIN-world
    fetch/XHR/sendBeacon hooks to evaluate exactly.
    """
    positive: list[dict] = []
    exceptions: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "doc", "document", "css", "frame"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")) or "method=" not in line.lower():
                continue
            is_exception = line.startswith("@@")
            effective = line[2:] if is_exception else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            method_part = next((part for part in parts if part.lower().startswith("method=")), "")
            if not method_part:
                continue
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            unsupported = {"header", "ipaddress", "csp", "permissions", "replace", "uritransform", "urlskip", "removeparam"}
            if first & unsupported:
                continue
            raw_types = (first & type_names) - {"all"}
            normalized_types = {TYPE_MAP.get(name, "document" if name in {"doc", "document"} else name) for name in raw_types}
            if raw_types and not ({"fetch", "ping"} & normalized_types):
                continue
            methods = [x.strip().upper() for x in method_part.split("=", 1)[1].split("|") if x.strip()]
            if not methods:
                continue
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
            party = combine_party_requirements(party, first)
            if bad_scope:
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            key = (target_regex, "match-case" in first, tuple(domains), tuple(not_domains), tuple(to_values), tuple(not_to_values), tuple(methods), tuple(normalized_types), party, is_exception)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "notDomains": sorted(set(not_domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "party": party,
                "methods": sorted(set(methods)),
                "types": sorted(normalized_types),
            }
            (exceptions if is_exception else positive).append(entry)
    return {
        "entries": [compact_advanced_rule_entry(entry) for entry in positive],
        "exceptions": [compact_advanced_rule_entry(entry) for entry in exceptions],
    }


def required_literal_token(regex: str) -> str:
    """Best literal substring every match of a JavaScript regex must contain.

    This is a conservative indexing prefilter, not a full regex parser. Literals
    inside groups/classes/lookaheads and top-level alternations are ignored;
    an unescaped dot is correctly treated as a wildcard rather than text.
    Returning no token is always safe because callers then evaluate the regex.
    """
    tokens: list[str] = []
    cur: list[str] = []
    depth = 0
    in_class = False
    escaped = False

    def flush() -> None:
        nonlocal cur
        if len(cur) >= 2:
            tokens.append("".join(cur))
        cur = []

    index = 0
    while index < len(regex):
        ch = regex[index]
        if escaped:
            # In JS regexes punctuation escapes are identity literals. Escaped
            # letters are usually classes/boundaries/control escapes, so they
            # are deliberately not treated as required text.
            if ch in ".+*?/()[]{}|^$\\-":
                if depth == 0 and not in_class:
                    nxt = regex[index + 1] if index + 1 < len(regex) else ""
                    if nxt not in "*?{":
                        cur.append(ch)
                    else:
                        flush()
            escaped = False
        elif ch == "\\":
            escaped = True
        elif in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            flush()
            in_class = True
        elif ch == "(":
            flush()
            depth += 1
        elif ch == ")":
            flush()
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            return ""
        elif depth == 0 and ch not in "\\^$.|?*+()[]{}":
            # Outside classes/groups, characters other than regex metacharacters
            # are literal in a RegExp constructor string. The unescaped dot is
            # deliberately excluded because it is a wildcard, not text.
            nxt = regex[index + 1] if index + 1 < len(regex) else ""
            if nxt not in "*?{":
                cur.append(ch)
            else:
                flush()
        else:
            # Control characters and unescaped dots merely end a literal run.
            # That loses indexing power but never loses correctness.
            flush()
        index += 1
    flush()
    generic = {"http", "https", "www", "com", "net", "org", "http://", "https://", "http://www.", "https://www."}
    useful = [token for token in tokens if len(token) >= 5 and token.lower() not in generic]
    return max(useful, key=len) if useful else ""


def compact_advanced_rule_entry(entry: dict) -> dict:
    """Omit default-valued rule fields from the per-frame MAIN-world payload.

    The runtime treats missing arrays as empty, missing booleans as false, and
    missing party/replacement/priority values as unrestricted/default. Dropping
    those keys is lossless but saves hundreds of kilobytes of JSON parsing and
    memory in every frame.
    """
    out = dict(entry)
    for key in ("domains", "notDomains", "to", "notTo", "top", "notTop", "methods", "denyallow", "types", "required", "pathSuffix"):
        if not out.get(key):
            out.pop(key, None)
    for key in ("party", "token", "targetHost"):
        if not out.get(key):
            out.pop(key, None)
    for key in ("matchCase", "important", "conditional"):
        if out.get(key) is False:
            out.pop(key, None)
    if out.get("replacement") is None:
        out.pop("replacement", None)
    if not out.get("redirectPriority"):
        out.pop("redirectPriority", None)
    return out


def compile_advanced_network_blocks(cache: Path, list_order: list[str] | None = None, include_builtin: bool = True) -> dict:
    """Compile regex network rules into the MAIN-world request/navigation hooks.

    Safari's content-blocker regex syntax rejects counted repetition, alternation,
    lookahead, and escape classes. Those expressions are valid JavaScript regexes,
    so the Advanced extension can still enforce the fetch/XHR/script/ping/websocket,
    image/media/style/object element, worker-script, and document portions of these
    rules. Font requests and requests inside workers remain covered only when Safari
    can compile the original rule.
    """
    positive: list[dict] = []
    exceptions: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + ([ROOT / "filters/ultimateblocker.txt"] if include_builtin else [])
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "xhr", "doc", "document", "css", "frame", "beacon", "all", "popup", "popunder"}
    value_options = {"domain", "from", "to", "top", "method", "denyallow", "redirect", "redirect-rule", "rewrite"}
    unsupported = {
        "header", "ipaddress", "csp", "permissions", "replace", "uritransform", "urlskip",
        "removeparam",
        "generichide", "ghide", "elemhide", "ehide", "jsinject", "urlblock", "content",
    }
    party_words = {
        "third-party", "3p", "first-party", "1p", "strict1p", "strict-first-party",
        "strict3p", "strict-third-party",
    }

    def compile_kinds(positive_types: set[str], negative_types: set[str]) -> list[str]:
        """Map network type options to the resource kinds JS can actually intercept."""
        all_positive = "all" in positive_types
        all_negative = "all" in negative_types
        if not positive_types:
            kinds = {"script", "fetch", "ping", "websocket", "document", "popup", "subdocument", "eventsource", "image", "media", "style", "object"}
        else:
            kinds = set()
            if all_positive or "script" in positive_types:
                kinds.add("script")
            if all_positive or {"fetch", "xmlhttprequest", "xhr"} & positive_types:
                kinds.add("fetch")
            if all_positive or {"ping", "beacon"} & positive_types:
                kinds.add("ping")
            if all_positive or "websocket" in positive_types:
                kinds.add("websocket")
            if all_positive or {"doc", "document"} & positive_types:
                kinds.add("document")
            if all_positive or {"popup", "popunder"} & positive_types:
                kinds.add("popup")
            if all_positive or {"frame", "subdocument"} & positive_types:
                kinds.add("subdocument")
            if all_positive or "other" in positive_types:
                kinds.add("eventsource")
            if all_positive or "image" in positive_types:
                kinds.add("image")
            if all_positive or {"css", "stylesheet"} & positive_types:
                kinds.add("style")
            if all_positive or {"object", "object_subrequest"} & positive_types:
                kinds.add("object")
            if all_positive or "media" in positive_types:
                kinds.add("media")
        if all_negative:
            return []
        if "script" in negative_types:
            kinds.discard("script")
        if {"fetch", "xmlhttprequest", "xhr"} & negative_types:
            kinds.discard("fetch")
        if {"ping", "beacon"} & negative_types:
            kinds.discard("ping")
        if "websocket" in negative_types:
            kinds.discard("websocket")
        if {"doc", "document"} & negative_types:
            kinds.discard("document")
        if {"popup", "popunder"} & negative_types:
            kinds.discard("popup")
        if {"frame", "subdocument"} & negative_types:
            kinds.discard("subdocument")
        if "other" in negative_types:
            kinds.discard("eventsource")
        if "image" in negative_types:
            kinds.discard("image")
        if {"css", "stylesheet"} & negative_types:
            kinds.discard("style")
        if {"object", "object_subrequest"} & negative_types:
            kinds.discard("object")
        if "media" in negative_types:
            kinds.discard("media")
        return sorted(kinds)

    # Simple positive redirect rules are otherwise compiled by Safari as hard
    # blocks. Their exact simple exceptions cannot rely on Safari once the
    # MAIN-world hook substitutes the resource proactively, so collect those
    # exact targets in a first pass. This deliberately does not export every
    # simple exception (there are tens of thousands); only exceptions that can
    # directly interact with an exported simple redirect are needed here.
    positive_simple_redirect_patterns: set[str] = set()
    positive_simple_popup_patterns: set[str] = set()
    positive_simple_popup_hosts: set[str] = set()
    positive_unscoped_typeless_hosts: set[str] = set()

    def bare_host_rule_host(pattern: str) -> str:
        match = re.fullmatch(r"\|\|([a-z0-9.-]+\.[a-z0-9-]+)\^", pattern.strip().lower())
        return match.group(1) if match else ""

    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[", "@@")):
                continue
            pattern, opts_text = split_raw_options(line)
            if len(pattern) > 2 and pattern.startswith("/") and pattern.endswith("/"):
                continue
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            host_pattern = bare_host_rule_host(pattern)
            if any(part.lower() in {"popup", "popunder"} for part in parts if "=" not in part) and pattern.strip() not in ("", "*"):
                positive_simple_popup_patterns.add(pattern.strip())
                if host_pattern:
                    positive_simple_popup_hosts.add(host_pattern)
            if host_pattern and not parts:
                positive_unscoped_typeless_hosts.add(host_pattern)
            for part in parts:
                bare_key = part.split("=", 1)[0].lower().lstrip("~")
                if bare_key in ("redirect", "rewrite") and "=" in part:
                    resource = normalize_redirect_resource(part.split("=", 1)[1])
                    if (resource in SAFE_REDIRECTS or resource in SURROGATE_REDIRECTS) and pattern.strip() not in ("", "*"):
                        positive_simple_redirect_patterns.add(pattern.strip())
                    break

    compact_popup_hosts: set[str] = set()
    compact_popup_exception_hosts: set[str] = set()

    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            is_exception = line.startswith("@@")
            effective = line[2:] if is_exception else line
            pattern, opts_text = split_raw_options(effective)
            pattern = pattern.strip()
            regex_pattern = len(pattern) > 2 and pattern.startswith("/") and pattern.endswith("/")
            target_regex = pattern[1:-1] if regex_pattern else ""
            if regex_pattern and not target_regex:
                continue
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            if first & unsupported:
                continue
            positive_types: set[str] = set()
            negative_types: set[str] = set()
            methods: list[str] = []
            denyallow: list[str] = []
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            top_values: list[str] = []
            not_top_values: list[str] = []
            party = None
            bad_scope = False
            bad_option = False
            redirect_resource = None
            redirect_priority = 0
            redirect_conditional = False
            for part in parts:
                lower = part.lower()
                key = lower.split("=", 1)[0]
                bare_key = key.lstrip("~")
                if "=" in part:
                    if bare_key not in value_options:
                        bad_option = True
                        break
                    if bare_key in ("domain", "from"):
                        for domain in part.split("=", 1)[1].split("|"):
                            domain = domain.strip()
                            if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                                bad_scope = True
                                continue
                            if domain.startswith("~"):
                                not_domains.append(normalize_domain(domain[1:]))
                            else:
                                domains.append(normalize_domain(domain))
                    elif bare_key == "to":
                        for target in part.split("=", 1)[1].split("|"):
                            target = target.strip()
                            if not target:
                                continue
                            if target.startswith("~"):
                                not_to_values.append(normalize_domain(target[1:]))
                            else:
                                to_values.append(normalize_domain(target))
                    elif bare_key == "top":
                        for target in part.split("=", 1)[1].split("|"):
                            target = target.strip()
                            if not target:
                                continue
                            if target.startswith("~"):
                                not_top_values.append(normalize_domain(target[1:]))
                            else:
                                top_values.append(normalize_domain(target))
                    elif bare_key == "method":
                        methods.extend(x.strip().upper() for x in part.split("=", 1)[1].split("|") if x.strip())
                    elif bare_key == "denyallow":
                        for target in part.split("=", 1)[1].split("|"):
                            target = target.strip()
                            if not target or not re.fullmatch(r"[a-z0-9_.-]+", target, re.I):
                                bad_scope = True
                                continue
                            denyallow.append(normalize_domain(target))
                    elif bare_key in ("redirect", "redirect-rule", "rewrite"):
                        raw_resource = part.split("=", 1)[1]
                        resource = normalize_redirect_resource(raw_resource)
                        redirect_resource = resource
                        redirect_priority = redirect_resource_priority(raw_resource)
                        redirect_conditional = bare_key == "redirect-rule"
                        # Empty/noop and scriptlet-surrogate redirects are already
                        # represented as blocks by the Safari compiler. A MAIN-world
                        # block is the same safe approximation for complex regex targets.
                        if resource not in SAFE_REDIRECTS and resource not in SURROGATE_REDIRECTS:
                            bad_option = True
                            break
                    continue
                negated = lower.startswith("~")
                token = lower[1:] if negated else lower
                if token in type_names:
                    (negative_types if negated else positive_types).add(token)
                elif token in party_words or token in {"match-case", "important", "badfilter"} or set(token) == {"_"}:
                    continue
                else:
                    bad_option = True
                    break
            if bad_option or bad_scope:
                continue
            kinds = compile_kinds(positive_types, negative_types)
            if not kinds:
                continue
            redirect_export = redirect_resource in SAFE_REDIRECTS or redirect_resource in SURROGATE_REDIRECTS
            safe_redirect_export = redirect_export
            simple_redirect_export = not regex_pattern and redirect_export
            simple_popup_export = bool({"popup", "popunder"} & positive_types) or (is_exception and not regex_pattern and pattern.strip() in positive_simple_popup_patterns)
            if not regex_pattern:
                # Safari represents redirect=noop*/empty-pixel resources as a
                # hard block, and scriptlet surrogates need their replacement
                # metadata even though Safari cannot execute the surrogate.
                # Export those rules as well: element and fetch/XHR hooks can
                # provide the correct empty resource or neutered API instead of
                # a network error.
                exact_redirect_exception = is_exception and pattern.strip() in positive_simple_redirect_patterns
                if not simple_redirect_export and not exact_redirect_exception and not simple_popup_export:
                    continue
                try:
                    target_regex = pattern_to_javascript_regex(pattern)
                except Skip:
                    continue
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
            party = combine_party_requirements(party, first)
            # Safari can already enforce regexes in its own syntax. Do not
            # duplicate them in every MAIN-world frame unless an unsupported
            # condition (method/to/strict-party composition) made the normal
            # compiler drop the rule.
            strict_combo = bool(party and "strict" in party)
            if not is_exception and not safe_redirect_export and not simple_popup_export and safari_regex_supported(target_regex) and not methods and not to_values and not not_to_values and not top_values and not not_top_values and not strict_combo:
                continue
            bare_popup_host = bare_host_rule_host(pattern)
            compact_plain_popup_host = bool(
                bare_popup_host
                and not regex_pattern
                and kinds == ["popup"]
                and simple_popup_export
                and not domains and not not_domains
                and not to_values and not not_to_values
                and not top_values and not not_top_values
                and not methods and not denyallow
                and party is None
                and not redirect_resource
                and "match-case" not in first
                and "important" not in first
            )
            if compact_plain_popup_host:
                # Thousands of simple `||adhost^$popup` rules otherwise repeat
                # the same large anchored regex shape in every frame. A plain
                # suffix host set is exactly equivalent for these unscoped,
                # host-only rules and is much cheaper to parse and evaluate.
                (compact_popup_exception_hosts if is_exception else compact_popup_hosts).add(normalize_domain(bare_popup_host))
                continue
            key = (
                target_regex, "match-case" in first, tuple(domains), tuple(not_domains),
                tuple(to_values), tuple(not_to_values), tuple(top_values), tuple(not_top_values), tuple(methods), tuple(denyallow), tuple(kinds), party,
                redirect_resource or "", redirect_priority, redirect_conditional, "important" in first, is_exception,
            )
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "notDomains": sorted(set(not_domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "top": sorted(set(top_values)),
                "notTop": sorted(set(not_top_values)),
                "party": party,
                "methods": sorted(set(methods)),
                "denyallow": sorted(set(denyallow)),
                "types": kinds,
                "important": "important" in first,
                "replacement": redirect_resource if safe_redirect_export else None,
                "conditional": redirect_conditional,
                "redirectPriority": redirect_priority,
                "token": required_literal_token(target_regex),
            }
            (exceptions if is_exception else positive).append(entry)

    # Domain-scoped exception rules for common redirect targets are often
    # repeated once per site. Exceptions are additive, so rows identical apart
    # from their positive domain list can be merged without changing meaning.
    # This keeps exact redirect exceptions small enough to ship in the early
    # MAIN-world payload.
    merged_exceptions: dict[tuple, dict] = {}
    for entry in exceptions:
        key = (
            entry["target"], entry["matchCase"], tuple(entry["notDomains"]), tuple(entry["to"]),
            tuple(entry["notTo"]), tuple(entry["top"]), tuple(entry["notTop"]), entry["party"],
            tuple(entry["methods"]), tuple(entry["denyallow"]), tuple(entry["types"]), entry["important"],
            entry["replacement"], entry["conditional"], entry["redirectPriority"], entry["token"],
        )
        if key not in merged_exceptions:
            merged_exceptions[key] = dict(entry)
            merged_exceptions[key]["domains"] = set(entry["domains"])
            continue
        merged = merged_exceptions[key]
        if not merged["domains"] or not entry["domains"]:
            merged["domains"] = set()
        else:
            merged["domains"].update(entry["domains"])
    exceptions = []
    for entry in merged_exceptions.values():
        entry["domains"] = sorted(entry["domains"])
        exceptions.append(entry)
    return {
        "entries": [compact_advanced_rule_entry(entry) for entry in positive],
        "exceptions": [compact_advanced_rule_entry(entry) for entry in exceptions],
        # Hosts with both an unscoped typeless block and a popup rule are almost
        # always popunder/ad infrastructure. Safari blocks those subresource
        # requests itself; the compact host list only lets the page hook collapse
        # the empty fixed shell left behind. Keeping this as plain hostnames
        # avoids shipping thousands of duplicate regex entries into every frame.
        "popupInfrastructureHosts": sorted(positive_simple_popup_hosts & positive_unscoped_typeless_hosts),
        "popupHosts": sorted(compact_popup_hosts),
        "popupExceptionHosts": sorted(compact_popup_exception_hosts),
    }


def compile_advanced_csp_rules(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile document-targeted `$csp` rules enforceable through an early meta tag.

    Safari Web Extensions cannot alter response headers. A document_start meta
    CSP is still useful for curated anti-adblock pages because it is additional
    to server policy and can restrict scripts, workers, connections and images.
    Header-only directives are omitted rather than approximated.
    """
    positive: list[dict] = []
    exceptions: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "doc", "document", "css", "frame"}
    unsupported_directives = {"sandbox", "frame-ancestors", "report-uri", "report-to"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")) or "csp=" not in line.lower():
                continue
            is_exception = line.startswith("@@")
            effective = line[2:] if is_exception else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            csp_part = next((part for part in parts if part.lower().startswith("csp=")), "")
            if not csp_part:
                continue
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            unsupported = {"header", "ipaddress", "permissions", "replace", "uritransform", "urlskip", "removeparam", "method"}
            if first & unsupported:
                continue
            raw_types = (first & type_names) - {"all"}
            normalized_types = {TYPE_MAP.get(name, "document" if name in {"doc", "document"} else name) for name in raw_types}
            # Only a document response's CSP can be approximated by a page meta tag.
            if normalized_types and not ({"document"} & normalized_types):
                continue
            directives = []
            for directive in csp_part.split("=", 1)[1].split(";"):
                directive = directive.strip()
                if not directive:
                    continue
                name = directive.split(None, 1)[0].lower()
                if name in unsupported_directives:
                    continue
                if not re.fullmatch(r"[a-z][a-z0-9-]*(?:\s+[^;]+)?", directive, re.I):
                    continue
                directives.append(directive)
            csp = "; ".join(directives)
            if not csp:
                continue
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
            party = combine_party_requirements(party, first)
            if bad_scope:
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            # An unscoped global CSP would affect every page and is almost always
            # missing its `to` destination constraint because of a parsing bug.
            if target_regex == ".*" and not domains and not to_values:
                continue
            key = (target_regex, csp, tuple(domains), tuple(not_domains), tuple(to_values), tuple(not_to_values), party, is_exception)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "notDomains": sorted(set(not_domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "party": party,
                "csp": csp,
            }
            (exceptions if is_exception else positive).append(entry)
    return {
        "entries": [compact_advanced_rule_entry(entry) for entry in positive],
        "exceptions": [compact_advanced_rule_entry(entry) for entry in exceptions],
    }


def compile_advanced_header_blocks(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile `$header` rules verifiable from fetch/XHR/dynamic-script responses.

    Header visibility is limited by CORS exposed headers, so the runtime blocks
    only when the configured header can actually be observed and matched.
    """
    positive: list[dict] = []
    exceptions: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"xmlhttprequest", "doc", "document", "css", "frame"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")) or "header=" not in line.lower():
                continue
            is_exception = line.startswith("@@")
            effective = line[2:] if is_exception else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            header_part = next((part for part in parts if part.lower().startswith("header=")), "")
            if not header_part:
                continue
            header_value = header_part.split("=", 1)[1].strip()
            if ":" in header_value:
                header_name, expected = header_value.split(":", 1)
            else:
                header_name, expected = header_value, ""
            header_name = header_name.strip().lower()
            negated_header = expected.startswith("~")
            if negated_header:
                expected = expected[1:]
            if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", header_name):
                continue
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            unsupported = {"ipaddress", "permissions", "replace", "uritransform", "urlskip", "removeparam", "csp"}
            if first & unsupported:
                continue
            raw_types = (first & type_names) - {"all"}
            normalized_types = {TYPE_MAP.get(name, "document" if name in {"doc", "document"} else name) for name in raw_types}
            if normalized_types and not ({"fetch", "script"} & normalized_types):
                continue
            normalized_types &= {"fetch", "script"}
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            methods: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
                elif lower.startswith("method="):
                    methods.extend(x.strip().upper() for x in part.split("=", 1)[1].split("|") if x.strip())
            party = combine_party_requirements(party, first)
            if bad_scope:
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            key = (target_regex, header_name, expected, negated_header, tuple(domains), tuple(not_domains), tuple(to_values), tuple(not_to_values), tuple(methods), tuple(normalized_types), party, is_exception)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "notDomains": sorted(set(not_domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "methods": sorted(set(methods)),
                "types": sorted(normalized_types),
                "party": party,
                "header": header_name,
                "value": expected,
                "not": negated_header,
            }
            (exceptions if is_exception else positive).append(entry)
    return {
        "entries": [compact_advanced_rule_entry(entry) for entry in positive],
        "exceptions": [compact_advanced_rule_entry(entry) for entry in exceptions],
    }


def compile_advanced_permissions(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile document `$permissions` rules that can be enforced in JS.

    Safari lacks several Permissions-Policy surfaces, but equivalent API gates
    can still deny FedCM/Privacy Sandbox/geolocation/local-network access.
    """
    positive: list[dict] = []
    exceptions: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"doc", "document", "css", "frame"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")) or "permissions=" not in line.lower():
                continue
            is_exception = line.startswith("@@")
            effective = line[2:] if is_exception else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            permission_part = next((part for part in parts if part.lower().startswith("permissions=")), "")
            if not permission_part:
                continue
            names = []
            for item in permission_part.split("=", 1)[1].split("|"):
                name = item.strip().split("=", 1)[0].lower()
                if re.fullmatch(r"[a-z][a-z0-9-]*", name):
                    names.append(name)
            if not names:
                continue
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            unsupported = {"header", "ipaddress", "replace", "uritransform", "urlskip", "removeparam", "csp", "method"}
            if first & unsupported:
                continue
            raw_types = (first & type_names) - {"all"}
            normalized_types = {TYPE_MAP.get(name, "document" if name in {"doc", "document", "frame"} else name) for name in raw_types}
            if normalized_types and "document" not in normalized_types:
                continue
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
            party = combine_party_requirements(party, first)
            if bad_scope:
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            key = (target_regex, "match-case" in first, tuple(names), tuple(domains), tuple(not_domains), tuple(to_values), tuple(not_to_values), party, is_exception)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "notDomains": sorted(set(not_domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "party": party,
                "permissions": sorted(set(names)),
            }
            (exceptions if is_exception else positive).append(entry)
    return {
        "entries": [compact_advanced_rule_entry(entry) for entry in positive],
        "exceptions": [compact_advanced_rule_entry(entry) for entry in exceptions],
    }


def compile_advanced_navigation_blocks(cache: Path, list_order: list[str] | None = None) -> dict:
    """Compile `$document`/`$frame` rules whose `$to` target condition Safari lacks.

    These are predominantly anti-scam rules. The Advanced extension checks the
    final document URL at document_start and blanks a matching destination.
    """
    positive: list[dict] = []
    exceptions: list[dict] = []
    seen: set[tuple] = set()
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    type_names = set(TYPE_MAP) | {"doc", "document", "css", "frame", "all"}
    unsupported = {"header", "ipaddress", "replace", "uritransform", "urlskip", "removeparam", "csp", "method", "permissions", "redirect", "redirect-rule"}
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            is_exception = line.startswith("@@")
            if "to=" not in line.lower() and not is_exception:
                continue
            effective = line[2:] if is_exception else line
            pattern, opts_text = split_raw_options(effective)
            parts = [part.strip() for part in split_modifier_options(opts_text) if part.strip()]
            has_to = any(part.lower().startswith("to=") for part in parts)
            if not has_to and not is_exception:
                continue
            first = {part.split("=", 1)[0].lower().lstrip("~") for part in parts}
            if first & unsupported:
                continue
            positive_types = set()
            negative_types = set()
            for part in parts:
                if "=" in part:
                    continue
                lower = part.lower()
                negated = lower.startswith("~")
                token = lower[1:] if negated else lower
                if token in type_names:
                    (negative_types if negated else positive_types).add(token)
            kinds = set()
            wants_all = "all" in positive_types
            if (wants_all or {"doc", "document"} & positive_types) and not ({"all", "doc", "document"} & negative_types):
                kinds.add("document")
            if (wants_all or {"frame", "subdocument"} & positive_types) and not ({"all", "frame", "subdocument"} & negative_types):
                kinds.add("subdocument")
            if not kinds:
                continue
            domains: list[str] = []
            not_domains: list[str] = []
            to_values: list[str] = []
            not_to_values: list[str] = []
            party = None
            bad_scope = False
            for part in parts:
                lower = part.lower()
                if lower in ("third-party", "3p"):
                    party = "third"
                elif lower in ("~third-party", "~3p", "first-party", "1p"):
                    party = "first"
                elif lower in ("~first-party", "~1p"):
                    party = "third"
                if lower.startswith(("domain=", "from=")):
                    for domain in part.split("=", 1)[1].split("|"):
                        domain = domain.strip()
                        if not domain or (domain.lstrip("~").startswith("/") and domain.lstrip("~").endswith("/")):
                            bad_scope = True
                            continue
                        if domain.startswith("~"):
                            not_domains.append(normalize_domain(domain[1:]))
                        else:
                            domains.append(normalize_domain(domain))
                elif lower.startswith("to="):
                    for target in part.split("=", 1)[1].split("|"):
                        target = target.strip()
                        if not target:
                            continue
                        if target.startswith("~"):
                            not_to_values.append(normalize_domain(target[1:]))
                        else:
                            to_values.append(normalize_domain(target))
            party = combine_party_requirements(party, first)
            if bad_scope or (not is_exception and not (to_values or not_to_values)):
                continue
            try:
                target_regex = pattern_to_javascript_regex(pattern.strip())
            except Skip:
                continue
            key = (target_regex, "match-case" in first, tuple(sorted(kinds)), tuple(domains), tuple(not_domains), tuple(to_values), tuple(not_to_values), party, is_exception)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "target": target_regex,
                "matchCase": "match-case" in first,
                "domains": sorted(set(domains)),
                "notDomains": sorted(set(not_domains)),
                "to": sorted(set(to_values)),
                "notTo": sorted(set(not_to_values)),
                "party": party,
                "types": sorted(kinds),
            }
            (exceptions if is_exception else positive).append(entry)
    return {
        "entries": [compact_advanced_rule_entry(entry) for entry in positive],
        "exceptions": [compact_advanced_rule_entry(entry) for entry in exceptions],
    }


EXTENDED_CSS_UNSUPPORTED = re.compile(
    r":(min-text-length|others|if\b|if-not|shadow)\b", re.I
)
ACTION_PSEUDO_END = re.compile(r":(?:remove|remove-attr|remove-class)\([^()]*\)\s*$", re.I)
ACTION_STYLE_DECLARATION = re.compile(r"(?:^|;)\s*remove\s*:\s*true\s*(?:;|$)", re.I)


def trailing_pseudo_argument(selector: str, name: str) -> tuple[str, str] | None:
    """Return (base, argument) when :name(argument) is the final selector token."""
    token = ":" + name + "("
    start = selector.rfind(token)
    if start < 0:
        return None
    pos = start + len(token)
    depth = 1
    quote = None
    escaped = False
    while pos < len(selector):
        ch = selector[pos]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                if selector[pos + 1:].strip():
                    return None
                return selector[:start].strip(), selector[start + len(token):pos].strip()
        pos += 1
    return None


MATCHES_ATTR_REGEX_VALUE = re.compile(
    r":matches-attr\(([A-Za-z_][\w-]*)=(/(?:\\.|[^/])+/[a-z]*)\)", re.I
)


def normalize_matches_attr(selector: str) -> str:
    selector = MATCHES_ATTR_REGEX_VALUE.sub(
        lambda match: f':matches-attr({match.group(1)}="{match.group(2)}")', selector
    )
    return re.sub(
        r":xpath\(((?:\.\./)*\.\.)\)",
        lambda match: f":upward({match.group(1).count('..')})",
        selector,
    )


def procedural_css_rule(selector: str) -> str | None:
    """Convert one uBO/AdGuard procedural cosmetic rule into ExtendedCss input."""
    selector = normalize_matches_attr(selector.strip().replace(":-abp-has(", ":has("))
    # uBO's watch-attr is an observation directive, not a filtering condition:
    # it always passes the node through and only causes re-evaluation when the
    # attribute mutates. ExtendedCss already observes attribute mutations, so
    # the pseudo can be removed without changing which nodes match.
    selector = re.sub(r":watch-attr\([^()]*\)", "", selector, flags=re.I)
    if not selector or EXTENDED_CSS_UNSUPPORTED.search(selector):
        return None
    upward = trailing_pseudo_argument(selector, "upward")
    if upward and upward[1].isdigit():
        base, amount = upward
        xpath = trailing_pseudo_argument(base, "xpath")
        if xpath and not xpath[0]:
            quote = ""
            body = xpath[1]
            if len(body) > 1 and body[0] in "'\"" and body[-1] == body[0]:
                quote = body[0]
                body = body[1:-1]
            if body:
                selector = ":xpath(" + quote + body + "/.." * int(amount) + quote + ")"
    styled = trailing_pseudo_argument(selector, "style")
    if styled:
        base, declarations = styled
        if not base or "{" in declarations or "}" in declarations:
            return None
        # A few upstream quick-fix rules omit this colon; browsers otherwise
        # discard the declaration and the anti-adblock bait element stays visible.
        declarations = re.sub(r"\bwidth\s+(1px\s*!important)", r"width: \1", declarations, flags=re.I)
        return f"{base} {{ {declarations} }}"
    # ExtendedCss accepts action-only rules such as `div:remove()` without a block.
    if ACTION_PSEUDO_END.search(selector):
        return selector
    return f"{selector} {{ display: none !important; }}"


def split_css_injection_rule(css_rule: str) -> tuple[str, str] | None:
    """Split `selector { declarations }` at the first top-level opening brace."""
    selector = []
    depth = 0
    quote = None
    escaped = False
    opening = -1
    for i, ch in enumerate(css_rule):
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "{" and depth == 0:
            opening = i
            break
        if opening < 0:
            selector.append(ch)
    if opening < 0:
        return None
    close = css_rule.rfind("}")
    if close <= opening or css_rule[close + 1:].strip():
        return None
    base = "".join(selector).strip()
    declarations = css_rule[opening + 1:close].strip()
    if not base or not declarations:
        return None
    return base, declarations


def procedural_html_rule(selector: str) -> str | None:
    """Approximate uBO HTML filtering by removing matching elements at document start."""
    target = selector[1:].strip().replace(":-abp-has(", ":has(")
    if not target or target.lower().startswith("responseheader") or EXTENDED_CSS_UNSUPPORTED.search(target):
        return None
    simple_text = re.fullmatch(r"(script(?:\[[^]]+\])?):has-text\((.*)\)", target, re.I | re.S)
    if simple_text:
        argument = simple_text.group(2).strip()
        if not (len(argument) > 2 and argument.startswith("/") and re.search(r"/[a-z]*$", argument, re.I)):
            exact = argument
            if len(exact) > 1 and exact[0] in "'\"" and exact[-1] == exact[0]:
                quote = exact[0]
                exact = exact[1:-1].replace("\\" + quote, quote).replace("\\\\", "\\")
            escaped = re.escape(exact).replace("/", "\\/")
            target = simple_text.group(1) + ":has-text(/" + escaped + "/)"
    if ACTION_PSEUDO_END.search(target):
        return target
    return target + ":remove()"


def compile_advanced_procedural(cache: Path, list_order: list[str] | None = None) -> list[dict]:
    """Compile procedural cosmetic rules for the Advanced extension's ExtendedCss engine.

    Native Safari rules already cover ordinary selectors. This payload covers the
    domain-scoped remainder: text/attribute/property-aware selectors, xpath/upward,
    remove actions, uBO :style repairs, and :matches-path preconditions. These are
    especially important for video overlays and anti-adblock interstitials whose
    class names are randomized.
    """
    groups: dict[tuple[tuple[str, ...], tuple[str, ...]], dict[str, dict]] = defaultdict(dict)
    exceptions: dict[str, set[str]] = defaultdict(set)
    ordered = [cache / name for name in (list_order or [])]
    ordered += sorted(path for path in cache.glob("*.txt") if path not in ordered)
    paths = ordered + [ROOT / "filters/ultimateblocker.txt"]
    markers = ("#@$?#", "#$?#", "#@$#", "#$#", "#@?#", "#?#", "#@#", "##")
    for path in paths:
        if not path.exists():
            continue
        for raw in advanced_filter_lines(path, cache, list_order):
            line = raw.strip()
            if not line or line.startswith(("!", "[")):
                continue
            marker = next((m for m in markers if m in line), None)
            if not marker:
                continue
            domains_text, selector = line.split(marker, 1)
            selector = selector.strip()
            if not selector or selector.startswith("+js"):
                continue
            explicit_style = marker in ("#@$?#", "#$?#", "#@$#", "#$#")
            is_html_filter = selector.startswith("^")
            if not is_html_filter and not explicit_style and not PROCEDURAL.search(selector):
                continue
            domains = advanced_domain_list(domains_text)
            if not domains:
                continue
            positive, negative = domains
            key = " ".join(selector.split())
            if marker.startswith("#@"):
                exceptions[key].update(positive)
                continue
            if explicit_style:
                parts = split_css_injection_rule(selector)
                if not parts:
                    continue
                base, declarations = parts
                base = normalize_matches_attr(base.strip().replace(":-abp-has(", ":has("))
                if EXTENDED_CSS_UNSUPPORTED.search(base):
                    continue
                has_procedural_selector = bool(PROCEDURAL.search(base))
                has_remove_action = bool(ACTION_STYLE_DECLARATION.search(declarations))
                if not has_procedural_selector and not has_remove_action:
                    # Ordinary style injections are already compiled into the
                    # privileged CSS payload; duplicating them in ExtendedCss only
                    # costs memory and mutation-observer time.
                    continue
                if re.search(r"(?:^|;)\s*(?:debug|protect)\s*:", declarations, re.I):
                    continue
                css_rule = f"{base} {{ {declarations} }}"
            else:
                css_rule = procedural_html_rule(selector) if is_html_filter else procedural_css_rule(selector)
            if not css_rule:
                continue
            group_key = (tuple(positive), tuple(negative))
            groups[group_key].setdefault(key, {"css": css_rule, "source": key})
    out = []
    for (positive, negative), rules in groups.items():
        item = {"domains": list(positive), "rules": list(rules.values())}
        if negative:
            item["excluded"] = list(negative)
        for rule in item["rules"]:
            excluded = exceptions.get(rule.pop("source"), set())
            if excluded:
                rule["excluded"] = sorted(excluded)
        out.append(item)
    return out


EARLY_SCRIPTLET_NAMES = {
    # Inline/property/timer aborts are the time-critical core of anti-adblock
    # protection. Other scriptlets still run through the regular targeted path.
    "abort-current-inline-script",
    "ubo-acs",
    "abort-on-property-read",
    "abort-on-property-write",
    "ubo-aopr",
    "ubo-aopw",
    "abort-on-stack-trace",
    "prevent-setTimeout",
    "prevent-setInterval",
    "ubo-nostif",
    "ubo-nosiif",
    "prevent-addEventListener",
    "ubo-aeld",
    "prevent-window-open",
    "ubo-nowoif",
    "prevent-fetch",
    "prevent-xhr",
    "prevent-eval",
    "ubo-no-fetch-if",
    "ubo-no-xhr-if",
    "ubo-noeval-if",
    "json-prune",
    "xml-prune",
    "set-constant",
    "ubo-set",
    "ubo-set-constant",
    # uBO aliases and network/timer primitives have the same document_start
    # timing requirement as their canonical AdGuard names.
    "ubo-acis",
    "ubo-abort-current-inline-script",
    "ubo-aost",
    "prevent-eval-if",
    "noeval",
    "adjust-setTimeout",
    "adjust-setInterval",
    "prevent-element-src-loading",
    "prevent-innerHTML",
    "ubo-prevent-innerHTML",
    "prevent-navigation",
    "prevent-refresh",
    "refresh-defuser",
    "prevent-requestAnimationFrame",
    "ubo-norafif",
    "json-prune-fetch-response",
    "json-prune-xhr-response",
    "json-edit",
    "json-edit-fetch-response",
    "json-edit-xhr-response",
    "json-edit-fetch-request",
    "jsonl-edit-xhr-response",
    "evaldata-prune",
    "m3u-prune",
    "mpegdash-prune",
    "nowebrtc",
    "prevent-canvas",
    "no-topics",
    "no-protected-audience",
    "trusted-replace-argument",
    "trusted-suppress-native-method",
    "trusted-prevent-xhr",
    "trusted-replace-fetch-response",
    "trusted-replace-xhr-response",
    "trusted-prevent-dom-bypass",
    "trusted-json-set",
    "edit-object-on-setter",
    # Cookie/storage state is often read by anti-adblock code in the first
    # inline script. Installing it later can therefore be too late.
    "set-cookie",
    "trusted-set-cookie",
    "set-cookie-reload",
    "trusted-set-cookie-reload",
    "remove-cookie",
    "ubo-cookie-remover",
    "ubo-set-cookie",
    "ubo-set-cookie-reload",
    "set-local-storage-item",
    "trusted-set-local-storage-item",
    "set-session-storage-item",
    "trusted-set-session-storage-item",
    "trusted-set-constant",
    "ubo-nofab",
    "alert-buster",
    "prevent-clipboard-write",
    "close-window",
    "ubo-window-close-if",
    "prevent-popads-net",
    "ubo-popads-dummy",
    "ubo-popads.net",
    "ubo-window.open-defuser",
    "fingerprint2.js",
    "fingerprintjs3",
    "ubo-fingerprint2.js",
    "google-analytics",
    "google-analytics_analytics.js",
    "hd-main.js",
    "ubo-set-local-storage-item",
    # Network-surrogate APIs are also timing-critical: pages often probe
    # adsbygoogle/GPT/IMA immediately after their blocked scripts would have run.
    "googlesyndication_adsbygoogle.js",
    "googlesyndication-adsbygoogle",
    "googletagservices_gpt.js",
    "googletagservices-gpt",
    "googletagmanager_gtm.js",
    "google-ima.js",
    "google-ima3",
    "google-ima3-dai",
    "amazon_apstag.js",
    "amazon-apstag",
    "prebid",
    "prevent-bab",
    "prevent-fab-3.2.0",
    "fuckadblock.js-3.2.0",
}


def early_scriptlet_payload(entries: list[dict]) -> dict:
    """Serialize time-critical scriptlets as a pre-indexed, deduplicated payload.

    A registered document_start script cannot afford to build a host index in
    every frame. The compiler therefore emits exact/entity reverse indexes and
    deduplicates repeated scriptlet invocations once at build time. Scriptlet
    objects are packed as [name-table index, args, excluded?] because repeating
    the same name/key strings across thousands of unique invocations would
    add substantial per-frame parse and memory cost on iOS.
    """
    exact: dict[str, list[int]] = defaultdict(list)
    entity: dict[str, list[int]] = defaultdict(list)
    wildcard: list[list] = []
    scriptlet_ids: dict[str, int] = {}
    scriptlet_name_ids: dict[str, int] = {}
    scriptlet_names: list[str] = []
    scriptlets: list[list] = []
    packed_entries: list[dict] = []

    def scriptlet_id(scriptlet: dict) -> int:
        key = json.dumps(scriptlet, separators=(",", ":"), sort_keys=True)
        if key not in scriptlet_ids:
            name = str(scriptlet.get("name") or "")
            if name not in scriptlet_name_ids:
                scriptlet_name_ids[name] = len(scriptlet_names)
                scriptlet_names.append(name)
            packed_scriptlet = [scriptlet_name_ids[name], scriptlet.get("args") or []]
            if scriptlet.get("excluded"):
                packed_scriptlet.append(scriptlet["excluded"])
            scriptlet_ids[key] = len(scriptlets)
            scriptlets.append(packed_scriptlet)
        return scriptlet_ids[key]

    for index, entry in enumerate(entries):
        packed = {"s": [scriptlet_id(scriptlet) for scriptlet in entry.get("scriptlets", [])]}
        if entry.get("excluded"):
            packed["x"] = entry["excluded"]
        packed_entries.append(packed)
        for domain in entry.get("domains", []):
            if domain.endswith(".*"):
                entity[domain[:-2]].append(index)
            elif domain == "*" or domain.endswith(">>") or (domain.startswith("/") and domain.endswith("/")):
                wildcard.append([domain, index])
            else:
                exact[domain].append(index)
    exact_domains = sorted(exact)
    entity_domains = sorted(entity)
    return {
        "x": exact_domains,
        "xi": [exact[domain] for domain in exact_domains],
        "y": entity_domains,
        "yi": [entity[domain] for domain in entity_domains],
        "w": wildcard,
        "e": packed_entries,
        "n": scriptlet_names,
        "s": scriptlets,
    }


def filter_early_scriptlets(entries: list[dict]) -> list[dict]:
    out = []
    for entry in entries:
        scriptlets = [scriptlet for scriptlet in entry.get("scriptlets", []) if scriptlet.get("name") in EARLY_SCRIPTLET_NAMES]
        if not scriptlets:
            continue
        item = {"domains": entry.get("domains", []), "scriptlets": scriptlets}
        if entry.get("excluded"):
            item["excluded"] = entry["excluded"]
        out.append(item)
    return out


def preindexed_domain_payload(entries: list[dict]) -> dict:
    """Build a compact exact/entity reverse index for document_start runners.

    Positive exact/entity domains are removed from packed entries only when every
    positive domain is represented in the reverse index and no negated domain is
    present. Wildcard/regex/ancestor and negated-domain entries keep their full
    domain list so their more complex semantics can still be evaluated in-frame.
    """
    exact: dict[str, list[int]] = defaultdict(list)
    entity: dict[str, list[int]] = defaultdict(list)
    wildcard: list[list] = []
    packed_entries: list[dict] = []

    def is_wildcard(domain: str) -> bool:
        return domain == "*" or domain.endswith(">>") or (domain.startswith("/") and domain.endswith("/"))

    def is_entity(domain: str) -> bool:
        return domain.endswith(".*")

    for index, entry in enumerate(entries):
        domains = entry.get("domains", [])
        positive_domains = [domain for domain in domains if not domain.startswith("~")]
        negative_domains = [domain for domain in domains if domain.startswith("~")]
        packed = dict(entry)
        strip_domains = bool(positive_domains) and not negative_domains and all(
            is_entity(domain) or not is_wildcard(domain) for domain in positive_domains
        )
        if strip_domains:
            packed.pop("domains", None)
        packed_entries.append(packed)

        if positive_domains:
            for domain in positive_domains:
                if is_entity(domain):
                    entity[domain[:-2]].append(index)
                elif is_wildcard(domain):
                    wildcard.append([domain, index])
                else:
                    exact[domain].append(index)
        elif negative_domains:
            # A negative-only entry is global except for its excluded sites. It
            # must therefore be evaluated on every host, not indexed under the
            # negated domains themselves.
            wildcard.append(["*", index])

    exact_domains = sorted(exact)
    entity_domains = sorted(entity)
    return {
        "x": exact_domains,
        "xi": [exact[domain] for domain in exact_domains],
        "y": entity_domains,
        "yi": [entity[domain] for domain in entity_domains],
        "w": wildcard,
        "e": packed_entries,
    }


AFFINITY_BY_BLOCKER = {
    "Ads": {"general"},
    "Cosmetic": {"general"},
    "Privacy": {"privacy"},
    "PrivacyPlus": {"privacy"},
    "Annoyances": {"social", "other"},
    "Security": {"security"},
}


def main() -> int:
    dump = sys.argv[2] if len(sys.argv) > 2 and sys.argv[1] == "--dump-selectors" else None
    config = json.loads((ROOT / "filters/sources.json").read_text())
    cache = ROOT / "filters/cache"
    limit = config["maxRulesPerBlocker"]
    failed = False
    manifest = {
        "generatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "maxRulesPerBlocker": limit,
        "blockers": {},
    }
    compiled = {}
    for name, blocker in config["blockers"].items():
        out, skipped = compile_blocker(
            blocker["sources"], cache, blocker.get("navigationSafety", True),
            AFFINITY_BY_BLOCKER.get(name, {"general"}),
        )
        compiled[name] = (out, skipped)

    # Some slots are deliberately complementary rather than independent copies.
    # For example the single upstream privacy slot is split into Privacy and
    # PrivacyPlus; exact blocks already present in PrivacyPlus are removed from
    # Privacy so unique URL-level rules fit the fixed 150k budget.
    deduped = Counter()
    for name, blocker in config["blockers"].items():
        out, _ = compiled[name]
        for other_name in blocker.get("dropDuplicatesIn", []):
            if other_name not in compiled:
                print(f"{name}: unknown dropDuplicatesIn target {other_name}")
                failed = True
                continue
            other_out, _ = compiled[other_name]
            duplicates = {
                json.dumps(rule, sort_keys=True, separators=(",", ":"))
                for rule in other_out if rule["action"]["type"] == "block"
            }
            before = len(out)
            out = [
                rule for rule in out
                if rule["action"]["type"] != "block"
                or json.dumps(rule, sort_keys=True, separators=(",", ":")) not in duplicates
            ]
            compiled[name] = (out, compiled[name][1])
            deduped[name] += before - len(out)

    trimmed = Counter()
    for name in config["blockers"]:
        out, skipped = compiled[name]
        out, trimmed[name] = enforce_rule_budget(out, limit)
        compiled[name] = (out, skipped)

    for name, blocker in config["blockers"].items():
        out, skipped = compiled[name]
        dest = ROOT / blocker["output"]
        dest.write_text(json.dumps(out, separators=(",", ":")))
        status = "OK" if len(out) <= limit else f"OVER LIMIT ({limit})"
        failed |= len(out) > limit
        top = ", ".join(f"{k} {v}" for k, v in skipped.most_common(5))
        manifest["blockers"][name] = {
            "rules": len(out),
            "bytes": dest.stat().st_size,
            "sources": [src["file"] for src in blocker["sources"]],
        }
        notes = []
        if deduped[name]:
            notes.append(f"cross-blocker duplicates removed {deduped[name]}")
        if trimmed[name]:
            notes.append(f"budget-trimmed {trimmed[name]}")
        extra = "  | " + "; ".join(notes) if notes else ""
        print(f"{name:10} {len(out):7} rules  {dest.stat().st_size / 1e6:5.1f} MB  {status}  | skipped {sum(skipped.values())}: {top}{extra}")

    advanced = compile_advanced_injections(cache, list(config["lists"]))
    advanced_dest = ROOT / "Extensions/Advanced/Resources/advanced-css-rules.js"
    advanced_dest.parent.mkdir(parents=True, exist_ok=True)
    advanced_dest.write_text(
        "globalThis.ultimateBlockerCssRules = "
        + json.dumps(advanced, separators=(",", ":"))
        + ";\n"
    )

    advanced_scriptlets = compile_advanced_scriptlets(cache, list(config["lists"])) + compile_advanced_surrogates(cache, list(config["lists"]))
    scriptlet_count = sum(len(item["scriptlets"]) for item in advanced_scriptlets)
    scriptlet_dest = ROOT / "Extensions/Advanced/Resources/advanced-scriptlet-rules.js"
    scriptlet_dest.write_text(
        "globalThis.ultimateBlockerScriptletRules = "
        + json.dumps(advanced_scriptlets, separators=(",", ":"))
        + ";\n"
    )
    early_scriptlets = filter_early_scriptlets(advanced_scriptlets)
    early_scriptlet_dest = ROOT / "Extensions/Advanced/Resources/advanced-scriptlet-core-rules.js"
    early_scriptlet_dest.write_text(
        "globalThis.ultimateBlockerScriptletCoreRules = "
        + json.dumps(early_scriptlet_payload(early_scriptlets), separators=(",", ":"))
        + ";\n"
    )
    inline_scripts = compile_advanced_inline(cache, list(config["lists"]))
    inline_count = sum(len(item["scripts"]) for item in inline_scripts)
    inline_dest = ROOT / "Extensions/Advanced/Resources/advanced-inline-rules.js"
    inline_dest.write_text(
        "globalThis.ultimateBlockerInlineRules = "
        + json.dumps(preindexed_domain_payload(inline_scripts), separators=(",", ":"))
        + ";\n"
    )
    procedural = compile_advanced_procedural(cache, list(config["lists"]))
    procedural_count = sum(len(item["rules"]) for item in procedural)
    procedural_dest = ROOT / "Extensions/Advanced/Resources/advanced-procedural-rules.js"
    procedural_dest.write_text(
        "globalThis.ultimateBlockerProceduralRules = "
        + json.dumps(preindexed_domain_payload(procedural), separators=(",", ":"))
        + ";\n"
    )
    removeparams = compile_advanced_removeparams(cache, list(config["lists"]))
    urlskips = compile_advanced_urlskips(cache, list(config["lists"]))
    uritransforms = compile_advanced_uritransforms(cache, list(config["lists"]))
    replaces = compile_advanced_replaces(cache, list(config["lists"]))
    method_blocks = compile_advanced_method_blocks(cache, list(config["lists"]))
    csp_rules = compile_advanced_csp_rules(cache, list(config["lists"]))
    header_blocks = compile_advanced_header_blocks(cache, list(config["lists"]))
    permission_rules = compile_advanced_permissions(cache, list(config["lists"]))
    navigation_blocks = compile_advanced_navigation_blocks(cache, list(config["lists"]))
    network_blocks = compile_advanced_network_blocks(cache, list(config["lists"]))
    removeparams["urlskip"] = urlskips
    removeparams["uritransform"] = uritransforms
    removeparams["replace"] = replaces
    removeparams["methodBlock"] = method_blocks
    removeparams["csp"] = csp_rules
    removeparams["headerBlock"] = header_blocks
    removeparams["permissions"] = permission_rules
    removeparams["navigationBlock"] = navigation_blocks
    removeparams["networkBlock"] = network_blocks
    removeparams["surrogateRedirects"] = {
        resource: [name, args]
        for resource, (name, args) in sorted(SURROGATE_REDIRECTS.items())
    }
    removeparam_count = len(removeparams["global"]) + sum(len(site["params"]) for site in removeparams["sites"]) + len(removeparams.get("regex", [])) + len(removeparams.get("exceptionEntries", []))
    urlskip_count = len(urlskips["entries"])
    uritransform_count = len(uritransforms["entries"])
    replace_count = len(replaces["entries"])
    method_block_count = len(method_blocks["entries"])
    csp_count = len(csp_rules["entries"])
    header_block_count = len(header_blocks["entries"])
    permission_count = len(permission_rules["entries"])
    navigation_block_count = len(navigation_blocks["entries"])
    network_block_count = len(network_blocks["entries"]) + len(network_blocks.get("popupHosts", []))
    removeparam_dest = ROOT / "Extensions/Advanced/Resources/advanced-removeparam-rules.js"
    removeparam_dest.write_text(
        "globalThis.ultimateBlockerRemoveparamRules = "
        + json.dumps(removeparams, separators=(",", ":"))
        + ";\n"
    )
    total_advanced = (
        len(advanced) + scriptlet_count + inline_count + procedural_count
        + removeparam_count + urlskip_count + uritransform_count + replace_count
        + method_block_count + csp_count + header_block_count + permission_count
        + navigation_block_count + network_block_count
    )
    total_bytes = (
        advanced_dest.stat().st_size + scriptlet_dest.stat().st_size
        + inline_dest.stat().st_size + procedural_dest.stat().st_size
        + removeparam_dest.stat().st_size
    )
    manifest["advanced"] = {
        "rules": total_advanced,
        "bytes": total_bytes,
        "cssRules": len(advanced),
        "scriptletRules": scriptlet_count,
        "inlineRules": inline_count,
        "proceduralRules": procedural_count,
        "removeparamRules": removeparam_count,
        "urlskipRules": urlskip_count,
        "uritransformRules": uritransform_count,
        "replaceRules": replace_count,
        "methodBlockRules": method_block_count,
        "cspRules": csp_count,
        "headerBlockRules": header_block_count,
        "permissionRules": permission_count,
        "navigationBlockRules": navigation_block_count,
        "networkBlockRules": network_block_count,
    }
    print(
        f"Advanced   {total_advanced:7} rules  {total_bytes / 1e6:5.1f} MB  "
        f"web-extension advanced rules ({len(advanced)} CSS, {scriptlet_count} scriptlets, "
        f"{inline_count} inline JS, {procedural_count} procedural)"
    )

    rules_digest = hashlib.sha256()
    for name, blocker in config["blockers"].items():
        output = ROOT / blocker["output"]
        rules_digest.update(name.encode())
        rules_digest.update(b"\0")
        rules_digest.update(output.read_bytes())
        rules_digest.update(b"\0")
    for output in (advanced_dest, scriptlet_dest, early_scriptlet_dest, inline_dest, procedural_dest, removeparam_dest):
        rules_digest.update(output.name.encode())
        rules_digest.update(b"\0")
        rules_digest.update(output.read_bytes())
        rules_digest.update(b"\0")
    # generatedAt is informative but changes on every compile. Safari reloads are
    # expensive, so the app keys its "already compiled" decision to this stable
    # digest and does nothing when rebuilding identical filters.
    manifest["rulesVersion"] = rules_digest.hexdigest()

    (ROOT / "App/FilterManifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    if dump:
        Path(dump).write_text("\n".join(sorted(ALL_SELECTORS)))
        print(f"dumped {len(ALL_SELECTORS)} selectors to {dump}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
