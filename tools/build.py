#!/usr/bin/env python3
"""Build UltimateBlocker Chrome static DNR rulesets and cosmetic payload.

The compiler intentionally uses the filter syntax directly instead of converting
through Safari's rule format. Chrome's declarativeNetRequest urlFilter syntax is
close to ABP/uBO syntax, so most high-quality network rules can be represented
without regex loss. Unsupported expressive rules remain covered by the MAIN-world
advanced engine where possible.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import safari_compile as sc  # noqa: E402

# This is a desktop Chromium target. The shared Safari compiler's preprocessing
# helper is reused, but its target flags must not be the iOS Safari ones.
sc.UBO_ENVIRONMENT.update({
    "cap_html_filtering": True,
    "ext_ubol": False,
    "env_mobile": False,
    "env_safari": False,
    "env_firefox": False,
    "env_chromium": True,
})

DNR_TYPE_MAP = {
    "script": "script",
    "image": "image",
    "stylesheet": "stylesheet",
    "css": "stylesheet",
    "font": "font",
    "media": "media",
    "xmlhttprequest": "xmlhttprequest",
    "xhr": "xmlhttprequest",
    "fetch": "xmlhttprequest",
    "ping": "ping",
    "beacon": "ping",
    "websocket": "websocket",
    "other": "other",
    "object": "object",
    "object_subrequest": "object",
    "subdocument": "sub_frame",
    "frame": "sub_frame",
    "document": "main_frame",
    "doc": "main_frame",
}

ALL_DNR_TYPES = [
    "main_frame", "sub_frame", "stylesheet", "script", "image", "font", "object",
    "xmlhttprequest", "ping", "csp_report", "media", "websocket", "webtransport", "webbundle", "other",
]

# High-value hand-maintained and Chromium-oriented lists are compiled first.
# DNS-style lists are still included, but their bulk must not crowd out curated
# network rules when Chrome's global static-rule budget is reached.
SOURCE_PRIORITY = [
    "ultimateblocker.txt",
    "uassets-quick-fixes.txt",
    "uassets-experimental.txt",
    "uassets-resource-abuse.txt",
    "uassets-unbreak.txt",
    "uassets-privacy.txt",
    "uassets-badware.txt",
    "uassets-filters.txt",
    "uassets-filters-2026.txt",
    "uassets-filters-2025.txt",
    "uassets-filters-2024.txt",
    "uassets-filters-2023.txt",
    "uassets-filters-2022.txt",
    "uassets-filters-2021.txt",
    "uassets-filters-2020.txt",
    "uassets-filters-general.txt",
    "uassets-filters-mobile.txt",
    "uassets-legacy.txt",
    "uassets-annoyances.txt",
    "uassets-annoyances-cookies.txt",
    "uassets-annoyances-others.txt",
    "easylist.txt",
    "easyprivacy.txt",
    "adguard-base.txt",
    "adguard-url-tracking.txt",
    "adguard-japanese.txt",
    "adguard-mobile.txt",
    "phishing-filter.txt",
    "adguard-annoyances.txt",
    "adguard-social.txt",
    "advblock.txt",
    "fanboy-annoyance.txt",
    "easylist-cookie.txt",
    "oisd-small.txt",
    "hagezi-pro.txt",
    "adguard-dns.txt",
    "adguard-tracking.txt",
]

RESOURCE_ALIASES = {
    "noop.js": "noop.js", "noopjs": "noop.js",
    "noop.txt": "noop.txt", "nooptext": "noop.txt",
    "noop.json": "noop.json", "noopjson": "noop.json",
    "noop.css": "noop.css",
    "noop.html": "noop.html", "noopframe": "noop.html",
    "empty": "noop.txt", "none": "noop.txt",
    "1x1.gif": "1x1.gif", "1x1-transparent.gif": "1x1.gif",
    "2x2.png": "2x2.png", "32x32.png": "32x32.png", "3x2.png": "3x2.png",
    "blank.mp4": "noop-1s.mp4", "abp-resource:blank-mp4": "noop-1s.mp4",
    "noop-1s.mp4": "noop-1s.mp4", "noopmp4-1s": "noop-1s.mp4", "noopmp4": "noop-1s.mp4",
    "noop-0.1s.mp3": "noop-0.1s.mp3", "noopmp3-0.1s": "noop-0.1s.mp3",
    "noop-0.5s.mp3": "noop-0.5s.mp3", "noopmp3-0.5s": "noop-0.5s.mp3",
    "noopvast-2.0": "noop-vast2.xml", "noop-vast-2.0": "noop-vast2.xml", "noop-vast2.xml": "noop-vast2.xml",
    "noopvast-3.0": "noop-vast3.xml", "noop-vast-3.0": "noop-vast3.xml", "noop-vast3.xml": "noop-vast3.xml",
    "noop-vast-4.0": "noop-vast4.xml", "noop-vast4.xml": "noop-vast4.xml",
    "noopvmap-1.0": "noop-vmap1.xml", "noop-vmap.xml": "noop-vmap1.xml", "noop-vmap1.xml": "noop-vmap1.xml",
    "google-ima.js": "google-ima.js", "google-ima3": "google-ima.js",
    "google-ima3-dai": "google-ima-dai.js", "google-ima-dai.js": "google-ima-dai.js",
    "googlesyndication_adsbygoogle.js": "googlesyndication_adsbygoogle.js",
    "googletagservices_gpt.js": "googletagservices_gpt.js",
    "googletagservices.com/gpt.js": "googletagservices_gpt.js",
    "freewheel-admanager": "noop.js", "freewheel-admanager.js": "noop.js",
    "googletagmanager_gtm.js": "googletagmanager_gtm.js", "googletagmanager.com/gtm.js": "googletagmanager_gtm.js",
    "google-analytics_analytics.js": "google-analytics_analytics.js",
    "google-analytics.com/analytics.js": "google-analytics_analytics.js",
    "google-analytics_ga.js": "google-analytics_ga.js", "google-analytics.com/ga.js": "google-analytics_ga.js",
    "google-analytics_cx_api.js": "google-analytics_cx_api.js", "google-analytics.com/cx/api.js": "google-analytics_cx_api.js",
    "amazon_apstag.js": "amazon_apstag.js", "amazon_ads.js": "amazon_ads.js",
    "amazon-adsystem.com/aax2/amzn_ads.js": "amazon_ads.js",
    "scorecardresearch_beacon.js": "scorecardresearch_beacon.js",
    "scorecardresearch.com/beacon.js": "scorecardresearch_beacon.js",
    "sensors-analytics.js": "sensors-analytics.js",
    "adthrive_abd.js": "adthrive_abd.js",
    "nitropay_ads.js": "nitropay_ads.js",
    "freestar_pubfig.js": "freestar_pubfig.js",
    "outbrain-widget.js": "outbrain-widget.js", "widgets.outbrain.com/outbrain.js": "outbrain-widget.js",
    "hd-main.js": "hd-main.js",
    "fuckadblock.js-3.2.0": "nofab.js",
    "fingerprint2.js": "fingerprint2.js", "fingerprint3.js": "fingerprint3.js",
    "chartbeat.js": "chartbeat.js", "optimizely.js": "optimizely.js",
    "popads.net.js": "popads.js", "popads.js": "popads.js", "popads-dummy.js": "popads-dummy.js",
    "prebid": "prebid-ads.js", "prebid-ads.js": "prebid-ads.js",
    "nobab2.js": "nobab2.js",
    "doubleclick_instream_ad_status.js": "doubleclick_instream_ad_status.js",
}

IGNORED_OPTIONS = {
    "app", "approx", "badfilter", "cookie", "cmp", "ehide", "empty", "ghide",
    "genericblock", "generichide", "elemhide", "inline-script", "jsinject",
    "network", "other", "popunder", "product", "probe", "redirector", "remove",
    "shide", "specifichide", "xhr", "_", "reason",
}
UNSUPPORTED_MODIFIERS = {
    "permissions", "replace", "uritransform", "urlskip", "webrtc", "xattr",
}


def ordered_sources(config: dict) -> list[str]:
    names = list(config.get("lists", {}))
    prioritized = [name for name in SOURCE_PRIORITY if name in names]
    return prioritized + [name for name in names if name not in prioritized]


def load_filter_texts(config: dict) -> list[tuple[str, str]]:
    cache = ROOT / "filters/cache"
    ordered = ordered_sources(config)
    loaded: list[tuple[str, str]] = []
    for name in ordered:
        path = cache / name
        if not path.exists():
            path = ROOT / "filters" / name
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        text = sc.apply_privacy_exclusions(text)
        text = sc.select_environment_lines(text)
        loaded.append((name, text))
    filtered = sc.apply_badfilters([text for _, text in loaded])
    return list(zip([name for name, _ in loaded], filtered))


def ascii_domain(domain: str) -> str | None:
    domain = domain.strip().lower().rstrip(".")
    if not domain or domain == "*":
        return None
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"[a-z0-9.-]+", domain) or domain.startswith((".", "-")) or domain.endswith((".", "-")):
        return None
    return domain


def split_domain_option(value: str, allow_partial_positive: bool = True) -> tuple[list[str], list[str]] | None:
    positive: list[str] = []
    negative: list[str] = []
    dropped_positive = False
    for raw in value.split("|"):
        raw = raw.strip()
        if not raw:
            continue
        excluded = raw.startswith("~")
        domain = raw[1:] if excluded else raw
        if domain == "*":
            continue
        # DNR initiator domains cannot express regex domains, paths, IP literals,
        # or entity wildcards. Positive entries form a union, so keeping the
        # exact entries is safe undercoverage; dropping a negative entry would
        # overblock and is not acceptable.
        unsupported = "/" in domain or "*" in domain or domain.startswith("[")
        normalized = None if unsupported else ascii_domain(domain)
        if unsupported or not normalized:
            if excluded or not allow_partial_positive:
                return None
            dropped_positive = True
            continue
        (negative if excluded else positive).append(normalized)
    if dropped_positive and not positive:
        return None
    return sorted(set(positive)), sorted(set(negative))


def re2_unsupported(regex: str) -> bool:
    """Conservative check for constructs Chrome's RE2-backed regexFilter rejects."""
    if re.search(r"\\[1-9]", regex):
        return True
    if re.search(r"\(\?(?:=|!|<=|<!|>|#|\||\()", regex):
        return True
    # RE2 expands bounded repetitions while compiling the small regex program
    # cache used by DNR. Very large upper bounds can deadlock extension
    # installation even though the expression is syntactically valid.
    for lower, upper in re.findall(r"\{(\d+)(?:,(\d+))?\}", regex):
        if upper and int(upper) > 256:
            return True
        if not upper and int(lower) > 256:
            return True
    return False


def redirect_extension_path(resource: str) -> str | None:
    normalized = sc.normalize_redirect_resource(resource)
    filename = RESOURCE_ALIASES.get(normalized, RESOURCE_ALIASES.get(normalized.lower()))
    if not filename and (ROOT / "resources" / normalized).is_file():
        filename = normalized
    return "/resources/" + filename if filename else None


def escape_header_literal(text: str) -> str:
    return text.replace("*", r"\*").replace("?", r"\?")


def regex_header_patterns(regex: str) -> list[str] | None:
    """Convert a fixed-shape header regex to DNR wildcard patterns.

    Fixed-width character classes become '?'. That is intentionally slightly
    wider than the regex, but preserves the exact length, literals, and anchor
    shape of high-value server fingerprints which Chrome otherwise cannot use.
    Variable-width classes remain unsupported rather than overblocking broadly.
    """
    if regex.startswith("/"):
        closing = regex.rfind("/")
        if closing <= 0:
            return None
        flags = regex[closing + 1:]
        regex = regex[1:closing]
        if flags not in {"", "i"}:
            return None
    anchored_start = regex.startswith("^")
    anchored_end = regex.endswith("$") and not regex.endswith(r"\$")
    if anchored_start:
        regex = regex[1:]
    if anchored_end:
        regex = regex[:-1]

    def read_group(text: str, start: int) -> tuple[list[str], int] | None:
        depth = 1
        pos = start
        while pos < len(text):
            if text[pos] == "\\":
                pos += 2
                continue
            if text[pos] == "(":
                depth += 1
            elif text[pos] == ")":
                depth -= 1
                if depth == 0:
                    body = text[start:pos]
                    parts = body.split("|")
                    if not parts or any(not part or re.search(r"[\\^$.|?*+()\[\]{}]", part) for part in parts):
                        return None
                    return parts, pos + 1
            pos += 1
        return None

    atoms: list[list[str]] = []
    pos = 0
    while pos < len(regex):
        ch = regex[pos]
        atom: list[str]
        if ch == "\\":
            if pos + 1 >= len(regex):
                return None
            escaped = regex[pos + 1]
            if escaped == "d":
                atom = ["?"]
            elif escaped in ".+*?/()[]{}|^$\\- ,\"'":
                atom = [escape_header_literal(escaped)]
            else:
                return None
            pos += 2
        elif ch == "[":
            end = pos + 1
            if end < len(regex) and regex[end] == "^":
                end += 1
            while end < len(regex):
                if regex[end] == "\\":
                    end += 2
                    continue
                if regex[end] == "]":
                    break
                end += 1
            if end >= len(regex):
                return None
            atom = ["?"]
            pos = end + 1
        elif ch == "(":
            grouped = read_group(regex, pos + 1)
            if grouped is None:
                return None
            parts, pos = grouped
            atom = [escape_header_literal(part) for part in parts]
        elif ch in "^$.|?*+(){}":
            return None
        else:
            atom = [escape_header_literal(ch)]
            pos += 1

        repeat = 1
        if pos < len(regex) and regex[pos] == "{":
            end = regex.find("}", pos + 1)
            if end == -1:
                return None
            quantity = regex[pos + 1:end]
            if not re.fullmatch(r"\d{1,3}", quantity):
                return None
            repeat = int(quantity)
            if repeat < 1 or repeat > 128:
                return None
            pos = end + 1
        elif pos < len(regex) and regex[pos] in "?*+":
            return None
        atoms.append([piece * repeat for piece in atom])
        if len(atoms) > 128:
            return None

    patterns = [""]
    for choices in atoms:
        patterns = [prefix + choice for prefix in patterns for choice in choices]
        if len(patterns) > 12:
            return None
    out = []
    for pattern in patterns:
        if not anchored_start:
            pattern = "*" + pattern
        if not anchored_end:
            pattern += "*"
        if pattern not in out:
            out.append(pattern)
    return out or None


def regex_header_pattern(regex: str) -> str | None:
    patterns = regex_header_patterns(regex)
    return patterns[0] if patterns and len(patterns) == 1 else None


def parse_header_option(option: str) -> tuple[dict, bool] | None:
    value = option.split("=", 1)[1].strip()
    if ":" in value:
        header, expected = value.split(":", 1)
    else:
        header, expected = value, ""
    header = header.strip().lower()
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", header):
        return None
    negated = expected.startswith("~")
    if negated:
        expected = expected[1:]
    details = {"header": header}
    if expected:
        if expected.startswith("/"):
            patterns = regex_header_patterns(expected)
            if patterns is None:
                return None
            details["values"] = patterns
        else:
            # uBO/AdGuard plain header strings use the same '*' and '?' wildcard
            # syntax as Chrome's HeaderInfo values.
            details["values"] = [expected]
    return details, negated


def parse_dnr_options(text: str) -> dict:
    out = {
        "types": set(), "not_types": set(), "domains": [], "excluded_domains": [],
        "domain_type": None, "case": False, "important": False, "document": False,
        "popup": False, "redirect": None, "redirect_option": None,
        "request_domains": [], "excluded_request_domains": [],
        "request_methods": [], "excluded_request_methods": [],
        "removeparam": None, "removeparam_bare": False,
        "response_headers": [], "excluded_response_headers": [], "remove_headers": [], "remove_request_headers": [], "csp": None, "csp_present": False,
    }
    for raw in sc.split_modifier_options(text):
        if not raw:
            continue
        lower = raw.strip().lower()
        neg = lower.startswith("~")
        name = lower[1:] if neg else lower
        base = name.split("=", 1)[0]
        if not name or set(name) == {"_"}:
            continue
        if base in UNSUPPORTED_MODIFIERS or base in {"strict1p", "strict-first-party", "strict3p", "strict-third-party"}:
            raise sc.Skip("option:" + base)
        if name in ("third-party", "3p"):
            out["domain_type"] = "firstParty" if neg else "thirdParty"
        elif name in ("first-party", "1p"):
            out["domain_type"] = "thirdParty" if neg else "firstParty"
        elif name.startswith(("domain=", "from=")):
            value = raw.split("=", 1)[1]
            parsed = split_domain_option(value)
            if parsed is None:
                raise sc.Skip("unsupported-domain-option")
            positive, negative = parsed
            out["domains"].extend(positive)
            out["excluded_domains"].extend(negative)
        elif name.startswith("to="):
            parsed = split_domain_option(raw.split("=", 1)[1])
            if parsed is None:
                raise sc.Skip("unsupported-to-option")
            positive, negative = parsed
            out["request_domains"].extend(positive)
            out["excluded_request_domains"].extend(negative)
        elif name.startswith("denyallow="):
            parsed = split_domain_option(raw.split("=", 1)[1], allow_partial_positive=False)
            if parsed is None or parsed[1]:
                raise sc.Skip("unsupported-denyallow-option")
            out["excluded_request_domains"].extend(parsed[0])
        elif name == "csp":
            out["csp_present"] = True
            out["csp"] = ""
        elif name.startswith("csp="):
            csp_value = raw.split("=", 1)[1].strip()
            # DNR header values are ASCII-ish HTTP header values. CSP sandbox
            # and source-list directives used by filter lists fit that shape;
            # reject controls/whitespace at the edges rather than weakening
            # or inventing policy semantics.
            if not csp_value or any(ord(ch) < 32 or ord(ch) == 127 for ch in csp_value):
                raise sc.Skip("invalid-csp")
            out["csp_present"] = True
            out["csp"] = csp_value
        elif name.startswith("removeheader="):
            header_spec = raw.split("=", 1)[1].strip().lower()
            if header_spec.startswith("request:"):
                header_name = header_spec.split(":", 1)[1]
                if header_name not in {"referer", "user-agent", "cookie"}:
                    raise sc.Skip("unsafe-request-removeheader")
                out["remove_request_headers"].append(header_name)
            else:
                header_name = header_spec.split(":", 1)[-1]
                if header_name not in {"location", "refresh", "report-to", "set-cookie"}:
                    raise sc.Skip("unsafe-removeheader")
                out["remove_headers"].append(header_name)
        elif name.startswith("header="):
            parsed_header = parse_header_option(raw)
            if parsed_header is None:
                raise sc.Skip("complex-header-rule")
            header_details, header_negated = parsed_header
            (out["excluded_response_headers"] if header_negated else out["response_headers"]).append(header_details)
        elif name.startswith("method="):
            valid_methods = {"connect", "delete", "get", "head", "options", "patch", "post", "put", "other"}
            methods = []
            excluded_methods = []
            for item in raw.split("=", 1)[1].split("|"):
                method = item.strip().lower()
                excluded = method.startswith("~")
                if excluded:
                    method = method[1:]
                if method not in valid_methods:
                    raise sc.Skip("unsupported-method-option")
                (excluded_methods if excluded else methods).append(method)
            (out["excluded_request_methods"] if neg else out["request_methods"]).extend(methods)
            out["excluded_request_methods"].extend(excluded_methods)
        elif name == "removeparam":
            out["removeparam_bare"] = True
        elif name.startswith("removeparam="):
            value = raw.split("=", 1)[1].strip()
            if not re.fullmatch(r"[A-Za-z0-9_%-]{1,80}", value):
                raise sc.Skip("complex-removeparam")
            out["removeparam"] = value
        elif name in DNR_TYPE_MAP and name not in ("document", "doc"):
            (out["not_types"] if neg else out["types"]).add(DNR_TYPE_MAP[name])
        elif name in ("document", "doc"):
            if neg:
                out["not_types"].add("main_frame")
            else:
                out["document"] = True
                out["types"].add("main_frame")
        elif name in ("popup", "popunder"):
            if neg:
                # DNR has no popup resource type; the negative constraint is
                # already satisfied for ordinary network requests.
                continue
            out["popup"] = True
        elif lower == "match-case":
            out["case"] = True
        elif lower == "important":
            out["important"] = True
        elif name.startswith(("redirect=", "redirect-rule=", "rewrite=")):
            out["redirect"] = sc.normalize_redirect_resource(raw.split("=", 1)[1])
            out["redirect_option"] = name.split("=", 1)[0]
        elif name == "all":
            out["types"].update(ALL_DNR_TYPES)
        elif name.startswith("reason="):
            # uBO badware documentation metadata; never a filtering semantic.
            continue
        elif name in IGNORED_OPTIONS:
            # Cosmetic/configuration modifiers are handled by the runtime layers
            # or are meaningless for DNR, but resource-type names must be parsed
            # before reaching this compatibility ignore list.
            continue
        else:
            raise sc.Skip("option:" + base)
    out["domains"] = sorted(set(out["domains"]))
    out["excluded_domains"] = sorted(set(out["excluded_domains"]))
    out["request_domains"] = sorted(set(out["request_domains"]))
    out["excluded_request_domains"] = sorted(set(out["excluded_request_domains"]))
    out["request_methods"] = sorted(set(out["request_methods"]))
    out["excluded_request_methods"] = sorted(set(out["excluded_request_methods"]))
    if out["request_methods"]:
        # Chrome allows only one side of the method condition. Positive methods
        # are already stricter than any exclusions accompanying them.
        out["excluded_request_methods"] = []
    return out


def valid_url_filter_pattern(pattern: str) -> bool:
    # Chrome accepts wildcards in urls, but a domain anchor must still start
    # with a real hostname label. Rules such as ||*ad.example^ are rejected
    # by the extension installer rather than merely ignored.
    return not pattern.startswith(("||*", "||.", "||/"))


def normalize_url_pattern(pattern: str, opts: dict | None = None) -> str:
    if not pattern or pattern in ("*", "||", "|"):
        if pattern == "*" and opts and (
            opts.get("domains") or opts.get("request_domains") or opts.get("removeparam") or opts.get("removeparam_bare")
        ):
            # A star rule is unsafe only when it is truly global. Domain/to
            # scoping makes these high-value rules exact in DNR (for example
            # '*$script,3p,domain=example.com'), and query stripping is a
            # non-breaking transform rather than a global block.
            return "*"
        raise sc.Skip("too-generic")
    if not valid_url_filter_pattern(pattern):
        raise sc.Skip("invalid-url-filter")
    if not pattern.isascii():
        # IDNA-encode simple host patterns. Arbitrary Unicode paths/regexes are
        # skipped because DNR domains/filters are ASCII-oriented.
        m = re.match(r"^\|\|([^/^*|]+)(.*)$", pattern)
        if not m:
            raise sc.Skip("non-ascii")
        host = ascii_domain(m.group(1))
        if not host:
            raise sc.Skip("non-ascii")
        pattern = "||" + host + m.group(2)
    if not pattern.isascii():
        raise sc.Skip("non-ascii")
    return pattern


def js_payload_text(varname: str, payload: object) -> str:
    """Emit a payload script using JSON.parse instead of an object literal.

    Payloads are megabytes of data parsed in every frame at document_start.
    Object literals are compiled as bytecode, which costs roughly twice the
    parse time and more memory than a JSON string parsed with JSON.parse
    (measured in Chrome 156: 31ms vs 14.6ms for a 1.4MB payload).
    """
    text = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    return "globalThis." + varname + "=JSON.parse(" + json.dumps(text) + ");\n"


def network_rule_to_dnr(line: str, source: str) -> dict | None:
    allow = line.startswith("@@")
    effective = line[2:] if allow else line
    pattern_text, options_text = sc.split_raw_options(effective)
    opts = parse_dnr_options(options_text)

    if opts["popup"] and not opts["types"] - {"main_frame"} and not opts["not_types"]:
        # Chrome DNR cannot evaluate popup rules in the opener. The MAIN-world
        # video/popup shield implements these without losing nested redirect or
        # exception semantics, so a static approximation would only cause breakage.
        raise sc.Skip("popup-runtime-only")
    pattern_text = pattern_text.strip()
    condition: dict = {}
    regex_rule = len(pattern_text) > 2 and pattern_text.startswith("/") and pattern_text.endswith("/")
    if regex_rule:
        regex = pattern_text[1:-1]
        if not regex or len(regex) > 1800 or re2_unsupported(regex):
            raise sc.Skip("regex")
        condition["regexFilter"] = regex
    else:
        if not pattern_text and (
            opts["removeparam"] or opts["removeparam_bare"]
            or (opts["csp_present"] and opts["domains"])
            or (opts["domains"] or opts["request_domains"])
        ):
            # A filter consisting only of $removeparam is intentionally global.
            # Domain-scoped header policies likewise need a match-all URL once
            # their narrowing initiator/request domains are represented. Empty
            # target patterns narrowed by positive initiator/to domains are the
            # per-site anti-adblock nukes such as
            # `$script,third-party,denyallow=...,domain=example.com`; without
            # positive scoping they would be global blocks and remain unsafe.
            condition["urlFilter"] = "*"
        else:
            condition["urlFilter"] = normalize_url_pattern(pattern_text, opts)

    if opts["case"]:
        condition["isUrlFilterCaseSensitive"] = True
    if opts["domain_type"]:
        condition["domainType"] = opts["domain_type"]
    if opts["domains"]:
        condition["initiatorDomains"] = opts["domains"]
    if opts["excluded_domains"]:
        condition["excludedInitiatorDomains"] = opts["excluded_domains"]
    if opts["request_domains"]:
        condition["requestDomains"] = opts["request_domains"]
    if opts["excluded_request_domains"]:
        condition["excludedRequestDomains"] = opts["excluded_request_domains"]
    if opts["request_methods"]:
        condition["requestMethods"] = opts["request_methods"]
    if opts["excluded_request_methods"]:
        condition["excludedRequestMethods"] = opts["excluded_request_methods"]
    if opts["response_headers"]:
        condition["responseHeaders"] = opts["response_headers"]
    if opts["excluded_response_headers"]:
        condition["excludedResponseHeaders"] = opts["excluded_response_headers"]

    positive_types = set(opts["types"])
    negative_types = set(opts["not_types"])
    if (opts["removeparam"] or opts["removeparam_bare"]) and not positive_types and not negative_types:
        # Unlike ordinary block rules, query stripping must also run for the
        # top-level navigation that carries click-tracking parameters.
        positive_types.update(ALL_DNR_TYPES)
    if opts["csp_present"] and not positive_types and not negative_types:
        positive_types.update({"main_frame", "sub_frame"})
    if positive_types and negative_types:
        positive_types -= negative_types
        negative_types = set()
    if positive_types:
        condition["resourceTypes"] = sorted(positive_types)
    elif negative_types:
        condition["excludedResourceTypes"] = sorted(negative_types)
    # When no type condition is present, Chrome's own default already excludes
    # main_frame. This matches ordinary network-filter semantics and avoids
    # turning every typeless ad/tracker host rule into a top-level navigation block.

    if allow and (opts["response_headers"] or opts["excluded_response_headers"]):
        # Header exceptions disable other header-dependent rules; turning them
        # into ordinary network allow rules would wrongly unblock the URL even
        # when no header matches. There are currently no such upstream rules.
        raise sc.Skip("header-exception-runtime")
    if allow and (opts["removeparam"] or opts["removeparam_bare"]):
        # A removeparam exception must not become a broad network allow rule.
        # The runtime removeparam engine applies these exceptions exactly.
        raise sc.Skip("removeparam-exception-runtime")
    if opts["redirect"] and (opts["removeparam"] or opts["removeparam_bare"]):
        raise sc.Skip("conflicting-redirect-removeparam")

    important = opts["important"]
    if allow and opts["csp_present"]:
        # uBO-compatible modifier exceptions use a low-priority document allow:
        # enough to suppress this extension's header modification for the exact
        # document, without outranking ordinary higher-priority network blocks.
        action = {"type": "allow"}
        priority = 1
    elif allow and opts["document"]:
        frame_only = not positive_types or positive_types <= {"main_frame", "sub_frame"}
        if frame_only:
            action = {"type": "allowAllRequests"}
            priority = 6
        else:
            # Chrome requires allowAllRequests rules to be frame-only. Mixed
            # document+subresource exceptions cannot be represented in one rule;
            # keep the explicit exception instead of emitting an invalid ruleset.
            action = {"type": "allow"}
            priority = 5 if important else 3
    elif allow:
        action = {"type": "allow"}
        priority = 5 if important else 3
    elif opts["response_headers"] or opts["excluded_response_headers"]:
        # uBO gives response-header blockers elevated priority: they are narrow
        # server-fingerprint rules and should not be neutralized by unrelated
        # generic network exceptions. User allowlist session rules still win.
        action = {"type": "block"}
        priority = 30 if important else 10
    elif opts["csp_present"]:
        if not opts["csp"]:
            raise sc.Skip("invalid-csp")
        action = {
            "type": "modifyHeaders",
            "responseHeaders": [{"header": "content-security-policy", "operation": "append", "value": opts["csp"]}],
        }
        priority = 4 if important else 2
    elif opts["remove_headers"] or opts["remove_request_headers"]:
        if not positive_types and not negative_types:
            if opts["remove_headers"]:
                # Location/refresh removal is meaningful for documents. Ordinary
                # typeless network rules omit main_frame by default in Chrome, so
                # explicitly retain the document types these filters target.
                condition["resourceTypes"] = ["main_frame", "sub_frame"]
            else:
                # Request-header stripping is meaningful for every resource type,
                # including the top-level document omitted by Chrome's default.
                condition["resourceTypes"] = sorted(ALL_DNR_TYPES)
        action = {"type": "modifyHeaders"}
        if opts["remove_headers"]:
            action["responseHeaders"] = [{"header": header, "operation": "remove"} for header in sorted(set(opts["remove_headers"]))]
        if opts["remove_request_headers"]:
            action["requestHeaders"] = [{"header": header, "operation": "remove"} for header in sorted(set(opts["remove_request_headers"]))]
        priority = 4 if important else 2
    elif opts["removeparam"] or opts["removeparam_bare"]:
        if opts["removeparam_bare"]:
            transform = {"query": ""}
        else:
            transform = {"queryTransform": {"removeParams": [opts["removeparam"]]}}
        action = {"type": "redirect", "redirect": {"transform": transform}}
        priority = 2
    elif opts["redirect"]:
        path = redirect_extension_path(opts["redirect"])
        conditional = opts["redirect_option"] == "redirect-rule"
        if path:
            action = {"type": "redirect", "redirect": {"extensionPath": path}}
            if conditional:
                # redirect-rule must yield to independent block rules. Sharing
                # the normal block priority lets DNR's equal-priority precedence
                # (block over redirect) reproduce uBO's conditional substitution,
                # while unconditional $redirect stays higher at priority 2.
                priority = 1
            else:
                priority = 2
        elif conditional:
            # Unlike $redirect, redirect-rule never blocks on its own; without a
            # substitutable resource the rule is a no-op.
            raise sc.Skip("conditional-redirect-unknown-resource")
        else:
            # Functional resources not present as files are still blocked; the
            # advanced scriptlet/surrogate engine supplies their page-side APIs.
            action = {"type": "block"}
            priority = 4 if important else 1
    else:
        action = {"type": "block"}
        priority = 4 if important else 1

    return {
        "priority": priority,
        "action": action,
        "condition": condition,
        "_regex": regex_rule,
        "_source": source,
        "_important": important,
    }


def compile_privacy_header_rules() -> list[dict]:
    """Remove browser ad-measurement headers which have no content function.

    Attribution Reporting and Topics are advertising measurement mechanisms.
    Permissions-Policy rules disable the API surface in documents, while these
    network-level removals cover the header channel itself on subresource
    requests too. Localhost is excluded for development debugging.
    """
    local_exclusions = ["localhost", "127.0.0.1", "0.0.0.0"]
    return [
        {
            "priority": 2,
            "action": {
                "type": "modifyHeaders",
                "requestHeaders": [{"header": "attribution-reporting-eligible", "operation": "remove"}],
                "responseHeaders": [
                    {"header": "attribution-reporting-register-source", "operation": "remove"},
                    {"header": "attribution-reporting-register-trigger", "operation": "remove"},
                    {"header": "attribution-reporting-register-os-source", "operation": "remove"},
                    {"header": "attribution-reporting-register-os-trigger", "operation": "remove"},
                ],
            },
            "condition": {
                "urlFilter": "*",
                "excludedRequestDomains": local_exclusions,
                "resourceTypes": sorted(ALL_DNR_TYPES),
            },
            "_regex": False,
            "_source": "privacy-headers",
            "_important": False,
        },
        {
            "priority": 2,
            "action": {
                "type": "modifyHeaders",
                "responseHeaders": [{"header": "observe-browsing-topics", "operation": "remove"}],
            },
            "condition": {
                "urlFilter": "*",
                "excludedRequestDomains": local_exclusions,
                "resourceTypes": sorted(ALL_DNR_TYPES),
            },
            "_regex": False,
            "_source": "privacy-headers",
            "_important": False,
        },
        {
            # Global Privacy Control opt-out signal (Sec-GPC). It is a pure
            # request addition with no response-visible behavior change, so
            # there is no site-breakage surface; jurisdictions honoring GPC
            # treat it as a legal opt-out of sale/sharing of personal data.
            "priority": 2,
            "action": {
                "type": "modifyHeaders",
                "requestHeaders": [{"header": "sec-gpc", "operation": "set", "value": "1"}],
            },
            "condition": {
                "urlFilter": "*",
                "excludedRequestDomains": local_exclusions,
                "resourceTypes": sorted(ALL_DNR_TYPES),
            },
            "_regex": False,
            "_source": "privacy-headers",
            "_important": False,
        },
    ]


def compile_cookie_header_rules(texts: list[tuple[str, str]]) -> tuple[list[dict], Counter]:
    """Compile bare `$cookie` host rules into network-level header removal.

    Chrome cannot remove one named cookie from a Cookie header with DNR, but a
    bare rule intentionally blocks all cookies for that target. Removing both
    Cookie and Set-Cookie is stronger than post-write cookie-jar cleanup and is
    impossible in Safari.
    """
    rules: list[dict] = []
    stats: Counter = Counter()
    seen: set[str] = set()
    for source, text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("!", "@@")) or "$cookie" not in line.lower() or "$cookie=" in line.lower():
                continue
            try:
                target, options_text = sc.split_raw_options(line)
            except Exception:
                stats["parse-error"] += 1
                continue
            options = [part.strip().lower() for part in sc.split_modifier_options(options_text)]
            if "cookie" not in options:
                continue
            host = extract_simple_host_pattern(target)
            # Context-only bare rules such as `$cookie,domain=...` cannot be
            # mapped safely: stripping every Cookie header from every request
            # initiated by that site would break ordinary login/state there.
            non_cookie_options = [item for item in options if item != "cookie"]
            if not host or non_cookie_options:
                stats["unsupported-scope"] += 1
                continue
            key = host
            if key in seen:
                stats["duplicate"] += 1
                continue
            seen.add(key)
            rules.append({
                "priority": 2,
                "action": {
                    "type": "modifyHeaders",
                    "requestHeaders": [{"header": "cookie", "operation": "remove"}],
                    "responseHeaders": [{"header": "set-cookie", "operation": "remove"}],
                },
                "condition": {
                    "urlFilter": "||" + host + "^",
                    "resourceTypes": sorted(ALL_DNR_TYPES),
                },
                "_regex": False,
                "_source": source,
                "_important": False,
            })
            stats["entries"] += 1
    return rules, stats


def compile_permissions_policy_rules(texts: list[tuple[str, str]]) -> tuple[list[dict], Counter]:
    """Compile safe global `$permissions` rules into Permissions-Policy headers.

    Chrome can enforce these before page JavaScript starts, unlike Safari or
    API-only hooks. Host exceptions are folded into exclusions; path-scoped
    exceptions become low-priority document allows as in uBO's DNR conversion.
    """
    global_rules: dict[str, dict] = {}
    scoped_rules: list[dict] = []
    exception_rules: list[dict] = []
    stats: Counter = Counter()
    localhost_exclusions = ["localhost", "127.0.0.1", "0.0.0.0"]
    permission_re = re.compile(r"^[!0-9a-z-]+$")

    for source, text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("!") or "permissions=" not in line.lower():
                continue
            exception = line.startswith("@@")
            effective = line[2:] if exception else line
            try:
                target, options_text = sc.split_raw_options(effective)
            except Exception:
                stats["parse-error"] += 1
                continue
            permission_option = None
            domains_text = ""
            document_only = False
            for option in sc.split_modifier_options(options_text):
                lower = option.lower()
                if lower.startswith("permissions="):
                    permission_option = option.split("=", 1)[1].strip()
                elif lower.startswith(("domain=", "from=")):
                    domains_text = option.split("=", 1)[1]
                elif lower in {"document", "main_frame", "sub_frame"}:
                    document_only = True
            if not permission_option:
                continue
            permission = permission_option.split("=", 1)[0].strip().lower()
            if not permission_re.fullmatch(permission):
                stats["invalid-permission"] += 1
                continue

            if exception:
                host = extract_simple_host_pattern(target)
                if host and target.startswith("||") and "/" not in target[2:].rstrip("^"):
                    key = permission
                    global_rules.setdefault(key, {"excluded": set()})
                    global_rules[key]["excluded"].add(host)
                    stats["exceptions"] += 1
                elif target and target.isascii() and valid_url_filter_pattern(target) and not target.startswith("/"):
                    exception_rules.append({
                        "priority": 1,
                        "action": {"type": "allow"},
                        "condition": {
                            "urlFilter": target,
                            "resourceTypes": ["main_frame", "sub_frame"],
                        },
                        "_regex": False,
                        "_source": source,
                        "_important": False,
                    })
                    stats["path-exception-rules"] += 1
                else:
                    stats["path-or-complex-exception"] += 1
                continue

            host = extract_simple_host_pattern(target)
            global_target = target in {"*", "/.*/"} or target.startswith("*|")
            positive_domains: list[str] = []
            negative_domains: list[str] = []
            unsupported_domains = False
            for item in domains_text.split("|"):
                item = item.strip()
                if not item:
                    continue
                neg = item.startswith("~")
                if neg:
                    item = item[1:]
                normalized = ascii_domain(item)
                if not normalized or "*" in normalized or "/" in normalized:
                    # The upstream localhost exclusions contain non-DNR forms
                    # such as [::1] and the pseudo-host "local". Dropping those
                    # only widens coverage on a few loopback spellings; dropping
                    # the whole privacy rule would lose its protection everywhere.
                    if neg and item in {"[::1]", "[::]", "local"}:
                        continue
                    unsupported_domains = True
                    continue
                (negative_domains if neg else positive_domains).append(normalized)
            if unsupported_domains:
                stats["unsupported-domain"] += 1
                continue

            if global_target and not positive_domains:
                entry = global_rules.setdefault(permission, {"excluded": set()})
                entry["excluded"].update(localhost_exclusions)
                entry["excluded"].update(negative_domains)
                stats["global-positive"] += 1
            elif host and not positive_domains:
                positive_domains = [host]
            if positive_domains:
                condition = {
                    "urlFilter": "*",
                    "requestDomains": sorted(set(positive_domains)),
                    "resourceTypes": ["main_frame", "sub_frame"],
                }
                if negative_domains:
                    condition["excludedRequestDomains"] = sorted(set(negative_domains))
                scoped_rules.append({
                    "priority": 2,
                    "action": {"type": "modifyHeaders", "responseHeaders": [{"header": "permissions-policy", "operation": "append", "value": permission + "=()"}]},
                    "condition": condition,
                    "_regex": False,
                    "_source": source,
                    "_important": False,
                })
                stats["scoped-positive"] += 1
            elif not global_target:
                stats["complex-target"] += 1

    rules = list(exception_rules) + list(scoped_rules)
    for permission, details in sorted(global_rules.items()):
        condition = {
            "urlFilter": "*",
            "resourceTypes": ["main_frame", "sub_frame"],
            "excludedRequestDomains": sorted(details["excluded"]),
        }
        rules.append({
            "priority": 2,
            "action": {"type": "modifyHeaders", "responseHeaders": [{"header": "permissions-policy", "operation": "append", "value": permission + "=()"}]},
            "condition": condition,
            "_regex": False,
            "_source": "permissions-policy",
            "_important": False,
        })
        stats["entries"] += 1
    stats["entries"] += len(scoped_rules)
    return rules, stats


def compile_responseheader_removals(texts: list[tuple[str, str]]) -> tuple[list[dict], Counter]:
    """Compile uBO `##^responseheader()` document rules to DNR modifyHeaders.

    This is a Chrome-specific capability: Safari cannot remove Location/Refresh
    headers before the document navigation machinery consumes them. Only the
    same conservative header set uBO permits is accepted.
    """
    safe_headers = {"location", "refresh", "report-to", "set-cookie"}
    rules: list[dict] = []
    stats: Counter = Counter()
    seen: set[str] = set()
    pattern = re.compile(r"^([^#]+)##\^responseheader\(([!#$%&'*+.^_`|~0-9a-z-]+)\)\s*$", re.IGNORECASE)
    for source, text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if "#@#^responseheader" in line.lower():
                stats["exception-runtime"] += 1
                continue
            match = pattern.match(line)
            if not match:
                continue
            header = match.group(2).lower()
            if header not in safe_headers:
                stats["unsafe-header"] += 1
                continue
            domains = []
            unsupported = False
            for domain in match.group(1).split(","):
                domain = domain.strip()
                if not domain or domain.startswith("~"):
                    unsupported = True
                    continue
                normalized = ascii_domain(domain)
                if not normalized or "*" in normalized or "/" in normalized:
                    unsupported = True
                    continue
                domains.append(normalized)
            domains = sorted(set(domains))
            if unsupported or not domains:
                stats["unsupported-domain"] += 1
                continue
            rule = {
                "priority": 2,
                "action": {
                    "type": "modifyHeaders",
                    "responseHeaders": [{"header": header, "operation": "remove"}],
                },
                "condition": {
                    "urlFilter": "*",
                    "requestDomains": domains,
                    "resourceTypes": ["main_frame", "sub_frame"],
                },
                "_regex": False,
                "_source": source,
                "_important": False,
            }
            key = json.dumps({"a": rule["action"], "c": rule["condition"]}, sort_keys=True, separators=(",", ":"))
            if key in seen:
                stats["duplicate"] += 1
                continue
            seen.add(key)
            rules.append(rule)
            stats["entries"] += 1
    return rules, stats


def badfilter_target(line: str) -> str | None:
    """Return the canonical rule a `$badfilter` line disables, or None."""
    if "badfilter" not in line.lower():
        return None
    allow = line.startswith("@@")
    effective = line[2:] if allow else line
    try:
        pattern, options_text = sc.split_raw_options(effective)
    except Exception:
        return None
    parts = sc.split_modifier_options(options_text)
    lowered = [part.strip().lower() for part in parts]
    if "badfilter" not in lowered:
        return None
    kept = [part for part, low in zip(parts, lowered) if low != "badfilter"]
    return ("@@" if allow else "") + pattern + ("$" + ",".join(kept) if kept else "")


def collect_badfilter_targets(texts: list[tuple[str, str]]) -> set[str]:
    disabled: set[str] = set()
    for _, text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or "badfilter" not in line.lower():
                continue
            target = badfilter_target(line)
            if target:
                disabled.add(target)
    return disabled


def iter_network_rules(texts: list[tuple[str, str]]) -> tuple[list[dict], Counter, list[dict]]:
    rules: list[dict] = []
    skipped: Counter = Counter()
    removeparam_exceptions: list[dict] = []
    seen: set[str] = set()
    disabled = collect_badfilter_targets(texts)
    for source, text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("!") or line.startswith("["):
                continue
            if line in disabled:
                skipped["badfilter-disabled"] += 1
                continue
            try:
                line = sc.normalize_css_injection(line)
                line = sc.normalize_extended_cosmetic(line)
                if sc.UNSUPPORTED_COSMETIC.search(line) or sc.COSMETIC.match(line) or sc.HIDE_OFF.match(line):
                    continue
                # Chrome DNR supports denyallow directly as
                # excludedRequestDomains. Safari-oriented expansion into broad
                # allow rules would incorrectly exempt those targets from every
                # unrelated block rule, so do not use it here.
                for candidate in [line]:
                    if "badfilter" in candidate.lower():
                        skipped["badfilter-marker"] += 1
                        continue
                    if "$cookie" in candidate.lower():
                        skipped["cookie-runtime-only"] += 1
                        continue
                    effective = candidate[2:] if candidate.startswith("@@") else candidate
                    pattern, _ = sc.split_raw_options(effective)
                    if sc.PLAIN_HOST.match(effective):
                        candidate = ("@@" if candidate.startswith("@@") else "") + "||" + effective + "^"
                    exception = collect_removeparam_exception(candidate)
                    if exception is not None:
                        removeparam_exceptions.append(exception)
                    rule = network_rule_to_dnr(candidate, source)
                    if rule is None:
                        continue
                    key = json.dumps({"a": rule["action"], "c": rule["condition"]}, sort_keys=True, separators=(",", ":"))
                    if key in seen:
                        skipped["duplicate"] += 1
                        continue
                    seen.add(key)
                    rules.append(rule)
            except sc.Skip as error:
                skipped[str(error)] += 1
            except Exception as error:
                skipped["parse-error:" + type(error).__name__] += 1
    return rules, skipped, removeparam_exceptions




def extract_simple_host_pattern(pattern: str) -> str | None:
    match = re.match(r"^\|\|([^/^|]+)", pattern)
    if not match or "*" in match.group(1):
        return None
    return ascii_domain(match.group(1))


def collect_removeparam_exception(line: str) -> dict | None:
    """Extract the DNR-expressible part of a @@$removeparam exception."""
    if not line.startswith("@@") or "removeparam" not in line.lower():
        return None
    effective = line[2:]
    pattern, options_text = sc.split_raw_options(effective)
    if not options_text:
        return None
    exact = None
    regex = None
    bare = False
    initiators = set()
    unsupported = False
    for raw in sc.split_modifier_options(options_text):
        lower = raw.strip().lower()
        name = lower[1:] if lower.startswith("~") else lower
        if name == "removeparam":
            bare = True
        elif name.startswith("removeparam="):
            value = raw.split("=", 1)[1].strip()
            if re.fullmatch(r"[A-Za-z0-9_%-]{1,80}", value):
                exact = value
            elif value.startswith("/") and value.endswith("/"):
                regex = value[1:-1]
            else:
                unsupported = True
        elif name.startswith(("domain=", "from=")):
            parsed = split_domain_option(raw.split("=", 1)[1])
            if parsed is None or parsed[1]:
                unsupported = True
            else:
                initiators.update(parsed[0])
    if unsupported or not (bare or exact or regex):
        return None
    target = extract_simple_host_pattern(pattern)
    # A path-only or regex-only exception cannot be widened safely to every
    # URL. Host/domain-scoped exceptions and explicitly global exceptions are
    # the useful DNR-expressible subset.
    if not target and not initiators and pattern:
        return None
    return {"target": target, "initiators": sorted(initiators), "param": exact, "regex": regex, "bare": bare}


def removeparam_exception_matches(entry: dict, param: str) -> bool:
    if entry.get("bare"):
        return True
    if entry.get("param") and entry["param"].lower() == param.lower():
        return True
    regex = entry.get("regex")
    if regex:
        try:
            return re.search(regex, param, flags=re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def positive_simple_host(condition: dict) -> str | None:
    url_filter = condition.get("urlFilter", "")
    return extract_simple_host_pattern(url_filter)


def apply_removeparam_exceptions(rules: list[dict], exceptions: list[dict]) -> list[dict]:
    if not exceptions:
        return rules
    out = []
    for rule in rules:
        transform = rule.get("action", {}).get("redirect", {}).get("transform", {})
        params = transform.get("queryTransform", {}).get("removeParams")
        bare = transform.get("query") == ""
        param = params[0] if isinstance(params, list) and len(params) == 1 else None
        if not bare and not param:
            out.append(rule)
            continue
        target_exclusions = set()
        initiator_exclusions = set()
        global_exception = False
        for entry in exceptions:
            if bare or removeparam_exception_matches(entry, param):
                if entry.get("target"):
                    target_exclusions.add(entry["target"])
                if entry.get("initiators"):
                    initiator_exclusions.update(entry["initiators"])
                if not entry.get("target") and not entry.get("initiators"):
                    global_exception = True
        if global_exception:
            # This is an explicit upstream disablement of the removal itself.
            continue
        if not target_exclusions and not initiator_exclusions:
            out.append(rule)
            continue
        rule = json.loads(json.dumps(rule))
        condition = rule.setdefault("condition", {})
        host = positive_simple_host(condition)
        if host and any(host == excluded or host.endswith("." + excluded) for excluded in target_exclusions):
            continue
        existing_target = set(condition.get("excludedRequestDomains", []))
        condition["excludedRequestDomains"] = sorted(existing_target | target_exclusions)
        existing_initiator = set(condition.get("excludedInitiatorDomains", []))
        condition["excludedInitiatorDomains"] = sorted(existing_initiator | initiator_exclusions)
        included = set(condition.get("initiatorDomains", []))
        if included:
            included -= initiator_exclusions
            if not included:
                continue
            condition["initiatorDomains"] = sorted(included)
        out.append(rule)
    return out



def synthesize_global_removeparam_rules(rules: list[dict]) -> list[dict]:
    """Make cumulative global query stripping survive per-parameter exceptions.

    DNR runs only one redirect/transform action per request. Exact parameters
    with different exception sets therefore cannot simply be merged. Instead,
    use a high-priority rule for the normal case and narrowly scoped override
    rules for each exception target/initiator. This preserves the important
    failure-avoidance semantics of upstream exceptions while still stripping
    all non-exempt parameters cumulatively.
    """
    global_indexes = []
    entries = {}
    for index, rule in enumerate(rules):
        transform = rule.get("action", {}).get("redirect", {}).get("transform", {})
        params = transform.get("queryTransform", {}).get("removeParams")
        condition = rule.get("condition", {})
        if not (isinstance(params, list) and len(params) == 1):
            continue
        if condition.get("urlFilter") != "*" or condition.get("requestDomains") or condition.get("initiatorDomains") or condition.get("regexFilter"):
            continue
        param = params[0]
        global_indexes.append(index)
        entries[param] = {
            "targets": set(condition.get("excludedRequestDomains", [])),
            "initiators": set(condition.get("excludedInitiatorDomains", [])),
        }
    if len(entries) < 2:
        return rules

    params = sorted(entries)
    target_union = sorted({domain for entry in entries.values() for domain in entry["targets"]})
    initiator_union = sorted({domain for entry in entries.values() for domain in entry["initiators"]})
    template = json.loads(json.dumps(rules[global_indexes[0]]))

    def make_rule(remove_params, priority, extra_condition):
        rule = json.loads(json.dumps(template))
        rule["priority"] = priority
        rule["action"]["redirect"]["transform"]["queryTransform"]["removeParams"] = sorted(remove_params)
        condition = rule.setdefault("condition", {})
        condition.pop("excludedRequestDomains", None)
        condition.pop("excludedInitiatorDomains", None)
        for key, value in extra_condition.items():
            if value:
                condition[key] = sorted(value) if isinstance(value, set) else value
        return rule

    synthesized = []
    base_extra = {
        "excludedRequestDomains": target_union,
        "excludedInitiatorDomains": initiator_union,
    }
    synthesized.append(make_rule(params, 10, base_extra))

    target_exemptions: dict[str, set[str]] = {}
    initiator_exemptions: dict[str, set[str]] = {}
    for param, entry in entries.items():
        for domain in entry["targets"]:
            target_exemptions.setdefault(domain, set()).add(param)
        for domain in entry["initiators"]:
            initiator_exemptions.setdefault(domain, set()).add(param)

    for domain, exempt in sorted(target_exemptions.items()):
        active = set(params) - exempt
        if active:
            synthesized.append(make_rule(active, 11, {
                "requestDomains": {domain},
                # Prefer under-cleaning to breaking a site when target and
                # initiator exceptions overlap; DNR cannot express their full
                # set algebra in one action.
                "excludedInitiatorDomains": initiator_union,
            }))
    for domain, exempt in sorted(initiator_exemptions.items()):
        active = set(params) - exempt
        if active:
            synthesized.append(make_rule(active, 11, {
                "initiatorDomains": {domain},
                "excludedRequestDomains": target_union,
            }))

    drop = set(global_indexes)
    return [rule for index, rule in enumerate(rules) if index not in drop] + synthesized



PLAIN_HOST_URLFILTER = re.compile(r"^\|\|([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)\^$")


def merge_host_rules(rules: list[dict]) -> tuple[list[dict], int]:
    """Collapse plain ||host^ rules into shared rules with requestDomains arrays.

    A DNR rule counts once against the static budget no matter how many domains
    its requestDomains list carries (verified empirically in Chrome 156), and
    requestDomains matching reproduces ||host^ semantics exactly: the listed
    domain and its subdomains match, while lookalike suffixes do not. Merging
    the bulk host blocks therefore multiplies the effective rule budget by
    orders of magnitude without any semantic change, because every member rule
    shared the identical action, priority and remaining condition.
    """
    groups: dict[tuple, dict] = {}
    out: list[dict] = []
    mergeable = 0
    for rule in rules:
        condition = rule.get("condition", {})
        url_filter = condition.get("urlFilter", "")
        match = PLAIN_HOST_URLFILTER.match(url_filter) if url_filter else None
        if (
            not match
            or "regexFilter" in condition
            or "requestDomains" in condition
            or "excludedRequestDomains" in condition
            or "responseHeaders" in condition
            or "excludedResponseHeaders" in condition
            or condition.get("isUrlFilterCaseSensitive")
        ):
            out.append(rule)
            continue
        remainder = {k: v for k, v in condition.items() if k != "urlFilter"}
        key = (
            json.dumps(rule["action"], sort_keys=True, separators=(",", ":")),
            rule.get("priority", 1),
            json.dumps(remainder, sort_keys=True, separators=(",", ":")),
        )
        group = groups.get(key)
        if group is None:
            group = {"template": rule, "hosts": []}
            groups[key] = group
        group["hosts"].append(match.group(1))
        mergeable += 1
    merged: list[dict] = []
    for group in groups.values():
        template = group["template"]
        hosts = sorted(set(group["hosts"]))
        for start in range(0, len(hosts), 4000):
            chunk = hosts[start:start + 4000]
            condition = {k: v for k, v in template["condition"].items() if k != "urlFilter"}
            condition["requestDomains"] = chunk
            merged.append({**template, "condition": condition})
    # Merged arrays first: one slot covers thousands of hosts, so they must win
    # the budget race against single-pattern rules. Rule order carries no
    # filtering semantic because DNR evaluation is priority-based.
    return merged + out, mergeable

def merge_removeparam_rules(rules: list[dict]) -> list[dict]:
    """Merge exact removeparam rules that share one network condition.

    DNR selects at most one matching action per request for an extension. One
    rule per tracking parameter therefore means only the first parameter rule
    runs. Combining their removeParams arrays preserves filter semantics and is
    essential for top-level click-tracking cleanup.
    """
    groups: dict[tuple, list[int]] = {}
    bare_keys = set()

    def removeparam_key(rule: dict) -> tuple | None:
        transform = rule.get("action", {}).get("redirect", {}).get("transform", {})
        condition_key = json.dumps(rule.get("condition", {}), sort_keys=True, separators=(",", ":"))
        key = (condition_key, rule.get("priority", 1))
        if transform.get("query") == "":
            bare_keys.add(key)
            return None
        params = transform.get("queryTransform", {}).get("removeParams")
        if isinstance(params, list) and len(params) == 1:
            return key
        return None

    for index, rule in enumerate(rules):
        key = removeparam_key(rule)
        if key is not None:
            groups.setdefault(key, []).append(index)
    if not groups:
        return rules

    out = []
    emitted = set()
    for index, rule in enumerate(rules):
        key = removeparam_key(rule)
        if key is None:
            out.append(rule)
            continue
        if key in bare_keys or key in emitted:
            continue
        indexes = groups[key]
        params = sorted({
            rules[item]["action"]["redirect"]["transform"]["queryTransform"]["removeParams"][0]
            for item in indexes
        })
        merged = json.loads(json.dumps(rule))
        merged["action"]["redirect"]["transform"]["queryTransform"]["removeParams"] = params
        out.append(merged)
        emitted.add(key)
    return out


def trim_to_budget(rules: list[dict], budget: int = 330_000, regex_budget: int = 1000) -> tuple[list[dict], Counter, list[dict]]:
    stats: Counter = Counter()
    # Exceptions and redirects are small compared with host blocks but determine
    # whether sites keep working. Reserve them before spending the budget on bulk blocks.
    def rank(rule: dict) -> int:
        action = rule["action"]["type"]
        if action == "allowAllRequests":
            return 0
        if action == "allow":
            return 1
        if rule.get("_important"):
            return 2
        if action == "redirect":
            return 3
        return 4

    ordered = sorted(enumerate(rules), key=lambda item: (rank(item[1]), item[0]))
    selected: list[dict] = []
    overflow: list[dict] = []
    regex_count = 0
    for _, rule in ordered:
        if len(selected) >= budget:
            stats["budget-dropped"] += 1
            overflow.append(rule)
            continue
        if rule.get("_regex"):
            if regex_count >= regex_budget:
                stats["regex-budget-dropped"] += 1
                continue
            regex_count += 1
        selected.append(rule)
    # Restore priority-source order inside the output for deterministic chunking.
    position = {id(rule): index for index, rule in enumerate(rules)}
    selected.sort(key=lambda rule: position[id(rule)])
    stats["regex-rules"] = regex_count
    stats["selected"] = len(selected)
    return selected, stats, overflow


def write_dnr_rulesets(rules: list[dict]) -> dict:
    dnr_dir = ROOT / "dnr"
    for old in dnr_dir.glob("ruleset_*.json"):
        old.unlink()
    per_file = 6600
    chunks = [rules[index:index + per_file] for index in range(0, len(rules), per_file)]
    if len(chunks) > 50:
        raise RuntimeError(f"{len(chunks)} rulesets exceed Chrome's enabled static ruleset cap")
    resources = []
    next_id = 1
    total_bytes = 0
    for index, chunk in enumerate(chunks, 1):
        output = []
        for rule in chunk:
            clean = {key: value for key, value in rule.items() if not key.startswith("_")}
            clean["id"] = next_id
            next_id += 1
            # Put id first in a stable, compact representation.
            clean = {"id": clean["id"], "priority": clean["priority"], "action": clean["action"], "condition": clean["condition"]}
            output.append(clean)
        filename = f"ruleset_{index:03d}.json"
        data = json.dumps(output, separators=(",", ":"))
        (dnr_dir / filename).write_text(data)
        total_bytes += len(data.encode())
        resources.append({"id": f"ruleset_{index:03d}", "enabled": True, "path": f"dnr/{filename}"})
    return {"rulesets": resources, "count": len(rules), "bytes": total_bytes, "files": len(chunks)}


def extract_hide_off_hosts(triggers: list[dict]) -> set[str]:
    hosts: set[str] = set()
    for trigger in triggers:
        for domain in trigger.get("if-domain", []):
            host = domain[1:] if domain.startswith("*") else domain
            if re.fullmatch(r"[a-z0-9.-]+", host):
                hosts.add(host)
        # Regex/entity forms are rare. They remain represented in the dynamic
        # procedural/repair layer rather than being approximated here.
    return hosts


def compile_cosmetic_payload(texts: list[tuple[str, str]]) -> tuple[dict, Counter]:
    rules = sc.Rules()
    for _, text in texts:
        sc.parse_list(text, rules, want_network=False, want_cosmetic=True)
    generic_off = extract_hide_off_hosts(rules.generic_hide_off)
    all_off = extract_hide_off_hosts(rules.all_hide_off)
    groups: dict[tuple[tuple[str, ...], tuple[str, ...]], list[str]] = defaultdict(list)
    stats: Counter = Counter()

    def add(selectors, domains, excluded):
        for selector in dict.fromkeys(selectors):
            positive_exceptions = set(rules.hide_exceptions.get(selector, ()))
            # Negative cosmetic exception subtraction cannot be represented in
            # this compact payload. Keep the broad exception rather than hiding
            # too much; the repair/procedural layer can still fix layout.
            excluded_all = sorted(set(excluded) | positive_exceptions)
            key = (tuple(sorted(set(domains))), tuple(excluded_all))
            groups[key].append(selector)

    add(rules.generic_hide, ["*"], sorted(generic_off | all_off))
    for (kind, value), selectors in rules.domain_hide.items():
        if kind == "unless":
            add(selectors, ["*"], sorted(set(value) | all_off))
        elif kind == "if":
            add(selectors, list(value), sorted(all_off))
        elif kind == "mixed":
            domain, exclusions = value
            add(selectors, [domain], sorted(set(exclusions) | all_off))
        elif kind == "tld":
            add(selectors, [value], sorted(all_off))

    entries: list[dict] = []
    exclusion_lists: dict[tuple[str, ...], int] = {}
    exclusion_table: list[list[str]] = []
    for (domains, excluded), selectors in sorted(groups.items()):
        unique_selectors = list(dict.fromkeys(selectors))
        stats["selectors"] += len(unique_selectors)
        exclusion_key = tuple(excluded)
        if exclusion_key and exclusion_key not in exclusion_lists:
            exclusion_lists[exclusion_key] = len(exclusion_table)
            exclusion_table.append(list(exclusion_key))
        exclusion_index = exclusion_lists.get(exclusion_key)
        for offset in range(0, len(unique_selectors), 80):
            chunk = unique_selectors[offset:offset + 80]
            css = ",\n".join(chunk) + " { display: none !important; }"
            entry = {"domains": list(domains), "css": css}
            if exclusion_index is not None:
                # Exclusion arrays are repeated millions of times across grouped
                # selectors. Keep one shared table and expand the tiny numeric
                # reference only for rules matching the current host.
                entry["xz"] = exclusion_index
            entries.append(entry)
    stats["entries"] = len(entries)
    payload = sc.preindexed_domain_payload(entries)
    exclusion_domains = sorted({domain for row in exclusion_table for domain in row})
    exclusion_domain_index = {domain: index for index, domain in enumerate(exclusion_domains)}
    packed_exclusions = []
    bitmap_bytes = (len(exclusion_domains) + 7) // 8
    for row in exclusion_table:
        indexes = sorted(exclusion_domain_index[domain] for domain in row)
        numeric = json.dumps(indexes, separators=(",", ":"))
        bits = bytearray(bitmap_bytes)
        for index in indexes:
            bits[index // 8] |= 1 << (index % 8)
        bitmap = base64.b64encode(bytes(bits)).decode("ascii")
        # Sparse exception sets are smaller as integer references; the frequent
        # large overlapping sets are much smaller as bitsets.
        packed_exclusions.append(indexes if len(numeric) <= len(bitmap) + 2 else bitmap)
    payload["zd"] = exclusion_domains
    payload["z"] = packed_exclusions
    return payload, stats



def compile_cookie_rules(cache: Path, lists: list[str]) -> dict:
    """Compile the safely enforceable subset of AdGuard `$cookie` rules.

    DNR cannot rewrite one cookie inside a Cookie header. Chrome's cookies API
    can remove matching cookies after they are written, while the MAIN-world
    document.cookie hook provides the immediate anti-adblock/anti-tracking
    protection. Regex and exact cookie names are supported; maxAge rewrites are
    intentionally skipped because they are modification rules rather than
    blocking rules.
    """
    entries: list[dict] = []
    exceptions: list[dict] = []
    stats: Counter = Counter()
    seen: set[str] = set()

    for source in lists:
        path = cache / source
        if not path.exists():
            continue
        for raw in path.read_text(errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("!") or "$cookie" not in line.lower():
                continue
            allow = line.startswith("@@")
            effective = line[2:] if allow else line
            pattern, options_text = sc.split_raw_options(effective)
            if not options_text:
                stats["no-options"] += 1
                continue
            names: list[dict] = []
            domains: set[str] = set()
            not_domains: set[str] = set()
            target_hosts: set[str] = set()
            unsupported = False
            for option in sc.split_modifier_options(options_text):
                lower = option.strip().lower()
                name = lower[1:] if lower.startswith("~") else lower
                if name == "cookie":
                    names.append({"bare": True})
                elif name.startswith("cookie="):
                    value = option.split("=", 1)[1].strip()
                    if ";" in value:
                        unsupported = True
                        stats["maxage-rewrite"] += 1
                    elif value.startswith("/") and value.endswith("/") and len(value) > 2:
                        regex = value[1:-1]
                        try:
                            re.compile(regex)
                        except re.error:
                            unsupported = True
                            stats["bad-regex"] += 1
                        else:
                            names.append({"regex": regex})
                    elif re.fullmatch(r"[A-Za-z0-9_.$+-]{1,120}", value):
                        names.append({"name": value})
                    else:
                        unsupported = True
                        stats["complex-name"] += 1
                elif name.startswith(("domain=", "from=")):
                    parsed = split_domain_option(option.split("=", 1)[1])
                    if parsed is None:
                        unsupported = True
                        stats["unsupported-domain"] += 1
                    else:
                        domains.update(parsed[0])
                        not_domains.update(parsed[1])
                elif name.startswith("to="):
                    parsed = split_domain_option(option.split("=", 1)[1])
                    if parsed is None or parsed[1]:
                        unsupported = True
                        stats["unsupported-to"] += 1
                    else:
                        target_hosts.update(parsed[0])
                elif name in {"match-case", "important", "third-party", "3p", "first-party", "1p"}:
                    # These do not change which cookie name is blocked for the
                    # document/cookie-jar enforcement subset.
                    continue
                elif name in DNR_TYPE_MAP or name in {"document", "doc", "all"}:
                    # Cookie filtering is storage/network metadata rather than
                    # a resource-type block. Type qualifiers do not make the
                    # rule unsafe, but they add no information for this subset.
                    continue
                else:
                    unsupported = True
                    stats["unsupported-option"] += 1
            if unsupported or not names:
                stats["skipped"] += 1
                continue
            simple_target = extract_simple_host_pattern(pattern.strip()) if pattern.strip() else None
            if simple_target:
                target_hosts.add(simple_target)
            elif pattern.strip() and pattern.strip() != "*":
                unsupported = True
            if unsupported:
                stats["complex-target"] += 1
                continue
            for spec in names:
                entry = {
                    "targetHosts": sorted(target_hosts),
                    "domains": sorted(domains),
                    "notDomains": sorted(not_domains),
                    **spec,
                }
                key = json.dumps(entry, sort_keys=True, separators=(",", ":"))
                if key in seen:
                    stats["duplicate"] += 1
                    continue
                seen.add(key)
                (exceptions if allow else entries).append(entry)
                stats["exceptions" if allow else "entries"] += 1
    return {"entries": entries, "exceptions": exceptions, "stats": dict(stats)}


def write_advanced_payloads(config: dict) -> dict:
    """Regenerate the MAIN-world advanced payloads from the Chrome filter set.

    These files were originally bootstrapped from the iOS port. Keeping them
    generated here is important because Chromium and iOS filter variants differ
    and because removeparam/urlskip/csp/replace/header/permissions rules change
    independently of the static DNR budget.
    """
    cache = ROOT / "filters/cache"
    cache.mkdir(parents=True, exist_ok=True)
    lists = list(config["lists"])
    for name in lists:
        # Hand-maintained local lists have no upstream URL and therefore are
        # not present in the download cache. The shared advanced compilers
        # read exclusively from the cache, so materialize those local inputs.
        # A local-only list must ALWAYS overwrite: the repo file is its only
        # source of truth, and a stale once-copied cache file otherwise
        # shadows every later edit (this actually happened).
        target = cache / name
        local = ROOT / "filters" / name
        has_upstream = bool(config.get("lists", {}).get(name, {}).get("url"))
        if local.exists() and (not has_upstream or not target.exists()):
            shutil.copy2(local, target)

    advanced = sc.compile_advanced_injections(cache, lists)
    (ROOT / "advanced-css-rules.js").write_text(js_payload_text("ultimateBlockerCssRules", advanced))

    advanced_scriptlets = sc.compile_advanced_scriptlets(cache, lists) + sc.compile_advanced_surrogates(cache, lists)
    scriptlet_count = sum(len(item["scriptlets"]) for item in advanced_scriptlets)
    (ROOT / "advanced-scriptlet-rules.js").write_text(js_payload_text("ultimateBlockerScriptletRules", advanced_scriptlets))
    early_scriptlets = sc.filter_early_scriptlets(advanced_scriptlets)
    (ROOT / "advanced-scriptlet-core-rules.js").write_text(js_payload_text("ultimateBlockerScriptletCoreRules", sc.early_scriptlet_payload(early_scriptlets)))

    inline_scripts = sc.compile_advanced_inline(cache, lists)
    inline_count = sum(len(item["scripts"]) for item in inline_scripts)
    (ROOT / "advanced-inline-rules.js").write_text(js_payload_text("ultimateBlockerInlineRules", sc.preindexed_domain_payload(inline_scripts)))

    procedural = sc.compile_advanced_procedural(cache, lists)
    procedural_count = sum(len(item["rules"]) for item in procedural)
    (ROOT / "advanced-procedural-rules.js").write_text(js_payload_text("ultimateBlockerProceduralRules", sc.preindexed_domain_payload(procedural)))

    removeparams = sc.compile_advanced_removeparams(cache, lists)
    cookie_rules = compile_cookie_rules(cache, lists)
    removeparams["cookieBlock"] = {
        "entries": cookie_rules["entries"],
        "exceptions": cookie_rules["exceptions"],
    }
    compilers = {
        "urlskip": sc.compile_advanced_urlskips,
        "uritransform": sc.compile_advanced_uritransforms,
        "replace": sc.compile_advanced_replaces,
        "methodBlock": sc.compile_advanced_method_blocks,
        "csp": sc.compile_advanced_csp_rules,
        "headerBlock": sc.compile_advanced_header_blocks,
        "permissions": sc.compile_advanced_permissions,
        "navigationBlock": sc.compile_advanced_navigation_blocks,
        "networkBlock": sc.compile_advanced_network_blocks,
    }
    counts = {}
    for key, compiler in compilers.items():
        payload = compiler(cache, lists)
        removeparams[key] = payload
        counts[key] = len(payload.get("entries", []))
    removeparams["surrogateRedirects"] = {
        resource: [name, args]
        for resource, (name, args) in sorted(sc.SURROGATE_REDIRECTS.items())
    }
    (ROOT / "advanced-removeparam-rules.js").write_text(js_payload_text("ultimateBlockerRemoveparamRules", removeparams))

    counts.update({
        "css": len(advanced),
        "scriptlets": scriptlet_count,
        "earlyScriptlets": sum(len(item.get("scriptlets", [])) for item in early_scriptlets),
        "inline": inline_count,
        "procedural": procedural_count,
        "removeparam": len(removeparams["global"]) + sum(len(site["params"]) for site in removeparams["sites"]) + len(removeparams.get("regex", [])) + len(removeparams.get("exceptionEntries", [])),
        "cookieBlock": len(cookie_rules["entries"]),
        "cookieBlockExceptions": len(cookie_rules["exceptions"]),
        "networkBlock": counts["networkBlock"] + len(removeparams["networkBlock"].get("popupHosts", [])),
    })
    counts["bytes"] = sum((ROOT / name).stat().st_size for name in [
        "advanced-css-rules.js", "advanced-scriptlet-rules.js", "advanced-scriptlet-core-rules.js",
        "advanced-inline-rules.js", "advanced-procedural-rules.js", "advanced-removeparam-rules.js",
    ])
    return counts


def update_manifest(dnr_info: dict) -> None:
    manifest_path = ROOT / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["declarative_net_request"] = {"rule_resources": dnr_info["rulesets"]}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")


def main() -> int:
    config = json.loads((ROOT / "filters/sources.json").read_text())
    texts = load_filter_texts(config)
    print(f"loaded {len(texts)} filter lists")

    network_rules, skipped, removeparam_exceptions = iter_network_rules(texts)
    responseheader_rules, responseheader_stats = compile_responseheader_removals(texts)
    permissions_rules, permissions_stats = compile_permissions_policy_rules(texts)
    cookie_header_rules, cookie_header_stats = compile_cookie_header_rules(texts)
    privacy_header_rules = compile_privacy_header_rules()
    network_rules = responseheader_rules + permissions_rules + cookie_header_rules + privacy_header_rules + network_rules
    network_rules = apply_removeparam_exceptions(network_rules, removeparam_exceptions)
    network_rules = synthesize_global_removeparam_rules(network_rules)
    network_rules = merge_removeparam_rules(network_rules)
    network_rules, merged_host_count = merge_host_rules(network_rules)
    selected, trim_stats, overflow = trim_to_budget(network_rules)
    # Static rules stop at Chrome's hard global budget, but dynamic rules have a
    # separate pool that empirically accepts about 30,000 entries. Overflow
    # rules keep their ranked order, so the dynamic overflow file carries the
    # most valuable remainder first; background.js installs as many as fit.
    overflow_out = []
    for rule in overflow[:60000]:
        clean = {"priority": rule["priority"], "action": rule["action"], "condition": rule["condition"]}
        overflow_out.append(clean)
    (ROOT / "dnr" / "overflow.json").write_text(json.dumps(overflow_out, separators=(",", ":")))
    dnr_info = write_dnr_rulesets(selected)
    update_manifest(dnr_info)

    cosmetic_payload, cosmetic_stats = compile_cosmetic_payload(texts)
    cosmetic_js = js_payload_text("ultimateBlockerCosmeticRules", cosmetic_payload)
    (ROOT / "cosmetic-rules.js").write_text(cosmetic_js)
    advanced_stats = write_advanced_payloads(config)

    # Keep a tiny static stylesheet hook present even though exception-aware
    # hiding is intentionally dynamic. Static unconditional hiding would break
    # sites that filter authors explicitly exempted.
    (ROOT / "generic-hiding.css").write_text("/* Exception-aware cosmetic hiding is generated in cosmetic-rules.js. */\n")

    report = {
        "mergedHostRules": merged_host_count,
        "networkCandidates": len(network_rules),
        "networkCandidatesBySource": dict(Counter(rule.get("_source", "unknown") for rule in network_rules).most_common()),
        "networkSelected": len(selected),
        "removeparamExceptions": len(removeparam_exceptions),
        "responseheaderRules": dict(responseheader_stats),
        "permissionsPolicyRules": dict(permissions_stats),
        "cookieHeaderRules": dict(cookie_header_stats),
        "privacyHeaderRules": len(privacy_header_rules),
        "selectedBySource": dict(Counter(rule.get("_source", "unknown") for rule in selected).most_common()),
        "dnrFiles": dnr_info["files"],
        "dnrBytes": dnr_info["bytes"],
        "regexRules": trim_stats.get("regex-rules", 0),
        "cosmeticSelectors": cosmetic_stats.get("selectors", 0),
        "cosmeticEntries": cosmetic_stats.get("entries", 0),
        "advanced": advanced_stats,
        "skipped": dict(skipped.most_common()),
        "trim": dict(trim_stats),
        "sha256": hashlib.sha256((json.dumps(selected, sort_keys=True) + cosmetic_js).encode()).hexdigest(),
    }
    (ROOT / "build-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "skipped"}, indent=2))
    print("top skipped:", ", ".join(f"{key} {value}" for key, value in skipped.most_common(12)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
