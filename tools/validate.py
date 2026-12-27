#!/usr/bin/env python3
"""Static consistency validation for the generated Chrome extension."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def fail(errors: list[str], message: str) -> None:
    errors.append(message)


def re2_suspicious(regex: str) -> bool:
    if re.search(r"\\[1-9]", regex) or re.search(r"\(\?(?:=|!|<=|<!|>|#|\||\()", regex):
        return True
    for lower, upper in re.findall(r"\{(\d+)(?:,(\d+))?\}", regex):
        if (upper and int(upper) > 256) or (not upper and int(lower) > 256):
            return True
    return False



def assignment_payload(path: Path, symbol: str) -> object:
    text = path.read_text()
    packed_prefix = f"globalThis.{symbol}=JSON.parse("
    if text.startswith(packed_prefix):
        packed = text[len(packed_prefix):].strip()
        if packed.endswith(";"):
            packed = packed[:-1]
        if packed.endswith(")"):
            packed = packed[:-1]
        return json.loads(json.loads(packed))
    prefix = f"globalThis.{symbol} = "
    if not text.startswith(prefix) or not text.rstrip().endswith(";"):
        raise ValueError(f"bad assignment wrapper in {path.name}")
    body = text[len(prefix):].rstrip()
    if body.endswith(";"):
        body = body[:-1]
    return json.loads(body)


def privacy_terms() -> list[str]:
    try:
        raw = (ROOT / "filters/.privacy-exclusions").read_text().splitlines()
    except OSError:
        return []
    terms = [line.strip().lower() for line in raw if line.strip() and not line.lstrip().startswith("#")]
    return sorted(set(terms + [term.split(".", 1)[0] for term in terms if len(term.split(".", 1)[0]) >= 3]))


def main() -> int:
    errors: list[str] = []
    if (ROOT / ".github" / "workflows").exists():
        fail(errors, "GitHub Actions workflow directory must not exist")
    try:
        manifest = json.loads((ROOT / "manifest.json").read_text())
    except Exception as error:
        print(f"manifest parse error: {error}")
        return 1
    if manifest.get("manifest_version") != 3:
        fail(errors, "manifest_version must be 3")
    try:
        if int(str(manifest.get("minimum_chrome_version", "0")).split(".", 1)[0]) < 128:
            fail(errors, "minimum_chrome_version must be at least 128 for response-header filtering")
    except (TypeError, ValueError):
        fail(errors, "invalid minimum_chrome_version")
    if "cookies" not in manifest.get("permissions", []):
        fail(errors, "cookies permission missing for cookie-rule enforcement")
    for file in [manifest.get("background", {}).get("service_worker")]:
        if file and not (ROOT / file).is_file():
            fail(errors, f"missing background file {file}")
    for script in manifest.get("content_scripts", []):
        for file in script.get("js", []) + script.get("css", []):
            if not (ROOT / file).is_file():
                fail(errors, f"missing content script asset {file}")
    web_resources = set()
    for group in manifest.get("web_accessible_resources", []):
        for file in group.get("resources", []):
            web_resources.add(file)
            if not (ROOT / file).is_file():
                fail(errors, f"missing web accessible resource {file}")

    rulesets = manifest.get("declarative_net_request", {}).get("rule_resources", [])
    if not rulesets:
        fail(errors, "no static DNR rulesets declared")
    if len(rulesets) > 50:
        fail(errors, f"{len(rulesets)} enabled rulesets exceed Chrome's enabled cap")
    ids = set()
    total = 0
    regex_count = 0
    redirect_count = 0
    transform_count = 0
    modify_count = 0
    response_header_condition_count = 0
    for item in rulesets:
        path = ROOT / item.get("path", "")
        if not item.get("enabled"):
            fail(errors, f"ruleset {item.get('id')} is not enabled")
        if not path.is_file():
            fail(errors, f"missing ruleset {path}")
            continue
        try:
            rules = json.loads(path.read_text())
        except Exception as error:
            fail(errors, f"invalid JSON in {path.name}: {error}")
            continue
        total += len(rules)
        for rule in rules:
            rid = rule.get("id")
            if rid in ids:
                fail(errors, f"duplicate DNR rule id {rid}")
            ids.add(rid)
            if not isinstance(rid, int) or rid < 1:
                fail(errors, f"invalid DNR rule id {rid}")
            if rule.get("priority", 1) < 1:
                fail(errors, f"invalid priority in rule {rid}")
            condition = rule.get("condition", {})
            if "urlFilter" in condition and "regexFilter" in condition:
                fail(errors, f"rule {rid} has both urlFilter and regexFilter")
            url_filter = condition.get("urlFilter")
            if url_filter is not None:
                if not url_filter or not url_filter.isascii() or url_filter.startswith("||*"):
                    fail(errors, f"invalid urlFilter in rule {rid}")
            regex = condition.get("regexFilter")
            if regex is not None:
                regex_count += 1
                if not regex or not regex.isascii() or re2_suspicious(regex):
                    fail(errors, f"suspicious regexFilter in rule {rid}")
            included = set(condition.get("resourceTypes", []))
            excluded = set(condition.get("excludedResourceTypes", []))
            if included & excluded:
                fail(errors, f"resource type overlap in rule {rid}")
            if "resourceTypes" in condition and not condition["resourceTypes"]:
                fail(errors, f"empty resourceTypes in rule {rid}")
            if "requestMethods" in condition and "excludedRequestMethods" in condition:
                fail(errors, f"method condition conflict in rule {rid}")
            for prop in ("responseHeaders", "excludedResponseHeaders"):
                if prop not in condition:
                    continue
                header_infos = condition.get(prop)
                if not isinstance(header_infos, list) or not header_infos:
                    fail(errors, f"invalid {prop} condition in rule {rid}")
                    continue
                response_header_condition_count += len(header_infos)
                for header_info in header_infos:
                    header_name = header_info.get("header") if isinstance(header_info, dict) else None
                    values = header_info.get("values", []) if isinstance(header_info, dict) else []
                    excluded_values = header_info.get("excludedValues", []) if isinstance(header_info, dict) else []
                    if not isinstance(header_name, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", header_name):
                        fail(errors, f"invalid response header name in rule {rid}")
                    if values and excluded_values:
                        fail(errors, f"conflicting response header values in rule {rid}")
                    if values and (not isinstance(values, list) or any(not isinstance(value, str) or not value.isascii() for value in values)):
                        fail(errors, f"invalid response header values in rule {rid}")
            action = rule.get("action", {})
            if action.get("type") == "allowAllRequests":
                if not included or included - {"main_frame", "sub_frame"}:
                    fail(errors, f"invalid allowAllRequests types in rule {rid}")
            if action.get("type") == "modifyHeaders":
                modify_count += 1
                if not action.get("requestHeaders") and not action.get("responseHeaders"):
                    fail(errors, f"empty modifyHeaders action in rule {rid}")
                for prop in ("requestHeaders", "responseHeaders"):
                    for header_info in action.get(prop, []) or []:
                        header_name = header_info.get("header")
                        operation = header_info.get("operation")
                        value = header_info.get("value")
                        if not isinstance(header_name, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", header_name):
                            fail(errors, f"invalid modified header name in rule {rid}")
                        if operation not in {"append", "set", "remove"}:
                            fail(errors, f"invalid modified header operation in rule {rid}")
                        if operation in {"append", "set"} and not isinstance(value, str):
                            fail(errors, f"missing modified header value in rule {rid}")
                        if operation == "remove" and "value" in header_info:
                            fail(errors, f"remove header operation has a value in rule {rid}")
            if action.get("type") == "redirect":
                redirect_count += 1
                redirect = action.get("redirect", {})
                extension_path = redirect.get("extensionPath")
                if extension_path:
                    if not extension_path.startswith("/"):
                        fail(errors, f"bad extensionPath in rule {rid}")
                    elif not (ROOT / extension_path[1:]).is_file():
                        fail(errors, f"missing redirect target in rule {rid}")
                    elif extension_path[1:] not in web_resources:
                        fail(errors, f"redirect target is not web-accessible in rule {rid}")
                if redirect.get("transform"):
                    transform_count += 1
    if regex_count > 1000:
        fail(errors, f"{regex_count} regex rules exceed Chrome's regex cap")

    payload_specs = {
        "advanced-css-rules.js": "ultimateBlockerCssRules",
        "advanced-scriptlet-rules.js": "ultimateBlockerScriptletRules",
        "advanced-scriptlet-core-rules.js": "ultimateBlockerScriptletCoreRules",
        "advanced-inline-rules.js": "ultimateBlockerInlineRules",
        "advanced-procedural-rules.js": "ultimateBlockerProceduralRules",
        "advanced-removeparam-rules.js": "ultimateBlockerRemoveparamRules",
    }
    payloads = {}
    for filename, symbol in payload_specs.items():
        path = ROOT / filename
        if not path.is_file():
            fail(errors, f"missing advanced payload {filename}")
            continue
        try:
            payloads[filename] = assignment_payload(path, symbol)
        except Exception as error:
            fail(errors, f"invalid advanced payload {filename}: {error}")
    removeparam_payload = payloads.get("advanced-removeparam-rules.js")
    if isinstance(removeparam_payload, dict):
        for key in ["global", "sites", "regex", "urlskip", "uritransform", "replace", "methodBlock", "csp", "headerBlock", "permissions", "navigationBlock", "networkBlock", "surrogateRedirects", "cookieBlock"]:
            if key not in removeparam_payload:
                fail(errors, f"advanced removeparam payload missing {key}")
        cookie_block = removeparam_payload.get("cookieBlock")
        if not isinstance(cookie_block, dict) or not isinstance(cookie_block.get("entries"), list) or not isinstance(cookie_block.get("exceptions"), list):
            fail(errors, "cookieBlock payload malformed")
        elif not cookie_block["entries"]:
            fail(errors, "cookieBlock payload empty")
        else:
            for entry in cookie_block["entries"] + cookie_block["exceptions"]:
                kinds = sum(1 for key in ("name", "regex", "bare") if entry.get(key) is not None and entry.get(key) is not False)
                if kinds != 1 or not isinstance(entry.get("targetHosts"), list) or not isinstance(entry.get("domains"), list):
                    fail(errors, "cookieBlock entry malformed")
                    break
    scriptlet_entries = payloads.get("advanced-scriptlet-rules.js")
    if isinstance(scriptlet_entries, list):
        library_path = ROOT / "advanced-scriptlets.js"
        if not library_path.is_file():
            fail(errors, "missing advanced-scriptlets.js")
        else:
            library = library_path.read_text()
            supported = set()
            map_start = re.search(r"var\s+scriptletsMap\s*=\s*\{", library)
            end = library.find("};", map_start.end() if map_start else -1)
            if not map_start or end <= map_start.end():
                fail(errors, "advanced-scriptlets.js: missing scriptletsMap")
            else:
                segment = library[map_start.end():end]
                for match in re.finditer(r"(?:^|,)\s*(?:\"([^\"]+)\"|([A-Za-z0-9_$-]+))\s*:", segment):
                    supported.add(match.group(1) or match.group(2))
            used = {item.get("name") for entry in scriptlet_entries for item in entry.get("scriptlets", []) if isinstance(item, dict)}
            missing = sorted(name for name in used if name and name not in supported)
            if missing:
                fail(errors, "advanced-scriptlets.js missing implementations for " + ",".join(missing[:8]))
    core_payload = payloads.get("advanced-scriptlet-core-rules.js")
    if isinstance(core_payload, dict):
        names = core_payload.get("n")
        packed_scriptlets = core_payload.get("s")
        entries = core_payload.get("e")
        exact = core_payload.get("x")
        exact_indexes = core_payload.get("xi")
        entity = core_payload.get("y")
        entity_indexes = core_payload.get("yi")
        if not all(isinstance(value, list) for value in (names, packed_scriptlets, entries, exact, exact_indexes, entity, entity_indexes, core_payload.get("w"))):
            fail(errors, "advanced-scriptlet-core-rules.js missing index arrays")
        else:
            if len(exact) != len(exact_indexes) or len(entity) != len(entity_indexes):
                fail(errors, "advanced-scriptlet-core-rules.js index length mismatch")
            bad_reference = False
            for packed in packed_scriptlets:
                if not isinstance(packed, list) or len(packed) < 2 or not isinstance(packed[0], int) or packed[0] < 0 or packed[0] >= len(names) or not isinstance(packed[1], list):
                    bad_reference = True
                    break
            for entry in entries:
                if not isinstance(entry, dict) or any(not isinstance(index, int) or index < 0 or index >= len(packed_scriptlets) for index in entry.get("s", [])):
                    bad_reference = True
                    break
            if bad_reference:
                fail(errors, "advanced-scriptlet-core-rules.js bad scriptlet reference")

    terms = privacy_terms()
    if terms:
        skipped_dirs = {".git", "cache", "_metadata", "__pycache__"}
        for path in ROOT.rglob("*"):
            if not path.is_file() or any(part in skipped_dirs for part in path.parts):
                continue
            if path.name in {".privacy-exclusions"} or path.suffix in {".zip", ".crx", ".pyc"}:
                continue
            try:
                data = path.read_bytes().lower()
            except OSError:
                continue
            for term in terms:
                if term.encode() in data:
                    fail(errors, f"privacy exclusion term present in {path.relative_to(ROOT)}")
                    break

    report_path = ROOT / "build-report.json"
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text())
            if report.get("networkSelected") != total:
                fail(errors, "build-report networkSelected does not match ruleset total")
        except Exception as error:
            fail(errors, f"invalid build-report.json: {error}")
    print(f"validated {total} DNR rules in {len(rulesets)} rulesets")
    print(f"redirect rules: {redirect_count}; transform redirects: {transform_count}; regex rules: {regex_count}; modifyHeaders rules: {modify_count}; responseHeader conditions: {response_header_condition_count}")
    if errors:
        for message in errors[:100]:
            print("ERROR", message)
        print(f"{len(errors)} validation errors")
        return 1
    print("static validation OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
