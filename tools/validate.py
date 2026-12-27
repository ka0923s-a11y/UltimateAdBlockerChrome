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
            action = rule.get("action", {})
            if action.get("type") == "allowAllRequests":
                if not included or included - {"main_frame", "sub_frame"}:
                    fail(errors, f"invalid allowAllRequests types in rule {rid}")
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

    report_path = ROOT / "build-report.json"
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text())
            if report.get("networkSelected") != total:
                fail(errors, "build-report networkSelected does not match ruleset total")
        except Exception as error:
            fail(errors, f"invalid build-report.json: {error}")
    print(f"validated {total} DNR rules in {len(rulesets)} rulesets")
    print(f"redirect rules: {redirect_count}; transform redirects: {transform_count}; regex rules: {regex_count}")
    if errors:
        for message in errors[:100]:
            print("ERROR", message)
        print(f"{len(errors)} validation errors")
        return 1
    print("static validation OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
