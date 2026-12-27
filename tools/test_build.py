#!/usr/bin/env python3
"""Fast compiler unit tests for Chrome-specific DNR edge cases."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402


def removeparam_rule(param: str, excluded_targets=None, excluded_initiators=None):
    condition = {"urlFilter": "*", "resourceTypes": ["main_frame"]}
    if excluded_targets:
        condition["excludedRequestDomains"] = excluded_targets
    if excluded_initiators:
        condition["excludedInitiatorDomains"] = excluded_initiators
    return {
        "priority": 2,
        "action": {"type": "redirect", "redirect": {"transform": {"queryTransform": {"removeParams": [param]}}}},
        "condition": condition,
    }


class BuildTests(unittest.TestCase):
    def test_large_bounded_regex_is_rejected(self):
        self.assertTrue(build.re2_unsupported(r"x{200,1300}"))
        self.assertTrue(build.re2_unsupported(r"(?=x)"))
        self.assertTrue(build.re2_unsupported(r"(x)\1"))
        self.assertFalse(build.re2_unsupported(r"(?:abc|def){1,20}"))

    def test_partial_positive_domains_are_kept(self):
        self.assertEqual(
            build.split_domain_option("example.com|entity.*"),
            (["example.com"], []),
        )
        self.assertIsNone(build.split_domain_option("entity.*"))
        self.assertIsNone(build.split_domain_option("example.com|~entity.*"))
        self.assertIsNone(build.split_domain_option("example.com|entity.*", allow_partial_positive=False))

    def test_global_removeparam_synthesis_preserves_exceptions(self):
        rules = [
            removeparam_rule("a"),
            removeparam_rule("b", excluded_targets=["target.example"]),
            removeparam_rule("c", excluded_initiators=["initiator.example"]),
        ]
        out = build.synthesize_global_removeparam_rules(rules)
        base = next(rule for rule in out if rule["priority"] == 10)
        self.assertEqual(base["action"]["redirect"]["transform"]["queryTransform"]["removeParams"], ["a", "b", "c"])
        self.assertEqual(base["condition"]["excludedRequestDomains"], ["target.example"])
        self.assertEqual(base["condition"]["excludedInitiatorDomains"], ["initiator.example"])
        target = next(rule for rule in out if rule["condition"].get("requestDomains") == ["target.example"])
        self.assertEqual(target["action"]["redirect"]["transform"]["queryTransform"]["removeParams"], ["a", "c"])
        initiator = next(rule for rule in out if rule["condition"].get("initiatorDomains") == ["initiator.example"])
        self.assertEqual(initiator["action"]["redirect"]["transform"]["queryTransform"]["removeParams"], ["a", "b"])

    def test_exact_removeparam_rules_merge_when_conditions_match(self):
        rules = [removeparam_rule("a"), removeparam_rule("b")]
        out = build.merge_removeparam_rules(rules)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["action"]["redirect"]["transform"]["queryTransform"]["removeParams"], ["a", "b"])

    def test_domain_scoped_star_rules_compile_but_global_star_does_not(self):
        opts = build.parse_dnr_options("script,3p,domain=example.com")
        self.assertEqual(build.normalize_url_pattern("*", opts), "*")
        with self.assertRaises(Exception):
            build.normalize_url_pattern("*", build.parse_dnr_options("script,3p"))
        rule = build.network_rule_to_dnr("*$script,3p,domain=example.com", "test")
        self.assertEqual(rule["condition"]["urlFilter"], "*")
        self.assertEqual(rule["condition"]["initiatorDomains"], ["example.com"])
        self.assertEqual(rule["condition"]["domainType"], "thirdParty")
        self.assertEqual(rule["condition"]["resourceTypes"], ["script"])

    def test_cookie_rules_compile_exact_regex_and_exceptions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "list.txt").write_text("\n".join([
                "$cookie=__obref",
                "$cookie=/^adb/,domain=example.com",
                "@@||example.com^$cookie=__obref",
                "$cookie=_awl;maxAge=30,domain=example.com",
            ]))
            compiled = build.compile_cookie_rules(root, ["list.txt"])
            self.assertEqual(len(compiled["entries"]), 2)
            self.assertEqual(len(compiled["exceptions"]), 1)
            self.assertEqual(compiled["entries"][0]["name"], "__obref")
            self.assertEqual(compiled["entries"][1]["regex"], "^adb")
            self.assertEqual(compiled["entries"][1]["domains"], ["example.com"])
            self.assertEqual(compiled["exceptions"][0]["targetHosts"], ["example.com"])

    def test_response_header_rules_compile_to_chrome_header_conditions(self):
        self.assertEqual(build.regex_header_pattern("/^GL_UI4=/"), "GL_UI4=*")
        self.assertEqual(build.regex_header_pattern("/^x-target-domain$/"), "x-target-domain")
        self.assertEqual(build.regex_header_pattern("/^[0-9a-f]{32}$/"), "?" * 32)
        rule = build.network_rule_to_dnr("||workers.dev^$header=x-target-domain:pagead2.googlesyndication.com", "test")
        self.assertEqual(rule["condition"]["responseHeaders"], [{
            "header": "x-target-domain",
            "values": ["pagead2.googlesyndication.com"],
        }])
        presence = build.network_rule_to_dnr("||example.com^$script,header=popads-node", "test")
        self.assertEqual(presence["condition"]["responseHeaders"], [{"header": "popads-node"}])

    def test_removeheader_and_responseheader_document_rules_compile(self):
        rule = build.network_rule_to_dnr("||go.example^$removeheader=location", "test")
        self.assertEqual(rule["action"]["type"], "modifyHeaders")
        self.assertEqual(rule["action"]["responseHeaders"], [{"header": "location", "operation": "remove"}])
        self.assertEqual(rule["condition"]["resourceTypes"], ["main_frame", "sub_frame"])
        rules, stats = build.compile_responseheader_removals([("test", "example.com##^responseheader(location)\n")])
        self.assertEqual(stats["entries"], 1)
        self.assertEqual(rules[0]["condition"]["requestDomains"], ["example.com"])
        self.assertEqual(rules[0]["action"]["responseHeaders"], [{"header": "location", "operation": "remove"}])

    def test_csp_rules_compile_to_network_header_injection(self):
        rule = build.network_rule_to_dnr("||example.com^$csp=script-src 'none'", "test")
        self.assertEqual(rule["action"], {
            "type": "modifyHeaders",
            "responseHeaders": [{"header": "content-security-policy", "operation": "append", "value": "script-src 'none'"}],
        })
        self.assertEqual(rule["condition"]["resourceTypes"], ["main_frame", "sub_frame"])
        exception = build.network_rule_to_dnr("@@||example.com^$csp=script-src 'none'", "test")
        self.assertEqual(exception["action"], {"type": "allow"})
        self.assertEqual(exception["priority"], 1)
        self.assertEqual(exception["condition"]["resourceTypes"], ["main_frame", "sub_frame"])

    def test_fixed_shape_header_regexes_and_privacy_header_rules(self):
        self.assertEqual(build.regex_header_patterns(r"/^W\/\"[0-9a-f]{4}\"$/"), ['W/"????"'])
        self.assertEqual(build.regex_header_patterns(r"/^2\.\d (apache|nginx)$/"), ["2.? apache", "2.? nginx"])
        privacy = build.compile_privacy_header_rules()
        self.assertEqual(len(privacy), 3)
        self.assertEqual(privacy[0]["action"]["requestHeaders"], [{"header": "attribution-reporting-eligible", "operation": "remove"}])
        self.assertIn("main_frame", privacy[0]["condition"]["resourceTypes"])

    def test_request_removeheader_uses_all_resource_types(self):
        rule = build.network_rule_to_dnr("||example.com^$removeheader=request:user-agent", "test")
        self.assertEqual(rule["action"]["requestHeaders"], [{"header": "user-agent", "operation": "remove"}])
        self.assertIn("main_frame", rule["condition"]["resourceTypes"])
        self.assertIn("script", rule["condition"]["resourceTypes"])


if __name__ == "__main__":
    unittest.main()
