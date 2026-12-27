import json
import unittest
from classify_findings import *
class Tests(unittest.TestCase):
    def test_redacted_output(self):
        out=classify_secret_report([{"RuleID":"generic-api-key","File":"src/PRIVATEFILE.ts","Secret":"SECRET-TEXT","StartLine":7,"Fingerprint":"SENSITIVE"}])
        s=json.dumps(out)
        for v in ["PRIVATEFILE","SECRET-TEXT","SENSITIVE","StartLine"]: self.assertNotIn(v,s)
        self.assertEqual(out["classes"][0]["context"],"app_source_context_unverified")
    def test_fixture_not_cleared(self):
        out=classify_secret_report([{"RuleID":"generic-api-key","File":"tests/example.ts"}])
        self.assertTrue(out["all_findings_require_private_validation"])
    def test_rule_injection(self):
        with self.assertRaises(ValueError): classify_secret_report([{"RuleID":"bad\n::warning::"}])
    def test_osv_name_classification(self):
        row=lambda n: {"package":{"name":n,"version":"1.2.3"},"vulnerabilities":[{"id":"GHSA-1111-2222-3333"}]}
        out=classify_osv({"results":[{"packages":[row("x"),row("y"),row("z")]}]},{"dependencies":{"x":"1"},"devDependencies":{"y":"1"}})
        self.assertEqual(len(out["direct_name_candidates"]),2)
        self.assertEqual(out["distinct_advisories_by_name_match"]["other_name_matches"],1)
if __name__=="__main__":unittest.main()
