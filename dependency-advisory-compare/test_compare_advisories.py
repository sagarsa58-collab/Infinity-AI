import unittest
from compare_advisories import compare, read_report

def report(versions, status):
    rows = [{"package": {"ecosystem": "npm", "name": n, "version": v},
             "vulnerabilities": [{"id": a} for a in ids]} for n,v,ids in versions]
    return read_report({"results": [{"packages": rows}]}, status)

class Tests(unittest.TestCase):
    def test_fixed_target(self):
        a = report([("axios","1.12.2",["GHSA-a","GHSA-b"])], 1)
        b = report([("axios","1.22.0",[])], 0)
        r = compare(a,b,"axios")
        self.assertEqual(r["target_advisories_removed"], ["GHSA-a","GHSA-b"])
        self.assertEqual(r["pairs_added"], 0)
    def test_same_advisory_on_other_version_is_not_fixed(self):
        a = report([("axios","1.12.2",["GHSA-a"])],1)
        b = report([("axios","1.22.0",[]),("axios","1.12.2",["GHSA-a"])],1)
        self.assertEqual(compare(a,b,"axios")["target_advisories_removed"],[])
    def test_new_transitive_advisory_is_visible(self):
        a = report([("axios","1.12.2",["GHSA-a"])],1)
        b = report([("axios","1.22.0",[]),("follow-redirects","1.0.0",["GHSA-b"])],1)
        self.assertEqual(compare(a,b,"axios")["added_pairs"],[["follow-redirects","GHSA-b"]])
    def test_missing_coverage_fails(self):
        with self.assertRaises(ValueError): read_report({"results":[{"packages":[]}]},0)
    def test_scanner_error_fails(self):
        with self.assertRaises(ValueError): report([("axios","1.22.0",[])],2)
    def test_inconsistent_status_fails(self):
        with self.assertRaises(ValueError): report([("axios","1.22.0",["GHSA-a"])],0)
    def test_missing_target_fails(self):
        a=report([("axios","1.12.2",["GHSA-a"])],1)
        b=report([("zod","1.0.0",[])],0)
        with self.assertRaises(ValueError): compare(a,b,"axios")
    def test_bad_identifier_fails(self):
        with self.assertRaises(ValueError): report([("axios","1.22.0",["<bad>"])],1)

if __name__ == "__main__": unittest.main()
