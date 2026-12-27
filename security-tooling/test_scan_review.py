import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile
from scan_review import *

class ReviewTests(unittest.TestCase):
    def test_asset_valid(self):
        self.assertEqual(validate_asset({"tag_name":"v1","assets":[{"name":"x","digest":"sha256:"+"a"*64,"size":12}]}, "v1", "x"), ("a"*64, 12))
    def test_asset_missing_digest(self):
        with self.assertRaises(ValueError):
            validate_asset({"tag_name":"v1","assets":[{"name":"x","size":12}]}, "v1", "x")
    def test_asset_wrong_tag(self):
        with self.assertRaises(ValueError):
            validate_asset({"tag_name":"v2","assets":[]}, "v1", "x")
    def test_tampered_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x";p.write_bytes(b"bad")
            with self.assertRaises(ValueError): check_file(p,"a"*64,3)
    def test_osv_clean(self):
        self.assertEqual(osv_summary({"results":[{"packages":[{"package":{"name":"x"}}]}]},0)["packages_reported"],1)
    def test_osv_findings(self):
        self.assertEqual(osv_summary({"results":[{"packages":[{"vulnerabilities":[{"id":"CVE-2026-1000"}]}]}]},1)["distinct_advisories"],1)
    def test_osv_empty(self):
        with self.assertRaises(ValueError): osv_summary({"results":[]},0)
    def test_osv_inconsistent(self):
        with self.assertRaises(ValueError): osv_summary({"results":[{"packages":[{"vulnerabilities":[{"id":"CVE-2026-1000"}]}]}]},0)
    def test_osv_error(self):
        with self.assertRaises(ValueError): osv_summary({"results":[]},127)
    def test_gitleaks_redaction(self):
        self.assertEqual(gitleaks_summary([{"Secret":"example sensitive text","Match":"example sensitive text"}],23),{"potential_findings":1,"requires_private_triage":True})
    def test_gitleaks_error(self):
        with self.assertRaises(ValueError): gitleaks_summary([],1)
    def test_gitleaks_inconsistent(self):
        with self.assertRaises(ValueError): gitleaks_summary([],23)
    def test_mobsf_wrong_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x.apk";p.write_bytes(b"fake")
            with self.assertRaises(ValueError): mobsf_summary({"package_name":"com.pocketpalai","sha256":"0"*64},p)
    def test_mobsf_valid_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x.apk";p.write_bytes(b"fake")
            self.assertTrue(mobsf_summary({"package_name":"com.pocketpalai","sha256":sha(p),"permissions":{},"code_analysis":{}},p)["static_scan_completed"])
    def test_apk_wrong_archive_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x.zip";p.write_bytes(b"fake")
            with self.assertRaises(ValueError): extract_apk(p,Path(d)/"x.apk")
    def test_apk_multiple_candidates(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x.zip"
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("a.apk",b"x");z.writestr("b.apk",b"y")
            with patch("scan_review.BASELINE_ARCHIVE_SHA",sha(p)):
                with self.assertRaises(ValueError): extract_apk(p,Path(d)/"x.apk")

if __name__ == "__main__": unittest.main()
