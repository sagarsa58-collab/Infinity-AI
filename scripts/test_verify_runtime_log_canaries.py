import base64
import unittest
from verify_runtime_log_canaries import CASES, TAG, fence, new_manifest, verify


class RuntimeLogCanaryTests(unittest.TestCase):
    def setUp(self):
        self.apk = "a" * 64
        self.m = new_manifest(self.apk)
        self.obs = {c: "observed" for c in CASES}
        self.lines = [line for c in CASES for line in (
            f"01-01 00:00:00.000  100  100 I {TAG}: {fence(self.m['session'], c, 'BEGIN')}",
            "01-01 00:00:00.100  200  300 I App: synthetic operation completed",
            f"01-01 00:00:01.000  100  100 I {TAG}: {fence(self.m['session'], c, 'END')}")]

    def check(self, lines=None, apk=None, obs=None):
        return verify(self.m, self.apk if apk is None else apk,
                      self.obs if obs is None else obs, "\n".join(self.lines if lines is None else lines))

    def test_no_match_is_not_clearance(self):
        r = self.check()
        self.assertEqual(r["screening_result"], "no_match_in_supplied_capture")
        self.assertFalse(r["release_clearance"])

    def test_plain_fragment_and_encodings_are_detected_outside_case_windows(self):
        token = self.m["canaries"]["prompt"]
        variants = (token, token.upper(), token[4:20], base64.b64encode(token.encode()).decode(),
                    token.encode().hex(), "".join(f"%{b:02x}" for b in token.encode()),
                    "".join(f"\\u{b:04x}" for b in token.encode()))
        for variant in variants:
            with self.subTest(encoding=variants.index(variant)):
                r = self.check(self.lines + ["I other_tag: " + variant])
                self.assertEqual(r["screening_result"], "match")
                self.assertEqual(r["cases_with_canary_match"], ["prompt"])
                self.assertNotIn(token, str(r))

    def test_identity_mismatch(self):
        self.assertEqual(self.check(apk="b"*64)["screening_result"], "inconclusive")

    def test_skipped_case(self):
        self.assertEqual(self.check(obs={**self.obs, "cancel":"skipped"})["screening_result"], "inconclusive")

    def test_missing_duplicate_out_of_order_empty_windows(self):
        variants = [self.lines[1:], self.lines + [self.lines[0]], self.lines[3:6] + self.lines[:3] + self.lines[6:], self.lines[:1] + self.lines[2:]]
        for lines in variants:
            with self.subTest(length=len(lines)):
                self.assertEqual(self.check(lines)["screening_result"], "inconclusive")

    def test_log_loss(self):
        for line in ("logcat: Unexpected EOF", "logd: dropped 4 lines", "I chatty: suppressed 8 lines", "bad\ufffd"):
            with self.subTest(line=line):
                self.assertEqual(self.check(self.lines + [line])["screening_result"], "inconclusive")

    def test_duplicate_canaries_rejected(self):
        self.m["canaries"]["error"] = self.m["canaries"]["cancel"]
        with self.assertRaises(ValueError):
            self.check()

    def test_match_precedes_inconclusive(self):
        r = self.check([self.m["canaries"]["error"]], obs={})
        self.assertEqual(r["screening_result"], "match")
        self.assertTrue(r["evidence_issues"])

if __name__ == "__main__":
    unittest.main()
