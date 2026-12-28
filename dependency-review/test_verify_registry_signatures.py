from datetime import datetime, timezone
import base64
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify_registry_signatures import AuditError, fingerprint, verify_signature


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        private = root / "private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-out", str(private)],
                       check=True, capture_output=True)
        der = subprocess.check_output(["openssl", "pkey", "-in", str(private),
                                       "-pubout", "-outform", "DER"])
        cls.candidate = {"name": "example", "version": "1.2.3", "integrity": "sha512-synthetic"}
        msg = b"example@1.2.3:sha512-synthetic"
        sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(private)], input=msg)
        cls.key = {"keyid": fingerprint(der), "key": base64.b64encode(der).decode(),
                   "keytype": "ecdsa-sha2-nistp256", "scheme": "ecdsa-sha2-nistp256", "expires": None}
        cls.signature = {"keyid": cls.key["keyid"], "sig": base64.b64encode(sig).decode()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, candidate=None, signature=None, keys=None):
        candidate = candidate or self.candidate
        metadata = {"name": candidate["name"], "version": candidate["version"],
                    "dist": {"integrity": candidate["integrity"],
                             "signatures": [signature or self.signature]}}
        return verify_signature(candidate, metadata, keys if keys is not None else [self.key],
                                datetime(2026, 12, 28, tzinfo=timezone.utc))

    def test_good_signature(self):
        self.assertEqual(self.check(), [self.key["keyid"]])

    def test_changed_identity_rejected(self):
        with self.assertRaisesRegex(AuditError, "signature verification failed"):
            self.check(candidate={**self.candidate, "version": "1.2.4"})

    def test_expired_key_rejected(self):
        with self.assertRaisesRegex(AuditError, "No valid"):
            self.check(keys=[{**self.key, "expires": "2020-01-01T00:00:00Z"}])

    def test_wrong_key_id_rejected(self):
        with self.assertRaisesRegex(AuditError, "fingerprint differs"):
            self.check(keys=[{**self.key, "keyid": "SHA256:other"}],
                       signature={**self.signature, "keyid": "SHA256:other"})

    def test_duplicate_key_rejected(self):
        with self.assertRaisesRegex(AuditError, "Ambiguous"):
            self.check(keys=[self.key, self.key])

    def test_wrong_scheme_rejected(self):
        with self.assertRaisesRegex(AuditError, "Unsupported"):
            self.check(keys=[{**self.key, "scheme": "unrecognised"}])

    def test_official_npm_active_key_fingerprint(self):
        # Public key returned by registry.npmjs.org/-/npm/v1/keys.
        key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g=="
        self.assertEqual(fingerprint(base64.b64decode(key)), "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U")

    def test_malformed_der_fails(self):
        with self.assertRaisesRegex(AuditError, "DER"):
            fingerprint(b"not a key")


if __name__ == "__main__":
    unittest.main()
