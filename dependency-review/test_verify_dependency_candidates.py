import base64
import hashlib
import io
import json
import tarfile
import unittest
from verify_dependency_candidates import AuditError, verify, urls, strict_json

def fixture(manifest=None, extra=None):
    manifest = manifest or {"name":"example", "version":"1.2.3", "scripts":{"postinstall":"node setup.js"}}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        body = json.dumps(manifest).encode()
        item = tarfile.TarInfo("package/package.json")
        item.size = len(body)
        t.addfile(item, io.BytesIO(body))
        if extra:
            t.addfile(tarfile.TarInfo(extra), io.BytesIO())
    raw = buf.getvalue()
    c = {"name":"example", "version":"1.2.3", "sha1":hashlib.sha1(raw).hexdigest(),
         "integrity":"sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()}
    m = {"name":"example", "version":"1.2.3", "scripts":manifest.get("scripts", {}),
         "dist":{"tarball":urls(c)[1], "shasum":c["sha1"],"integrity":c["integrity"]}}
    return c,m,raw

class AuditTests(unittest.TestCase):
    def test_matching_tarball_and_hook_inventory(self):
        result = verify(*fixture())
        self.assertEqual(result["status"], "integrity_matched")
        self.assertIn("postinstall",result["lifecycle_hooks"])
        self.assertTrue(result["manual_review_required"])

    def test_tampered_bytes_rejected(self):
        c,m,raw = fixture()
        with self.assertRaisesRegex(AuditError,"SHA-512"):
            verify(c,m,raw+b"x")

    def test_mismatching_registry_digest(self):
        c,m,raw = fixture()
        m["dist"]["integrity"]="sha512-other"
        with self.assertRaisesRegex(AuditError,"SHA-512"):
            verify(c,m,raw)

    def test_untrusted_tarball_url(self):
        c,m,raw=fixture()
        m["dist"]["tarball"]="https://example.com/malicious.tgz"
        with self.assertRaisesRegex(AuditError,"URL"):
            verify(c,m,raw)

    def test_bad_package_name(self):
        c,m,raw=fixture()
        c["name"]="../secret"
        with self.assertRaisesRegex(AuditError,"name"):
            verify(c,m,raw)

    def test_manifest_identity_mismatch(self):
        c,m,raw=fixture({"name":"other","version":"1.2.3"})
        with self.assertRaisesRegex(AuditError,"manifest identity"):
            verify(c,m,raw)

    def test_duplicate_manifest_rejected(self):
        c,m,raw=fixture(extra="package/package.json")
        with self.assertRaisesRegex(AuditError,"duplicate package.json"):
            verify(c,m,raw)

    def test_archive_traversal_rejected(self):
        c,m,raw=fixture(extra="package/../outside")
        with self.assertRaisesRegex(AuditError,"path"):
            verify(c,m,raw)

    def test_registry_lifecycle_mismatch(self):
        c,m,raw=fixture()
        m["scripts"]={}
        with self.assertRaisesRegex(AuditError,"Lifecycle"):
            verify(c,m,raw)

    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(AuditError,"Duplicate JSON"):
            strict_json(b'{"dist":1,"dist":2}')

if __name__ == "__main__":
    unittest.main()
