import unittest
from verify_android_privacy import DOMAINS, inspect

M = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.pocketpalai">
<uses-permission android:name="android.permission.INTERNET"/>
<uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE" android:maxSdkVersion="28"/>
<application android:allowBackup="false" android:debuggable="false"
android:dataExtractionRules="@xml/backup_rules_12_plus" android:fullBackupContent="@xml/backup_rules_legacy"
android:networkSecurityConfig="@xml/network_security_config">
<activity android:name="com.pocketpal.MainActivity" android:exported="true"/>
<service android:name="com.pocketpal.download.DownloadForegroundService" android:exported="false"/>
</application></manifest>"""
EX = "".join(f'<exclude domain="{d}" path="."/>' for d in sorted(DOMAINS))
MODERN = f"<data-extraction-rules><cloud-backup>{EX}</cloud-backup><device-transfer>{EX}</device-transfer></data-extraction-rules>"
LEGACY = f"<full-backup-content>{EX}</full-backup-content>"
NETWORK = """<network-security-config><base-config cleartextTrafficPermitted="false"/>
<domain-config cleartextTrafficPermitted="true"><domain includeSubdomains="false">localhost</domain>
<domain includeSubdomains="false">127.0.0.1</domain><domain includeSubdomains="false">::1</domain>
</domain-config></network-security-config>"""

class PolicyTests(unittest.TestCase):
    def audit(self, manifest=M, modern=MODERN, legacy=LEGACY, network=NETWORK):
        return inspect(manifest, modern, legacy, network)

    def test_expected_config(self):
        self.assertEqual(self.audit()["errors"], [])
        self.assertEqual(len(self.audit()["permissions"]), 2)
        self.assertEqual(len(self.audit()["exported_components_for_review"]), 1)

    def test_backup_enabled(self):
        self.assertTrue(self.audit(manifest=M.replace('allowBackup="false"', 'allowBackup="true"'))["errors"])

    def test_backup_missing(self):
        self.assertTrue(self.audit(manifest=M.replace('android:allowBackup="false"', ''))["errors"])

    def test_debuggable(self):
        self.assertTrue(self.audit(manifest=M.replace('debuggable="false"', 'debuggable="true"'))["errors"])

    def test_sensitive_permission(self):
        self.assertTrue(self.audit(manifest=M.replace("android.permission.INTERNET", "android.permission.READ_SMS"))["errors"])

    def test_legacy_storage_unbounded(self):
        self.assertTrue(self.audit(manifest=M.replace(' android:maxSdkVersion="28"', ''))["errors"])

    def test_exported_service(self):
        self.assertTrue(self.audit(manifest=M.replace('DownloadForegroundService" android:exported="false"', 'DownloadForegroundService" android:exported="true"'))["errors"])

    def test_missing_binding(self):
        self.assertTrue(self.audit(manifest=M.replace('@xml/network_security_config', '@xml/other'))["errors"])

    def test_missing_domain(self):
        self.assertTrue(self.audit(modern=MODERN.replace('<exclude domain="root" path="."/>', ''))["errors"])

    def test_legacy_allow_rule(self):
        self.assertTrue(self.audit(legacy=LEGACY.replace('exclude domain="root"', 'include domain="root"'))["errors"])

    def test_network_default_cleartext(self):
        self.assertTrue(self.audit(network=NETWORK.replace('cleartextTrafficPermitted="false"', 'cleartextTrafficPermitted="true"'))["errors"])

    def test_non_loopback_http(self):
        self.assertTrue(self.audit(network=NETWORK.replace("localhost", "example.com"))["errors"])

    def test_unknown_trust_override(self):
        self.assertTrue(self.audit(network=NETWORK.replace('</domain-config>', '<trust-anchors/></domain-config>'))["errors"])

    def test_exported_third_party_reported(self):
        result = self.audit(manifest=M.replace('</application>', '<receiver android:name="com.vendor.Receiver" android:exported="true"/></application>'))
        self.assertEqual(len(result["exported_components_for_review"]), 2)

if __name__ == "__main__":
    unittest.main()
