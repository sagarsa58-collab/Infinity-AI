import unittest
from verify_android_privacy import DOMAINS, inspect, inspect_variants, resolve_resource_bindings, reconcile_network_xml, parse_network_tree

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

# Representative AAPT2 table and the exact manifest ID format observed in CI.
TABLE = """Binary APK
Package name=com.pocketpalai id=7f
  type xml id=14 entryCount=4
    resource 0x7f140000 xml/backup_rules_12_plus
      () (file) res/-1.xml type=XML
      (v35) (file) res/4B.xml type=XML
    resource 0x7f140001 xml/backup_rules_legacy
      () (file) res/-5.xml type=XML
    resource 0x7f140009 xml/network_security_config
      () (file) res/21.xml type=XML
    resource 0x7f140010 xml/unrelated
      () (file) res/other.xml type=XML
"""
NAMES = ["res/-1.xml", "res/4B.xml", "res/-5.xml", "res/21.xml", "res/other.xml"]
NUMERIC_M = M.replace("@xml/backup_rules_12_plus", "@ref/0x7f140000").replace(
    "@xml/backup_rules_legacy", "@ref/0x7f140001").replace(
    "@xml/network_security_config", "@ref/0x7f140009")


class ResourceBindingTests(unittest.TestCase):
    def resolve(self, manifest=NUMERIC_M, table=TABLE, names=NAMES):
        return resolve_resource_bindings(manifest, table, names)

    def test_shortened_file_paths_with_manifest_ids(self):
        canonical, paths = self.resolve()
        self.assertEqual(paths["dataExtractionRules"], {"": "res/-1.xml", "v35": "res/4B.xml"})
        self.assertEqual(paths["fullBackupContent"], {"": "res/-5.xml"})
        self.assertEqual(paths["networkSecurityConfig"], {"": "res/21.xml"})
        self.assertEqual(inspect(canonical, MODERN, LEGACY, NETWORK)["errors"], [])

    def test_symbolic_manifest_reference_resolves_too(self):
        _, paths = self.resolve(manifest=M)
        self.assertEqual(paths["networkSecurityConfig"], {"": "res/21.xml"})

    def test_swapped_id_rejected_even_if_expected_policy_exists(self):
        with self.assertRaisesRegex(ValueError, "unexpected compiled resource binding"):
            self.resolve(manifest=NUMERIC_M.replace("@ref/0x7f140000", "@ref/0x7f140010"))

    def test_wrong_package_rejected(self):
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous resource-table entry"):
            self.resolve(table=TABLE.replace("Package name=com.pocketpalai", "Package name=other.app"))

    def test_wrong_package_id_rejected(self):
        with self.assertRaisesRegex(ValueError, "does not belong"):
            self.resolve(table=TABLE.replace("id=7f", "id=80"))

    def test_missing_binding_rejected(self):
        with self.assertRaisesRegex(ValueError, "unexpected compiled resource binding"):
            self.resolve(manifest=NUMERIC_M.replace('android:networkSecurityConfig="@ref/0x7f140009"', ""))

    def test_missing_archive_file_rejected(self):
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous compiled APK resource"):
            self.resolve(names=[n for n in NAMES if n != "res/4B.xml"])

    def test_duplicate_archive_file_rejected(self):
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous compiled APK resource"):
            self.resolve(names=NAMES + ["res/-1.xml"])

    def test_duplicate_resource_table_name_rejected(self):
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous resource-table entry"):
            self.resolve(table=TABLE.replace("xml/unrelated", "xml/backup_rules_12_plus"))

    def test_duplicate_resource_table_id_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate or ambiguous resource ID"):
            self.resolve(table=TABLE.replace("0x7f140010", "0x7f140000"))

    def test_resource_alias_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Non-file or unknown resource value"):
            self.resolve(table=TABLE.replace("(file) res/-1.xml type=XML", "(reference) 0x7f140010"))

    def test_missing_default_configuration_rejected(self):
        with self.assertRaisesRegex(ValueError, "Missing default resource configuration"):
            self.resolve(table=TABLE.replace("() (file) res/-1.xml", "(v34) (file) res/-1.xml"))

    def test_duplicate_configuration_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate resource configuration"):
            self.resolve(table=TABLE.replace("(v35) (file) res/4B.xml", "() (file) res/4B.xml"))

    def test_unexpected_value_format_is_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "Non-file or unknown resource value"):
            self.resolve(table=TABLE.replace("(file) res/4B.xml type=XML", "(file) res/4B.xml type=PNG"))

    def test_qualified_names(self):
        _, paths = self.resolve(table=TABLE.replace(" xml/", " com.pocketpalai:xml/"))
        self.assertEqual(paths["networkSecurityConfig"], {"": "res/21.xml"})

    def test_all_configurations_audited(self):
        canonical, _ = self.resolve()
        variants = {
            "dataExtractionRules": {"": MODERN, "v35": MODERN},
            "fullBackupContent": {"": LEGACY},
            "networkSecurityConfig": {"": NETWORK},
        }
        self.assertEqual(inspect_variants(canonical, variants)["errors"], [])
        variants["dataExtractionRules"]["v35"] = MODERN.replace(
            '<exclude domain="root" path="."/>', "")
        errors = inspect_variants(canonical, variants)["errors"]
        self.assertTrue(any("dataExtractionRules (v35)" in e for e in errors))

    def test_insecure_network_variant_rejected(self):
        canonical, _ = self.resolve()
        variants = {
            "dataExtractionRules": {"": MODERN},
            "fullBackupContent": {"": LEGACY},
            "networkSecurityConfig": {"": NETWORK, "v35": NETWORK.replace("localhost", "example.com")},
        }
        errors = inspect_variants(canonical, variants)["errors"]
        self.assertTrue(any("networkSecurityConfig (v35)" in e for e in errors))

# Representative AAPT2 XmlPrinter records from the documented tree
# grammar. The Android runner must still validate a real compiled APK.
NETWORK_TREE = """E: network-security-config (line=2)
  E: base-config (line=3)
   A: cleartextTrafficPermitted=false
  E: domain-config (line=5)
   A: cleartextTrafficPermitted="true" (Raw: "true")
    E: domain (line=6)
     A: includeSubdomains=false
      T: 'localhost'
    E: domain (line=7)
     A: includeSubdomains=false
      T: '127.0.0.1'
    E: domain (line=8)
     A: includeSubdomains=false
      T: '::1'
"""
EMPTY_NETWORK = NETWORK.replace(">localhost<", "><").replace(">127.0.0.1<", "><").replace(">::1<", "><")
WIDE_NETWORK_TREE = "\n".join(
    " " * (2 * (len(line) - len(line.lstrip(" ")))) + line.lstrip(" ")
    for line in NETWORK_TREE.splitlines()
) + "\n"


class CompiledNetworkTests(unittest.TestCase):
    def audit(self, tree=NETWORK_TREE, xml=EMPTY_NETWORK):
        return inspect(M, MODERN, LEGACY, reconcile_network_xml(xml, tree))

    def test_actual_tree_restores_omitted_text(self):
        report = self.audit()
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["cleartext_exceptions"], ["127.0.0.1", "::1", "localhost"])

    def test_preserved_text_also_matches(self):
        self.assertEqual(self.audit(xml=NETWORK)["errors"], [])

    def test_two_space_sdk_printer(self):
        report = self.audit(tree=WIDE_NETWORK_TREE)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["cleartext_exceptions"], ["127.0.0.1", "::1", "localhost"])

    def test_two_space_sdk_remote_domain_fails(self):
        self.assertTrue(self.audit(tree=WIDE_NETWORK_TREE.replace("'localhost'", "'evil.example'"))["errors"])

    def test_two_space_sdk_missing_domain_text_fails(self):
        self.assertTrue(self.audit(tree=WIDE_NETWORK_TREE.replace("            T: 'localhost'\n", ""))["errors"])

    def test_mixed_tree_indentation_fails(self):
        with self.assertRaisesRegex(ValueError, "Unexpected network tree nesting"):
            self.audit(tree=WIDE_NETWORK_TREE.replace("    E: domain-config", "  E: domain-config"))

    def test_two_space_sdk_wrong_attribute_indentation_fails(self):
        with self.assertRaisesRegex(ValueError, "ambiguous network attribute"):
            self.audit(tree=WIDE_NETWORK_TREE.replace("          A: includeSubdomains", "         A: includeSubdomains"))

    def test_two_space_sdk_wrong_text_indentation_fails(self):
        with self.assertRaisesRegex(ValueError, "ambiguous network character data"):
            self.audit(tree=WIDE_NETWORK_TREE.replace("            T: 'localhost'", "           T: 'localhost'"))

    def test_two_space_sdk_decoder_disagreement_fails(self):
        with self.assertRaisesRegex(ValueError, "disagree on character data"):
            self.audit(tree=WIDE_NETWORK_TREE.replace("'localhost'", "'evil.example'"), xml=NETWORK)

    def test_remote_domain_fails_even_when_xml_renderer_omits_text(self):
        self.assertTrue(self.audit(tree=NETWORK_TREE.replace("'localhost'", "'evil.example'"))["errors"])

    def test_missing_text_fails(self):
        self.assertTrue(self.audit(tree=NETWORK_TREE.replace("      T: 'localhost'\n", ""))["errors"])

    def test_duplicate_domain_fails(self):
        self.assertTrue(self.audit(tree=NETWORK_TREE.replace("'localhost'", "'127.0.0.1'"))["errors"])

    def test_disagreeing_text_fails(self):
        with self.assertRaisesRegex(ValueError, "disagree on character data"):
            self.audit(tree=NETWORK_TREE.replace("'localhost'", "'evil.example'"), xml=NETWORK)

    def test_disagreeing_attributes_fail(self):
        with self.assertRaisesRegex(ValueError, "disagree on structure"):
            self.audit(tree=NETWORK_TREE.replace("cleartextTrafficPermitted=false", "cleartextTrafficPermitted=true"))

    def test_raw_typed_value_disagreement_fails(self):
        with self.assertRaisesRegex(ValueError, "ambiguous network attribute"):
            self.audit(tree=NETWORK_TREE.replace('Raw: "true"', 'Raw: "false"'))

    def test_unrecognized_record_fails(self):
        with self.assertRaisesRegex(ValueError, "Unknown AAPT2"):
            self.audit(tree=NETWORK_TREE + "    N: dns=urn:unknown\n")

    def test_disallowed_nested_element_fails(self):
        child = '<trust-anchors/>'
        nested_xml = NETWORK.replace(">localhost</domain>", ">localhost" + child + "</domain>")
        self.assertTrue(inspect(M, MODERN, LEGACY, nested_xml)["errors"])

    def test_extra_base_attribute_fails(self):
        self.assertTrue(inspect(M, MODERN, LEGACY, NETWORK.replace("<base-config ", '<base-config extra="true" '))["errors"])

    def test_wrong_character_data_indentation_fails(self):
        with self.assertRaisesRegex(ValueError, "ambiguous network character data"):
            self.audit(tree=NETWORK_TREE.replace("      T: 'localhost'", "     T: 'localhost'"))

    def test_multiple_text_records_fail(self):
        with self.assertRaisesRegex(ValueError, "ambiguous network character data"):
            self.audit(tree=NETWORK_TREE.replace("      T: 'localhost'", "      T: 'localhost'\n      T: 'evil.example'"))

    def test_empty_tree_fails(self):
        with self.assertRaisesRegex(ValueError, "Empty compiled network tree"):
            parse_network_tree("")


if __name__ == "__main__":
    unittest.main()
