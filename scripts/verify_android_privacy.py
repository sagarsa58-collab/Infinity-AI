#!/usr/bin/env python3
"""Inspect a built APK, not merely the source manifest. CI evidence only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

ANDROID = "{http://schemas.android.com/apk/res/android}"
DOMAINS = {
    "root", "file", "database", "sharedpref", "external",
    "device_root", "device_file", "device_database", "device_sharedpref",
}
# These capabilities are outside the current personal chat/voice/model scope.
SENSITIVE = {
    "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_SMS",
    "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "CALL_PHONE", "PROCESS_OUTGOING_CALLS", "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "MANAGE_EXTERNAL_STORAGE",
    "QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES", "INSTALL_PACKAGES",
    "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "READ_CALENDAR",
    "WRITE_CALENDAR", "PACKAGE_USAGE_STATS", "BODY_SENSORS",
    "BODY_SENSORS_BACKGROUND", "RECORD_BACKGROUND_AUDIO",
}
EXPECTED_PACKAGE = "com.pocketpalai"  # Separate Infinity-AI ID migration is pending.
RESOURCES = {
    "dataExtractionRules": "backup_rules_12_plus",
    "fullBackupContent": "backup_rules_legacy",
    "networkSecurityConfig": "network_security_config",
}

def attr(element, name):
    return element.get(ANDROID + name)

def inspect(manifest_text, modern_text, legacy_text, network_text):
    """Return a JSON-serializable inventory and validation errors."""
    m, modern, legacy, network = map(
        ET.fromstring, (manifest_text, modern_text, legacy_text, network_text)
    )
    errors = []
    a = m.find("application")
    if m.tag != "manifest" or a is None:
        raise ValueError("APK manifest is missing the application element")
    if m.get("package") != EXPECTED_PACKAGE:
        errors.append("Unexpected application identifier")
    if attr(a, "allowBackup") != "false":
        errors.append("Automatic backup is not explicitly disabled")
    if attr(a, "debuggable") not in (None, "false"):
        errors.append("Production APK is debuggable")
    if attr(a, "testOnly") not in (None, "false"):
        errors.append("Production APK is test-only")
    if attr(a, "usesCleartextTraffic") not in (None, "false"):
        errors.append("Manifest explicitly allows cleartext traffic")
    for key, name in RESOURCES.items():
        if attr(a, key) != "@xml/" + name:
            errors.append("Absent or unexpected resource binding: " + key)

    permissions = []
    for node in m:
        if node.tag.startswith("uses-permission"):
            name = attr(node, "name")
            if not name:
                errors.append("Permission without a name")
                continue
            permissions.append({"name": name, "max_sdk": attr(node, "maxSdkVersion")})
            if name.startswith("android.permission.") and name.split(".")[-1] in SENSITIVE:
                errors.append("Out-of-scope sensitive permission: " + name)
            if name in {"android.permission.READ_EXTERNAL_STORAGE",
                        "android.permission.WRITE_EXTERNAL_STORAGE"}:
                limit = attr(node, "maxSdkVersion")
                if limit is None or not limit.isdecimal() or int(limit) > 28:
                    errors.append("Legacy storage permission exceeds SDK 28: " + name)
    exported = []
    for node in a:
        if node.tag not in {"activity", "activity-alias", "service", "receiver", "provider"}:
            continue
        flag = attr(node, "exported")
        inferred = flag is None and node.find("intent-filter") is not None
        # Providers have changed default export behavior across Android versions.
        if flag == "true" or inferred or (node.tag == "provider" and flag is None):
            name = attr(node, "name") or "(unnamed)"
            permission = attr(node, "permission") or attr(a, "permission")
            exported.append({"type": node.tag, "name": name,
                             "permission": permission, "inferred": flag is None,
                             "read_permission": attr(node, "readPermission"),
                             "write_permission": attr(node, "writePermission")})
            if name.startswith(".") or name.startswith("com.pocketpal."):
                if name not in {".MainActivity", "com.pocketpal.MainActivity"}:
                    errors.append("Unexpected exported first-party component: " + name)

    def check_exclusions(node, label):
        if node is None or set(node.attrib) - {"disableIfNoEncryptionCapabilities"}:
            errors.append("Missing or unexpected rules section: " + label)
            return
        domains = set()
        for child in node:
            if child.tag != "exclude" or child.get("path") != "." or child.get("domain") not in DOMAINS:
                errors.append("Unexpected backup rule in " + label)
            else:
                domains.add(child.get("domain"))
        if domains != DOMAINS:
            errors.append("Incomplete backup exclusions: " + label)

    if modern.tag != "data-extraction-rules" or sorted(x.tag for x in modern) != ["cloud-backup", "device-transfer"]:
        errors.append("Unexpected modern backup policy structure")
    check_exclusions(modern.find("cloud-backup"), "cloud-backup")
    check_exclusions(modern.find("device-transfer"), "device-transfer")
    if legacy.tag != "full-backup-content":
        errors.append("Unexpected legacy backup policy structure")
    check_exclusions(legacy, "legacy backup")

    base = network.find("base-config")
    exceptions = network.findall("domain-config")
    if network.tag != "network-security-config" or network.attrib or base is None or base.attrib != {"cleartextTrafficPermitted": "false"}:
        errors.append("Default cleartext traffic is not denied")
    if sorted(x.tag for x in network) != ["base-config", "domain-config"] or len(exceptions) != 1:
        errors.append("Unexpected network policy structure")
    if base is not None and (len(base) or (base.text or "").strip()):
        errors.append("Unexpected base trust configuration")
    loopbacks = set()
    for exception in exceptions:
        if exception.attrib != {"cleartextTrafficPermitted": "true"}:
            errors.append("Unexpected network exception configuration")
        for domain in exception:
            name = (domain.text or "").strip()
            if (domain.tag != "domain" or domain.attrib != {"includeSubdomains": "false"}
                    or len(domain) or name not in {"localhost", "127.0.0.1", "::1"}
                    or name in loopbacks):
                errors.append("Unexpected cleartext or trust exception: " + name)
            else:
                loopbacks.add(name)
    if any((node.tail or "").strip() or (node.tag != "domain" and (node.text or "").strip()) for node in network.iter()):
        errors.append("Unexpected text outside a network domain")
    if loopbacks != {"localhost", "127.0.0.1", "::1"}:
        errors.append("Loopback network exceptions differ from policy")

    return {"package": m.get("package"), "allow_backup": attr(a, "allowBackup"),
            "debuggable": attr(a, "debuggable") or "false (default)",
            "permissions": sorted(permissions, key=lambda x: x["name"]),
            "exported_components_for_review": exported,
            "cleartext_exceptions": sorted(loopbacks), "errors": errors}

def sdk_tool(name, folder):
    found = shutil.which(name)
    if found:
        return found
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
    if not sdk:
        raise RuntimeError("Android SDK location not found")
    choices = sorted(Path(sdk, folder).glob("*/bin/" + name) if folder == "cmdline-tools"
                     else Path(sdk, folder).glob("*/" + name), reverse=True)
    if not choices:
        raise RuntimeError("Missing Android SDK tool: " + name)
    return str(choices[0])

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          timeout=180).stdout

# AAPT2 can shorten compiled file names, so the ZIP path is not a
# trustworthy way to identify the policy referenced by AndroidManifest.xml.
# Resolve manifest IDs through the APK's own resource table, requiring the
# expected package, type, resource name and every configuration's file.
PACKAGE_LINE = re.compile(r"^\s*Package name=(\S+) id=(?:0x)?([0-9a-fA-F]+)\s*$")
RESOURCE_LINE = re.compile(
    r"^(\s*)(?:spec )?resource (0x[0-9a-fA-F]{8}) (\S+)(?:\s+.*)?$"
)
FILE_VALUE = re.compile(
    r"^\(([^)]*)\)\s+\(file\)\s+(res/[A-Za-z0-9_.\-/]+\.xml)(?:\s+type=XML)?$"
)
NUMERIC_REF = re.compile(r"^@(?:ref/)?(0x[0-9a-fA-F]{8})$")


def parse_resource_table(dump):
    """Read package-scoped entries and their value lines from aapt2 dump."""
    entries = []
    package = None
    current = None
    for line in dump.splitlines():
        pkg = PACKAGE_LINE.match(line)
        if pkg:
            package = (pkg.group(1), int(pkg.group(2), 16))
            current = None
            continue
        match = RESOURCE_LINE.match(line)
        if match:
            current = {
                "package": package, "id": int(match.group(2), 16),
                "name": match.group(3), "indent": len(match.group(1)),
                "values": [],
            }
            entries.append(current)
            continue
        if current is not None and line.strip():
            if len(line) - len(line.lstrip()) > current["indent"]:
                current["values"].append(line.strip())
            else:
                current = None
    return entries


def resolve_resource_bindings(manifest_text, table_dump, archive_names):
    """Validate actual manifest references and all mapped ZIP file paths.

    Returns a canonical manifest plus a mapping of attribute to configuration
    and path. Reject missing, aliased, ambiguous or non-XML resources.
    """
    manifest = ET.fromstring(manifest_text)
    application = manifest.find("application")
    if manifest.tag != "manifest" or application is None or manifest.get("package") != EXPECTED_PACKAGE:
        raise ValueError("Unexpected package or missing application in compiled manifest")
    entries = parse_resource_table(table_dump)
    paths = {}
    for key, name in RESOURCES.items():
        binding = attr(application, key)
        logical = "xml/" + name
        candidates = [
            e for e in entries
            if e["package"] is not None and e["package"][0] == EXPECTED_PACKAGE
            and e["name"] in (logical, EXPECTED_PACKAGE + ":" + logical)
        ]
        if len(candidates) != 1:
            raise ValueError("Missing or ambiguous resource-table entry: " + logical)
        entry = candidates[0]
        if entry["id"] >> 24 != entry["package"][1]:
            raise ValueError("Resource ID does not belong to expected package: " + logical)
        if sum(e["id"] == entry["id"] for e in entries) != 1:
            raise ValueError("Duplicate or ambiguous resource ID: " + logical)
        ref = NUMERIC_REF.fullmatch(binding or "")
        if binding not in ("@" + logical, "@" + EXPECTED_PACKAGE + ":" + logical):
            if ref is None or int(ref.group(1), 16) != entry["id"]:
                raise ValueError("Absent or unexpected compiled resource binding: " + key)
        variants = {}
        for value in entry["values"]:
            match = FILE_VALUE.fullmatch(value)
            if not match:
                raise ValueError("Non-file or unknown resource value for " + logical + ": " + value)
            config, path = match.groups()
            if config in variants:
                raise ValueError("Duplicate resource configuration for " + logical)
            if ".." in Path(path).parts or archive_names.count(path) != 1:
                raise ValueError("Missing or ambiguous compiled APK resource: " + path)
            variants[config] = path
        if "" not in variants:
            raise ValueError("Missing default resource configuration: " + logical)
        paths[key] = variants
        # Canonicalize only after proving the original ID/name and file mapping.
        application.set(ANDROID + key, "@" + logical)
    return ET.tostring(manifest, encoding="unicode"), paths


def decode_resource(analyzer, apk, path):
    try:
        return run(analyzer, "resources", "xml", "--file", "/" + path, str(apk))
    except subprocess.CalledProcessError:
        return run(analyzer, "resources", "xml", "--file", path, str(apk))



# apkanalyzer's XML renderer can omit CDATA/text from a compiled XML
# resource (observed in CI 52078064058). AAPT2's independent xmltree
# renderer includes character-data records, unlike a string-pool dump
# which cannot establish which element actually contains a string.
# AOSP tools/aapt2/Debug.cpp XmlPrinter defines E:, A:, T: and nesting.
# Only the small, namespace-free network policy grammar is accepted.
TREE_ELEMENT = re.compile(r"E: ([A-Za-z][A-Za-z0-9-]*) \(line=\d+\)")
TREE_ATTR = re.compile(
    r'A: ([A-Za-z][A-Za-z0-9-]*)(?:\(0x[0-9a-fA-F]{8}\))?='
    r'(?:"(true|false)"|(true|false))(?: \(Raw: "(true|false)"\))?'
)
TREE_TEXT = re.compile(r"T: '([A-Za-z0-9.:_-]+)'")

def parse_network_tree(dump):
    """Decode every AAPT2 tree record; unknown formats fail closed."""
    root = None
    stack = []
    seen_content = set()
    # Android 15/16 Printer.cpp emits two spaces per Indent(), while
    # Android 17 emits one. XmlPrinter uses two Indent() calls for child
    # elements/text and one for attributes. Choose a single width from
    # the first root child and require it throughout the document.
    width = None
    for line in dump.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        record = line[indent:]
        element = TREE_ELEMENT.fullmatch(record)
        if element:
            while stack and stack[-1][0] >= indent:
                stack.pop()
            node = ET.Element(element.group(1))
            if not stack:
                if root is not None or indent != 0:
                    raise ValueError("Unexpected network tree root")
                root = node
            else:
                parent_indent, parent = stack[-1]
                if width is None and parent is root and indent in (2, 4):
                    width = indent // 2
                if width is None or indent != parent_indent + 2 * width or parent.text:
                    raise ValueError(
                        f"Unexpected network tree nesting (parent indent={parent_indent}, "
                        f"child indent={indent}, indent width={width})"
                    )
                parent.append(node)
                seen_content.add(parent)
            stack.append((indent, node))
            continue
        if not stack:
            raise ValueError("Network tree record outside an element")
        parent_indent, node = stack[-1]
        attribute = TREE_ATTR.fullmatch(record)
        content = TREE_TEXT.fullmatch(record)
        if attribute:
            name, quoted, typed, raw = attribute.groups()
            value = quoted or typed
            if (width is None or indent != parent_indent + width or node in seen_content
                    or name in node.attrib or (raw is not None and raw != value)):
                raise ValueError("Unexpected or ambiguous network attribute")
            node.set(name, value)
        elif content:
            if (width is None or indent != parent_indent + 2 * width
                    or node in seen_content or node.tag != "domain"):
                raise ValueError("Unexpected or ambiguous network character data")
            node.text = content.group(1)
            seen_content.add(node)
        else:
            raise ValueError("Unknown AAPT2 network tree record: " + record[:120])
    if root is None:
        raise ValueError("Empty compiled network tree")
    return root


def reconcile_network_xml(analyzer_xml, tree_dump):
    """Check both decoders agree on structure and attributes.

    Only missing element text may be recovered from the actual compiled
    AAPT2 tree. Conflicting text or unexpected nodes never pass.
    """
    baseline = ET.fromstring(analyzer_xml)
    tree = parse_network_tree(tree_dump)

    def compare(a, b):
        if a.tag != b.tag or a.attrib != b.attrib or len(a) != len(b):
            raise ValueError("Compiled network decoders disagree on structure or attributes")
        if (a.tail or "").strip():
            raise ValueError("Unexpected network text between elements")
        if (a.text or "").strip() and (a.text or "").strip() != (b.text or "").strip():
            raise ValueError("Compiled network decoders disagree on character data")
        for child_a, child_b in zip(a, b):
            compare(child_a, child_b)

    compare(baseline, tree)
    return ET.tostring(tree, encoding="unicode")


def decode_policy_resource(analyzer, aapt2, apk, key, path):
    xml = decode_resource(analyzer, apk, path)
    if key == "networkSecurityConfig":
        dump = run(aapt2, "dump", "xmltree", "--file", path, str(apk))
        return reconcile_network_xml(xml, dump)
    return xml

def inspect_variants(manifest_text, variants):
    """Audit all configurations, not just the default resource values."""
    keys = list(RESOURCES)
    defaults = [variants[key][""] for key in keys]
    report = inspect(manifest_text, *defaults)
    errors = list(report["errors"])
    for index, key in enumerate(keys):
        for config, text in variants[key].items():
            if config == "":
                continue
            values = defaults.copy()
            values[index] = text
            result = inspect(manifest_text, *values)
            errors.extend(f"{key} ({config}): {error}" for error in result["errors"] if error not in report["errors"])
    report["errors"] = errors
    return report


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--apk", required=True, type=Path)
    p.add_argument("--report", required=True, type=Path)
    args = p.parse_args()
    report = {"scope": "CI test APK only; not malware clearance or owner signing",
              "source_commit": os.environ.get("GITHUB_SHA", "local"),
              "status": "failed"}
    try:
        with args.apk.open("rb") as f:
            report["apk_sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
        analyzer = sdk_tool("apkanalyzer", "cmdline-tools")
        signer = sdk_tool("apksigner", "build-tools")
        report["signature_verification"] = run(signer, "verify", "--verbose", "--print-certs", str(args.apk)).strip()
        manifest_text = run(analyzer, "manifest", "print", str(args.apk))
        application = ET.fromstring(manifest_text).find("application")
        if application is not None:
            report["compiled_resource_bindings"] = {key: attr(application, key) for key in RESOURCES}
        aapt2 = sdk_tool("aapt2", "build-tools")
        table_dump = run(aapt2, "dump", "resources", str(args.apk))
        with zipfile.ZipFile(args.apk) as archive:
            canonical, paths = resolve_resource_bindings(manifest_text, table_dump, archive.namelist())
        report["resolved_policy_resources"] = paths
        variants = {
            key: {config: decode_policy_resource(analyzer, aapt2, args.apk, key, path)
                  for config, path in values.items()}
            for key, values in paths.items()
        }
        report.update(inspect_variants(canonical, variants))
        if not report["errors"]:
            report["status"] = "passed"
    except (OSError, RuntimeError, ValueError, ET.ParseError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        report["errors"] = [str(exc)]
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "passed" else 1

if __name__ == "__main__":
    sys.exit(main())
