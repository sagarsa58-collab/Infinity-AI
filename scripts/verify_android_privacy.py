#!/usr/bin/env python3
"""Inspect a built APK, not merely the source manifest. CI evidence only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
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
    if network.tag != "network-security-config" or base is None or base.get("cleartextTrafficPermitted") != "false":
        errors.append("Default cleartext traffic is not denied")
    if sorted(x.tag for x in network) != ["base-config", "domain-config"] or len(exceptions) != 1:
        errors.append("Unexpected network policy structure")
    if base is not None and len(base):
        errors.append("Unexpected base trust configuration")
    loopbacks = set()
    for exception in exceptions:
        if exception.attrib != {"cleartextTrafficPermitted": "true"}:
            errors.append("Unexpected network exception configuration")
        for domain in exception:
            name = (domain.text or "").strip()
            if domain.tag != "domain" or domain.attrib != {"includeSubdomains": "false"} or name not in {"localhost", "127.0.0.1", "::1"}:
                errors.append("Unexpected cleartext or trust exception: " + name)
            else:
                loopbacks.add(name)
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

def decode_resource(analyzer, apk, name):
    path = "res/xml/" + name + ".xml"
    with zipfile.ZipFile(apk) as z:
        if path not in z.namelist():
            raise ValueError("Missing compiled APK resource: " + path)
    # Some versions of the analyzer accept only a leading slash on ZIP paths.
    try:
        return run(analyzer, "resources", "xml", "--file", "/" + path, str(apk))
    except subprocess.CalledProcessError:
        return run(analyzer, "resources", "xml", "--file", path, str(apk))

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
        with zipfile.ZipFile(args.apk) as archive:
            report["compiled_resource_paths"] = sorted(name for name in archive.namelist()
                                                       if name.startswith("res/") and name.endswith(".xml"))
        report.update(inspect(manifest_text,
                              decode_resource(analyzer, args.apk, RESOURCES["dataExtractionRules"]),
                              decode_resource(analyzer, args.apk, RESOURCES["fullBackupContent"]),
                              decode_resource(analyzer, args.apk, RESOURCES["networkSecurityConfig"])))
        if not report["errors"]:
            report["status"] = "passed"
    except (OSError, RuntimeError, ValueError, ET.ParseError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        report["errors"] = [str(exc)]
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "passed" else 1

if __name__ == "__main__":
    sys.exit(main())
