#!/usr/bin/env python3
"""Quick real-SDK integration test with two synthetic APKs (no app build/signing)."""
from pathlib import Path
import os
import subprocess
import tempfile
import zipfile

from test_verify_android_privacy import M, MODERN, LEGACY, NETWORK
from verify_android_privacy import decode_policy_resource, inspect, sdk_tool, run


def fixture(directory, name, network, aapt, framework):
    root = directory / name
    root.mkdir()
    resources = root / "res" / "xml"
    resources.mkdir(parents=True)
    (resources / "network_security_config.xml").write_text(network, encoding="utf-8")
    manifest = root / "AndroidManifest.xml"
    manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="test.infinity.privacyfixture"><application '
        'android:networkSecurityConfig="@xml/network_security_config"/>'
        '</manifest>', encoding="utf-8"
    )
    compiled = root / "compiled.zip"
    apk = root / "fixture.apk"
    run(aapt, "compile", "--dir", str(root / "res"), "-o", str(compiled))
    run(aapt, "link", "-I", str(framework), "--manifest", str(manifest),
        "-o", str(apk), str(compiled))
    with zipfile.ZipFile(apk) as archive:
        path = "res/xml/network_security_config.xml"
        if archive.namelist().count(path) != 1:
            raise ValueError("Synthetic fixture compiled resource missing or ambiguous")
    return apk, path


def main():
    aapt = sdk_tool("aapt2", "build-tools")
    analyzer = sdk_tool("apkanalyzer", "cmdline-tools")
    sdk = Path(os.environ.get("ANDROID_SDK_ROOT") or os.environ["ANDROID_HOME"])
    frameworks = sorted(
        (p for p in (sdk / "platforms").glob("android-*/android.jar")
         if p.parent.name.removeprefix("android-").isdigit()),
        key=lambda p: int(p.parent.name.removeprefix("android-")), reverse=True,
    )
    if not frameworks:
        raise RuntimeError("No installed Android SDK platform found")
    print(run(aapt, "version").strip(), flush=True)
    print("Synthetic framework:", frameworks[0].parent.name, flush=True)
    with tempfile.TemporaryDirectory(prefix="infinity-privacy-fixture-") as tmp:
        for name, network, expected_pass in [
            ("valid", NETWORK, True),
            ("remote", NETWORK.replace(">localhost<", ">example.invalid<"), False),
        ]:
            apk, path = fixture(Path(tmp), name, network, aapt, frameworks[0])
            try:
                decoded = decode_policy_resource(analyzer, aapt, apk, "networkSecurityConfig", path)
                report = inspect(M, MODERN, LEGACY, decoded)
                if expected_pass:
                    if report["errors"] or report["cleartext_exceptions"] != ["127.0.0.1", "::1", "localhost"]:
                        raise ValueError("Expected valid policy rejected: " + repr(report["errors"]))
                elif not any("Unexpected cleartext or trust exception: example.invalid" in e
                             for e in report["errors"]):
                    raise ValueError("Remote cleartext exception not specifically rejected")
            except Exception:
                # The fixture only contains synthetic, non-sensitive data.
                print(run(aapt, "dump", "xmltree", "--file", path, str(apk)), flush=True)
                raise
            print("PASS:", name, flush=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        print(exc.stderr)
        raise
