"""Review-only scanner bootstrap and safe summary helpers. Never print raw findings."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import zipfile

TOOLS = {
    "osv": ("google/osv-scanner", "v2.8.1", "1ee9155198d8701459969e99cf07c9520a7f2111",
            "osv-scanner_linux_amd64", "osv-scanner"),
    "gitleaks": ("gitleaks/gitleaks", "v8.30.0", "6eaad039603a4de39fddd1cf5f727391efe9974e",
                 "gitleaks_8.30.0_linux_x64.tar.gz", "gitleaks"),
}
MAX_BINARY = 120 * 1024 * 1024
MAX_APK = 512 * 1024 * 1024
BASELINE_ARCHIVE_SHA = "bc1a8dd64f46b72398e3ceeedc7319d5f1b07bcead392ace9f4d5c97056b2c1c"

def sha(path, algorithm="sha256"):
    with path.open("rb") as f:
        return hashlib.file_digest(f, algorithm).hexdigest()

def validate_asset(release, tag, asset):
    if release.get("tag_name") != tag or release.get("draft") or release.get("prerelease"):
        raise ValueError("Unexpected release metadata")
    entries = [a for a in release.get("assets", []) if a.get("name") == asset]
    if len(entries) != 1:
        raise ValueError("Missing or ambiguous release asset")
    entry = entries[0]
    digest = entry.get("digest")
    size = entry.get("size")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("No valid publisher-hosted asset digest")
    if type(size) is not int or not 0 < size <= MAX_BINARY:
        raise ValueError("Invalid asset size")
    return digest[7:], size

def check_file(path, digest, size):
    if path.stat().st_size != size or sha(path) != digest:
        raise ValueError("Downloaded asset differs from release metadata")

def install(name, directory):
    repo, tag, commit, asset, binary = TOOLS[name]
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/commits/{tag}"]))["sha"] != commit:
        raise ValueError("Upstream release tag no longer resolves to reviewed commit")
    release = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/releases/tags/{tag}"]))
    digest, size = validate_asset(release, tag, asset)
    subprocess.run(["gh", "release", "download", tag, "--repo", repo, "--pattern", asset,
                    "--dir", str(directory)], check=True, timeout=180)
    path = directory / asset
    check_file(path, digest, size)
    target = directory / binary
    if asset.endswith(".tar.gz"):
        # Copy only the expected regular executable, not paths supplied by the archive.
        with tarfile.open(path, "r:gz") as t:
            matches = [m for m in t if m.name in (binary, "./" + binary)]
            if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= MAX_BINARY:
                raise ValueError("Missing, ambiguous or unsafe executable")
            with t.extractfile(matches[0]) as source, target.open("xb") as dest:
                shutil.copyfileobj(source, dest)
    else:
        path.rename(target)
    target.chmod(0o700)
    print(f"{name}: {tag}, tag commit and GitHub release metadata SHA-256 matched ({digest}); publisher signature not independently verified")

def extract_apk(archive, output):
    if archive.stat().st_size > MAX_APK or sha(archive) != BASELINE_ARCHIVE_SHA:
        raise ValueError("Historical artifact archive does not match pinned digest")
    with zipfile.ZipFile(archive) as z:
        candidates = [i for i in z.infolist() if i.filename.endswith(".apk") and not i.is_dir()]
        if len(candidates) != 1 or not 0 < candidates[0].file_size <= MAX_APK:
            raise ValueError("Expected exactly one bounded APK")
        with z.open(candidates[0]) as source, output.open("xb") as dest:
            shutil.copyfileobj(source, dest)
    if not zipfile.is_zipfile(output):
        raise ValueError("APK is not a ZIP")
    print("Historical test APK SHA-256:", sha(output))

def osv_summary(report, status):
    if status not in (0, 1) or not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("OSV scan incomplete or failed")
    packages = [p for row in report["results"] for p in row.get("packages", [])]
    if not packages:
        raise ValueError("OSV returned no package coverage")
    ids = {v["id"] for p in packages for v in p.get("vulnerabilities", [])}
    if any(not re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}", i) for i in ids) or bool(ids) != (status == 1):
        raise ValueError("OSV result inconsistent")
    return {"packages_reported": len(packages), "distinct_advisories": len(ids), "advisory_ids": sorted(ids)}

def gitleaks_summary(report, status):
    if status not in (0, 23) or not isinstance(report, list) or bool(report) != (status == 23):
        raise ValueError("Gitleaks scan incomplete or inconsistent")
    return {"potential_findings": len(report), "requires_private_triage": bool(report)}

def mobsf_summary(report, apk):
    if not isinstance(report, dict) or report.get("package_name") != "com.pocketpalai":
        raise ValueError("Unexpected APK identity or incomplete MobSF report")
    if report.get("sha256") != sha(apk):
        raise ValueError("MobSF report not bound to test APK")
    if not isinstance(report.get("permissions"), dict) or not isinstance(report.get("code_analysis"), dict):
        raise ValueError("Expected report sections absent")
    return {"historical_apk_sha256": sha(apk), "permissions_reported": len(report["permissions"]),
            "static_scan_completed": True, "manual_review_required": True}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["osv-install", "gitleaks-install", "apk", "osv-summary", "gitleaks-summary", "mobsf-summary"])
    p.add_argument("path", type=Path)
    p.add_argument("extra", nargs="?")
    a = p.parse_args()
    if a.mode.endswith("-install"):
        install(a.mode.split("-")[0], a.path)
    elif a.mode == "apk":
        extract_apk(a.path, Path(a.extra))
    else:
        with a.path.open() as f:
            report = json.load(f)
        if a.mode == "osv-summary":
            result = osv_summary(report, int(a.extra))
        elif a.mode == "gitleaks-summary":
            result = gitleaks_summary(report, int(a.extra))
        else:
            result = mobsf_summary(report, Path(a.extra))
        print(json.dumps(result, sort_keys=True, ensure_ascii=True))

if __name__ == "__main__":
    main()
