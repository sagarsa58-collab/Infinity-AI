"""Read-only lockfile advisory comparison. Never installs candidate code."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

CANDIDATES = {
    11: ("1543b260d0da8c21c03f0c1832ae6c941941297e", "zod"),
    19: ("938a1be2db42f3e406bc326c64b343beeb569ad3", "js-yaml"),
    20: ("d4c0266b0bb1f2265e60e7c458c2531c2117fcfc", "svgo"),
    21: ("dbbbbb4c3bd7f75ee1dbbcac17d6f8eb9d679673", "brace-expansion"),
    23: ("cbc0b49ae91aa6755a7ee37f1ee567cad6481c5a", "axios"),
    24: ("039e59b684861c8203dccfb8a99f46c0044337d4", "semver"),
}
CURRENT = "e1f781d9f08f60b410f937be710190de74651df7"
LIMIT = 8 * 1024 * 1024
UUID_OLD = b'''uuid@*, uuid@^13.0.0:
  version "13.0.0"
  resolved "https://registry.yarnpkg.com/uuid/-/uuid-13.0.0.tgz#263dc341b19b4d755eb8fe36b78d95a6b65707e8"
  integrity sha512-XQegIaBTVUjSHliKqcnFqYypAd4S+WCYt5NIeRs6w/UAry7z8Y9j5ZwRRL4kzq9U3sD6v+85er9FvkEaBpji2w==
'''
# Provisional candidate pin verified against npm registry ECDSA signature
# and tarball in read-only CI 52262556677. Still requires publisher,
# published dependency metadata and runtime compatibility review.
UUID_NEW = b'''uuid@*, uuid@^13.0.0:
  version "13.0.2"
  resolved "https://registry.yarnpkg.com/uuid/-/uuid-13.0.2.tgz#41bc9c07b12f665089c205f6507976adbdf84ff8"
  integrity sha512-vzi9uRZ926x4XV73S/4qQaTwPXM2JBj6/6lI/byHH1jOpCzb0zDbfytgA9LcN/hzb2l7WQSQnxITOVx5un/wGw==
'''


def safe(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9@/_.:+-]{1,180}", value):
        raise ValueError("Unexpected package, version or advisory identifier")
    return value


def read_report(data, status):
    """Validate scan coverage and retain package/advisory pairs, not raw reports."""
    if status not in (0, 1) or not isinstance(data.get("results"), list) or len(data["results"]) != 1:
        raise ValueError("Incomplete or unexpected single-lockfile OSV result")
    rows = data["results"][0].get("packages")
    if not isinstance(rows, list) or not rows:
        raise ValueError("No OSV package coverage")
    versions = defaultdict(set)
    findings = set()
    for row in rows:
        package = row["package"]
        name, version = safe(package["name"]), safe(package["version"])
        if package.get("ecosystem") != "npm":
            raise ValueError("Unexpected dependency ecosystem")
        versions[name].add(version)
        for v in row.get("vulnerabilities", []):
            findings.add((name, safe(v["id"])))
    if bool(findings) != (status == 1):
        raise ValueError("OSV exit result disagrees with report")
    return {"versions": versions, "findings": findings, "covered": len(rows)}


def compare(before, after, target):
    if target not in before["versions"] or target not in after["versions"]:
        raise ValueError("Target missing from scan coverage")
    old, new = before["findings"], after["findings"]
    removed, added = old - new, new - old
    return {
        "target": target,
        "versions_before": sorted(before["versions"][target]),
        "versions_after": sorted(after["versions"][target]),
        "package_entries_before": before["covered"],
        "package_entries_after": after["covered"],
        "package_advisory_pairs_before": len(old),
        "package_advisory_pairs_after": len(new),
        "pairs_removed": len(removed), "pairs_added": len(added),
        "target_advisories_removed": sorted(a for n, a in removed if n == target),
        "target_advisories_added": sorted(a for n, a in added if n == target),
        "target_advisories_remaining": sorted(a for n, a in new if n == target),
        "added_pairs": [list(pair) for pair in sorted(added)],
    }


def git(*args):
    return subprocess.check_output(["git", *args], timeout=90)


def fetch(sha):
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("Invalid pinned commit")
    subprocess.run(["git", "fetch", "--no-tags", "--depth=2", "origin", sha],
                   check=True, timeout=120, stdout=subprocess.DEVNULL)
    if git("rev-parse", sha).decode().strip() != sha:
        raise ValueError("Pinned commit mismatch")


def parent_and_scope(sha):
    line = git("rev-list", "--parents", "-n", "1", sha).decode().split()
    if len(line) != 2 or line[0] != sha:
        raise ValueError("Candidate must be a single-parent commit")
    parent = line[1]
    changed = set(git("diff", "--name-only", parent, sha).decode().splitlines())
    if "yarn.lock" not in changed or changed - {"yarn.lock", "package.json"}:
        raise ValueError("Candidate includes changes outside root dependency manifests")
    raw = git("diff", "--no-renames", "--raw", parent, sha).decode().splitlines()
    if not raw or any(not re.fullmatch(
        r":100644 100644 [a-f0-9]+ [a-f0-9]+ M\t(?:yarn\.lock|package\.json)", row
    ) for row in raw):
        raise ValueError("Candidate has unexpected mode or change type")
    return parent


def scan_at(sha, scanner, work, cache):
    return scan_lock(git("show", sha + ":yarn.lock"), scanner, work, cache)


def scan_lock(lock, scanner, work, cache):
    if len(lock) > LIMIT or not lock.startswith(b"# THIS IS AN AUTOGENERATED FILE"):
        raise ValueError("Unexpected Yarn lockfile")
    digest = hashlib.sha256(lock).hexdigest()
    if digest not in cache:
        folder = work / digest
        folder.mkdir(mode=0o700)
        (folder / "yarn.lock").write_bytes(lock)
        result = folder / "osv.json"
        with (folder / "scan.log").open("wb") as log:
            p = subprocess.run([str(scanner), "scan", "source", "--config=" + str(work / "empty.toml"),
                                "--all-packages", "--format=json", "--output=" + str(result),
                                "--lockfile=" + str(folder / "yarn.lock")],
                               cwd=folder, stdout=log, stderr=log, timeout=240)
        cache[digest] = read_report(json.loads(result.read_bytes()), p.returncode)
    return cache[digest], digest


def exact_apply(folder, patch):
    """Apply only exact-context, prevalidated manifest patches in a scratch dir."""
    if not patch or len(patch) > LIMIT:
        raise ValueError("Empty or oversized candidate patch")
    cmd = ["git", "apply", "--no-index", "--whitespace=nowarn"]
    check = subprocess.run(cmd + ["--check", "-"], input=patch, cwd=folder,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if check.returncode == 1:
        return False
    if check.returncode:
        raise RuntimeError("Patch check could not run")
    subprocess.run(cmd + ["-"], input=patch, cwd=folder,
                   check=True, capture_output=True, timeout=30)
    return True


def staged_lock(baseline, patches):
    """Never checkout or run a candidate; fail closed on conflicting changes."""
    with tempfile.TemporaryDirectory(prefix="current-lock-review-") as tmp:
        folder = Path(tmp)
        for name, data in baseline.items():
            (folder / name).write_bytes(data)
        for number, patch in patches:
            if not exact_apply(folder, patch):
                return None, number
        lock = (folder / "yarn.lock").read_bytes()
        package = json.loads((folder / "package.json").read_bytes())
        if not isinstance(package, dict):
            raise ValueError("Invalid staged root package manifest")
        return lock, None


def uuid_candidate(lock):
    # Only replace the precisely reviewed dependency-free lock entry.
    # Fail if it is absent, duplicated, or followed by dependency metadata.
    needle = UUID_OLD + b"\n"
    if lock.count(needle) != 1:
        raise ValueError("Exact baseline uuid stanza not unique")
    return lock.replace(needle, UUID_NEW + b"\n", 1)


def main(scanner, work):
    work.mkdir(mode=0o700, exist_ok=False)
    (work / "empty.toml").touch()
    cache = {}
    fetch(CURRENT)
    current, current_digest = scan_at(CURRENT, scanner, work, cache)
    baseline = {name: git("show", CURRENT + ":" + name)
                for name in ("yarn.lock", "package.json")}
    patches = []
    print(json.dumps({"current_source_commit": CURRENT, "lockfile_sha256": current_digest,
                      "current_priority_package_versions": {n: sorted(current["versions"][n]) for n in ("axios", "uuid", "zod")},
                      "current_priority_package_advisories": {n: sorted(a for p, a in current["findings"] if p == n) for n in ("axios", "uuid", "zod")},
                      "note": "Lockfile coverage only; not runtime reachability."}), flush=True)
    for number, (sha, target) in CANDIDATES.items():
        fetch(sha)
        parent = parent_and_scope(sha)
        before, old_digest = scan_at(parent, scanner, work, cache)
        after, new_digest = scan_at(sha, scanner, work, cache)
        report = compare(before, after, target)
        report.update(pr=number, candidate_commit=sha, parent_commit=parent,
                      parent_lockfile_sha256=old_digest, candidate_lockfile_sha256=new_digest,
                      matches_current_baseline=old_digest == current_digest,
                      disposition="review only; no install, merge, or reachability proof")
        print(json.dumps(report, sort_keys=True), flush=True)
        patch = git("diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                    parent, sha, "--", "package.json", "yarn.lock")
        patches.append((number, patch))
        lock, conflict = staged_lock(baseline, [(number, patch)])
        if conflict is not None:
            print(json.dumps({"scope": "current draft", "pr": number,
                              "status": "patch_conflict; no change applied"}), flush=True)
        else:
            staged, digest = scan_lock(lock, scanner, work, cache)
            current_report = compare(current, staged, target)
            current_report.update(scope="current draft exact-context patch", pr=number,
                                  baseline_lockfile_sha256=current_digest,
                                  candidate_lockfile_sha256=digest,
                                  disposition="read-only comparison; not an install or approval")
            print(json.dumps(current_report, sort_keys=True), flush=True)
    lock, conflict = staged_lock(baseline, patches)
    if conflict is not None:
        print(json.dumps({"scope": "all six patches on current draft", "status": "patch_conflict",
                          "first_conflicting_pr": conflict, "no_combined_result": True}), flush=True)
    else:
        combined, digest = scan_lock(lock, scanner, work, cache)
        old, new = current["findings"], combined["findings"]
        print(json.dumps({"scope": "all six patches on current draft",
                          "baseline_lockfile_sha256": current_digest,
                          "combined_lockfile_sha256": digest,
                          "pairs_removed": len(old - new), "pairs_added": len(new - old),
                          "added_pairs": [list(pair) for pair in sorted(new - old)],
                          "priority_advisories_remaining": {
                              name: sorted(a for p, a in new if p == name)
                              for name in ("axios", "uuid", "zod")
                          },
                          "disposition": "read-only comparison; not an install or approval"},
                         sort_keys=True), flush=True)
        with_uuid, uuid_digest = scan_lock(uuid_candidate(lock), scanner, work, cache)
        final_old, final_new = current["findings"], with_uuid["findings"]
        print(json.dumps({"scope": "six exact patches plus provisional uuid lock candidate",
                          "baseline_lockfile_sha256": current_digest,
                          "combined_lockfile_sha256": uuid_digest,
                          "pairs_removed": len(final_old - final_new),
                          "pairs_added": len(final_new - final_old),
                          "added_pairs": [list(pair) for pair in sorted(final_new - final_old)],
                          "uuid_versions": sorted(with_uuid["versions"].get("uuid", [])),
                          "priority_advisories_remaining": {
                              name: sorted(a for p, a in final_new if p == name)
                              for name in ("axios", "uuid", "zod")
                          },
                          "disposition": "hypothetical read-only lockfile, not a dependency upgrade"},
                         sort_keys=True), flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
