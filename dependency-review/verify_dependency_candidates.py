#!/usr/bin/env python3
"""Read-only registry/lockfile identity and tarball integrity review.
Does not install or execute packages, verify publisher signatures, or approve PRs.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

REGISTRY = "https://registry.npmjs.org"
MAX_META = 4 * 1024 * 1024
MAX_TARBALL = 16 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
HOOKS = {"preinstall", "install", "postinstall", "prepare", "prepublish",
         "prepublishOnly", "preprepare", "postprepare", "prepack", "postpack"}

class AuditError(ValueError):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AuditError("Unexpected HTTP redirect from registry")

def strict_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise AuditError("Duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)

def get(url, limit):
    # URLs are generated from validated package identities, not package scripts.
    req = urllib.request.Request(url, headers={"User-Agent": "Infinity-AI-read-only-dependency-review/1",
                                               "Accept-Encoding": "identity"})
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(req, timeout=25) as response:
        if response.geturl() != url:
            raise AuditError("Registry URL changed")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise AuditError("Registry response exceeds configured size limit")
    return data

def urls(candidate):
    name, version = candidate["name"], candidate["version"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise AuditError("Unreviewed package name or version format")
    if not re.fullmatch(r"[0-9a-f]{40}", candidate["sha1"]):
        raise AuditError("Invalid lockfile SHA-1 format")
    if not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", candidate["integrity"]):
        raise AuditError("Invalid lockfile SHA-512 format")
    return f"{REGISTRY}/{name}/{version}", f"{REGISTRY}/{name}/-/{name}-{version}.tgz"

def inspect_tarball(raw):
    if len(raw) > MAX_TARBALL:
        raise AuditError("Compressed tarball too large")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        expanded = gz.read(MAX_EXPANDED + 1)
    if len(expanded) > MAX_EXPANDED:
        raise AuditError("Expanded tarball too large")
    manifests = []
    native_build = False
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for count, member in enumerate(archive, 1):
            if count > 50000:
                raise AuditError("Too many archive members")
            name = member.name
            if name == "package" and member.isdir():
                continue
            if not name.startswith("package/") or ".." in name.split("/") or "\\" in name:
                raise AuditError("Unexpected archive member path")
            if not (member.isfile() or member.isdir()):
                raise AuditError("Archive contains unsupported link or device entry")
            if name == "package/binding.gyp":
                native_build = True
            if name == "package/package.json":
                if manifests:
                    raise AuditError("Missing or duplicate package.json")
                if not member.isfile() or member.size > MAX_MANIFEST:
                    raise AuditError("Package manifest is not a bounded regular file")
                f = archive.extractfile(member)
                if f is None:
                    raise AuditError("Package manifest unreadable")
                manifests.append(strict_json(f.read(MAX_MANIFEST + 1)))
    if len(manifests) != 1 or not isinstance(manifests[0], dict):
        raise AuditError("Missing or duplicate package.json")
    return manifests[0], native_build

def verify(candidate, metadata, raw):
    _, tarball_url = urls(candidate)
    if metadata.get("name") != candidate["name"] or metadata.get("version") != candidate["version"]:
        raise AuditError("Registry package identity differs")
    dist = metadata.get("dist")
    if not isinstance(dist, dict) or dist.get("tarball") != tarball_url:
        raise AuditError("Unexpected registry tarball URL")
    sha512 = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    sha1 = hashlib.sha1(raw).hexdigest()
    if sha512 != candidate["integrity"] or sha512 != dist.get("integrity"):
        raise AuditError("Tarball SHA-512 differs from lockfile or registry metadata")
    if sha1 != candidate["sha1"] or sha1 != dist.get("shasum"):
        raise AuditError("Tarball SHA-1 differs from lockfile or registry metadata")
    manifest, native_build = inspect_tarball(raw)
    if manifest.get("name") != candidate["name"] or manifest.get("version") != candidate["version"]:
        raise AuditError("Tarball manifest identity differs")
    scripts = manifest.get("scripts", {})
    if not isinstance(scripts, dict) or any(not isinstance(v, str) for v in scripts.values()):
        raise AuditError("Invalid package scripts metadata")
    metadata_scripts = metadata.get("scripts", {})
    if not isinstance(metadata_scripts, dict):
        raise AuditError("Invalid registry scripts metadata")
    hooks = {k:v for k,v in scripts.items() if k in HOOKS}
    registry_hooks = {k:v for k,v in metadata_scripts.items() if k in HOOKS}
    if hooks != registry_hooks:
        raise AuditError("Lifecycle hooks differ in registry metadata and package manifest")
    return {"status": "integrity_matched", "sha512": sha512,
            "registry_signatures_present_unverified": bool(dist.get("signatures")),
            "attestations_present_unverified": bool(dist.get("attestations")),
            "lifecycle_hooks": hooks, "native_binding_gyp": native_build,
            "publisher_metadata_unverified": metadata.get("_npmUser"),
            "repository_metadata_unverified": manifest.get("repository"),
            "license_metadata_unverified": manifest.get("license"),
            "manual_review_required": True}

def audit(candidate):
    meta_url, tarball_url = urls(candidate)
    metadata = strict_json(get(meta_url, MAX_META))
    if not isinstance(metadata, dict):
        raise AuditError("Unexpected registry metadata")
    # Refuse a mismatched URL before downloading any data.
    if metadata.get("dist", {}).get("tarball") != tarball_url:
        raise AuditError("Unexpected registry tarball URL")
    raw = get(tarball_url, MAX_TARBALL)
    return verify(candidate, metadata, raw)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidates", required=True, type=Path)
    args = parser.parse_args()
    candidates = strict_json(args.candidates.read_bytes())
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 50:
        raise AuditError("Invalid candidate list")
    results = []
    for candidate in candidates:
        row = {k:candidate[k] for k in ("pr","head_sha","name","version")}
        try:
            row.update(audit(candidate))
        except (ValueError, TypeError, KeyError, AttributeError, OSError, EOFError, tarfile.TarError, urllib.error.URLError) as exc:
            row.update(status="failed_or_unavailable", error=str(exc), manual_review_required=True)
        results.append(row)
        # JSON encoding prevents untrusted lifecycle text from becoming commands.
        print(json.dumps(row, ensure_ascii=True), flush=True)
    matches = sum(r["status"] == "integrity_matched" for r in results)
    print(json.dumps({"scope": "integrity and metadata only; no package executed; no PR approved",
                      "candidate_count": len(results), "integrity_matches": matches,
                      "failed_or_unavailable": len(results) - matches}))
    return 0 if matches == len(results) else 1

if __name__ == "__main__":
    sys.exit(main())
