#!/usr/bin/env python3
"""Verify registry ECDSA signatures over exact package identities, not publisher provenance."""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import sys
import tempfile

from verify_dependency_candidates import (
    AuditError, REGISTRY, MAX_META, MAX_TARBALL, get, strict_json, urls, verify, inspect_tarball,
)

MAX_KEYS = 128 * 1024
KEY_TYPE = "ecdsa-sha2-nistp256"


def b64(value, max_bytes):
    if not isinstance(value, str) or len(value) > 2 * max_bytes:
        raise AuditError("Invalid or oversized base64 value")
    raw = base64.b64decode(value, validate=True)
    if not raw or len(raw) > max_bytes:
        raise AuditError("Invalid or oversized decoded value")
    return raw


def fingerprint(der):
    # npm's public registry IDs use the SSH fingerprint of the P-256
    # public key, not a hash of the DER SubjectPublicKeyInfo wrapper.
    # Accept the canonical uncompressed named-curve P-256 SPKI only.
    prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
    if not der.startswith(prefix) or len(der) != len(prefix) + 65 or der[len(prefix)] != 4:
        raise AuditError("Unexpected registry P-256 DER public key format")
    values = (b"ecdsa-sha2-nistp256", b"nistp256", der[len(prefix):])
    ssh = b"".join(struct.pack(">I", len(value)) + value for value in values)
    return "SHA256:" + base64.b64encode(hashlib.sha256(ssh).digest()).decode().rstrip("=")


def verify_signature(candidate, metadata, keys, now):
    if metadata.get("name") != candidate["name"] or metadata.get("version") != candidate["version"]:
        raise AuditError("Registry signature identity differs")
    dist = metadata.get("dist", {})
    if dist.get("integrity") != candidate["integrity"]:
        raise AuditError("Registry signature integrity differs")
    signatures = dist.get("signatures")
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= 16:
        raise AuditError("Missing or unexpected signature list")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
        raise AuditError("Missing or unexpected key list")
    if len({k["keyid"] for k in keys}) != len(keys):
        raise AuditError("Ambiguous registry key identifiers")
    by_id = {k["keyid"]: k for k in keys}
    verified = []
    data = f'{candidate["name"]}@{candidate["version"]}:{candidate["integrity"]}'.encode()
    for sig in signatures:
        key = by_id.get(sig["keyid"])
        if key is None:
            continue
        if key.get("keytype") != KEY_TYPE or key.get("scheme") != KEY_TYPE:
            raise AuditError("Unsupported registry key type")
        if "expires" not in key:
            raise AuditError("Missing registry key expiry")
        if key["expires"] is not None:
            expires = datetime.fromisoformat(key["expires"].replace("Z", "+00:00"))
            if expires.tzinfo is None:
                raise AuditError("Registry key expiry has no timezone")
            if expires <= now:
                continue
        der = b64(key["key"], 512)
        if fingerprint(der) != key["keyid"]:
            raise AuditError("Registry key fingerprint differs")
        signature = b64(sig["sig"], 128)
        with tempfile.TemporaryDirectory(prefix="npm-registry-signature-") as tmp:
            root = Path(tmp)
            keypath = root / "key.der"
            pem = root / "key.pem"
            sigpath = root / "signature.der"
            keypath.write_bytes(der)
            sigpath.write_bytes(signature)
            text = subprocess.check_output(["openssl", "pkey", "-pubin", "-inform", "DER",
                                            "-in", str(keypath), "-text", "-noout"],
                                           stderr=subprocess.DEVNULL, timeout=15).decode()
            if "ASN1 OID: prime256v1" not in text.splitlines():
                raise AuditError("Registry key is not the expected P-256 curve")
            subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(keypath),
                            "-out", str(pem)], check=True, capture_output=True, timeout=15)
            result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pem),
                                     "-signature", str(sigpath)], input=data,
                                    capture_output=True, timeout=15)
            if result.returncode != 0:
                raise AuditError("Registry ECDSA signature verification failed")
            verified.append(key["keyid"])
    if not verified:
        raise AuditError("No valid nonexpired registry key verified this package")
    return sorted(set(verified))


def main():
    # HTTPS registry keys verify registry signatures, not independently trusted publishers.
    keys = strict_json(get(REGISTRY + "/-/npm/v1/keys", MAX_KEYS))["keys"]
    now = datetime.now(timezone.utc)
    candidates = strict_json(Path("dependency-candidates.json").read_bytes())
    # New candidate: official uuid v13.0.2, fixes the known 13.0.0 advisory.
    # Its digest is a proposed registry-signed pin, not an existing lockfile entry.
    failures = 0
    expected_count = len(candidates) + 1
    try:
        uuid = strict_json(get(REGISTRY + "/uuid/13.0.2", MAX_META))
        candidates.append({"pr": None, "head_sha": None, "name": "uuid", "version": "13.0.2",
                           "sha1": uuid["dist"]["shasum"], "integrity": uuid["dist"]["integrity"]})
    except (ValueError, TypeError, KeyError, OSError) as exc:
        failures += 1
        print(json.dumps({"name": "uuid", "version": "13.0.2",
                          "status": "failed_or_unavailable", "error": str(exc)}), flush=True)
    for candidate in candidates:
        result = {k: candidate[k] for k in ("name", "version", "pr")}
        try:
            meta_url, tar_url = urls(candidate)
            meta = strict_json(get(meta_url, MAX_META))
            verified_keys = verify_signature(candidate, meta, keys, now)
            if meta["dist"].get("tarball") != tar_url:
                raise AuditError("Unexpected signed registry tarball URL")
            raw = get(tar_url, MAX_TARBALL)
            integrity = verify(candidate, meta, raw)
            manifest, _ = inspect_tarball(raw)
            dependency_fields = ("dependencies", "optionalDependencies", "peerDependencies")
            dependency_metadata = {field: manifest.get(field, {}) for field in dependency_fields}
            if any(dependency_metadata[field] != meta.get(field, {}) for field in dependency_fields):
                raise AuditError("Registry and tarball dependency metadata disagree")
            if candidate["name"] == "uuid" and candidate["version"] == "13.0.2":
                if any(dependency_metadata.values()):
                    raise AuditError("Provisional uuid lock candidate has unexpected dependencies")
            result.update(status="registry_signature_verified", registry_keys=verified_keys,
                          integrity=candidate["integrity"], sha1=candidate["sha1"],
                          lifecycle_hooks=integrity["lifecycle_hooks"],
                          native_binding_gyp=integrity["native_binding_gyp"],
                          dependency_metadata=dependency_metadata,
                          publisher_attestation_present_unverified=integrity["attestations_present_unverified"],
                          pin_scope="proposed registry pin" if candidate["pr"] is None else "existing candidate lockfile",
                          manual_review_required=True)
        except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as exc:
            failures += 1
            result.update(status="failed_or_unavailable", error=str(exc), manual_review_required=True)
        print(json.dumps(result, sort_keys=True), flush=True)
    print(json.dumps({"scope": "registry signature and tarball integrity only; no installation or publisher provenance proof",
                      "verified": expected_count - failures, "failed_or_unavailable": failures}), flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
