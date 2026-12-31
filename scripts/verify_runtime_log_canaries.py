#!/usr/bin/env python3
"""Offline reviewer for synthetic Android runtime-log privacy evidence.

This is a narrow evidence check, never a release-clearance decision. No device
access, model downloads, network connections or raw log output.
"""
import argparse
import base64
import hashlib
import json
import re
import secrets
from pathlib import Path

CASES = ("prompt", "media_path", "media_url", "generated_text", "error", "cancel")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX32 = re.compile(r"[0-9a-f]{32}\Z")
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024
TAG = "InfinityPrivacyReview"
LOSS = re.compile(r"(?i)(?:logcat:.*(?:error|failed|unexpected eof)|\b(?:chatty|logd)\s*:.*(?:dropped|expire|suppressed)|\b(?:dropped|skipped)\s+\d+\s+(?:log\s+)?(?:lines|messages|entries))")


def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def new_manifest(apk_sha256):
    if not isinstance(apk_sha256, str) or not HEX64.fullmatch(apk_sha256):
        raise ValueError("invalid APK digest")
    return {"schema": 1, "apk_sha256": apk_sha256, "session": secrets.token_hex(16),
            "canaries": {case: secrets.token_hex(16) for case in CASES}}


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "apk_sha256", "session", "canaries"}:
        raise ValueError("invalid manifest")
    if type(manifest["schema"]) is not int or manifest["schema"] != 1:
        raise ValueError("invalid manifest schema")
    if not isinstance(manifest["apk_sha256"], str) or not HEX64.fullmatch(manifest["apk_sha256"]):
        raise ValueError("invalid APK digest")
    if not isinstance(manifest["session"], str) or not HEX32.fullmatch(manifest["session"]):
        raise ValueError("invalid session")
    canaries = manifest["canaries"]
    if not isinstance(canaries, dict) or set(canaries) != set(CASES):
        raise ValueError("missing or unknown cases")
    if any(not isinstance(v, str) or not HEX32.fullmatch(v) for v in canaries.values()):
        raise ValueError("invalid canary format")
    if len(set(canaries.values()) | {manifest["session"]}) != len(CASES) + 1:
        raise ValueError("duplicate marker")


def forms(token):
    # Detect complete plaintext, substantial fragments, and common full-token
    # encodings. This cannot detect arbitrary model-specific token IDs or hashes.
    raw = token.encode("ascii")
    encoded = {
        token,
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        raw.hex(),
        "".join(f"%{b:02x}" for b in raw),
        "".join(f"\\u{b:04x}" for b in raw),
        "".join(f"\\x{b:02x}" for b in raw),
    }
    encoded.update(token[i:i+16] for i in range(len(token)-15))
    return {s.casefold() for s in encoded}


def fence(session, case, phase):
    return f"{session} {case} {phase}"


def verify(manifest, observed_apk_sha, observations, log):
    validate_manifest(manifest)
    issues = []
    if observed_apk_sha != manifest["apk_sha256"]:
        issues.append("APK identity mismatch")
    # Observation is operator-supplied and is not authenticated by this program.
    # A failed or skipped action is inconclusive, not a clean privacy result.
    if not isinstance(observations, dict) or set(observations) != set(CASES) or any(observations.get(c) != "observed" for c in CASES):
        issues.append("required runtime actions not all independently observed")
    if not isinstance(log, str) or not log.strip() or len(log.encode("utf-8")) > MAX_LOG_BYTES:
        issues.append("missing or oversized log capture")
        log = ""
    if "\ufffd" in log or "\x00" in log or LOSS.search(log):
        issues.append("log capture has decode errors or reported loss")
    lines = log.splitlines()
    positions = []
    for case in CASES:
        for phase in ("BEGIN", "END"):
            suffix = f"{TAG}: {fence(manifest['session'], case, phase)}"
            # Exact marker body, no case token in marker; accepts logcat threadtime
            # or brief format where the tag is directly followed by a colon.
            hits = [i for i, line in enumerate(lines) if re.search(r"(?:^|\s)" + re.escape(suffix) + r"\s*$", line)]
            if len(hits) != 1:
                issues.append(f"missing or duplicate {case} {phase} fence")
            else:
                positions.append(hits[0])
    if len(positions) == 2 * len(CASES):
        if positions != sorted(set(positions)):
            issues.append("case fences are out of order")
        elif any(positions[i+1] <= positions[i] + 1 for i in range(0, len(positions), 2)):
            issues.append("one or more case windows have no intervening log entries")
    lowered = log.casefold()
    leaks = [c for c in CASES if any(p in lowered for p in forms(manifest["canaries"][c]))]
    return {"apk_sha256": manifest["apk_sha256"], "cases_with_canary_match": leaks,
            "evidence_issues": issues, "screening_result": "match" if leaks else ("inconclusive" if issues else "no_match_in_supplied_capture"),
            "release_clearance": False}


def bounded_read(path, limit):
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds size limit")
    return data.decode("utf-8", errors="strict")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    prepare = sub.add_parser("prepare")
    prepare.add_argument("--apk", type=Path, required=True)
    prepare.add_argument("--manifest", type=Path, required=True)
    check = sub.add_parser("check")
    for name in ("apk", "manifest", "observations", "log"):
        check.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        apk_sha = sha256(args.apk)
        if args.action == "prepare":
            # Exclusive create: never overwrite an earlier evidence manifest.
            import os
            fd = os.open(args.manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(new_manifest(apk_sha), f, indent=2)
                f.write("\n")
            print("Synthetic canary manifest created; no runtime test performed.")
            return 0
        report = verify(json.loads(bounded_read(args.manifest, MAX_METADATA_BYTES)), apk_sha,
                        json.loads(bounded_read(args.observations, MAX_METADATA_BYTES)),
                        bounded_read(args.log, MAX_LOG_BYTES))
        print(json.dumps(report, sort_keys=True))
        return 0 if report["screening_result"] == "no_match_in_supplied_capture" else 1
    except (OSError, ValueError, UnicodeError, RecursionError):
        print(json.dumps({"screening_result": "inconclusive", "evidence_issues": ["invalid or unreadable input"], "release_clearance": False}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
