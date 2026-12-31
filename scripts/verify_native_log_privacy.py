"""Narrow source regression gate for selected llama.rn content logging paths.

Not a general taint analysis, binary inspection or runtime privacy clearance.
"""
from pathlib import Path
import re
import sys

TARGETS = {
    "rn-completion.cpp": (
        'LOG_VERBOSE("prompt ingested, n_past: %d", n_past);',
        'LOG_ERROR("failed to eval, n_eval: %d, n_past: %d, n_threads: %d",',
        'LOG_VERBOSE("EOS");',
        'LOG_VERBOSE("next token, has_next_token: %d,',
    ),
    "rn-mtmd.hpp": (
        'LOG_INFO("[DEBUG] Loading media");',
        'LOG_ERROR("[DEBUG] HTTP/HTTPS URLs are not supported yet");',
        'LOG_INFO("[DEBUG] Processing %zu media", media_paths.size());',
    ),
}
BANNED = re.compile(
    r"\b(?:text_tokens|prompt_tokens|full_prompt|prompt|media_path|mmproj_path|"
    r"tokens_to_str|common_token_to_piece|tokens_to_output_formatted_string|"
    r"stopping_word|hash)\s*\.(?:c_str|substr)\s*\(|"
    r"\b(?:tokens_to_str|common_token_to_piece|tokens_to_output_formatted_string)\s*\(|"
    r"\btoken_with_probs\.tok\b|\bss\.str\s*\(|\be\.what\s*\(",
)
# The exact known token-dump construction, not a normal count or tokenization.
TOKEN_DUMP = re.compile(r'\bs[s]?\s*<<[^;]*prompt_tokens\s*=\s*"', re.S)
LOG_START = re.compile(r'\bLOG_(?:INFO|ERROR|WARNING|WARN|VERBOSE|DEBUG)\s*\(')

def log_calls(source):
    """Extract balanced calls, respecting quotes and escaped quotes."""
    for match in LOG_START.finditer(source):
        quote = None
        escaped = False
        depth = 1
        for i in range(match.end(), len(source)):
            c = source[i]
            if quote:
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == quote:
                    quote = None
            elif c in ('"', "'"):
                quote = c
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    yield source[match.start():i + 1]
                    break
        else:
            raise ValueError("unbalanced native log call")

def check(root):
    problems = []
    for filename, markers in TARGETS.items():
        source = (root / filename).read_text(encoding="utf-8")
        for marker in markers:
            if marker not in source:
                problems.append(f"{filename}: expected redacted call missing")
        if TOKEN_DUMP.search(source):
            problems.append(f"{filename}: token dump construction present")
        for call in log_calls(source):
            if BANNED.search(call):
                # No raw log source or user content emitted in CI.
                problems.append(f"{filename}: sensitive log argument detected")
    return problems

if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("node_modules/llama.rn/cpp")
    problems = check(root)
    if problems:
        print("\n".join(problems))
        sys.exit(1)
    print("Selected native logging source regression checks passed; dynamic canary testing still required.")
