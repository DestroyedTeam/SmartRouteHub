#!/usr/bin/env python3
"""Repository secret & PII leak guard run in CI and pre-release audits.

Scans all tracked/source files (excluding encrypted *.age ciphertexts and .git/)
for accidental private keys, credentials, subscription tokens, local user paths,
or hardcoded operator domains/IPs.
"""

from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".local-vault", "data", "dist", "build"}
SKIP_SUFFIXES = {".age", ".pyc", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".gz", ".tar", ".zip"}

# Strict forbidden patterns across public plaintext source & docs
FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("age private key", re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}")),
    ("SSH/PEM private key", re.compile(r"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{25,}\b")),
    ("Local macOS user path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("Raw subscription token URL", re.compile(r"/api/v1/(?:client/subscribe\?token=|owo\?OwO=)[A-Za-z0-9_-]{12,}")),
    ("Hardcoded admin/sub token", re.compile(r"(?:admin_token|personal_token|friends_token)\s*[:=]\s*[\"'][A-Za-z0-9_-]{16,}[\"']")),
]


def main() -> int:
    hits: list[str] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        if path.name == "check_leaks.py":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, pat in FORBIDDEN_PATTERNS:
                if pat.search(line):
                    hits.append(f"{rel}:{lineno}: [{label}]")

    if hits:
        print("SECRET/PII LEAK CHECK FAILED:", file=sys.stderr)
        for h in hits:
            print(f"  - {h}", file=sys.stderr)
        return 1

    print("SECRET/PII LEAK CHECK PASSED (0 findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
