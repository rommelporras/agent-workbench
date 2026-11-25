#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCANNER="$SCRIPT_DIR/privacy-scan.sh"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

CLEAN_FILE="$TMPDIR/clean.txt"
BAD_FILE="$TMPDIR/bad.txt"
MISSING_FILE="$TMPDIR/does-not-exist.txt"

printf "safe public content\n" > "$CLEAN_FILE"
# Construct synthetic secrets dynamically so this test file itself stays clean.
SYNTHETIC_KEY="AKIA""0123456789ABCDEF"
SYNTHETIC_ID="123456""789012"
printf "leaked=%s\n" "$SYNTHETIC_KEY" > "$BAD_FILE"

# 1. Clean file must exit 0.
rc=0
"$SCANNER" "$CLEAN_FILE" || rc=$?
if [ "$rc" -ne 0 ]; then
  printf "FAIL: expected exit 0 for clean file, got %d\n" "$rc" >&2
  exit 1
fi

# 2. Dirty file must exit 1 AND never echo the matched secret text.
rc=0
out="$("$SCANNER" "$BAD_FILE" 2>&1)" || rc=$?
if [ "$rc" -ne 1 ]; then
  printf "FAIL: expected exit 1 for dirty file, got %d\n" "$rc" >&2
  exit 1
fi
if printf "%s" "$out" | grep -qF -e "$SYNTHETIC_KEY"; then
  printf "FAIL: scanner output echoed matched secret text\n" >&2
  exit 1
fi

# 3. Missing file must exit 2 (scanner error distinguished from clean/match).
rc=0
"$SCANNER" "$MISSING_FILE" >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 2 ]; then
  printf "FAIL: expected exit 2 for missing file, got %d\n" "$rc" >&2
  exit 1
fi

# 4. No-argument Git enumeration failure (corrupt GIT_INDEX_FILE) must exit 2.
BAD_REPO="$TMPDIR/bad-repo"
mkdir -p "$BAD_REPO"
git -C "$BAD_REPO" init -q
printf "not-a-valid-git-index" > "$TMPDIR/corrupt.idx"
rc=0
(cd "$BAD_REPO" && GIT_INDEX_FILE="$TMPDIR/corrupt.idx" "$SCANNER" >/dev/null 2>&1) || rc=$?
if [ "$rc" -ne 2 ]; then
  printf "FAIL: expected exit 2 on git ls-files failure, got %d\n" "$rc" >&2
  exit 1
fi

# 5. Lockfile resolved URL with 12-digit numeric ID must exit 1 without echoing ID.
LOCK_FILE="$TMPDIR/package-lock.json"
printf '{\n  "packages": {\n    "node_modules/pkg": {\n      "resolved": "https://example.invalid/%s/pkg.tgz",\n      "integrity": "sha512-abc="\n    }\n  }\n}\n' "$SYNTHETIC_ID" > "$LOCK_FILE"
rc=0
lock_out="$("$SCANNER" "$LOCK_FILE" 2>&1)" || rc=$?
if [ "$rc" -ne 1 ]; then
  printf "FAIL: expected exit 1 for lockfile resolved URL numeric ID, got %d\n" "$rc" >&2
  exit 1
fi
if printf "%s" "$lock_out" | grep -qF -e "$SYNTHETIC_ID"; then
  printf "FAIL: scanner output echoed matched lockfile numeric ID\n" >&2
  exit 1
fi

# 6. Empty Git index (zero tracked files) must exit 2.
EMPTY_REPO="$TMPDIR/empty-repo"
mkdir -p "$EMPTY_REPO"
git -C "$EMPTY_REPO" init -q
rc=0
(cd "$EMPTY_REPO" && "$SCANNER" >/dev/null 2>&1) || rc=$?
if [ "$rc" -ne 2 ]; then
  printf "FAIL: expected exit 2 on empty git index, got %d\n" "$rc" >&2
  exit 1
fi

# 7. Same-line integrity + resolved URL in package-lock.json must still exit 1.
SAME_LINE_LOCK="$TMPDIR/same-line/package-lock.json"
mkdir -p "$(dirname "$SAME_LINE_LOCK")"
printf '{"integrity": "sha512-%s", "resolved": "https://example.invalid/%s.tgz"}\n' "$SYNTHETIC_ID" "$SYNTHETIC_ID" > "$SAME_LINE_LOCK"
rc=0
"$SCANNER" "$SAME_LINE_LOCK" >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 1 ]; then
  printf "FAIL: expected exit 1 for same-line integrity+resolved numeric ID, got %d\n" "$rc" >&2
  exit 1
fi

printf "privacy-scan tests: 7/7 passed\n"
