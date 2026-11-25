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
# Construct synthetic key dynamically so this test file itself stays clean.
SYNTHETIC_KEY="AKIA""0123456789ABCDEF"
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

printf "privacy-scan tests: 3/3 passed\n"
