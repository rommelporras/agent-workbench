#!/usr/bin/env bash
set -euo pipefail

# Scans tracked files (or explicit file paths passed as args) for private-key headers,
# AWS access keys, and standalone 12-digit numeric identifiers (outside lockfile integrity hashes).
# Never prints matched source lines to stdout/stderr.
# Exit codes: 0 = clean, 1 = match found, 2 = scanner/usage/enumeration error.

KEY_PAT="-----BEGIN .*PRIVATE"" KEY-----"
AWS_PAT="(AKIA|ASIA)[0-9A-Z]{16}"
NUM_PAT="(^|[^0-9])[0-9]{12}([^0-9]|$)"

check_num_rule() {
  local f="$1"
  local rc=0
  if [ "$(basename "$f")" = "package-lock.json" ]; then
    # Exclude only npm SHA integrity values; still scan resolved URLs and all other fields.
    local tmp_filtered grc=0
    tmp_filtered="$(mktemp)"
    sed -E 's/"integrity"[[:space:]]*:[[:space:]]*"[^"]*"/"integrity": ""/g' -- "$f" > "$tmp_filtered" || grc=$?
    if [ "$grc" -ne 0 ]; then
      rm -f "$tmp_filtered"
      return 2
    fi
    grep -qP -e "$NUM_PAT" -- "$tmp_filtered" || rc=$?
    rm -f "$tmp_filtered"
    return "$rc"
  fi
  grep -qP -e "$NUM_PAT" -- "$f" || rc=$?
  return "$rc"
}

check_file() {
  local f="$1"
  if [ ! -f "$f" ]; then
    printf "ERROR: missing or non-regular file: %s\n" "$f" >&2
    return 2
  fi

  local rc=0
  grep -Iq . "$f" || rc=$?
  if [ "$rc" -eq 1 ]; then
    # Empty or binary file: skip text regex safely.
    return 0
  elif [ "$rc" -ne 0 ]; then
    printf "ERROR: failed reading %s\n" "$f" >&2
    return 2
  fi

  local matched=0

  rc=0
  grep -qP -e "$KEY_PAT" -- "$f" || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf "%s: matched private-key rule\n" "$f" >&2
    matched=1
  elif [ "$rc" -gt 1 ]; then
    printf "ERROR: grep failed on %s\n" "$f" >&2
    return 2
  fi

  rc=0
  grep -qP -e "$AWS_PAT" -- "$f" || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf "%s: matched aws-key rule\n" "$f" >&2
    matched=1
  elif [ "$rc" -gt 1 ]; then
    printf "ERROR: grep failed on %s\n" "$f" >&2
    return 2
  fi

  rc=0
  check_num_rule "$f" || rc=$?
  if [ "$rc" -eq 0 ]; then
    printf "%s: matched 12-digit-id rule\n" "$f" >&2
    matched=1
  elif [ "$rc" -gt 1 ]; then
    printf "ERROR: grep failed on %s\n" "$f" >&2
    return 2
  fi

  return "$matched"
}

main() {
  local found=0
  local rc=0

  if [ "$#" -gt 0 ]; then
    for f in "$@"; do
      rc=0
      check_file "$f" || rc=$?
      if [ "$rc" -eq 2 ]; then
        return 2
      elif [ "$rc" -eq 1 ]; then
        found=1
      fi
    done
    return "$found"
  fi

  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    printf "ERROR: not inside a git worktree and no files specified\n" >&2
    return 2
  fi

  local list_file
  list_file="$(mktemp)"
  trap 'rm -f "$list_file"' RETURN

  if ! git ls-files -z > "$list_file"; then
    printf "ERROR: git ls-files enumeration failed\n" >&2
    return 2
  fi
  if [ ! -s "$list_file" ]; then
    printf "ERROR: git ls-files returned zero tracked files\n" >&2
    return 2
  fi

  while IFS= read -r -d '' f; do
    rc=0
    check_file "$f" || rc=$?
    if [ "$rc" -eq 2 ]; then
      return 2
    elif [ "$rc" -eq 1 ]; then
      found=1
    fi
  done < "$list_file"

  return "$found"
}

main "$@"
