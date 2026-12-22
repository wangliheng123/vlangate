#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

bad=0

# Reject likely runtime secrets and generated deployment artifacts.
while IFS= read -r -d '' f; do
  rel="${f#./}"
  case "$rel" in
    .git/*|.github/*) continue ;;
  esac
  base="$(basename "$rel")"
  case "$base" in
    *.ovpn|*.key|*.pem|*.crt|*.cer|*.csr|*.der|*.p7b|*.p7c|*.p12|*.pfx|*.jks|*.keystore|*.sqlite|*.sqlite3|setup.token|state.json)
      echo "BLOCKED: sensitive/generated file in source tree: $rel" >&2
      bad=1
      ;;
  esac
done < <(find . -type f -print0)

if grep -RIlE --exclude-dir=.git --exclude='audit-source.sh' -- \
  '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----' .; then
  echo "BLOCKED: possible private key or inline secret detected; inspect manually." >&2
  bad=1
fi

if [[ ! -f LICENSE || ! -f NOTICE || ! -f SECURITY.md ]]; then
  echo "BLOCKED: required open-source notice files are missing." >&2
  bad=1
fi

if (( bad != 0 )); then
  exit 1
fi

echo "Source tree checks passed. Manual review is still required before publication."
