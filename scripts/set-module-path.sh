#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_PATH="${1:-}"
if [[ -z "$MODULE_PATH" ]]; then
  echo "Usage: $0 github.com/<owner>/<repository>" >&2
  exit 2
fi
if [[ ! "$MODULE_PATH" =~ ^github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "Expected a GitHub module path: github.com/<owner>/<repository>" >&2
  exit 2
fi

python3 - "$ROOT" "$MODULE_PATH" <<'PYCODE'
from pathlib import Path
import re, sys
root = Path(sys.argv[1])
new = sys.argv[2]
repo_url = "https://" + new
mod = root / "go.mod"
text = mod.read_text()
m = re.search(r"^module\s+(\S+)", text, re.M)
if not m:
    raise SystemExit("go.mod has no module declaration")
old = m.group(1)
mod.write_text(re.sub(r"^module\s+\S+", f"module {new}", text, count=1, flags=re.M))
for p in root.rglob("*.go"):
    s = p.read_text()
    if old in s:
        p.write_text(s.replace(old, new))
for p in root.rglob("*.md"):
    s = p.read_text()
    updated = s.replace(old, new).replace("https://" + old, repo_url)
    if updated != s:
        p.write_text(updated)
print(f"Updated Go module and documentation URLs to {new}")
PYCODE

echo "Run: gofmt -w cmd internal && go test ./... && go vet ./..."
