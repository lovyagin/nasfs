#!/usr/bin/env bash
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
source "$(dirname "$0")/lib.sh"
database
mode=${1:-functions}
compdb="$build/compile_commands.json"
need python3
exclude_regex='(^|/)(build[^/]*|cmake_build|out|\.cache|\.git|\.serena|\.agents)(/|$)'

profile_key() {
  python3 - "$compdb" "$1" "$root" "$exclude_regex" <<'PYTHON'
import hashlib
import os
from pathlib import Path
import re
import sys

profile, snapshot, root, exclude_regex = sys.argv[1:]
digest = hashlib.sha256(os.fsencode(profile) + b"\0")
digest.update(Path(snapshot).read_bytes())
digest.update(b"\0sources\0")
excluded = re.compile(exclude_regex)
extensions = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".inl"}
for directory, subdirectories, files in os.walk(root):
    base = Path(directory)
    subdirectories[:] = sorted(
        name for name in subdirectories
        if not excluded.search(str((base / name).relative_to(root)))
    )
    for name in sorted(files):
        path = base / name
        relative = path.relative_to(root)
        if path.suffix.lower() in extensions and not excluded.search(str(relative)):
            digest.update(os.fsencode(relative) + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
print(digest.hexdigest())
PYTHON
}
case "$mode" in
  update)
    need joern-parse
    work=$(mktemp -d "$out/joern.XXXXXX")
    cp "$compdb" "$work/compile_commands.json"
    key=$(profile_key "$work/compile_commands.json")
    joern-parse --language C --output "$work/nasfs.cpg" "$root" \
      --frontend-args --compilation-database "$work/compile_commands.json" \
      --exclude-regex "$exclude_regex" \
      --log-problems 2>&1 | tee "$work/update.log"
    [[ -s "$work/nasfs.cpg" ]] || { echo "Joern did not produce a graph" >&2; exit 2; }
    if [[ $(profile_key "$compdb") != "$key" ]]; then
      echo "Incomplete: analysis inputs changed during update. Run joern.sh update again." >&2
      exit 2
    fi
    mv "$work/nasfs.cpg" "$out/nasfs-$key.cpg"
    ;;
  functions|callers|callees|files|inspect)
    key=$(profile_key "$compdb")
    graph="$out/nasfs-$key.cpg"
    [[ -s "$graph" ]] || {
      echo "Incomplete: graph missing or stale. Run joern.sh update for $compdb" >&2
      exit 2
    }
    need joern
    case "$mode" in
      callers|callees|inspect) [[ ${2:-} ]] || { echo "Function name required" >&2; exit 2; } ;;
    esac
    work=$(mktemp -d "$out/joern-query.XXXXXX")
    (cd "$work" && joern --script "$root/scripts/analyze/query.sc" \
      --param "graph=$graph" --param "mode=$mode" --param "name=${2:-}") 2>&1 | tee "$work/query.log"
    ;;
  *) echo "Usage: $0 update|functions|files|{callers,callees,inspect} FUNCTION" >&2; exit 2 ;;
esac
