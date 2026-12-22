#!/usr/bin/env bash
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
source "$(dirname "$0")/lib.sh"
database
need python3
status=0
run() {
  local name=$1
  shift
  if ! need "$1"; then
    status=1
  elif ! "$@" > "$out/$name.log" 2>&1; then
    echo "$name failed or reported findings. See $out/$name.log" >&2
    status=1
  fi
}
run cppcheck cppcheck --project="$build/compile_commands.json" \
  --enable=warning,style,performance,portability,information,unusedFunction --error-exitcode=1
run clang-tidy python3 - "$build" "${CLANG_TIDY:-clang-tidy}" <<'PYTHON'
import json
import os
from pathlib import Path
import subprocess
import sys

build, clang_tidy = sys.argv[1:]
with (Path(build) / "compile_commands.json").open() as database:
    entries = json.load(database)

sources = dict.fromkeys(
    os.path.abspath(Path(entry["directory"]) / entry["file"])
    for entry in entries
    if Path(entry["file"]).suffix == ".c"
)
if not sources:
    sys.exit("Incomplete: no C sources in the selected compilation database")

sys.exit(subprocess.call([clang_tidy, "-p", build, "--warnings-as-errors=*", *sources]))
PYTHON
run clang-sa python3 "$root/scripts/analyze/clang-sa.py" "$build" "$out"
echo "Logs: $out"
exit "$status"
