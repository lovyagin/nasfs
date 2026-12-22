#!/usr/bin/env bash
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
build=${NASFS_ANALYSIS_BUILD:-"$root/build-lint"}
out=${NASFS_ANALYSIS_OUT:-"$root/out/analysis"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
if [[ -d "$build" ]]; then build=$(cd "$build" && pwd); fi

tools="$root/.cache/analyze/tools"
export PATH="$tools/bin:$tools/joern-cli:$tools/codeql:$PATH"

need() {
  command -v "$1" >/dev/null || { echo "Incomplete: missing $1" >&2; return 127; }
}

database() {
  if [[ ! -s "$build/compile_commands.json" ]]; then
    if [[ -z ${NASFS_ANALYSIS_BUILD:-} ]]; then
      echo "Incomplete: run scripts/analyze/setup.sh to generate $build/compile_commands.json" >&2
    else
      echo "Incomplete: generate $build/compile_commands.json with CMake or unset NASFS_ANALYSIS_BUILD" >&2
    fi
    return 2
  fi
}
