#!/usr/bin/env bash
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
source "$(dirname "$0")/lib.sh"
codeql_cmd=${CODEQL:-codeql}
need "$codeql_cmd"
need cmake
need ninja
need python3
suite=${NASFS_CODEQL_SUITE:-codeql/cpp-queries:codeql-suites/cpp-security-extended.qls}
work=$(mktemp -d "$out/codeql.XXXXXX")
echo "CodeQL output: $work"
{
  cmake -S "$root" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DNASFS_INSTALL_SYSTEMD=OFF "$@"
  "$codeql_cmd" database create "$work/db" --language=cpp \
    --source-root="$root" --command="cmake --build \"$work/build\""
  "$codeql_cmd" query run --database="$work/db" --output="$work/compiled-files.bqrs" \
    "$root/scripts/analyze/codeql/compiled-files.ql"
  "$codeql_cmd" bqrs decode --format=csv --output="$work/compiled-files.csv" "$work/compiled-files.bqrs"
  python3 "$root/scripts/analyze/codeql-coverage.py" \
    "$work/build/compile_commands.json" "$work/compiled-files.csv"
  "$codeql_cmd" database analyze "$work/db" "$suite" --format=sarifv2.1.0 \
    --output="$work/results.sarif"
  "$codeql_cmd" database export-diagnostics "$work/db" --format=raw \
    --output="$work/extraction.json"
} 2>&1 | tee "$work/run.log"
