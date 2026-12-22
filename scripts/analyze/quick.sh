#!/usr/bin/env bash
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
status=0
"$dir/static.sh" || status=1
"$dir/sanitizers.sh" || status=1
exit "$status"
