#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
build="$root/build-lint"

cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DNASFS_INSTALL_SYSTEMD=OFF \
  -DENABLE_DEBUG=OFF -DNASFS_ENABLE_SANITIZERS=OFF
cmake --build "$build" --parallel
printf 'Compilation database: %s\n' "$build/compile_commands.json"
