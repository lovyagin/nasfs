#!/usr/bin/env bash
set -euo pipefail
# shellcheck source-path=SCRIPTDIR
source "$(dirname "$0")/lib.sh"
need cmake
need ctest
san_build="$root/build-analysis-sanitizers"
san_mode=asan-ubsan
options=(-DNASFS_ENABLE_SANITIZERS=ON)
if [[ ${1:-} == --thread ]]; then
  shift
  san_build="$root/build-analysis-tsan"
  san_mode=tsan
  options=(-DNASFS_ENABLE_SANITIZERS=OFF -DCMAKE_C_FLAGS=-fsanitize=thread
    -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread)
  log=tsan.log
else
  log=sanitizers.log
fi
if [[ -n ${NASFS_SANITIZERS_BUILD:-} ]]; then
  san_build="$NASFS_SANITIZERS_BUILD/$san_mode"
fi
if [[ $# -eq 0 ]]; then set -- -R '^unit_'; fi
{
  cmake -S "$root" -B "$san_build" -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DNASFS_INSTALL_SYSTEMD=OFF \
    -DENABLE_DEBUG=ON "${options[@]}"
  cmake --build "$san_build" --parallel
  ctest --test-dir "$san_build" --output-on-failure "$@"
} 2>&1 | tee "$out/$log"
