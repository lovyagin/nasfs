#!/usr/bin/env bash
set -euo pipefail

curl --fail --silent --show-error --location \
  https://github.com/doxygen/doxygen/releases/download/Release_1_18_0/doxygen-1.18.0.linux.bin.tar.gz \
  -o "$RUNNER_TEMP/doxygen.tar.gz"
echo "14fa81bdc34171edb5f1f02b1d60e74802f0439b77fa44e592565d517d72df90  $RUNNER_TEMP/doxygen.tar.gz" | sha256sum --check
tar -xzf "$RUNNER_TEMP/doxygen.tar.gz" -C "$RUNNER_TEMP"
echo "$RUNNER_TEMP/doxygen-1.18.0/bin" >> "$GITHUB_PATH"
