#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${1:-$ROOT_DIR/build}"
SERVER_BIN="$BUILD_DIR/nasfs_server"
CLIENT_BIN="$BUILD_DIR/nasfs_client"
BENCH_BIN="$BUILD_DIR/benchmark_read_cache"
# shellcheck source-path=SCRIPTDIR
source "$ROOT_DIR/tests/integration_helpers.sh"
setup_integration

export NASFS_AUTH_METHOD=password NASFS_AUTH_USER=cache-benchmark
export NASFS_AUTH_PASSWORD=benchmark-login NASFS_ENCRYPTION_KEY=benchmark-file-secret
export NASFS_BLOCK_SIZE=4096 NASFS_KEX_ALGORITHMS=ML-KEM-512 NASFS_ECC=off

config="$TEST_ROOT/server.conf"
cat > "$config" <<CONFIG
ListenAddr 127.0.0.1
Port 0
MaxConn 10
LogFile $LOG_DIR/server.log
LogLevel Info
DaemonMode No
PidFile $TEST_ROOT/server.pid
StorageDir $STORAGE_DIR
AuthMethods password
AuthPassword benchmark-login
CONFIG

python3 - "$TEST_ROOT/cache-source" <<'PYTHON'
from pathlib import Path
import sys

Path(sys.argv[1]).write_bytes(bytes(i % 251 for i in range(48 * 4096)))
PYTHON

start_integration_server "$config"
"$CLIENT_BIN" put "$TEST_ROOT/cache-source" cache-benchmark.bin >&2
"$BENCH_BIN" cache-benchmark.bin
