#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN="${NASFS_SERVER_BIN:-$ROOT_DIR/server/nasfs_server}"
CLIENT_BIN="${NASFS_CLIENT_BIN:-$ROOT_DIR/client/nasfs_client}"
SESSION_BIN="${NASFS_SESSION_TEST_BIN:-$ROOT_DIR/tests/test_read_session}"
# shellcheck source-path=SCRIPTDIR
source "$ROOT_DIR/tests/integration_helpers.sh"
setup_integration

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
AuthPassword test-login
VersionRetentionSeconds 0
CONFIG

python3 - "$TEST_ROOT" <<'PYTHON'
from pathlib import Path
import sys

parent = Path(sys.argv[1])
(parent / "empty").touch()
(parent / "small").write_bytes(bytes(4096))
(parent / "large").write_bytes(bytes(256 * 4096))
for shift in range(2):
    (parent / str(shift)).write_bytes(bytes((i + shift) % 251 for i in range(12323)))
PYTHON

start_integration_server "$config"
"$SESSION_BIN" "$TEST_ROOT/0" "$TEST_ROOT/1" "$STORAGE_DIR" "$TEST_ROOT/empty" "$TEST_ROOT/large" "$TEST_ROOT/small"

export NASFS_AUTH_METHOD=password NASFS_AUTH_USER=read-session
export NASFS_AUTH_PASSWORD=test-login NASFS_ENCRYPTION_KEY=test-file-secret
export NASFS_KEX_ALGORITHMS=ML-KEM-512
NASFS_BLOCK_SIZE=4096 "$CLIENT_BIN" put "$TEST_ROOT/1" cli-ranges.bin > "$LOG_DIR/cli-put.log"
"$CLIENT_BIN" read cli-ranges.bin 1 4 2 3 > "$TEST_ROOT/ranges"
printf '\002\003\004\005\003\004\005' > "$TEST_ROOT/expected-ranges"
cmp "$TEST_ROOT/ranges" "$TEST_ROOT/expected-ranges"

printf 'ReadCacheBytes 0\n' >> "$config"
NASFS_CLIENT_CONFIG="$config" "$CLIENT_BIN" read --stats cli-ranges.bin 1 4 2 3 \
    > "$TEST_ROOT/cache-off" 2> "$TEST_ROOT/cache-off.stats"
cmp "$TEST_ROOT/cache-off" "$TEST_ROOT/expected-ranges"
grep -Fx 'GET requests: 3, cache hits: 0, cache misses: 0' "$TEST_ROOT/cache-off.stats"

printf 'ReadCacheBytes 5000\n' >> "$config"
NASFS_CLIENT_CONFIG="$config" "$CLIENT_BIN" read --stats cli-ranges.bin 1 4 2 3 \
    > "$TEST_ROOT/cache-on" 2> "$TEST_ROOT/cache-on.stats"
cmp "$TEST_ROOT/cache-on" "$TEST_ROOT/expected-ranges"
grep -Fx 'GET requests: 2, cache hits: 1, cache misses: 1' "$TEST_ROOT/cache-on.stats"

printf 'ReadCacheBytes 8704\nReadCachePolicy lru\n' >> "$config"
NASFS_CLIENT_CONFIG="$config" "$CLIENT_BIN" read --stats cli-ranges.bin 0 1 0 1 4096 1 8192 1 0 1 \
    > "$TEST_ROOT/lru" 2> "$TEST_ROOT/lru.stats"
grep -Fx 'GET requests: 5, cache hits: 1, cache misses: 4' "$TEST_ROOT/lru.stats"

printf 'ReadCachePolicy 2q\n' >> "$config"
NASFS_CLIENT_CONFIG="$config" "$CLIENT_BIN" read --stats cli-ranges.bin 0 1 0 1 4096 1 8192 1 0 1 \
    > "$TEST_ROOT/2q" 2> "$TEST_ROOT/2q.stats"
cmp "$TEST_ROOT/lru" "$TEST_ROOT/2q"
grep -Fx 'GET requests: 4, cache hits: 2, cache misses: 3' "$TEST_ROOT/2q.stats"

printf 'ReadCachePolicy invalid\n' >> "$config"
if NASFS_CLIENT_CONFIG="$config" "$CLIENT_BIN" read cli-ranges.bin 0 1 \
    > "$TEST_ROOT/invalid" 2> "$TEST_ROOT/invalid.log"; then
    echo "Expected the client to reject an invalid cache policy" >&2
    exit 1
fi
grep -F 'invalid ReadCachePolicy' "$TEST_ROOT/invalid.log"
test ! -s "$TEST_ROOT/invalid"
