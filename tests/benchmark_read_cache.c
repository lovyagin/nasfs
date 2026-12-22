#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "nasfs_client.h"

enum { BLOCKS = 48, HOT_BLOCKS = 4, HOT_ROUNDS = 12, SCAN_ROUNDS = 2 };
enum { MAX_SAMPLES = 2 * HOT_BLOCKS + SCAN_ROUNDS * BLOCKS };

typedef struct {
  const char* name;
  size_t count;
  unsigned blocks[MAX_SAMPLES];
} trace_t;

static void append_hot(trace_t* trace) {
  for (unsigned block = 0; block < HOT_BLOCKS; block++)
    trace->blocks[trace->count++] = block;
}

static void build_traces(trace_t traces[3]) {
  traces[0].name = "hot";
  traces[1].name = "scan_with_hot";
  traces[2].name = "sequential";
  for (unsigned round = 0; round < HOT_ROUNDS; round++) append_hot(&traces[0]);
  append_hot(&traces[1]);
  append_hot(&traces[1]);
  for (unsigned round = 0; round < SCAN_ROUNDS; round++) {
    for (unsigned block = HOT_BLOCKS; block < BLOCKS; block++)
      traces[1].blocks[traces[1].count++] = block;
    append_hot(&traces[1]);
  }
  for (unsigned block = 0; block < BLOCKS; block++)
    traces[2].blocks[traces[2].count++] = block;
}

static uint64_t nanoseconds(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) abort();
  return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

static int sort_time(const void* a, const void* b) {
  uint64_t first = *(const uint64_t*)a, second = *(const uint64_t*)b;
  return (first > second) - (first < second);
}

static int measure_trace(const nasfs_client_options_t* options,
                         const char* name, size_t cache_limit,
                         nasfs_client_cache_policy_t policy,
                         const trace_t* trace) {
  nasfs_client_session_t* session = NULL;
  nasfs_client_file_t* file = NULL;
  uint8_t* block = NULL;
  int rc = -1;
  if (nasfs_client_session_open(options, &session) != NASFS_CLIENT_READ_OK ||
      nasfs_client_session_configure_cache_policy(session, cache_limit,
                                                  policy) < 0 ||
      nasfs_client_file_open(session, name, &file) != NASFS_CLIENT_READ_OK)
    goto cleanup;
  nasfs_client_read_info_t info;
  nasfs_client_file_info(file, &info);
  if (info.size < (uint64_t)info.block_size * BLOCKS) goto cleanup;

  block = malloc(info.block_size);
  if (!block) goto cleanup;
  uint64_t times[MAX_SAMPLES];
  nasfs_client_read_stats_t before, after;
  nasfs_client_session_read_stats(session, &before);
  for (size_t sample = 0; sample < trace->count; sample++) {
    uint64_t offset = (uint64_t)trace->blocks[sample] * info.block_size;
    size_t read_bytes;
    uint64_t start = nanoseconds();
    nasfs_client_read_status_t status = nasfs_client_file_read(
        file, offset, block, info.block_size, &read_bytes);
    times[sample] = nanoseconds() - start;
    if (status != NASFS_CLIENT_READ_OK || read_bytes != info.block_size)
      goto cleanup;
  }
  nasfs_client_session_read_stats(session, &after);
  uint64_t received = after.received_bytes - before.received_bytes;
  uint64_t sent = after.sent_bytes - before.sent_bytes;
  qsort(times, trace->count, sizeof(times[0]), sort_time);
  size_t median = (trace->count - 1) / 2;
  size_t p95 = (trace->count * 95 + 99) / 100 - 1;
  const char* mode = "off";
  if (cache_limit) mode = policy == NASFS_CLIENT_CACHE_2Q ? "2q" : "lru";
  printf("%s,%s,%zu,%zu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
         ",%" PRIu64 ",%" PRIu64 ",%.3f,%.3f\n",
         trace->name, mode, cache_limit, trace->count,
         after.get_requests - before.get_requests, sent + received,
         after.cache_hits, after.cache_misses, after.cache_evictions,
         (uint64_t)after.cache_memory_bytes, times[median] / 1000.0,
         times[p95] / 1000.0);
  rc = 0;

cleanup:
  free(block);
  nasfs_client_session_close(session);
  if (rc < 0)
    fprintf(stderr, "Read-cache benchmark failed for %s\n", trace->name);
  return rc;
}

int main(int argc, char** argv) {
  const char* port = getenv("NASFS_SERVER_PORT");
  if (argc != 2 || !port) {
    fprintf(stderr, "Usage: benchmark_read_cache <remote_name>\n");
    return 1;
  }
  nasfs_client_options_t options = {
      .ip = getenv("NASFS_SERVER_IP"),
      .port = atoi(port),
      .home = getenv("HOME"),
      .kex_algorithms = "ML-KEM-512",
      .cipher_algorithms = "xchacha20poly1305",
      .auth_method = getenv("NASFS_AUTH_METHOD"),
      .auth_user = getenv("NASFS_AUTH_USER"),
      .auth_password = getenv("NASFS_AUTH_PASSWORD"),
      .encryption_password = getenv("NASFS_ENCRYPTION_KEY"),
      .author_key = getenv("NASFS_AUTHOR_PUBLIC_KEY"),
      .block_size = NASFS_VERSION_MIN_BLOCK,
  };
  trace_t traces[3] = {0};
  build_traces(traces);
  puts(
      "trace,cache,limit_bytes,reads,get_requests,network_bytes,hits,misses,"
      "evictions,cache_memory_bytes,p50_us,p95_us");
  for (size_t i = 0; i < sizeof(traces) / sizeof(traces[0]); i++) {
    if (measure_trace(&options, argv[1], 0, NASFS_CLIENT_CACHE_LRU,
                      &traces[i]) < 0 ||
        measure_trace(&options, argv[1], 34816, NASFS_CLIENT_CACHE_LRU,
                      &traces[i]) < 0 ||
        measure_trace(&options, argv[1], 34816, NASFS_CLIENT_CACHE_2Q,
                      &traces[i]) < 0)
      return 1;
  }
  return 0;
}
