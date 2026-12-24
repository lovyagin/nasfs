#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#include "nasfs_client.h"
#include "protocol.h"

#define CHECK(condition)                                              \
  do {                                                                \
    if (!(condition)) {                                               \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
      goto cleanup;                                                   \
    }                                                                 \
  } while (0)

typedef struct {
  unsigned handshakes;
  int cancel;
} observed_t;

static void observe(void* data, nasfs_client_event_t event, size_t index,
                    uint64_t bytes, const char* message) {
  observed_t* observed = data;
  (void)index;
  (void)bytes;
  if (event == NASFS_CLIENT_INFO && message &&
      strstr(message, "Initiating PQC Handshake"))
    observed->handshakes++;
}

static int cancelled(void* data) { return ((observed_t*)data)->cancel; }

static volatile sig_atomic_t caught_signal;

static void record_signal(int signum) { caught_signal = signum; }

static int publish(const nasfs_client_options_t* options, const char* source,
                   const char* name) {
  nasfs_client_result_t result;
  const nasfs_client_request_t request = {
      .operation = NASFS_CLIENT_PUT,
      .local_path = source,
      .remote_name = name,
  };
  return nasfs_client_run(options, &request, &result, 1);
}

static int matches(const uint8_t* bytes, uint64_t offset, size_t size,
                   unsigned shift) {
  for (size_t i = 0; i < size; i++) {
    if (bytes[i] != (offset + i + shift) % 251) return 0;
  }
  return 1;
}

static int version_path(char* path, size_t capacity, const char* storage,
                        const nasfs_client_version_t* version) {
  char hex[2 * NASFS_VERSION_DIGEST_SIZE + 1];
  for (size_t i = 0; i < sizeof(version->digest); i++)
    snprintf(hex + 2 * i, 3, "%02x", version->digest[i]);
  int length =
      snprintf(path, capacity, "%s/.nasfs-versions/v-%s", storage, hex);
  return length < 0 || (size_t)length >= capacity ? -1 : 0;
}

static int corrupt_first_block(const char* storage,
                               const nasfs_client_version_t* version) {
  char path[4096];
  if (version_path(path, sizeof(path), storage, version) < 0) return -1;
  FILE* file = fopen(path, "r+b");
  if (!file) return -1;
  long offset = NASFS_VERSION_DATA_OFFSET + NASFS_BLOCK_META_SIZE;
  int original;
  int failed =
      fseek(file, offset, SEEK_SET) != 0 || (original = fgetc(file)) == EOF ||
      fseek(file, offset, SEEK_SET) != 0 || fputc(original ^ 1, file) == EOF;
  return fclose(file) != 0 || failed;
}

static int measure_open(nasfs_client_session_t* session, const char* name,
                        uint64_t expected_size) {
  nasfs_client_file_t* file = NULL;
  uint64_t start = uv_hrtime();
  if (nasfs_client_file_open(session, name, &file) != NASFS_CLIENT_READ_OK)
    return -1;
  uint64_t opened = uv_hrtime();
  nasfs_client_read_info_t info;
  nasfs_client_file_info(file, &info);
  uint8_t byte = 255;
  size_t count = 0;
  nasfs_client_read_status_t status =
      nasfs_client_file_read(file, 0, &byte, 1, &count);
  uint64_t read = uv_hrtime();
  nasfs_client_file_close(file);
  if (status != NASFS_CLIENT_READ_OK || info.size != expected_size ||
      info.block_size != 4096 || count != (expected_size != 0) ||
      (count && byte != 0))
    return -1;
  printf("%s (%llu blocks): open %.3f ms, first read %.3f ms\n", name,
         (unsigned long long)((expected_size + 4095) / 4096),
         (opened - start) / 1e6, (read - opened) / 1e6);
  return 0;
}

int main(int argc, char** argv) {
  const char* port = getenv("NASFS_SERVER_PORT");
  if (argc != 7 || !port) return 1;
  observed_t observed = {0};
  nasfs_client_options_t reader = {
      .ip = "127.0.0.1",
      .port = atoi(port),
      .home = getenv("HOME"),
      .kex_algorithms = "ML-KEM-512",
      .cipher_algorithms = "xchacha20poly1305",
      .auth_method = "password",
      .auth_user = "read-session",
      .auth_password = "test-login",
      .encryption_password = "test-file-secret",
      .author_key = getenv("NASFS_AUTHOR_PUBLIC_KEY"),
      .block_size = 4096,
      .watch_signals = 1,
      .notify = observe,
      .should_cancel = cancelled,
      .callback_data = &observed,
  };
  nasfs_client_options_t writer = reader;
  writer.author_key = getenv("NASFS_AUTHOR_SIGNING_SEED");
  writer.file_cipher = NASFS_CIPHER_XSALSA20_POLY1305;
  writer.file_hash = NASFS_VERSION_BLAKE2B;
  writer.ecc = NASFS_ECC_RS_8;
  writer.notify = NULL;
  writer.should_cancel = NULL;
  writer.watch_signals = 0;

  nasfs_client_session_t* session = NULL;
  nasfs_client_session_t* rejected = NULL;
  nasfs_client_file_t* first = NULL;
  nasfs_client_file_t* current = NULL;
  uint8_t bytes[64];
  size_t size;
  int rc = 1;

  struct sigaction action = {.sa_handler = record_signal};
  CHECK(sigemptyset(&action.sa_mask) == 0);
  CHECK(sigaction(SIGTERM, &action, NULL) == 0);
  CHECK(sigaction(SIGINT, &action, NULL) == 0);
  CHECK(publish(&writer, argv[1], "session.bin") == 0);
  CHECK(nasfs_client_session_open(&reader, &session) == NASFS_CLIENT_READ_OK);
  CHECK(raise(SIGTERM) == 0);
  CHECK(caught_signal == SIGTERM);
  CHECK(raise(SIGINT) == 0);
  CHECK(caught_signal == SIGINT);
  CHECK(nasfs_client_file_open(session, "absent", &first) ==
        NASFS_CLIENT_READ_NOT_FOUND);
  CHECK(first == NULL);
  CHECK(publish(&writer, argv[4], "empty.bin") == 0);
  CHECK(publish(&writer, argv[5], "many-blocks.bin") == 0);
  CHECK(measure_open(session, "empty.bin", 0) == 0);
  CHECK(publish(&writer, argv[6], "one-block.bin") == 0);
  CHECK(measure_open(session, "one-block.bin", 4096) == 0);
  CHECK(measure_open(session, "many-blocks.bin", 256 * 4096) == 0);
  /* Leave the name and catalog entry in place while hiding its container. */
  CHECK(nasfs_client_file_open(session, "one-block.bin", &first) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_read_info_t missing;
  nasfs_client_file_info(first, &missing);
  nasfs_client_file_close(first);
  first = NULL;
  char path[4096];
  CHECK(version_path(path, sizeof(path), argv[3], &missing.version) == 0);
  CHECK(remove(path) == 0);
  CHECK(nasfs_client_file_open(session, "one-block.bin", &first) ==
        NASFS_CLIENT_READ_NOT_FOUND);
  CHECK(first == NULL);
  CHECK(nasfs_client_file_open(session, "session.bin", &first) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_read_info_t original;
  nasfs_client_file_info(first, &original);
  CHECK(original.size == 12323 && original.block_size == 4096 &&
        original.ecc == NASFS_ECC_RS_8);

  CHECK(nasfs_client_file_read(first, 77, bytes, 19, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 19 && matches(bytes, 77, size, 0));
  CHECK(nasfs_client_file_read(first, 4090, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(bytes) && matches(bytes, 4090, size, 0));

  nasfs_client_read_stats_t before, after;
  uint8_t range[12322];
  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(first, 1, range, sizeof(range), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(range) && matches(range, 1, size, 0));
  nasfs_client_session_read_stats(session, &after);
  uint64_t uncached_received = after.received_bytes - before.received_bytes;
  uint64_t uncached_sent = after.sent_bytes - before.sent_bytes;

  CHECK(nasfs_client_session_configure_cache(session, 16384) == 0);
  before = after;
  CHECK(nasfs_client_file_read(first, 1, range, sizeof(range), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(range) && matches(range, 1, size, 0));
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests + 1 &&
        after.received_bytes - before.received_bytes == uncached_received &&
        after.sent_bytes - before.sent_bytes == uncached_sent &&
        after.cache_misses == 4 && after.cache_hits == 0);
  before = after;
  CHECK(nasfs_client_file_read(first, 1, range, sizeof(range), &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests &&
        after.received_bytes == before.received_bytes &&
        after.sent_bytes == before.sent_bytes && after.cache_hits == 4);

  CHECK(nasfs_client_session_configure_cache(session, 5000) == 0);
  CHECK(nasfs_client_file_read(first, 4096, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(first, 0, range, 8192, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 8192 && matches(range, 0, size, 0));
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests + 1 &&
        after.cache_hits == before.cache_hits + 1 &&
        after.cache_evictions == before.cache_evictions + 1);

  CHECK(nasfs_client_session_configure_cache_policy(
            session, 5000, NASFS_CLIENT_CACHE_2Q) == 0);
  CHECK(nasfs_client_file_read(first, 4096, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(first, 0, range, 8192, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 8192 && matches(range, 0, size, 0));
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests + 1 &&
        after.cache_hits == before.cache_hits + 1 &&
        after.cache_evictions == before.cache_evictions + 1);

  CHECK(nasfs_client_session_configure_cache(session, 8704) == 0);
  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(first, 77, bytes, 19, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests + 1 &&
        after.received_bytes > before.received_bytes &&
        after.cache_misses == 1);

  before = after;
  CHECK(nasfs_client_file_read(first, 77, bytes, 19, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 19 && matches(bytes, 77, size, 0));
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests &&
        after.received_bytes == before.received_bytes &&
        after.sent_bytes == before.sent_bytes && after.cache_hits == 1);

  CHECK(nasfs_client_file_read(first, 4090, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(bytes) && matches(bytes, 4090, size, 0));
  CHECK(nasfs_client_file_read(first, 0, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(nasfs_client_file_read(first, 8192, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &before);
  CHECK(before.cache_evictions == 1 && before.cache_memory_bytes <= 8704);
  CHECK(nasfs_client_file_read(first, 77, bytes, 19, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(nasfs_client_file_read(first, 4096, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.cache_hits == before.cache_hits + 1 &&
        after.get_requests == before.get_requests + 1 &&
        after.cache_evictions == 2);

  CHECK(nasfs_client_session_configure_cache(session, 8704) == 0);
  CHECK(nasfs_client_file_read(first, 0, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  writer.ecc = NASFS_ECC_OFF;
  CHECK(publish(&writer, argv[2], "session.bin") == 0);
  CHECK(nasfs_client_file_open(session, "session.bin", &current) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_read_info_t latest;
  nasfs_client_file_info(current, &latest);
  CHECK(memcmp(original.version.id, latest.version.id,
               sizeof(latest.version.id)) == 0);
  CHECK(memcmp(original.version.digest, latest.version.digest,
               sizeof(latest.version.digest)) != 0);

  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(current, 0, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 1 && bytes[0] == 1);
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests + 1);
  CHECK(nasfs_client_file_read(first, 12286, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 37 && matches(bytes, 12286, size, 0));
  CHECK(nasfs_client_file_read(current, 12286, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == 37 && matches(bytes, 12286, size, 1));
  CHECK(nasfs_client_file_read(current, UINT64_MAX, bytes, sizeof(bytes),
                               &size) == NASFS_CLIENT_READ_OK);
  CHECK(size == 0 && observed.handshakes == 1);

  uv_sleep(150);
  observed.cancel = 1;
  CHECK(nasfs_client_file_read(first, 0, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_CANCELLED);
  CHECK(size == 0);
  observed.cancel = 0;
  CHECK(nasfs_client_file_read(first, 0, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(bytes) && matches(bytes, 0, size, 0));
  nasfs_client_options_t wrong = reader;
  wrong.auth_password = "different-login";
  CHECK(nasfs_client_session_open(&wrong, &rejected) ==
        NASFS_CLIENT_READ_ACCESS);
  CHECK(rejected == NULL);

  CHECK(nasfs_client_session_configure_cache_policy(
            session, 8704, NASFS_CLIENT_CACHE_2Q) == 0);
  // A repeat promotes block zero. Later one-use blocks evict from A1.
  CHECK(nasfs_client_file_read(first, 0, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(nasfs_client_file_read(first, 0, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(nasfs_client_file_read(first, 4096, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(nasfs_client_file_read(first, 8192, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(first, 0, bytes, 1, &size) ==
        NASFS_CLIENT_READ_OK);
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests && after.cache_hits == 2 &&
        after.cache_evictions == 1 && after.cache_memory_bytes <= 8704);

  const nasfs_client_request_t collect = {.operation = NASFS_CLIENT_COLLECT};
  nasfs_client_result_t collected;
  CHECK(nasfs_client_run(&writer, &collect, &collected, 1) == 0);
  CHECK(collected.outcome == NASFS_CLIENT_COLLECTED);
  nasfs_client_session_read_stats(session, &before);
  CHECK(nasfs_client_file_read(first, 0, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(bytes) && matches(bytes, 0, size, 0));
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.get_requests == before.get_requests);
  memset(bytes, 0x7f, sizeof(bytes));
  CHECK(nasfs_client_file_read(first, 4096, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_NOT_FOUND);
  CHECK(size == 0 && bytes[0] == 0x7f);
  CHECK(nasfs_client_file_read(current, 0, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_OK);
  CHECK(size == sizeof(bytes) && matches(bytes, 0, size, 1));
  CHECK(observed.handshakes == 2); /* includes the refused login */
  CHECK(nasfs_client_session_configure_cache(session, 8704) == 0);
  nasfs_client_session_read_stats(session, &before);
  CHECK(corrupt_first_block(argv[3], &latest.version) == 0);
  memset(bytes, 0x7f, sizeof(bytes));
  CHECK(nasfs_client_file_read(current, 0, bytes, sizeof(bytes), &size) ==
        NASFS_CLIENT_READ_VERIFICATION);
  CHECK(size == 0);
  nasfs_client_session_read_stats(session, &after);
  CHECK(after.cache_misses == 1 && after.cache_hits == 0 &&
        after.cache_memory_bytes == before.cache_memory_bytes);
  for (size_t i = 0; i < sizeof(bytes); i++) CHECK(bytes[i] == 0x7f);
  rc = 0;

cleanup:
  nasfs_client_file_close(first);
  nasfs_client_session_close(session); /* also releases current */
  nasfs_client_session_close(rejected);
  return rc;
}
