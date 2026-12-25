/** @file nasfs_client.h
 * Synchronous client API for authenticated batches and versioned transfers.
 */

#ifndef NASFS_CLIENT_H
#define NASFS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "version.h"

#define NASFS_MAX_BATCH 512

typedef enum {
  NASFS_CLIENT_PUT = 1,
  NASFS_CLIENT_GET,
  NASFS_CLIENT_RESOLVE,
  NASFS_CLIENT_COLLECT
} nasfs_client_operation_t;

typedef struct {
  uint8_t id[NASFS_OBJECT_ID_SIZE];
  uint8_t digest[NASFS_VERSION_DIGEST_SIZE];
} nasfs_client_version_t;

typedef struct {
  nasfs_client_operation_t operation;
  const char* local_path;
  const char* remote_name;
  int create_only;
  /** Exact GET selector, or NULL to resolve the current version by name. */
  const nasfs_client_version_t* version;
  /** Byte offset for an exact GET. */
  uint64_t offset;
  /** Byte count for an exact GET, or UINT64_MAX through EOF. */
  uint64_t length;
  /** Optional local journal for PUT or a full exact GET. */
  const char* checkpoint;
} nasfs_client_request_t;

typedef enum {
  NASFS_CLIENT_NOT_STARTED,
  NASFS_CLIENT_FAILED,
  NASFS_CLIENT_REJECTED,
  NASFS_CLIENT_CANCELLED,
  NASFS_CLIENT_PUT_UNKNOWN,
  NASFS_CLIENT_PUT_PUBLISHED,
  NASFS_CLIENT_GET_PUBLISHED,
  NASFS_CLIENT_RESOLVED,
  NASFS_CLIENT_COLLECTED,
  NASFS_CLIENT_NOT_FOUND,
  NASFS_CLIENT_CONFLICT,
  NASFS_CLIENT_QUOTA
} nasfs_client_outcome_t;

typedef struct {
  nasfs_client_outcome_t outcome;
  nasfs_client_version_t version;
} nasfs_client_result_t;

typedef enum {
  NASFS_CLIENT_INFO,
  NASFS_CLIENT_ERROR,
  NASFS_CLIENT_STARTED,
  NASFS_CLIENT_PROGRESS,
  NASFS_CLIENT_COMPLETED
} nasfs_client_event_t;

/**
 * Batch notification on the calling thread. Operation events carry a
 * zero-based request index and a NULL message. INFO and ERROR carry a
 * message borrowed for the callback and use zero for index and bytes.
 */
typedef void (*nasfs_client_notify_fn)(void* data, nasfs_client_event_t event,
                                       size_t index, uint64_t bytes,
                                       const char* message);

typedef struct {
  const char* ip;
  int port;
  const char* home;
  const char* server_pin;
  const char* kex_algorithms;
  const char* cipher_algorithms;
  const char* auth_method;
  const char* auth_user;
  const char* auth_password;
  const char* identity_file;
  const char* auth_sig_algorithm;
  const char* encryption_password;
  const char* author_key;
  nasfs_cipher_algo_t file_cipher;
  nasfs_version_hash_t file_hash;
  nasfs_ecc_profile_t ecc;
  size_t block_size;
  const uint8_t* expected_digest;
  /** Install signal watchers during nasfs_client_run only. */
  int watch_signals;
  nasfs_client_notify_fn notify;
  /** Optional poll on the calling thread. Return nonzero to cancel. */
  int (*should_cancel)(void* data);
  void* callback_data;
} nasfs_client_options_t;

/**
 * Execute a homogeneous batch in one authenticated connection.
 *
 * The call owns its event loop and drains outstanding requests and callbacks
 * before returning. It stops at the first failure. With a valid result array
 * and count, each result starts as NASFS_CLIENT_NOT_STARTED. A COMPLETED
 * notification follows storage of the corresponding successful result.
 * A NASFS_CLIENT_PUT_UNKNOWN outcome means publication could have committed
 * before the connection lost its response.
 *
 * @param options Connection, credentials, and callbacks, borrowed for the
 *                call along with all referenced data.
 * @param requests Array of @p count requests of the same operation, borrowed
 *                 for the call along with all referenced data.
 * @param results Caller-owned writable array of @p count entries.
 * @param count Batch size from 1 through NASFS_MAX_BATCH.
 * @return 0 for full success, 1 for failure or cooperative cancellation, or
 *         128 plus the caught signal number when signal watching is enabled.
 */
int nasfs_client_run(const nasfs_client_options_t* options,
                     const nasfs_client_request_t* requests,
                     nasfs_client_result_t* results, size_t count);

typedef struct nasfs_client_session nasfs_client_session_t;
typedef struct nasfs_client_file nasfs_client_file_t;

typedef struct {
  nasfs_client_version_t version;
  uint64_t size;
  uint32_t block_size;
  nasfs_cipher_algo_t cipher;
  nasfs_version_hash_t hash;
  nasfs_ecc_profile_t ecc;
} nasfs_client_read_info_t;

typedef enum {
  NASFS_CLIENT_READ_OK,
  NASFS_CLIENT_READ_FAILED,
  NASFS_CLIENT_READ_NOT_FOUND,
  NASFS_CLIENT_READ_ACCESS,
  NASFS_CLIENT_READ_CANCELLED,
  NASFS_CLIENT_READ_VERIFICATION
} nasfs_client_read_status_t;

/**
 * Connect, verify the server pin and authenticate a read session. Options,
 * their references and callback data are borrowed until session close.
 * Call all operations sequentially on the opening thread. Callbacks run on
 * that thread and must not call into the session. The caller owns process
 * signal handling and may request cancellation via should_cancel.
 */
nasfs_client_read_status_t nasfs_client_session_open(
    const nasfs_client_options_t* options, nasfs_client_session_t** session);

/** Resolve the current name and verify its version metadata before opening. */
nasfs_client_read_status_t nasfs_client_file_open(
    nasfs_client_session_t* session, const char* name,
    nasfs_client_file_t** file);

/** Copy the metadata pinned by file open to @p info. */
void nasfs_client_file_info(const nasfs_client_file_t* file,
                            nasfs_client_read_info_t* info);

/**
 * Read a range of the pinned version into a caller-owned buffer. On success,
 * @p read_bytes receives the verified byte count. EOF shortens the read
 * and is successful, including an offset at or beyond EOF. On failure it
 * receives zero and the buffer is untouched. The buffer may be NULL for an
 * empty request. A connection or verification failure ends the session.
 */
nasfs_client_read_status_t nasfs_client_file_read(nasfs_client_file_t* file,
                                                  uint64_t offset, void* buffer,
                                                  size_t length,
                                                  size_t* read_bytes);

/** Release an open file handle. */
void nasfs_client_file_close(nasfs_client_file_t* file);

/** Drain outstanding callbacks and release the session and its open files. */
void nasfs_client_session_close(nasfs_client_session_t* session);

typedef struct {
  uint64_t get_requests;
  uint64_t received_bytes;
  uint64_t sent_bytes;
  uint64_t cache_hits;
  uint64_t cache_misses;
  uint64_t cache_evictions;
  size_t cache_memory_bytes;
  size_t cache_limit_bytes;
} nasfs_client_read_stats_t;

/**
 * Replace or disable the session's in-memory LRU cache. Zero disables it.
 * The limit covers cached bytes, entry metadata, lookup and policy storage.
 * On allocation failure or an unusable limit, return -1 and keep the old cache.
 * A successful call replaces the cache and resets cache statistics.
 */
int nasfs_client_session_configure_cache(nasfs_client_session_t* session,
                                         size_t limit);

typedef enum {
  NASFS_CLIENT_CACHE_LRU,
  NASFS_CLIENT_CACHE_2Q
} nasfs_client_cache_policy_t;

/** Configure the read cache with the chosen eviction policy and byte limit. */
int nasfs_client_session_configure_cache_policy(
    nasfs_client_session_t* session, size_t limit,
    nasfs_client_cache_policy_t policy);

/**
 * Copy session statistics. Byte counts include NASFS frames sent and
 * received for GET. GET counters include the metadata GET used by open.
 */
void nasfs_client_session_read_stats(const nasfs_client_session_t* session,
                                     nasfs_client_read_stats_t* stats);

#endif
