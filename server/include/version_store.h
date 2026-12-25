/** @file version_store.h
 * Persistent version catalog, staging files, and upload checkpoints.
 */

#ifndef NASFS_VERSION_STORE_H
#define NASFS_VERSION_STORE_H

#include <sqlite3.h>
#include <stdatomic.h>
#include <stdint.h>
#include <uv.h>

#include "version.h"

#define NASFS_VERSION_TEMP_NAME 48
#define NASFS_ATTEMPT_ID_SIZE 32

typedef struct {
  uint8_t token[32];
  uint8_t scope[32];
  uint8_t digest[32];
} nasfs_attempt_t;

typedef struct {
  sqlite3* catalog;
  uv_mutex_t mutex;
  int directory;
  int lock;
  int64_t quota;
  _Atomic int64_t reserved_bytes;
  int64_t retention;
  int64_t attempt_retention;
} nasfs_version_store_t;

/**
 * Open the catalog under @p root and acquire its exclusive process lock.
 * A successful store owns the SQLite connection, directory and lock
 * descriptors, and mutex. The root string is borrowed for the call.
 * Quota is in bytes and zero disables it. Both retention values are in seconds.
 * @return 0 on success or a negative libuv error after cleanup.
 */
int nasfs_version_store_open(nasfs_version_store_t* store, const char* root,
                             int64_t quota, int64_t retention,
                             int64_t attempt_retention);
/** Release a successfully opened store after all callers and workers drain. */
void nasfs_version_store_close(nasfs_version_store_t* store);

/**
 * Copy the current object ID and digest into caller-owned buffers.
 * @return 0 on success, UV_ENOENT for an unknown name, or a negative error.
 */
int nasfs_version_resolve(nasfs_version_store_t* store, const char* name,
                          uint8_t id[NASFS_OBJECT_ID_SIZE],
                          uint8_t digest[NASFS_VERSION_DIGEST_SIZE]);
/**
 * Open the exact version for reading. An open descriptor survives collection.
 * @return A caller-owned fd to close, UV_ENOENT, or another negative error.
 */
int nasfs_version_open(nasfs_version_store_t* store, const uint8_t id[16],
                       const uint8_t digest[32]);
/**
 * Reserve @p size bytes for a plain PUT. Release on abandonment, or let
 * nasfs_version_publish() consume the reservation.
 * @return 0 on success, UV_ENOSPC at quota, or a negative error.
 */
int nasfs_version_reserve(nasfs_version_store_t* store, int64_t size);
/**
 * Release a matching reservation which has not been consumed by publish.
 * Safe on the event loop while a worker holds the catalog mutex.
 */
void nasfs_version_release(nasfs_version_store_t* store, int64_t size);
/**
 * Create a private staging file and copy its basename into @p name.
 * @return A caller-owned writable fd to close, or a negative libuv error.
 */
int nasfs_version_stage(nasfs_version_store_t* store,
                        char name[NASFS_VERSION_TEMP_NAME]);
/** Best-effort unlink of the staging basename. The caller owns any fd. */
void nasfs_version_discard(nasfs_version_store_t* store, const char* staging);
/**
 * Publish a complete, synchronized staged container if its parent is current.
 * The caller retains the staging name and fd and handles staging cleanup.
 * A NULL @p attempt denotes a plain PUT and consumes its matching reservation
 * on every return path. A resumed PUT records success with the catalog update.
 * @return 0 on commit, UV_EEXIST for conflict, UV_ENOSPC for quota,
 *         UV_EAGAIN if publication could not be established, or another error.
 */
int nasfs_version_publish(nasfs_version_store_t* store, const char* staging,
                          const char* name, const nasfs_version_header_t* meta,
                          const uint8_t digest[32], int64_t size,
                          const nasfs_attempt_t* attempt);
/**
 * Open or create a resumable PUT. Initialize the index and restore its
 * state through the durable sequence when reopening an in-progress attempt.
 * The caller initializes @p seq to zero before opening a new attempt.
 * @return A caller-owned writable fd holding an exclusive lock (released on
 *         close), UV_EALREADY with the saved outcome in @p result, or another
 *         negative error. The journal retains unfinished staging across close.
 */
int nasfs_version_attempt_open(nasfs_version_store_t* store,
                               const nasfs_attempt_t* attempt,
                               const nasfs_version_header_t* header,
                               const char* name,
                               char staging[NASFS_VERSION_TEMP_NAME],
                               uint64_t* seq, int* result,
                               crypto_generichash_state* index);
/**
 * Sync the borrowed staging fd before advancing the journal to @p next.
 * The caller must finish the corresponding writes before this call.
 * @return 0 on success or a negative libuv error.
 */
int nasfs_version_checkpoint(nasfs_version_store_t* store,
                             const nasfs_attempt_t* attempt, int fd,
                             uint64_t next);
/**
 * Collect expired attempts and superseded versions past their retention time.
 * @return 0 on success or a negative libuv error. Cleanup can make partial
 *         progress before an error.
 */
int nasfs_version_collect(nasfs_version_store_t* store);

#endif
