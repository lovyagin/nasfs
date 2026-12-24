/** @file file_service.h
 * Event-loop interface for authenticated server file operations.
 */

#ifndef NASFS_FILE_SERVICE_H
#define NASFS_FILE_SERVICE_H

#include "storage.h"
#include "version_store.h"

typedef struct client_session client_session_t;

typedef struct {
  char* subject;
  uint8_t scope[32];
} nasfs_file_access_t;

/**
 * Transfer state embedded in the owning session. The store and trusted author
 * key are borrowed from server state and must outlive its file callbacks.
 */
typedef struct {
  crypto_generichash_state index;
  nasfs_file_access_t access;
  nasfs_version_store_t* store;
  const uint8_t* trusted_author;
  nasfs_version_header_t header;
  nasfs_block_meta_t expected;
  nasfs_attempt_t attempt;
  uint8_t proof[NASFS_VERSION_PROOF_SIZE];
  uint8_t version[NASFS_VERSION_DIGEST_SIZE];
  uint64_t sequence;
  uint64_t repair_pos;
  uint64_t repair_end;
  uint64_t first;
  uint64_t end;
  size_t pending_fs;
  int64_t reserved;
  uint64_t checkpoint_at;
  uint64_t checkpoint_bytes;
  uint64_t durable_sequence;
  uv_file active_fd;
  int put_draining;
  int busy;
  int has_expected;
  int send_index;
  uint8_t get_mode;
  int waiting_ack;
  int repair_sent;
  int repairing;
  int resumable;
  int finalized;
  int checkpoint_pending;
  int write_failed;
  char name[NASFS_STORAGE_NAME_MAX + 1];
  char staging[NASFS_VERSION_TEMP_NAME];
} nasfs_file_service_t;

/**
 * Finish file-side shutdown on the session's event-loop thread.
 * @return 1 after file resources are released, or 0 while outstanding or newly
 *         queued work still retains the session. Completion callbacks retry
 *         close. The session can be freed after socket close and file drain.
 */
int nasfs_file_service_close(client_session_t* session);
/**
 * Dispatch a decrypted file command on the session's event-loop thread.
 * The frame payload is borrowed only for the call. Queued work retains the
 * session until its completion callbacks have run.
 */
void nasfs_file_service_dispatch(client_session_t* session,
                                 nasfs_frame_t frame);
/** Poll the resumable PUT checkpoint timer on the event-loop thread. */
void nasfs_file_service_on_clock(client_session_t* session);
/** Advance an active GET when the socket and transfer state allow it. */
void nasfs_file_service_get_next(client_session_t* session);
/** Return nonzero while a file operation blocks frame dispatch. */
int nasfs_file_service_draining(const client_session_t* session);
/** Return nonzero when pending I/O reaches the PUT backpressure limit. */
int nasfs_file_service_at_capacity(const client_session_t* session);

#endif
