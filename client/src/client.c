/**
 * @file client.c
 * @brief NASFS client connection and file transfer operations.
 *
 * Copyright (C) 2025 Nikita Morozov (\@NikitosKey)
 *
 * Implements an asynchronous libuv-based client that supports
 * PQC key exchange, and subsequent PUT/GET file operations over an
 * encrypted control channel.
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <oqs/oqs.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uv.h>

#ifdef __APPLE__
#include <sys/acl.h>
#endif

#include "auth.h"
#include "crypto_engine.h"
#include "defaults.h"
#include "handshake.h"
#include "nasfs_client.h"
#include "pake.h"
#include "protocol.h"
#include "read_cache.h"

_Static_assert(sizeof(off_t) >= sizeof(int64_t),
               "NASFS requires 64-bit file offsets");

#define CLIENT_INITIAL_BUFFER 16384
#define CLIENT_MAX_RECV_BUFFER (64 * 1024 * 1024)

typedef struct {
  uv_write_t req;
  uv_buf_t buf;
  nasfs_cmd_type_t type;
} nasfs_write_ctx_t;

typedef struct {
  uv_fs_t req;
  uv_buf_t buf;
  uv_stream_t* stream;
} nasfs_fs_ctx_t;

typedef struct {
  crypto_generichash_state index;
  crypto_generichash_state index_selection;
  struct stat download_initial_destination;
  const char* local_filename;
  const char* remote_filename;
  char* download_parent;
  const char* download_name;
  const char* download_checkpoint_name;
  const char* checkpoint;
  FILE* index_file;
  uint8_t* memory_index;
  uint64_t index_first;
  uint64_t index_end;
  uint8_t* output_buffer;
  int memory_ready;
  uint8_t* parity[NASFS_ECC_MAX_PARITY];
  uint8_t* repair_rows[NASFS_ECC_MAX_DATA + NASFS_ECC_MAX_PARITY];
  uint64_t file_offset;
  uint64_t sequence;
  uint64_t index_position;
  uint64_t repair_start;
  uint64_t replay_position;
  uint64_t resume_blocks;
  uint64_t journal_sync_time;
  size_t journal_unsynced;
  int64_t journal_end;
  uint64_t start;
  uint64_t length;
  uint64_t first;
  uint64_t end;
  nasfs_version_header_t header;
  nasfs_client_version_t version;
  nasfs_block_meta_t expected;
  nasfs_client_operation_t current_op;
  uv_file local_fd;
  int resume_fd;
  int spooling;
  int download_directory;
  int download_checkpoint_directory;
  int download_staging;
  int download_had_destination;
  int put_ack_pending;
  int put_result_pending;
  int get_ack_pending;
  int resolve_pending;
  int metadata_only;
  int batch_upload_exclusive;
  int has_pending_block_meta;
  int partial;
  int index_verified;
  int repair_active;
  unsigned repair_data;
  unsigned repair_parity;
  unsigned repair_target;
  unsigned repair_position;
  uint8_t encryption_key[crypto_secretbox_KEYBYTES];
  uint8_t index_root[32];
  uint8_t resume_token[32];
  uint8_t resume_proof[NASFS_VERSION_PROOF_SIZE];
  char download_temp_name[sizeof(".nasfs-download.") + 32];
  char download_staging_name[64];
} client_transfer_t;

struct nasfs_client_file {
  nasfs_client_session_t* session;
  nasfs_client_file_t* next;
  nasfs_client_read_info_t info;
};

struct nasfs_client_session {
  client_transfer_t transfer;
  const nasfs_client_options_t* options;
  const nasfs_client_request_t* batch_queue;
  nasfs_client_result_t* results;
  struct {
    dev_t device;
    ino_t inode;
  } published_downloads[NASFS_MAX_BATCH];
  size_t batch_count;
  size_t batch_idx;

  /* Connection and loop state */
  uv_loop_t* loop;
  uv_loop_t event_loop;
  nasfs_client_file_t* open_files;
  nasfs_read_cache_t* read_cache;
  uint64_t read_get_requests;
  uint64_t read_received_bytes;
  uint64_t read_sent_bytes;
  int receiving_get;
  int read_session;
  int read_pending;
  nasfs_client_read_status_t read_status;
  uv_tcp_t sockets[2];
  uv_tcp_t* socket;
  uv_connect_t connect_request;
  struct sockaddr_in destination;
  int preparing_upload;
  int resume_after_auth;

  uint8_t* client_recv_buffer;
  size_t client_recv_length;
  size_t client_recv_capacity;

  uint8_t* shared_secret;
  size_t shared_secret_len;
  int is_secure;
  uint8_t trusted_server_key[crypto_sign_PUBLICKEYBYTES];
  uint8_t hello_hash[32];
  uint8_t handshake_transcript[32];
  uint8_t ciphertext_hash[32];
  uint8_t auth_context[32];
  uint8_t author_secret[crypto_sign_SECRETKEYBYTES];
  uint8_t author_public[crypto_sign_PUBLICKEYBYTES];

  int client_exit_code;
  int client_finished;
  int local_read_pending;
  uv_signal_t interrupt_watcher;
  uv_signal_t terminate_watcher;
  uv_timer_t idle_timer;
  uint64_t last_activity;
  crypto_secretstream_xchacha20poly1305_state send_crypto_state;
  crypto_secretstream_xchacha20poly1305_state recv_crypto_state;

  /* PAKE ephemeral state — valid only during pake handshake */
  enum {
    AUTH_NOT_STARTED,
    AUTH_WAIT_PAKE,
    AUTH_WAIT_ACK,
    AUTH_COMPLETE,
  } auth_state;
  uint8_t pake_x[NASFS_PAKE_SCALARBYTES];
  uint8_t pake_w[NASFS_PAKE_SCALARBYTES];
  uint8_t pake_X[NASFS_PAKE_POINTBYTES];
  char* negotiated_kex_algorithm;
  char* negotiated_cipher_algorithm;

  /* File Encryption/Integrity State */
  uint8_t master_key[32];
};

typedef nasfs_client_session_t nasfs_client_t;

static const uint8_t upload_journal_magic[8] = {'N', 'A', 'S', 'P',
                                                'U', 'T', '2', 0};
#define JOURNAL_NAME_OFFSET 72u
#define JOURNAL_HEADER_OFFSET (JOURNAL_NAME_OFFSET + 257u)

static const char download_lock_name[] = ".publish.lock";

static void report_event(nasfs_client_t* client, nasfs_client_event_t event,
                         uint64_t bytes) {
  const nasfs_client_options_t* options = client->options;
  if (options->notify)
    options->notify(options->callback_data, event,
                    client->read_session ? 0 : client->batch_idx - 1, bytes,
                    NULL);
}

static void client_message(nasfs_client_t* client, nasfs_client_event_t event,
                           const char* format, ...) {
  const nasfs_client_options_t* options = client->options;
  if (!options->notify) return;
  char message[1024];
  va_list args;
  va_start(args, format);
  vsnprintf(message, sizeof(message), format, args);
  va_end(args);
  options->notify(options->callback_data, event, 0, 0, message);
}

/* Forward Declarations */
static void send_command(uv_stream_t* stream, nasfs_cmd_type_t cmd,
                         const uint8_t* payload, size_t payload_len,
                         int encrypt);
static void do_put_read_chunk(uv_stream_t* stream);
static void close_connection(uv_handle_t* handle);
static void send_put_req(uv_stream_t* stream);
static void send_get_req(uv_stream_t* stream);
static void start_next_operation(uv_stream_t* stream);
static int begin_upload_journal(nasfs_client_t* client, const char* path);
static void connect_to_server(nasfs_client_t* client);

static int read_master_salt(int dir, uint8_t salt[crypto_pwhash_SALTBYTES]) {
  int fd = openat(dir, "master.salt", O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return errno == ENOENT ? 1 : -1;

  struct stat st;
  uint8_t bytes[crypto_pwhash_SALTBYTES + 1];
  int result = -1;
  if (fstat(fd, &st) == 0) {
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 077u) != 0) {
      errno = EINVAL;
    } else {
      size_t used = 0;
      while (used < sizeof(bytes)) {
        ssize_t n = read(fd, bytes + used, sizeof(bytes) - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) {
          if (used == crypto_pwhash_SALTBYTES) {
            memcpy(salt, bytes, used);
            result = 0;
          } else {
            errno = EINVAL;
          }
          break;
        }
        used += (size_t)n;
      }
      if (used == sizeof(bytes)) errno = EINVAL;
    }
  }
  int saved = errno;
  if (close(fd) < 0 && result == 0) return -1;
  errno = saved;
  return result;
}

static int publish_master_salt(int dir) {
  unsigned char random_suffix[16];
  char name[sizeof(".master.salt.") + 2 * sizeof(random_suffix)];
  uint8_t salt[crypto_pwhash_SALTBYTES];
  randombytes_buf(random_suffix, sizeof(random_suffix));
  memcpy(name, ".master.salt.", sizeof(".master.salt.") - 1);
  sodium_bin2hex(name + sizeof(".master.salt.") - 1,
                 2 * sizeof(random_suffix) + 1, random_suffix,
                 sizeof(random_suffix));
  int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) return -1;

  randombytes_buf(salt, sizeof(salt));
  size_t written = 0;
  int result = -1;
  while (written < sizeof(salt)) {
    ssize_t n = write(fd, salt + written, sizeof(salt) - written);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      if (n == 0) errno = EIO;
      break;
    }
    written += (size_t)n;
  }
  if (written == sizeof(salt)) result = fsync(fd);
  int saved = errno;
  if (close(fd) < 0 && result == 0) {
    result = -1;
    saved = errno;
  }
  if (result == 0 && linkat(dir, name, dir, "master.salt", 0) < 0 &&
      errno != EEXIST) {
    result = -1;
    saved = errno;
  }
  if (unlinkat(dir, name, 0) < 0 && result == 0) return -1;
  errno = saved;
  return result;
}

static int load_master_salt(nasfs_client_t* client,
                            uint8_t salt[crypto_pwhash_SALTBYTES],
                            int allow_create) {
  const char* home = client->options->home;
  if (!home || !*home) {
    errno = ENOENT;
    return -1;
  }

  int home_fd = open(home, O_RDONLY | O_DIRECTORY);
  if (home_fd < 0) return -1;
  int dir = -1;
  int result = -1;
  int saved;
  if (allow_create && mkdirat(home_fd, ".nasfs", 0700) < 0 && errno != EEXIST)
    goto done;
  dir = openat(home_fd, ".nasfs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  if (dir < 0) goto done;
  struct stat st;
  if (fstat(dir, &st) < 0) goto done;
  if (st.st_uid != geteuid() || (st.st_mode & 022u) != 0) {
    errno = EACCES;
    goto done;
  }

  result = read_master_salt(dir, salt);
  if (result == 1 && allow_create && publish_master_salt(dir) == 0) {
    result = read_master_salt(dir, salt);
  }
  if (result == 0) {
    /* A concurrent reader can observe the link before its creator syncs it. */
    if (fsync(dir) < 0 || fsync(home_fd) < 0) result = -1;
  }

done:
  saved = errno;
  if (dir >= 0) close(dir);
  close(home_fd);
  errno = saved;
  return result == 0 ? 0 : -1;
}

static int load_server_key(nasfs_client_t* client,
                           const struct sockaddr_in* endpoint) {
  if (client->options->server_pin) {
    return nasfs_handshake_read_key(client->options->server_pin,
                                    client->trusted_server_key, 0);
  }
  const char* home = client->options->home;
  char address[16];
  if (!home || uv_ip4_name(endpoint, address, sizeof(address)) != 0) return -1;
  size_t size =
      strlen(home) + sizeof("/.nasfs/server-255.255.255.255-65535.pub");
  char* path = malloc(size);
  if (!path) return -1;
  snprintf(path, size, "%s/.nasfs/server-%s-%u.pub", home, address,
           (unsigned)ntohs(endpoint->sin_port));
  int result = nasfs_handshake_read_key(path, client->trusted_server_key, 0);
  if (result < 0)
    client_message(client, NASFS_CLIENT_ERROR,
                   "Missing or invalid server pin: %s\n", path);
  free(path);
  return result;
}
static void trim_line(char* line) {
  size_t len;

  if (!line) {
    return;
  }

  len = strlen(line);
  while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
    line[--len] = '\0';
  }
}

static int load_identity_file(nasfs_client_t* client, const char* path,
                              const char* expected_algorithm, char** algorithm,
                              uint8_t** public_key, size_t* public_key_len,
                              uint8_t** secret_key, size_t* secret_key_len) {
  FILE* file;
  char header[128];
  char alg_line[NASFS_AUTH_ALGORITHM_MAX + 2];
  char public_hex[2 * NASFS_AUTH_PUBLIC_KEY_MAX + 2];
  char secret_hex[2 * NASFS_AUTH_SECRET_KEY_MAX + 2];

  if (!path || !algorithm || !public_key || !public_key_len || !secret_key ||
      !secret_key_len) {
    return -1;
  }

  file = fopen(path, "r");
  if (!file) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Failed to open identity file: %s\n", path);
    return -1;
  }

  if (nasfs_auth_read_line(file, header, sizeof(header)) != 1 ||
      nasfs_auth_read_line(file, alg_line, sizeof(alg_line)) != 1 ||
      nasfs_auth_read_line(file, public_hex, sizeof(public_hex)) != 1 ||
      nasfs_auth_read_line(file, secret_hex, sizeof(secret_hex)) != 1) {
    fclose(file);
    return -1;
  }
  fclose(file);

  trim_line(header);
  trim_line(alg_line);
  trim_line(public_hex);
  trim_line(secret_hex);

  if (strcmp(header, "NASFS-MLDSA-PRIVATE-v1") != 0 ||
      !nasfs_auth_keys_fit(alg_line, strlen(public_hex) / 2,
                           strlen(secret_hex) / 2) ||
      (expected_algorithm && expected_algorithm[0] != '\0' &&
       strcmp(expected_algorithm, alg_line) != 0)) {
    return -1;
  }

  *algorithm = strdup(alg_line);
  *public_key = nasfs_hex_decode(public_hex, public_key_len);
  *secret_key = nasfs_hex_decode(secret_hex, secret_key_len);

  if (!*algorithm || !*public_key || !*secret_key) {
    free(*algorithm);
    free(*public_key);
    free(*secret_key);
    *algorithm = NULL;
    *public_key = NULL;
    *secret_key = NULL;
    return -1;
  }

  return 0;
}

static int build_publickey_signature(nasfs_client_t* client, char** algorithm,
                                     uint8_t** public_key,
                                     size_t* public_key_len,
                                     uint8_t** signature,
                                     size_t* signature_len) {
  uint8_t* secret_key = NULL;
  size_t secret_key_len = 0;
  uint8_t* message = NULL;
  size_t message_len = 0;
  OQS_SIG* sig = NULL;
  int rc = -1;

  if (!client->options->identity_file) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "NASFS_IDENTITY_FILE is required for publickey auth\n");
    return -1;
  }

  if (load_identity_file(client, client->options->identity_file,
                         client->options->auth_sig_algorithm, algorithm,
                         public_key, public_key_len, &secret_key,
                         &secret_key_len) != 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Failed to load identity file\n");
    return -1;
  }

  sig = OQS_SIG_new(*algorithm);
  if (!sig || *public_key_len != sig->length_public_key ||
      secret_key_len != sig->length_secret_key) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Identity file does not match signature algorithm\n");
    goto out;
  }

  message = nasfs_auth_build_message(
      client->options->auth_method, client->options->auth_user,
      client->auth_context, sizeof(client->auth_context), &message_len);
  *signature = malloc(sig->length_signature);
  if (!message || !*signature) {
    goto out;
  }

  if (OQS_SIG_sign(sig, *signature, signature_len, message, message_len,
                   secret_key) == OQS_SUCCESS) {
    rc = 0;
  }

out:
  if (rc != 0) {
    free(*algorithm);
    free(*public_key);
    free(*signature);
    *algorithm = NULL;
    *public_key = NULL;
    *signature = NULL;
    *public_key_len = 0;
    *signature_len = 0;
  }
  if (sig) OQS_SIG_free(sig);
  sodium_memzero(secret_key, secret_key_len);
  free(secret_key);
  if (message) sodium_memzero(message, message_len);
  free(message);
  return rc;
}

static void clear_pake_scalars(nasfs_client_t* client) {
  sodium_memzero(client->pake_x, sizeof(client->pake_x));
  sodium_memzero(client->pake_w, sizeof(client->pake_w));
}

static void send_pake_hello(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  crypto_core_ristretto255_scalar_random(client->pake_x);
  if (pake_derive_scalar(client->options->auth_password, client->pake_w) != 0 ||
      pake_client_compute_share(client->pake_w, client->pake_x,
                                client->pake_X) != 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "SPAKE2: failed to compute client share\n");
    close_connection((uv_handle_t*)stream);
    return;
  }

  size_t method_len = strlen(client->options->auth_method);
  size_t user_len = strlen(client->options->auth_user);
  uint8_t payload[2 + NASFS_AUTH_METHOD_MAX + NASFS_AUTH_USERNAME_MAX +
                  NASFS_PAKE_POINTBYTES];
  payload[0] = (uint8_t)method_len;
  payload[1] = (uint8_t)user_len;
  memcpy(payload + 2, client->options->auth_method, method_len);
  memcpy(payload + 2 + method_len, client->options->auth_user, user_len);
  memcpy(payload + 2 + method_len + user_len, client->pake_X,
         sizeof(client->pake_X));
  client->auth_state = AUTH_WAIT_PAKE;
  send_command(stream, NASFS_CMD_PAKE_HELLO, payload,
               2 + method_len + user_len + sizeof(client->pake_X), 1);
}

static void send_auth(uv_stream_t* stream, const uint8_t* server_share) {
  nasfs_client_t* client = stream->data;
  nasfs_auth_payload_t auth = {0};
  uint8_t proof[NASFS_PAKE_KEYBYTES];
  uint8_t* payload = NULL;
  size_t payload_len = 0;

  auth.method = (char*)client->options->auth_method;
  auth.username = (char*)client->options->auth_user;
  if (server_share) {
    uint8_t key[NASFS_PAKE_KEYBYTES];
    int rc = pake_client_derive_key(client->pake_w, client->pake_x,
                                    server_share, key);
    clear_pake_scalars(client);
    if (rc == 0)
      rc =
          pake_client_proof(proof, key, auth.method, auth.username,
                            client->auth_context, client->pake_X, server_share);
    sodium_memzero(key, sizeof(key));
    if (rc != 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "SPAKE2: failed to compute client proof\n");
      goto out;
    }
    auth.pake_proof = proof;
    auth.pake_proof_len = sizeof(proof);
  }

  if (nasfs_auth_requires_publickey(auth.method) &&
      build_publickey_signature(client, &auth.sig_algorithm, &auth.public_key,
                                &auth.public_key_len, &auth.signature,
                                &auth.signature_len) != 0)
    goto out;

  payload = nasfs_auth_pack(&auth, &payload_len);

out:
  sodium_memzero(proof, sizeof(proof));
  free(auth.sig_algorithm);
  free(auth.public_key);
  free(auth.signature);
  if (!payload) {
    close_connection((uv_handle_t*)stream);
    return;
  }

  client->auth_state = AUTH_WAIT_ACK;
  send_command(stream, NASFS_CMD_AUTH, payload, payload_len, 1);
  sodium_memzero(payload, payload_len);
  free(payload);
}

static void alloc_buffer(uv_handle_t* handle, size_t suggested_size,
                         uv_buf_t* buf) {
  nasfs_client_t* client = handle->data;
  if (client->client_recv_capacity - client->client_recv_length <
      suggested_size) {
    size_t new_cap = client->client_recv_capacity == 0
                         ? CLIENT_INITIAL_BUFFER
                         : client->client_recv_capacity * 2;
    while (new_cap - client->client_recv_length < suggested_size) new_cap *= 2;
    if (new_cap > CLIENT_MAX_RECV_BUFFER) {
      buf->base = NULL;
      buf->len = 0;
      close_connection(handle);
      return;
    }
    uint8_t* new_buf = realloc(client->client_recv_buffer, new_cap);
    if (!new_buf) {
      buf->base = NULL;
      buf->len = 0;
      close_connection(handle);
      return;
    }
    client->client_recv_buffer = new_buf;
    client->client_recv_capacity = new_cap;
  }
  buf->base = (char*)(client->client_recv_buffer + client->client_recv_length);
  buf->len = client->client_recv_capacity - client->client_recv_length;
}

static void send_put_req(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  nasfs_version_header_t* header = &transfer->header;
  transfer->local_fd =
      open(transfer->local_filename, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (transfer->local_fd < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot open PUT source '%s': %s\n",
                   transfer->local_filename, strerror(errno));
    close_connection((uv_handle_t*)stream);
    return;
  }
  struct stat st;
  if (fstat(transfer->local_fd, &st) < 0 || !S_ISREG(st.st_mode) ||
      st.st_size < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "PUT source must be a regular file: %s\n",
                   transfer->local_filename);
    close_connection((uv_handle_t*)stream);
    return;
  }
  header->size = (uint64_t)st.st_size;
  header->block_size = (uint32_t)client->options->block_size;
  header->cipher = (uint8_t)client->options->file_cipher;
  header->hash = (uint8_t)client->options->file_hash;
  header->ecc = (uint8_t)client->options->ecc;
  unsigned data, parity;
  if (nasfs_ecc_group(header->ecc, &data, &parity) < 0) {
    close_connection((uv_handle_t*)stream);
    return;
  }
  for (unsigned i = 0; i < parity; i++) {
    transfer->parity[i] =
        calloc(1, header->block_size + NASFS_VERSION_BLOCK_TAG);
    if (!transfer->parity[i]) {
      close_connection((uv_handle_t*)stream);
      return;
    }
  }
  randombytes_buf(header->salt, sizeof(header->salt));
  if (nasfs_version_file_size(header) < 0 ||
      crypto_engine_create_owner_slot(header->slot, transfer->encryption_key,
                                      client->master_key, header->salt) != 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot prepare version metadata\n");
    close_connection((uv_handle_t*)stream);
    return;
  }
  nasfs_version_index_init(&transfer->index);
  if (transfer->checkpoint) {
    int64_t size = nasfs_version_file_size(header);
    if (size > INT64_MAX - JOURNAL_HEADER_OFFSET ||
        begin_upload_journal(client, transfer->checkpoint) < 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Cannot create upload checkpoint: %s\n", strerror(errno));
      close_connection((uv_handle_t*)stream);
      return;
    }
    do_put_read_chunk(stream);
    return;
  }
  const size_t header_bytes = 1 + NASFS_VERSION_HEADER_SIZE;
  size_t length = strlen(transfer->remote_filename) + 1;
  uint8_t req[1 + NASFS_VERSION_HEADER_SIZE + 256];
  req[0] = transfer->batch_upload_exclusive ? NASFS_VERSION_EXCLUSIVE
                                            : NASFS_VERSION_REQUEST;
  nasfs_version_encode(req + 1, header);
  memcpy(req + header_bytes, transfer->remote_filename, length);
  transfer->put_ack_pending = 1;
  send_command(stream, NASFS_CMD_PUT_REQ, req, header_bytes + length, 1);
}

static void send_get_req(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  uint8_t req[NASFS_VERSION_GET_SIZE] = {
      transfer->metadata_only ? NASFS_VERSION_GET_METADATA
      : transfer->checkpoint ? NASFS_VERSION_GET_INDEXED
                             : NASFS_VERSION_REQUEST};
  memcpy(req + 1, transfer->version.id, sizeof(transfer->version.id));
  memcpy(req + 17, transfer->version.digest, sizeof(transfer->version.digest));
  protocol_store_u64(req + 49, transfer->start);
  protocol_store_u64(req + 57, transfer->length);
  transfer->get_ack_pending = 1;
  send_command(stream, NASFS_CMD_GET_REQ, req, sizeof(req), 1);
  if (client->read_session && !uv_is_closing((uv_handle_t*)stream)) {
    client->read_get_requests++;
    client->receiving_get = 1;
  }
}

static int close_local_file(nasfs_client_t* client) {
  if (client->transfer.local_fd == -1) return 0;

  uv_fs_t req;
  int rc = uv_fs_close(client->loop, &req, client->transfer.local_fd, NULL);
  uv_fs_req_cleanup(&req);
  client->transfer.local_fd = -1;
  if (rc < 0) {
    client_message(client, NASFS_CLIENT_ERROR, "Local file close failed: %s\n",
                   uv_strerror(rc));
    client->client_exit_code = 1;
  }
  return rc;
}

static void discard_download(nasfs_client_t* client) {
  if (client->transfer.download_staging >= 0) {
    if (client->transfer.download_temp_name[0] &&
        unlinkat(client->transfer.download_staging,
                 client->transfer.download_temp_name, 0) < 0 &&
        errno != ENOENT) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Cannot remove temporary download '%s': %s\n",
                     client->transfer.download_temp_name, strerror(errno));
    }
    close(client->transfer.download_staging);
    client->transfer.download_staging = -1;
    client->transfer.download_temp_name[0] = '\0';
  }
  if (client->transfer.download_directory >= 0) {
    close(client->transfer.download_directory);
    client->transfer.download_directory = -1;
  }
  if (client->transfer.download_checkpoint_directory >= 0) {
    close(client->transfer.download_checkpoint_directory);
    client->transfer.download_checkpoint_directory = -1;
  }
  free(client->transfer.download_parent);
  client->transfer.download_parent = NULL;
}

static int open_parent(const char* path, char** parent, const char** name) {
  const char* slash = strrchr(path, '/');
  *name = slash ? slash + 1 : path;
  if (!**name) {
    errno = EINVAL;
    return -1;
  }
  *parent = slash ? strndup(path, (size_t)(*name - path)) : strdup(".");
  if (!*parent) return -1;
  return open(*parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

static int prepare_download(nasfs_client_t* client) {
  client_transfer_t* transfer = &client->transfer;
  transfer->download_directory =
      open_parent(transfer->local_filename, &transfer->download_parent,
                  &transfer->download_name);
  if (transfer->download_directory < 0) return -1;
  client->transfer.download_had_destination =
      fstatat(client->transfer.download_directory,
              client->transfer.download_name,
              &client->transfer.download_initial_destination,
              AT_SYMLINK_NOFOLLOW) == 0;
  if (!client->transfer.download_had_destination && errno != ENOENT) return -1;
  return 0;
}

static int private_download_entry(int fd, const struct stat* st) {
  if (st->st_uid != geteuid() || (st->st_mode & 077u) != 0) return 0;
#ifdef __APPLE__
  acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
  if (!acl) return errno == ENOENT;
  acl_entry_t entry;
  int rc = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
  int empty = rc < 0 && errno == EINVAL;
  acl_free(acl);
  return empty;
#else
  (void)fd;
  return 1;
#endif
}

static int open_download_staging(nasfs_client_t* client) {
  struct stat parent, staging;
  snprintf(client->transfer.download_staging_name,
           sizeof(client->transfer.download_staging_name), ".nasfs-client.%lu",
           (unsigned long)geteuid());
  if (mkdirat(client->transfer.download_directory,
              client->transfer.download_staging_name, 0700) < 0 &&
      errno != EEXIST)
    return -1;
  client->transfer.download_staging =
      openat(client->transfer.download_directory,
             client->transfer.download_staging_name,
             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (client->transfer.download_staging < 0 ||
      fstat(client->transfer.download_directory, &parent) < 0 ||
      fstat(client->transfer.download_staging, &staging) < 0)
    return -1;
  if (parent.st_dev != staging.st_dev ||
      !private_download_entry(client->transfer.download_staging, &staging)) {
    errno = EACCES;
    return -1;
  }
  return 0;
}

static int open_download_file(nasfs_client_t* client) {
  if (open_download_staging(client) < 0) return -1;
  static const char prefix[] = ".nasfs-download.";
  char candidate[sizeof(client->transfer.download_temp_name)] =
      ".nasfs-download.";
  for (int attempt = 0; attempt < 8; attempt++) {
    unsigned char random_id[16];
    randombytes_buf(random_id, sizeof(random_id));
    sodium_bin2hex(candidate + sizeof(prefix) - 1,
                   sizeof(candidate) - sizeof(prefix) + 1, random_id,
                   sizeof(random_id));
    int fd = openat(client->transfer.download_staging, candidate,
                    O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
      memcpy(client->transfer.download_temp_name, candidate, sizeof(candidate));
      client->transfer.local_fd = fd;
      return 0;
    }
    if (errno != EEXIST) return -1;
  }
  return -1;
}

static int same_download_entry(const struct stat* first,
                               const struct stat* second) {
  return first->st_dev == second->st_dev && first->st_ino == second->st_ino;
}

static int same_download_snapshot(const struct stat* first,
                                  const struct stat* second) {
#ifdef __APPLE__
  const struct timespec mtime1 = first->st_mtimespec;
  const struct timespec mtime2 = second->st_mtimespec;
  const struct timespec ctime1 = first->st_ctimespec;
  const struct timespec ctime2 = second->st_ctimespec;
#else
  const struct timespec mtime1 = first->st_mtim;
  const struct timespec mtime2 = second->st_mtim;
  const struct timespec ctime1 = first->st_ctim;
  const struct timespec ctime2 = second->st_ctim;
#endif
  return same_download_entry(first, second) &&
         first->st_size == second->st_size &&
         first->st_mode == second->st_mode && first->st_uid == second->st_uid &&
         first->st_gid == second->st_gid && mtime1.tv_sec == mtime2.tv_sec &&
         mtime1.tv_nsec == mtime2.tv_nsec && ctime1.tv_sec == ctime2.tv_sec &&
         ctime1.tv_nsec == ctime2.tv_nsec;
}

static int check_download_parent(nasfs_client_t* client) {
  struct stat opened;
  struct stat named;
  if (fstat(client->transfer.download_directory, &opened) == 0 &&
      stat(client->transfer.download_parent, &named) == 0 &&
      same_download_entry(&opened, &named))
    return 0;
  client_message(client, NASFS_CLIENT_ERROR,
                 "Download destination directory changed: '%s'\n",
                 client->transfer.download_parent);
  return -1;
}

static int replace_download(nasfs_client_t* client) {
  client_transfer_t* transfer = &client->transfer;
  struct stat destination;
  if (fstatat(transfer->download_directory, transfer->download_name,
              &destination, AT_SYMLINK_NOFOLLOW) < 0) {
    if (errno == ENOENT) errno = EAGAIN;
    return -1;
  }
  if (!same_download_snapshot(&destination,
                              &transfer->download_initial_destination)) {
    errno = EAGAIN;
    return -1;
  }
  if (!S_ISREG(destination.st_mode)) {
    errno = EINVAL;
    return -1;
  }
  if (!(destination.st_mode & (unsigned)(S_IWUSR | S_IWGRP | S_IWOTH))) {
    errno = EACCES;
    return -1;
  }
  for (size_t i = 0; i + 1 < client->batch_idx; i++) {
    if (destination.st_dev == client->published_downloads[i].device &&
        destination.st_ino == client->published_downloads[i].inode) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Duplicate batch destination: '%s' aliases '%s'\n",
                     transfer->local_filename,
                     client->batch_queue[i].local_path);
      errno = EEXIST;
      return -1;
    }
  }
  if (faccessat(transfer->download_directory, transfer->download_name, W_OK,
                AT_EACCESS | AT_SYMLINK_NOFOLLOW) < 0)
    return -1;

  struct stat current;
  if (fstatat(transfer->download_directory, transfer->download_name, &current,
              AT_SYMLINK_NOFOLLOW) < 0)
    return -1;
  if (!same_download_snapshot(&transfer->download_initial_destination,
                              &current)) {
    errno = EAGAIN;
    return -1;
  }
  if (renameat(transfer->download_staging, transfer->download_temp_name,
               transfer->download_directory, transfer->download_name) < 0)
    return -1;
  transfer->download_temp_name[0] = '\0';
  return 0;
}

static int lock_download_replacement(nasfs_client_t* client) {
  int lock =
      openat(client->transfer.download_staging, download_lock_name,
             O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
  if (lock < 0) return -1;
  struct stat opened, named, staging, named_staging;
  int error = EACCES;
  if (fstat(lock, &opened) == 0 && S_ISREG(opened.st_mode) &&
      opened.st_nlink == 1 && private_download_entry(lock, &opened)) {
    if (flock(lock, LOCK_EX) < 0) {
      error = errno;
    } else if (fstatat(client->transfer.download_staging, download_lock_name,
                       &named, AT_SYMLINK_NOFOLLOW) == 0 &&
               same_download_entry(&opened, &named) &&
               fstat(client->transfer.download_staging, &staging) == 0 &&
               fstatat(client->transfer.download_directory,
                       client->transfer.download_staging_name, &named_staging,
                       AT_SYMLINK_NOFOLLOW) == 0 &&
               same_download_entry(&staging, &named_staging)) {
      return lock;
    }
  }
  close(lock);
  errno = error;
  return -1;
}

static int publish_download(nasfs_client_t* client) {
  client_transfer_t* transfer = &client->transfer;
  struct stat downloaded, named;
  if (fstat(transfer->local_fd, &downloaded) < 0 ||
      fstatat(transfer->download_staging, transfer->download_temp_name, &named,
              AT_SYMLINK_NOFOLLOW) < 0 ||
      !same_download_snapshot(&downloaded, &named)) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Download staging changed: '%s'\n",
                   transfer->local_filename);
    return -1;
  }
  if (close_local_file(client) < 0 || check_download_parent(client) < 0)
    return -1;

  int rc;
  if (transfer->download_had_destination) {
    // The lock coordinates NASFS publishers. External writers must also
    // coordinate to avoid a race between the final check and renameat.
    int lock = lock_download_replacement(client);
    if (lock < 0) {
      rc = -1;
    } else {
      rc = check_download_parent(client) < 0 ? -1 : replace_download(client);
      int error = errno;
      close(lock);
      errno = error;
    }
  } else {
    rc = linkat(transfer->download_staging, transfer->download_temp_name,
                transfer->download_directory, transfer->download_name, 0);
  }
  if (rc < 0) {
    const char* reason = errno == EAGAIN ? "destination changed during transfer"
                                         : strerror(errno);
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot publish download '%s': %s\n",
                   transfer->local_filename, reason);
    return -1;
  }
  if (client->batch_count > 1) {
    client->published_downloads[client->batch_idx - 1].device =
        downloaded.st_dev;
    client->published_downloads[client->batch_idx - 1].inode =
        downloaded.st_ino;
  }
  discard_download(client);
  return 0;
}

static int valid_io_range(int64_t offset, size_t length) {
  if (offset >= 0 && length <= SSIZE_MAX &&
      (uint64_t)length <= (uint64_t)(INT64_MAX - offset))
    return 1;
  errno = EOVERFLOW;
  return 0;
}

static int read_at(int fd, void* data, size_t len, int64_t offset) {
  if (!valid_io_range(offset, len)) return -1;
  uint8_t* bytes = data;
  while (len) {
    ssize_t n = pread(fd, bytes, len, (off_t)offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    offset += n;
    bytes += n;
    len -= (size_t)n;
  }
  return 0;
}

static int write_at(int fd, const void* data, size_t len, int64_t offset) {
  if (!valid_io_range(offset, len)) return -1;
  const uint8_t* bytes = data;
  while (len) {
    ssize_t n = pwrite(fd, bytes, len, (off_t)offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    offset += n;
    bytes += n;
    len -= (size_t)n;
  }
  return 0;
}

static void send_resume_request(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  uint8_t request[65 + NASFS_VERSION_HEADER_SIZE + 256];
  memcpy(request, transfer->resume_token, sizeof(transfer->resume_token));
  memcpy(request + 32, transfer->version.digest,
         sizeof(transfer->version.digest));
  request[64] = transfer->batch_upload_exclusive ? NASFS_VERSION_EXCLUSIVE
                                                 : NASFS_VERSION_REQUEST;
  nasfs_version_encode(request + 65, &transfer->header);
  size_t length = strlen(transfer->remote_filename) + 1;
  memcpy(request + 65 + NASFS_VERSION_HEADER_SIZE, transfer->remote_filename,
         length);
  transfer->put_ack_pending = 1;
  send_command(stream, NASFS_CMD_PUT_RESUME, request,
               65 + NASFS_VERSION_HEADER_SIZE + length, 1);
}

static int load_upload_journal(nasfs_client_t* client, const char* path) {
  client_transfer_t* transfer = &client->transfer;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? 1 : -1;
  struct stat st;
  uint8_t prefix[JOURNAL_HEADER_OFFSET + NASFS_VERSION_DATA_OFFSET];
  int rc = -1;
  if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077u) || !private_download_entry(fd, &st) ||
      read_at(fd, prefix, sizeof(prefix), 0) < 0 ||
      sodium_memcmp(prefix, upload_journal_magic,
                    sizeof(upload_journal_magic)) != 0 ||
      sodium_memcmp(prefix + 40, client->trusted_server_key, 32) != 0 ||
      prefix[JOURNAL_NAME_OFFSET + 255] != 0 ||
      strcmp((const char*)prefix + JOURNAL_NAME_OFFSET,
             transfer->remote_filename) != 0 ||
      prefix[JOURNAL_NAME_OFFSET + 256] !=
          (uint8_t)transfer->batch_upload_exclusive ||
      nasfs_version_decode(&transfer->header, prefix + JOURNAL_HEADER_OFFSET,
                           NASFS_VERSION_HEADER_SIZE) < 0)
    goto cleanup;
  int64_t file_size = nasfs_version_file_size(&transfer->header);
  const uint8_t* proof =
      prefix + JOURNAL_HEADER_OFFSET + NASFS_VERSION_HEADER_SIZE;
  if (file_size < 0 || file_size > INT64_MAX - JOURNAL_HEADER_OFFSET ||
      (int64_t)st.st_size != file_size + JOURNAL_HEADER_OFFSET ||
      nasfs_version_verify(&transfer->header, proof, client->author_public) < 0)
    goto cleanup;

  memcpy(transfer->resume_token, prefix + 8, sizeof(transfer->resume_token));
  memcpy(transfer->resume_proof, proof, sizeof(transfer->resume_proof));
  memcpy(transfer->version.digest, proof + 32,
         sizeof(transfer->version.digest));
  memcpy(transfer->version.id, transfer->header.id,
         sizeof(transfer->version.id));
  transfer->resume_fd = fd;
  return 0;

cleanup:
  close(fd);
  return rc;
}

static int begin_upload_journal(nasfs_client_t* client, const char* path) {
  client_transfer_t* transfer = &client->transfer;
  int source = transfer->local_fd;
  const char* source_name = transfer->local_filename;
  transfer->local_filename = path;
  int rc = prepare_download(client);
  if (rc == 0 && transfer->download_had_destination) {
    errno = EEXIST;
    rc = -1;
  }
  if (rc == 0) {
    rc = open_download_file(client);
    if (rc == 0) transfer->resume_fd = transfer->local_fd;
  }
  transfer->local_fd = source;
  transfer->local_filename = source_name;
  transfer->spooling = rc == 0;
  return rc;
}

static int finish_upload_journal(nasfs_client_t* client, const uint8_t* proof) {
  client_transfer_t* transfer = &client->transfer;
  uint8_t prefix[JOURNAL_HEADER_OFFSET + NASFS_VERSION_DATA_OFFSET] = {0};
  memcpy(prefix, upload_journal_magic, sizeof(upload_journal_magic));
  randombytes_buf(transfer->resume_token, sizeof(transfer->resume_token));
  memcpy(prefix + 8, transfer->resume_token, sizeof(transfer->resume_token));
  memcpy(prefix + 40, client->trusted_server_key, 32);
  memcpy(prefix + JOURNAL_NAME_OFFSET, transfer->remote_filename,
         strlen(transfer->remote_filename) + 1);
  prefix[JOURNAL_NAME_OFFSET + 256] = (uint8_t)transfer->batch_upload_exclusive;
  nasfs_version_encode(prefix + JOURNAL_HEADER_OFFSET, &transfer->header);
  memcpy(prefix + JOURNAL_HEADER_OFFSET + NASFS_VERSION_HEADER_SIZE, proof,
         NASFS_VERSION_PROOF_SIZE);

  int fd = transfer->resume_fd;
  struct stat opened, named;
  if (write_at(fd, prefix, sizeof(prefix), 0) < 0 || fsync(fd) < 0 ||
      fstat(fd, &opened) < 0 ||
      fstatat(transfer->download_staging, transfer->download_temp_name, &named,
              AT_SYMLINK_NOFOLLOW) < 0 ||
      !same_download_snapshot(&opened, &named) ||
      check_download_parent(client) < 0 ||
      linkat(transfer->download_staging, transfer->download_temp_name,
             transfer->download_directory, transfer->download_name, 0) < 0 ||
      fsync(transfer->download_directory) < 0)
    return -1;
  discard_download(client);
  memcpy(transfer->resume_proof, proof, sizeof(transfer->resume_proof));
  transfer->spooling = 0;
  transfer->file_offset = 0;
  return close_local_file(client);
}

static void replay_upload(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  uint64_t seq = transfer->replay_position;
  if (seq == nasfs_version_record_count(&transfer->header)) {
    send_command(stream, NASFS_CMD_PUT_DONE, transfer->resume_proof,
                 sizeof(transfer->resume_proof), 1);
    return;
  }

  int64_t offset;
  uint32_t length;
  if (nasfs_version_record(&transfer->header, seq, &offset, &length) < 0)
    goto failed;
  size_t size = NASFS_BLOCK_META_SIZE + length;
  uint8_t* row = malloc(size);
  if (!row) goto failed;
  nasfs_block_meta_t meta;
  uint8_t hash[32];
  if (read_at(transfer->resume_fd, row, size, offset + JOURNAL_HEADER_OFFSET) <
          0 ||
      protocol_decode_block_meta(row, NASFS_BLOCK_META_SIZE, &meta) < 0 ||
      meta.seq_num != seq || meta.size != length ||
      nasfs_version_hash_block(transfer->header.hash,
                               row + NASFS_BLOCK_META_SIZE, length,
                               hash) != 0 ||
      sodium_memcmp(hash, meta.hash, sizeof(hash)) != 0) {
    free(row);
    goto failed;
  }
  int parity = nasfs_version_is_parity(&transfer->header, seq);
  transfer->replay_position++;
  send_command(stream, NASFS_CMD_PUT_BLOCK_META, row, NASFS_BLOCK_META_SIZE, 1);
  send_command(stream, parity ? NASFS_CMD_PUT_PARITY : NASFS_CMD_PUT_DATA,
               row + NASFS_BLOCK_META_SIZE, length, 0);
  free(row);
  if (!parity) {
    transfer->file_offset += length - NASFS_VERSION_BLOCK_TAG;
    report_event(client, NASFS_CLIENT_PROGRESS, transfer->file_offset);
  }
  return;

failed:
  client_message(client, NASFS_CLIENT_ERROR,
                 "Invalid ciphertext in upload checkpoint\n");
  close_connection((uv_handle_t*)stream);
}

static const uint8_t download_journal_magic[8] = {'N', 'A', 'S', 'G',
                                                  'E', 'T', '2', 0};
#define DOWNLOAD_JOURNAL_OFFSET 40u
#define DOWNLOAD_JOURNAL_DATA \
  (DOWNLOAD_JOURNAL_OFFSET + NASFS_VERSION_DATA_OFFSET)

static int load_download_journal(nasfs_client_t* client) {
  client_transfer_t* transfer = &client->transfer;
  char* parent = NULL;
  int directory = open_parent(transfer->checkpoint, &parent,
                              &transfer->download_checkpoint_name);
  free(parent);
  if (directory < 0) return -1;
  transfer->download_checkpoint_directory = directory;
  struct stat checkpoint_parent, output_parent;
  if (fstat(directory, &checkpoint_parent) < 0 ||
      fstat(transfer->download_directory, &output_parent) < 0)
    return -1;
  if (same_download_entry(&checkpoint_parent, &output_parent) &&
      strcmp(transfer->download_checkpoint_name, transfer->download_name) ==
          0) {
    errno = EINVAL;
    return -1;
  }
  int fd = openat(directory, transfer->download_checkpoint_name,
                  O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return errno == ENOENT ? 0 : -1;

  struct stat st;
  int rc = -1;
  uint8_t prefix[DOWNLOAD_JOURNAL_DATA];
  if (fstat(fd, &st) < 0 || st.st_size < 0 || !S_ISREG(st.st_mode) ||
      st.st_uid != geteuid() || (st.st_mode & 077u) ||
      !private_download_entry(fd, &st) ||
      (transfer->download_had_destination &&
       same_download_entry(&st, &transfer->download_initial_destination)) ||
      flock(fd, LOCK_EX | LOCK_NB) < 0)
    goto failed;
  if (st.st_size == 0) {
    transfer->resume_fd = fd;
    return 0;
  }
  size_t available =
      st.st_size < (off_t)sizeof(prefix) ? (size_t)st.st_size : sizeof(prefix);
  if (available < sizeof(download_journal_magic) ||
      read_at(fd, prefix, available, 0) < 0 ||
      sodium_memcmp(prefix, download_journal_magic,
                    sizeof(download_journal_magic)) != 0)
    goto failed;
  if (available < sizeof(prefix)) {
    if (ftruncate(fd, 0) < 0) goto failed;
    transfer->resume_fd = fd;
    return 0;
  }
  nasfs_version_header_t stored;
  const uint8_t* proof =
      prefix + DOWNLOAD_JOURNAL_OFFSET + NASFS_VERSION_HEADER_SIZE;
  if (sodium_memcmp(prefix + 8, client->trusted_server_key, 32) != 0 ||
      nasfs_version_decode(&stored, prefix + DOWNLOAD_JOURNAL_OFFSET,
                           NASFS_VERSION_HEADER_SIZE) < 0 ||
      sodium_memcmp(stored.id, transfer->version.id, sizeof(stored.id)) != 0 ||
      sodium_memcmp(proof + 32, transfer->version.digest, 32) != 0 ||
      nasfs_version_verify(&stored, proof, client->author_public) < 0)
    goto failed;

  uint64_t rows = nasfs_version_block_count(&stored);
  uint64_t size = (uint64_t)st.st_size;
  uint64_t offset = sizeof(prefix), sequence = 0;
  while (sequence < rows) {
    int64_t stored_offset;
    uint32_t cipher_len;
    if (nasfs_version_record(&stored,
                             nasfs_version_data_sequence(&stored, sequence),
                             &stored_offset, &cipher_len) < 0)
      goto failed;
    uint64_t row_size = NASFS_BLOCK_META_SIZE + cipher_len;
    if (row_size > size - offset) break;
    offset += row_size;
    sequence++;
  }
  if (offset != size && ftruncate(fd, (off_t)offset) < 0) goto failed;
  transfer->journal_end = (int64_t)offset;
  transfer->resume_blocks = sequence;
  transfer->start =
      sequence == rows ? stored.size : sequence * stored.block_size;
  transfer->resume_fd = fd;
  return 0;

failed:
  close(fd);
  return rc;
}

static int prepare_download_journal(nasfs_client_t* client,
                                    const nasfs_frame_t* frame) {
  client_transfer_t* transfer = &client->transfer;
  if (!transfer->checkpoint || transfer->journal_end) return 0;
  int fd = transfer->resume_fd;
  if (fd < 0) {
    fd = openat(transfer->download_checkpoint_directory,
                transfer->download_checkpoint_name,
                O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    transfer->resume_fd = fd;
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) return -1;

    // On a case-folding filesystem two previously absent spellings can name
    // the same entry. Verify the empty file before writing any journal bytes.
    struct stat destination, journal;
    if (fstat(fd, &journal) < 0) return -1;
    if (fstatat(transfer->download_directory, transfer->download_name,
                &destination, AT_SYMLINK_NOFOLLOW) == 0) {
      if (same_download_entry(&journal, &destination)) {
        struct stat named;
        int directory = transfer->download_checkpoint_directory;
        const char* name = transfer->download_checkpoint_name;
        if (fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
            same_download_entry(&journal, &named))
          (void)unlinkat(directory, name, 0);
        errno = EINVAL;
        return -1;
      }
    } else if (errno != ENOENT) {
      return -1;
    }
  }
  uint8_t prefix[DOWNLOAD_JOURNAL_DATA];
  memcpy(prefix, download_journal_magic, sizeof(download_journal_magic));
  memcpy(prefix + 8, client->trusted_server_key, 32);
  memcpy(prefix + DOWNLOAD_JOURNAL_OFFSET, frame->payload,
         NASFS_VERSION_DATA_OFFSET);
  if (write_at(fd, prefix, sizeof(prefix), 0) < 0 || fsync(fd) < 0) return -1;
  transfer->journal_end = sizeof(prefix);
  transfer->journal_sync_time = uv_now(client->loop);
  return 0;
}

static int journal_download_block(nasfs_client_t* client,
                                  const nasfs_frame_t* frame) {
  client_transfer_t* transfer = &client->transfer;
  uint8_t row[NASFS_BLOCK_META_SIZE];
  protocol_encode_block_meta(row, &transfer->expected);
  size_t length = sizeof(row) + frame->payload_len;
  int fd = transfer->resume_fd;
  int64_t offset = transfer->journal_end;
  if ((uint64_t)length > (uint64_t)(INT64_MAX - offset) ||
      write_at(fd, row, sizeof(row), offset) < 0 ||
      write_at(fd, frame->payload, frame->payload_len,
               offset + (int64_t)sizeof(row)) < 0)
    return -1;
  transfer->journal_end += (int64_t)length;
  transfer->journal_unsynced += length;
  uint64_t now = uv_now(client->loop);
  if (transfer->journal_unsynced >= 16u * 1024u * 1024u ||
      now - transfer->journal_sync_time >= 1000) {
    if (fsync(fd) < 0) return -1;
    transfer->journal_unsynced = 0;
    transfer->journal_sync_time = now;
  }
  return 0;
}

static void clear_repair(client_transfer_t* transfer) {
  for (size_t i = 0; i < NASFS_ECC_MAX_DATA + NASFS_ECC_MAX_PARITY; i++) {
    free(transfer->repair_rows[i]);
    transfer->repair_rows[i] = NULL;
  }
  transfer->repair_active = 0;
}

static void close_ecc(client_transfer_t* transfer) {
  clear_repair(transfer);
  if (transfer->index_file) fclose(transfer->index_file);
  transfer->index_file = NULL;
  free(transfer->memory_index);
  transfer->memory_index = NULL;
  for (size_t i = 0; i < NASFS_ECC_MAX_PARITY; i++) {
    free(transfer->parity[i]);
    transfer->parity[i] = NULL;
  }
}

static int load_index_row(client_transfer_t* transfer, uint64_t seq,
                          uint8_t row[NASFS_BLOCK_META_SIZE]) {
  if (transfer->memory_index) {
    if (seq < transfer->index_first || seq >= transfer->index_end) return -1;
    memcpy(row,
           transfer->memory_index +
               (seq - transfer->index_first) * NASFS_BLOCK_META_SIZE,
           NASFS_BLOCK_META_SIZE);
    return 0;
  }
  if (!transfer->index_file ||
      fseeko(transfer->index_file, (off_t)(seq * NASFS_BLOCK_META_SIZE),
             SEEK_SET) != 0)
    return -1;
  return fread(row, 1, NASFS_BLOCK_META_SIZE, transfer->index_file) ==
                 NASFS_BLOCK_META_SIZE
             ? 0
             : -1;
}

static int request_repair(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  uint64_t start;
  if (transfer->repair_active ||
      nasfs_version_group(&transfer->header, transfer->sequence, &start,
                          &transfer->repair_data,
                          &transfer->repair_parity) < 0 ||
      !transfer->repair_parity)
    return -1;
  transfer->repair_start =
      nasfs_version_data_sequence(&transfer->header, start);
  transfer->repair_target = (unsigned)(transfer->sequence - start);
  transfer->repair_position = 0;
  transfer->repair_active = 1;
  send_command(stream, NASFS_CMD_GET_REPAIR, NULL, 0, 1);
  return 0;
}

static int receive_repair_row(client_transfer_t* transfer,
                              const nasfs_frame_t* frame) {
  if (!transfer->repair_active ||
      transfer->repair_position >=
          transfer->repair_data + transfer->repair_parity)
    return -1;
  uint8_t trusted[NASFS_BLOCK_META_SIZE];
  uint64_t seq = transfer->repair_start + transfer->repair_position;
  nasfs_block_meta_t meta;
  if (frame->payload_len <= NASFS_BLOCK_META_SIZE ||
      load_index_row(transfer, seq, trusted) < 0 ||
      sodium_memcmp(trusted, frame->payload, sizeof(trusted)) != 0 ||
      protocol_decode_block_meta(trusted, sizeof(trusted), &meta) < 0 ||
      frame->payload_len != sizeof(trusted) + meta.size)
    return -1;

  const uint8_t* bytes = frame->payload + sizeof(trusted);
  uint8_t hash[32];
  if (nasfs_version_hash_block(transfer->header.hash, bytes, meta.size, hash) !=
      0)
    return -1;
  if (sodium_memcmp(hash, meta.hash, sizeof(hash)) == 0) {
    size_t padded = transfer->header.block_size + NASFS_VERSION_BLOCK_TAG;
    uint8_t* row = calloc(1, padded);
    if (!row || meta.size > padded) {
      free(row);
      return -1;
    }
    memcpy(row, bytes, meta.size);
    transfer->repair_rows[transfer->repair_position] = row;
  }
  transfer->repair_position++;
  return 0;
}

/* ECC may request companion rows for the groups touched by this range. */
static int allocate_memory_index(client_transfer_t* transfer) {
  if (transfer->first == transfer->end || transfer->header.ecc == NASFS_ECC_OFF)
    return 0;
  unsigned data, parity;
  uint64_t first, last;
  if (nasfs_version_group(&transfer->header, transfer->first, &first, &data,
                          &parity) < 0 ||
      nasfs_version_group(&transfer->header, transfer->end - 1, &last, &data,
                          &parity) < 0)
    return -1;
  transfer->index_first = nasfs_version_data_sequence(&transfer->header, first);
  transfer->index_end =
      nasfs_version_data_sequence(&transfer->header, last) + data + parity;
  uint64_t rows = transfer->index_end - transfer->index_first;
  if (rows > SIZE_MAX / NASFS_BLOCK_META_SIZE) return -1;
  transfer->memory_index = malloc((size_t)rows * NASFS_BLOCK_META_SIZE);
  return transfer->memory_index ? 0 : -1;
}

static int begin_download(nasfs_client_t* client, const nasfs_frame_t* frame) {
  client_transfer_t* transfer = &client->transfer;
  nasfs_version_header_t* header = &transfer->header;
  if (!transfer->get_ack_pending ||
      frame->payload_len != NASFS_VERSION_DATA_OFFSET ||
      nasfs_version_decode(header, frame->payload, NASFS_VERSION_HEADER_SIZE) <
          0)
    return -1;
  transfer->get_ack_pending = 0;

  const uint8_t* proof = frame->payload + NASFS_VERSION_HEADER_SIZE;
  if (sodium_memcmp(transfer->version.id, header->id, sizeof(header->id)) !=
          0 ||
      sodium_memcmp(transfer->version.digest, proof + 32, 32) != 0 ||
      nasfs_version_verify(header, proof, client->author_public) < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "File manifest missing or invalid\n");
    return -1;
  }
  if (transfer->start > header->size ||
      (transfer->length != UINT64_MAX &&
       transfer->length > header->size - transfer->start))
    return -1;
  if (transfer->length == UINT64_MAX)
    transfer->length = header->size - transfer->start;

  uint64_t first = transfer->start == header->size
                       ? nasfs_version_block_count(header)
                       : transfer->start / header->block_size;
  uint64_t end = transfer->start + transfer->length;
  transfer->first = first;
  transfer->end = transfer->length ? end / header->block_size +
                                         (end % header->block_size != 0)
                                   : first;
  transfer->sequence = first;
  transfer->partial =
      nasfs_version_record_count(header) &&
      (transfer->start != 0 || transfer->length != header->size ||
       header->ecc != NASFS_ECC_OFF || transfer->checkpoint);
  if (!client->read_session && transfer->partial &&
      (header->ecc != NASFS_ECC_OFF || transfer->checkpoint)) {
    transfer->index_file = tmpfile();
    if (!transfer->index_file) return -1;
  }
  transfer->index_position = 0;
  nasfs_version_index_init(&transfer->index);
  nasfs_version_index_init(&transfer->index_selection);
  memcpy(transfer->index_root, proof, sizeof(transfer->index_root));
  if (crypto_engine_open_owner_slot(transfer->encryption_key, header->slot,
                                    client->master_key, header->salt) != 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot open NASLUKS owner slot\n");
    if (client->read_session) client->read_status = NASFS_CLIENT_READ_ACCESS;
    return -1;
  }
  if (transfer->metadata_only) return 0;
  if (client->read_session) {
    if (allocate_memory_index(transfer) < 0) return -1;
    transfer->memory_ready = 1;
    return 0;
  }
  if (prepare_download_journal(client, frame) < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot prepare download checkpoint\n");
    return -1;
  }
  if (open_download_file(client) < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot create temporary download for '%s': %s\n",
                   transfer->local_filename, strerror(errno));
    return -1;
  }
  return 0;
}

static int read_index_row(client_transfer_t* transfer,
                          const nasfs_frame_t* frame, uint64_t sequence,
                          nasfs_block_meta_t* meta) {
  int64_t offset;
  uint32_t length;
  return (transfer->local_fd < 0 && !transfer->memory_ready) ||
                 nasfs_version_record(&transfer->header, sequence, &offset,
                                      &length) < 0 ||
                 protocol_decode_block_meta(frame->payload, frame->payload_len,
                                            meta) < 0 ||
                 meta->seq_num != sequence || meta->size != length
             ? -1
             : 0;
}

static int receive_index(client_transfer_t* transfer,
                         const nasfs_frame_t* frame) {
  nasfs_block_meta_t meta;
  if (!transfer->partial || transfer->index_verified ||
      read_index_row(transfer, frame, transfer->index_position, &meta) < 0)
    return -1;
  if (transfer->index_file &&
      fwrite(frame->payload, 1, NASFS_BLOCK_META_SIZE, transfer->index_file) !=
          NASFS_BLOCK_META_SIZE)
    return -1;
  if (transfer->memory_index && meta.seq_num >= transfer->index_first &&
      meta.seq_num < transfer->index_end)
    memcpy(transfer->memory_index +
               (meta.seq_num - transfer->index_first) * NASFS_BLOCK_META_SIZE,
           frame->payload, NASFS_BLOCK_META_SIZE);
  uint64_t first =
      nasfs_version_data_sequence(&transfer->header, transfer->first);
  uint64_t end = nasfs_version_data_sequence(&transfer->header, transfer->end);
  if (meta.seq_num >= first && meta.seq_num < end &&
      !nasfs_version_is_parity(&transfer->header, meta.seq_num))
    nasfs_version_index_add(&transfer->index_selection, &meta);
  nasfs_version_index_add(&transfer->index, &meta);
  if (++transfer->index_position ==
      nasfs_version_record_count(&transfer->header)) {
    uint8_t root[32];
    nasfs_version_index_final(&transfer->index, root);
    if (sodium_memcmp(root, transfer->index_root, sizeof(root)) != 0) return -1;
    if (transfer->index_file && fflush(transfer->index_file) != 0) return -1;
    nasfs_version_index_final(&transfer->index_selection, transfer->index_root);
    nasfs_version_index_init(&transfer->index);
    transfer->index_verified = 1;
  }
  return 0;
}

static int receive_block_meta(client_transfer_t* transfer,
                              const nasfs_frame_t* frame) {
  uint64_t sequence =
      nasfs_version_data_sequence(&transfer->header, transfer->sequence);
  if (transfer->has_pending_block_meta || transfer->sequence >= transfer->end ||
      (transfer->partial && !transfer->index_verified) ||
      read_index_row(transfer, frame, sequence, &transfer->expected) < 0)
    return -1;
  if (transfer->index_file || transfer->memory_index) {
    uint8_t trusted[NASFS_BLOCK_META_SIZE];
    if (load_index_row(transfer, sequence, trusted) < 0 ||
        sodium_memcmp(trusted, frame->payload, sizeof(trusted)) != 0)
      return -1;
  }
  transfer->has_pending_block_meta = 1;
  return 0;
}

static int store_verified_block(uv_stream_t* stream, const nasfs_frame_t* frame,
                                int from_journal) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  uint8_t* data = malloc(frame->payload_len);
  if (!data) return -1;
  uint8_t key[crypto_secretbox_KEYBYTES];
  crypto_engine_derive_block_key(key, transfer->encryption_key,
                                 transfer->header.salt, transfer->sequence, 0);
  size_t plain_len = 0;
  int rc = crypto_engine_decrypt_block(transfer->header.cipher, frame->payload,
                                       frame->payload_len, key,
                                       transfer->sequence, 0, data, &plain_len);
  sodium_memzero(key, sizeof(key));
  if (rc < 0 || plain_len + NASFS_VERSION_BLOCK_TAG != frame->payload_len) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Decryption failed. Wrong key or corrupted data\n");
    free(data);
    return -1;
  }
  uint64_t block_start = transfer->sequence * transfer->header.block_size;
  size_t trim = !from_journal && transfer->start > block_start
                    ? transfer->start - block_start
                    : 0;
  size_t length = plain_len - trim;
  uint64_t output_size =
      transfer->checkpoint ? transfer->header.size : transfer->length;
  uint64_t remaining = output_size - transfer->file_offset;
  if (length > remaining) length = remaining;
  if (transfer->memory_ready) {
    memcpy(transfer->output_buffer + transfer->file_offset, data + trim,
           length);
    rc = (int)length;
  } else {
    uv_buf_t buffer = uv_buf_init((char*)data + trim, length);
    uv_fs_t req;
    rc = uv_fs_write(client->loop, &req, transfer->local_fd, &buffer, 1,
                     (int64_t)transfer->file_offset, NULL);
    uv_fs_req_cleanup(&req);
  }
  sodium_memzero(data, plain_len);
  free(data);
  if (rc < 0 || (size_t)rc != length) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Failed to write downloaded data: %s\n",
                   rc < 0 ? uv_strerror(rc) : "short write");
    return -1;
  }
  transfer->file_offset += length;
  transfer->sequence++;
  if (from_journal) return 0;
  if (transfer->checkpoint && journal_download_block(client, frame) < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Cannot advance download checkpoint\n");
    return -1;
  }
  nasfs_version_index_add(&transfer->index, &transfer->expected);
  transfer->has_pending_block_meta = 0;
  report_event(client, NASFS_CLIENT_PROGRESS, transfer->file_offset);
  if (transfer->header.ecc != NASFS_ECC_OFF)
    send_command(stream, NASFS_CMD_GET_ADVANCE, NULL, 0, 1);
  return 0;
}

static int replay_download_prefix(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  size_t capacity = transfer->header.block_size + NASFS_VERSION_BLOCK_TAG;
  uint8_t* bytes = malloc(capacity);
  if (!bytes) return -1;
  int64_t offset = DOWNLOAD_JOURNAL_DATA;
  transfer->sequence = 0;
  int rc = 0;
  while (transfer->sequence < transfer->resume_blocks) {
    uint64_t sequence =
        nasfs_version_data_sequence(&transfer->header, transfer->sequence);
    uint8_t trusted[NASFS_BLOCK_META_SIZE], row[NASFS_BLOCK_META_SIZE],
        hash[32];
    nasfs_block_meta_t meta;
    if (load_index_row(transfer, sequence, trusted) < 0 ||
        read_at(transfer->resume_fd, row, sizeof(row), offset) < 0 ||
        sodium_memcmp(trusted, row, sizeof(row)) != 0 ||
        protocol_decode_block_meta(row, sizeof(row), &meta) < 0 ||
        meta.size > capacity ||
        read_at(transfer->resume_fd, bytes, meta.size, offset + sizeof(row)) <
            0 ||
        nasfs_version_hash_block(transfer->header.hash, bytes, meta.size,
                                 hash) < 0 ||
        sodium_memcmp(hash, meta.hash, sizeof(hash)) != 0) {
      if (ftruncate(transfer->resume_fd, (off_t)offset) < 0)
        client_message(client, NASFS_CLIENT_ERROR,
                       "Cannot truncate download checkpoint: %s\n",
                       strerror(errno));
      rc = -1;
      break;
    }
    nasfs_frame_t recovered = {.payload = bytes, .payload_len = meta.size};
    if (store_verified_block(stream, &recovered, 1) < 0) {
      rc = -1;
      break;
    }
    offset += (int64_t)(sizeof(row) + meta.size);
  }
  free(bytes);
  if (rc < 0)
    client_message(client, NASFS_CLIENT_ERROR,
                   "Download checkpoint failed verification\n");
  else
    client_message(client, NASFS_CLIENT_INFO,
                   "Restored verified download prefix.\n");
  return rc;
}

static int receive_block(uv_stream_t* stream, const nasfs_frame_t* frame) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  if (!transfer->has_pending_block_meta || transfer->repair_active ||
      frame->payload_len != transfer->expected.size)
    return -1;
  uint8_t digest[32];
  if (nasfs_version_hash_block(transfer->header.hash, frame->payload,
                               frame->payload_len, digest) < 0)
    return -1;
  if (sodium_memcmp(digest, transfer->expected.hash, sizeof(digest)) == 0)
    return store_verified_block(stream, frame, 0);
  if (transfer->header.ecc != NASFS_ECC_OFF) return request_repair(stream);
  client_message(client, NASFS_CLIENT_ERROR,
                 "Integrity check failed (hash mismatch)\n");
  return -1;
}

static int complete_repair(uv_stream_t* stream, const nasfs_frame_t* done) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  if (!transfer->repair_active || done->payload_len ||
      transfer->repair_position !=
          transfer->repair_data + transfer->repair_parity)
    return -1;
  size_t padded = transfer->header.block_size + NASFS_VERSION_BLOCK_TAG;
  uint8_t* bytes = malloc(padded);
  if (!bytes) return -1;
  const uint8_t* p = transfer->repair_rows[transfer->repair_data];
  const uint8_t* q = transfer->repair_parity == 2
                         ? transfer->repair_rows[transfer->repair_data + 1]
                         : NULL;
  int rc = nasfs_ecc_restore(transfer->repair_rows, transfer->repair_data, p, q,
                             transfer->repair_target, padded, bytes);
  clear_repair(transfer);
  if (!rc) {
    uint8_t digest[32];
    size_t length = transfer->expected.size;
    if (nasfs_version_hash_block(transfer->header.hash, bytes, length,
                                 digest) != 0 ||
        sodium_memcmp(digest, transfer->expected.hash, sizeof(digest)) != 0) {
      rc = -1;
    } else {
      nasfs_frame_t repaired = {.payload = bytes, .payload_len = length};
      rc = store_verified_block(stream, &repaired, 0);
    }
  }
  free(bytes);
  if (rc < 0)
    client_message(client, NASFS_CLIENT_ERROR, "ECC recovery failed\n");
  else
    client_message(client, NASFS_CLIENT_INFO,
                   "\nRecovered ciphertext with ECC.\n");
  return rc;
}

static int verify_download(nasfs_client_t* client, const nasfs_frame_t* frame) {
  client_transfer_t* transfer = &client->transfer;
  if (transfer->metadata_only)
    return !transfer->get_ack_pending && frame->payload_len == 0 ? 0 : -1;
  if ((transfer->local_fd < 0 && !transfer->memory_ready) ||
      frame->payload_len != 0 || transfer->has_pending_block_meta ||
      transfer->sequence != transfer->end ||
      transfer->file_offset !=
          (transfer->checkpoint ? transfer->header.size : transfer->length) ||
      (transfer->partial && !transfer->index_verified))
    return -1;
  uint8_t root[32];
  nasfs_version_index_final(&transfer->index, root);
  if (sodium_memcmp(root, transfer->index_root, sizeof(root)) != 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "File manifest index mismatch\n");
    return -1;
  }
  if (transfer->resume_fd >= 0 && fsync(transfer->resume_fd) < 0) return -1;
  return client->read_session ? 0 : publish_download(client);
}

static void prepare_disconnected_upload(uv_handle_t* handle) {
  nasfs_client_t* client = handle->data;
  if (!uv_is_closing((uv_handle_t*)client->socket))
    send_put_req((uv_stream_t*)client->socket);
}

static void disconnect_for_upload(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  uv_tcp_t* next =
      &client->sockets[client->socket == &client->sockets[0] ? 1 : 0];
  int rc = uv_tcp_init(client->loop, next);
  if (rc < 0) {
    close_connection((uv_handle_t*)stream);
    return;
  }
  next->data = client;
  client->socket = next;
  client->idle_timer.data = next;
  if (client->interrupt_watcher.data) client->interrupt_watcher.data = next;
  if (client->terminate_watcher.data) client->terminate_watcher.data = next;
  client->preparing_upload = 1;
  uv_close((uv_handle_t*)stream, prepare_disconnected_upload);
}

static void start_resolved_operation(uv_stream_t* stream,
                                     const nasfs_frame_t* frame) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  if (!transfer->resolve_pending ||
      (frame->payload_len != 0 && frame->payload_len != 48)) {
    close_connection((uv_handle_t*)stream);
    return;
  }
  transfer->resolve_pending = 0;
  nasfs_client_result_t* result =
      client->read_session ? NULL : &client->results[client->batch_idx - 1];
  if (frame->payload_len == 48) {
    memcpy(transfer->version.id, frame->payload, sizeof(transfer->version.id));
    memcpy(transfer->version.digest, frame->payload + 16,
           sizeof(transfer->version.digest));
  }
  if (result && transfer->current_op == NASFS_CLIENT_PUT) {
    if (transfer->batch_upload_exclusive && frame->payload_len != 0) {
      result->outcome = NASFS_CLIENT_CONFLICT;
      client_message(client, NASFS_CLIENT_ERROR,
                     "Server could not publish '%s': name already exists\n",
                     transfer->remote_filename);
      close_connection((uv_handle_t*)stream);
      return;
    }
    if (frame->payload_len == 0) {
      do {
        randombytes_buf(transfer->version.id, sizeof(transfer->version.id));
      } while (
          sodium_is_zero(transfer->version.id, sizeof(transfer->version.id)));
    }
    memcpy(transfer->header.id, transfer->version.id,
           sizeof(transfer->header.id));
    memcpy(transfer->header.parent, transfer->version.digest,
           sizeof(transfer->header.parent));
    if (transfer->checkpoint)
      disconnect_for_upload(stream);
    else
      send_put_req(stream);
    return;
  }
  if (frame->payload_len == 0) {
    if (!result) {
      client->read_status = NASFS_CLIENT_READ_NOT_FOUND;
      client->read_pending = 0;
      return;
    }
    result->outcome = NASFS_CLIENT_NOT_FOUND;
    client_message(client, NASFS_CLIENT_ERROR,
                   "Server error: version unavailable\n");
    close_connection((uv_handle_t*)stream);
    return;
  }
  if (result && transfer->current_op == NASFS_CLIENT_RESOLVE) {
    result->outcome = NASFS_CLIENT_RESOLVED;
    result->version = transfer->version;
    report_event(client, NASFS_CLIENT_COMPLETED, 0);
    start_next_operation(stream);
    return;
  }
  if (client->options->expected_digest &&
      sodium_memcmp(client->options->expected_digest, transfer->version.digest,
                    32) != 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Unexpected file manifest version\n");
    if (client->read_session) {
      client->read_status = NASFS_CLIENT_READ_VERIFICATION;
      client->read_pending = 0;
      return;
    }
    close_connection((uv_handle_t*)stream);
    return;
  }
  send_get_req(stream);
}

static void reset_transfer(client_transfer_t* transfer) {
  sodium_memzero(transfer, sizeof(*transfer));
  transfer->local_fd = -1;
  transfer->resume_fd = -1;
  transfer->download_directory = -1;
  transfer->download_checkpoint_directory = -1;
  transfer->download_staging = -1;
}

/* Reset per-file transfer state and start the next queued operation. */
static void start_next_operation(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  if (close_local_file(client) < 0) {
    close_connection((uv_handle_t*)stream);
    return;
  }
  close_ecc(transfer);
  if (transfer->resume_fd >= 0) close(transfer->resume_fd);
  reset_transfer(transfer);

  if (client->batch_idx >= client->batch_count) {
    client->client_finished = 1;
    close_connection((uv_handle_t*)stream);
    return;
  }

  const nasfs_client_request_t* op = &client->batch_queue[client->batch_idx++];
  transfer->current_op = op->operation;
  transfer->batch_upload_exclusive = op->create_only;
  client->results[client->batch_idx - 1].outcome = NASFS_CLIENT_FAILED;
  transfer->local_filename = op->local_path;
  transfer->checkpoint = op->checkpoint;
  transfer->remote_filename = op->remote_name;

  report_event(client, NASFS_CLIENT_STARTED, 0);

  if (op->operation == NASFS_CLIENT_COLLECT) {
    send_command(stream, NASFS_CMD_COLLECT, NULL, 0, 1);
    return;
  }
  if (op->operation == NASFS_CLIENT_PUT && op->checkpoint) {
    int rc = load_upload_journal(client, op->checkpoint);
    if (rc <= 0) {
      if (rc == 0) {
        send_resume_request(stream);
      } else {
        client_message(client, NASFS_CLIENT_ERROR,
                       "Invalid or inaccessible upload checkpoint\n");
        close_connection((uv_handle_t*)stream);
      }
      return;
    }
  }
  if (op->operation == NASFS_CLIENT_GET) {
    if (prepare_download(client) < 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Cannot prepare download '%s': %s\n",
                     transfer->local_filename, strerror(errno));
      close_connection((uv_handle_t*)stream);
      return;
    }
    if (op->version) {
      transfer->version = *op->version;
      transfer->start = op->offset;
      transfer->length = op->length;
      if (op->checkpoint && load_download_journal(client) < 0) {
        client_message(client, NASFS_CLIENT_ERROR,
                       "Invalid or inaccessible download checkpoint\n");
        close_connection((uv_handle_t*)stream);
        return;
      }
      send_get_req(stream);
      return;
    }
    transfer->length = UINT64_MAX;
  }
  transfer->resolve_pending = 1;
  send_command(stream, NASFS_CMD_RESOLVE, (const uint8_t*)op->remote_name,
               strlen(op->remote_name) + 1, 1);
}

static void close_connection(uv_handle_t* handle) {
  nasfs_client_t* client = handle->data;
  if (uv_is_closing(handle)) return;
  clear_pake_scalars(client);
  if (!client->client_finished && client->client_exit_code == 0)
    client->client_exit_code = 1;
  if (client->transfer.put_result_pending) {
    client->results[client->batch_idx - 1].outcome = NASFS_CLIENT_PUT_UNKNOWN;
    client->results[client->batch_idx - 1].version = client->transfer.version;
    client_message(
        client, NASFS_CLIENT_ERROR,
        "PUT outcome unknown for '%s': no valid publication response\n",
        client->transfer.remote_filename);
  }
  uv_close(handle, NULL);
  if (client->interrupt_watcher.data)
    uv_close((uv_handle_t*)&client->interrupt_watcher, NULL);
  if (client->terminate_watcher.data)
    uv_close((uv_handle_t*)&client->terminate_watcher, NULL);
  if (client->idle_timer.data)
    uv_close((uv_handle_t*)&client->idle_timer, NULL);
  if (!client->local_read_pending) close_local_file(client);
  discard_download(client);
  close_ecc(&client->transfer);
  if (client->transfer.resume_fd >= 0) {
    if (client->transfer.current_op == NASFS_CLIENT_GET &&
        client->transfer.journal_unsynced)
      (void)fsync(client->transfer.resume_fd);
    close(client->transfer.resume_fd);
  }
  client->transfer.resume_fd = -1;
  client_message(client, NASFS_CLIENT_INFO, "\nConnection closed.\n");
}

static void on_client_signal(uv_signal_t* watcher, int signum) {
  nasfs_client_t* client = ((uv_handle_t*)watcher->data)->data;
  client_message(client, NASFS_CLIENT_ERROR,
                 "Transfer interrupted by signal %d\n", signum);
  client->client_exit_code = 128 + signum;
  if (client->read_session) client->read_status = NASFS_CLIENT_READ_CANCELLED;
  if (client->batch_idx)
    client->results[client->batch_idx - 1].outcome = NASFS_CLIENT_CANCELLED;
  close_connection(watcher->data);
}

static void on_client_timeout(uv_timer_t* timer) {
  nasfs_client_t* client = ((uv_handle_t*)timer->data)->data;
  if (client->options->should_cancel &&
      client->options->should_cancel(client->options->callback_data)) {
    if (client->read_session) client->read_status = NASFS_CLIENT_READ_CANCELLED;
    if (client->batch_idx)
      client->results[client->batch_idx - 1].outcome = NASFS_CLIENT_CANCELLED;
    close_connection(timer->data);
    return;
  }
  if (!client->preparing_upload &&
      uv_now(timer->loop) - client->last_activity >= 30000) {
    client_message(client, NASFS_CLIENT_ERROR, "Connection idle timeout\n");
    close_connection(timer->data);
  }
}

static void on_write(uv_write_t* req, int status) {
  nasfs_client_t* client = req->handle->data;
  nasfs_write_ctx_t* ctx = (nasfs_write_ctx_t*)req;
  uv_stream_t* stream = req->handle;
  if (status) {
    client_message(client, NASFS_CLIENT_ERROR, "Write error: %s\n",
                   uv_strerror(status));
    close_connection((uv_handle_t*)stream);
  } else {
    client->last_activity = uv_now(stream->loop);
  }

  if (ctx->buf.base) free(ctx->buf.base);
  if (client->transfer.current_op == NASFS_CLIENT_PUT &&
      !uv_is_closing((uv_handle_t*)stream)) {
    if (client->transfer.resume_fd >= 0 &&
        (ctx->type == NASFS_CMD_PUT_DATA ||
         ctx->type == NASFS_CMD_PUT_PARITY)) {
      replay_upload(stream);
    } else if (client->transfer.local_fd >= 0 &&
               ctx->type == NASFS_CMD_PUT_DATA) {
      do_put_read_chunk(stream);
    }
  }

  free(ctx);
}

static void send_command(uv_stream_t* stream, nasfs_cmd_type_t cmd,
                         const uint8_t* payload, size_t payload_len,
                         int encrypt) {
  nasfs_client_t* client = stream->data;
  if (uv_is_closing((uv_handle_t*)stream)) return;

  uint8_t* payload_to_pack = (uint8_t*)payload;
  size_t payload_to_pack_len = payload_len;
  uint8_t* encrypted_payload = NULL;

  if (encrypt && client->is_secure) {
    payload_to_pack_len =
        payload_len + crypto_secretstream_xchacha20poly1305_ABYTES;
    encrypted_payload = malloc(payload_to_pack_len);
    if (!encrypted_payload) goto fail;

    uint8_t command = (uint8_t)cmd;
    if (crypto_secretstream_xchacha20poly1305_push(
            &client->send_crypto_state, encrypted_payload, NULL, payload,
            payload_len, &command, sizeof(command),
            crypto_secretstream_xchacha20poly1305_TAG_MESSAGE) != 0) {
      free(encrypted_payload);
      goto fail;
    }
    payload_to_pack = encrypted_payload;
  }

  size_t frame_size;
  uint8_t* frame_data = protocol_pack_frame(cmd, payload_to_pack,
                                            payload_to_pack_len, &frame_size);
  if (encrypted_payload) free(encrypted_payload);
  if (!frame_data) goto fail;

  nasfs_write_ctx_t* ctx = malloc(sizeof(nasfs_write_ctx_t));
  if (!ctx) {
    free(frame_data);
    goto fail;
  }

  ctx->buf = uv_buf_init((char*)frame_data, frame_size);
  ctx->type = cmd;
  int rc = uv_write(&ctx->req, stream, &ctx->buf, 1, on_write);
  if (rc == 0) {
    if (client->read_session &&
        (cmd == NASFS_CMD_GET_REQ || client->receiving_get))
      client->read_sent_bytes += frame_size;
    if (cmd == NASFS_CMD_PUT_DONE) client->transfer.put_result_pending = 1;
    return;
  }

  client_message(client, NASFS_CLIENT_ERROR, "Write submission failed: %s\n",
                 uv_strerror(rc));
  free(frame_data);
  free(ctx);
fail:
  close_connection((uv_handle_t*)stream);
}

static int emit_upload_record(uv_stream_t* stream,
                              const nasfs_block_meta_t* meta,
                              const uint8_t* data, int parity) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  uint8_t row[NASFS_BLOCK_META_SIZE];
  protocol_encode_block_meta(row, meta);
  nasfs_version_index_add(&transfer->index, meta);
  if (transfer->spooling) {
    int64_t offset;
    uint32_t length;
    if (nasfs_version_record(&transfer->header, meta->seq_num, &offset,
                             &length) < 0 ||
        length != meta->size ||
        write_at(transfer->resume_fd, row, sizeof(row),
                 offset + JOURNAL_HEADER_OFFSET) < 0 ||
        write_at(transfer->resume_fd, data, length,
                 offset + JOURNAL_HEADER_OFFSET + NASFS_BLOCK_META_SIZE) < 0)
      return -1;
  } else {
    send_command(stream, NASFS_CMD_PUT_BLOCK_META, row, sizeof(row), 1);
    send_command(stream, parity ? NASFS_CMD_PUT_PARITY : NASFS_CMD_PUT_DATA,
                 data, meta->size, 0);
  }
  return uv_is_closing((uv_handle_t*)stream) ? -1 : 0;
}

static void send_parity(uv_stream_t* stream, uint64_t first, unsigned count,
                        uint32_t length) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  for (unsigned i = 0; i < count && !uv_is_closing((uv_handle_t*)stream); i++) {
    nasfs_block_meta_t meta = {.seq_num = first + i, .size = length};
    if (nasfs_version_hash_block(transfer->header.hash, transfer->parity[i],
                                 length, meta.hash) != 0) {
      close_connection((uv_handle_t*)stream);
      return;
    }
    if (emit_upload_record(stream, &meta, transfer->parity[i], 1) < 0) {
      close_connection((uv_handle_t*)stream);
      return;
    }
    memset(transfer->parity[i], 0, length);
  }
}

static void on_local_read(uv_fs_t* req) {
  nasfs_fs_ctx_t* ctx = req->data;
  uv_stream_t* stream = ctx->stream;
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;

  client->local_read_pending = 0;
  if (uv_is_closing((uv_handle_t*)stream)) {
    close_local_file(client);
    goto cleanup;
  }
  if (req->result < 0) {
    client_message(client, NASFS_CLIENT_ERROR, "\nRead error: %s\n",
                   uv_strerror((int)req->result));
    client->client_exit_code = 1;
    close_connection((uv_handle_t*)stream);
  } else if (req->result == 0 &&
             transfer->file_offset == transfer->header.size) {
    uint8_t root[32], proof[NASFS_VERSION_PROOF_SIZE];
    nasfs_version_index_final(&transfer->index, root);
    if (nasfs_version_sign(&transfer->header, root, client->author_secret,
                           proof) != 0) {
      close_connection((uv_handle_t*)stream);
      goto cleanup;
    }
    memcpy(transfer->version.digest, proof + 32,
           sizeof(transfer->version.digest));
    client_message(client, NASFS_CLIENT_INFO,
                   "\nFinished reading local file. Waiting for publication.\n");
    if (transfer->spooling) {
      if (finish_upload_journal(client, proof) < 0) {
        client_message(client, NASFS_CLIENT_ERROR,
                       "Cannot publish upload checkpoint\n");
        close_connection((uv_handle_t*)stream);
        goto cleanup;
      }
      client->preparing_upload = 0;
      client->resume_after_auth = 1;
      client->client_recv_length = 0;
      client->is_secure = 0;
      client->auth_state = AUTH_NOT_STARTED;
      free(client->negotiated_kex_algorithm);
      free(client->negotiated_cipher_algorithm);
      client->negotiated_kex_algorithm = NULL;
      client->negotiated_cipher_algorithm = NULL;
      connect_to_server(client);
    } else {
      send_command(stream, NASFS_CMD_PUT_DONE, proof, sizeof(proof), 1);
    }
  } else {
    int64_t record_offset;
    uint32_t cipher_len;
    uint64_t physical =
        nasfs_version_data_sequence(&transfer->header, transfer->sequence);
    if (nasfs_version_record(&transfer->header, physical, &record_offset,
                             &cipher_len) < 0 ||
        req->result != (ssize_t)(cipher_len - NASFS_VERSION_BLOCK_TAG)) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "PUT source size changed during upload: %s\n",
                     transfer->local_filename);
      close_connection((uv_handle_t*)stream);
      goto cleanup;
    }
    uint8_t* ciphertext = malloc(cipher_len);
    if (!ciphertext) {
      close_connection((uv_handle_t*)stream);
      goto cleanup;
    }
    uint8_t key[crypto_secretbox_KEYBYTES];
    crypto_engine_derive_block_key(key, transfer->encryption_key,
                                   transfer->header.salt, transfer->sequence,
                                   0);
    size_t written = 0;
    int rc = crypto_engine_encrypt_block(
        transfer->header.cipher, (const uint8_t*)ctx->buf.base, req->result,
        key, transfer->sequence, ciphertext, &written);
    sodium_memzero(key, sizeof(key));
    nasfs_block_meta_t meta = {.seq_num = physical, .size = cipher_len};
    if (rc != 0 || written != cipher_len ||
        nasfs_version_hash_block(transfer->header.hash, ciphertext, cipher_len,
                                 meta.hash) != 0) {
      free(ciphertext);
      close_connection((uv_handle_t*)stream);
      goto cleanup;
    }
    unsigned data, parity;
    uint64_t start;
    if (nasfs_version_group(&transfer->header, transfer->sequence, &start,
                            &data, &parity) < 0) {
      free(ciphertext);
      close_connection((uv_handle_t*)stream);
      goto cleanup;
    }
    if (parity)
      nasfs_ecc_accumulate(transfer->parity[0], transfer->parity[1], ciphertext,
                           (unsigned)(transfer->sequence - start), cipher_len);
    transfer->sequence++;
    transfer->file_offset += (uint64_t)req->result;
    int emitted = emit_upload_record(stream, &meta, ciphertext, 0);
    free(ciphertext);
    if (emitted < 0) {
      close_connection((uv_handle_t*)stream);
      goto cleanup;
    }
    if (parity && transfer->sequence == start + data)
      send_parity(stream, physical + 1, parity,
                  transfer->header.block_size + NASFS_VERSION_BLOCK_TAG);
    if (transfer->spooling && !uv_is_closing((uv_handle_t*)stream)) {
      do_put_read_chunk(stream);
    } else if (!transfer->spooling) {
      report_event(client, NASFS_CLIENT_PROGRESS, transfer->file_offset);
    }
  }
cleanup:
  free(ctx->buf.base);
  uv_fs_req_cleanup(req);
  free(ctx);
}

static void do_put_read_chunk(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  nasfs_fs_ctx_t* ctx = malloc(sizeof(*ctx));
  if (!ctx) {
    close_connection((uv_handle_t*)stream);
    return;
  }
  ctx->buf = uv_buf_init(malloc(client->options->block_size),
                         client->options->block_size);
  if (!ctx->buf.base) {
    free(ctx);
    close_connection((uv_handle_t*)stream);
    return;
  }
  ctx->stream = stream;
  ctx->req.data = ctx;
  int rc =
      uv_fs_read(client->loop, &ctx->req, client->transfer.local_fd, &ctx->buf,
                 1, client->transfer.file_offset, on_local_read);
  if (rc < 0) {
    client_message(client, NASFS_CLIENT_ERROR, "Read submission failed: %s\n",
                   uv_strerror(rc));
    uv_fs_req_cleanup(&ctx->req);
    free(ctx->buf.base);
    free(ctx);
    close_connection((uv_handle_t*)stream);
    return;
  }
  client->local_read_pending = 1;
}

static void fail_read(uv_stream_t* stream) {
  nasfs_client_t* client = stream->data;
  if (client->read_session && client->read_status == NASFS_CLIENT_READ_FAILED)
    client->read_status = NASFS_CLIENT_READ_VERIFICATION;
  close_connection((uv_handle_t*)stream);
}

static int error_is(const nasfs_frame_t* frame, const char* message) {
  size_t len = strlen(message);
  return frame->payload_len == len && memcmp(frame->payload, message, len) == 0;
}

static void on_read(uv_stream_t* stream, ssize_t nread, const uv_buf_t* buf) {
  nasfs_client_t* client = stream->data;
  client_transfer_t* transfer = &client->transfer;
  (void)buf;

  if (nread > 0) {
    if (client->receiving_get) client->read_received_bytes += (uint64_t)nread;
    client->last_activity = uv_now(stream->loop);
    client->client_recv_length += nread;
    while (client->client_recv_length > 0 &&
           !uv_is_closing((uv_handle_t*)stream)) {
      nasfs_frame_t frame;
      int consumed = protocol_parse_frame(client->client_recv_buffer,
                                          client->client_recv_length, &frame);
      if (consumed > 0) {
        if (!client->is_secure) {
          if (frame.type == NASFS_CMD_PQC_PUBLIC_KEY) {
            OQS_KEM* kem;
            uint8_t* public_key = NULL;
            size_t public_key_len = 0;

            if (client->shared_secret ||
                frame.payload_len <= crypto_sign_BYTES + 1) {
              close_connection((uv_handle_t*)stream);
              return;
            }
            size_t selection_len = frame.payload_len - crypto_sign_BYTES;
            nasfs_handshake_transcript(client->handshake_transcript,
                                       client->hello_hash, frame.payload,
                                       selection_len);
            if (crypto_sign_verify_detached(frame.payload + selection_len,
                                            client->handshake_transcript, 32,
                                            client->trusted_server_key) != 0) {
              client_message(client, NASFS_CLIENT_ERROR,
                             "Server identity verification failed\n");
              if (client->read_session)
                client->read_status = NASFS_CLIENT_READ_ACCESS;
              close_connection((uv_handle_t*)stream);
              return;
            }

            if (nasfs_handshake_unpack_server_selection(
                    frame.payload, selection_len - 1,
                    &client->negotiated_kex_algorithm,
                    &client->negotiated_cipher_algorithm, &public_key,
                    &public_key_len) != 0) {
              close_connection((uv_handle_t*)stream);
              return;
            }

            uint8_t profile =
                nasfs_handshake_profile(client->negotiated_kex_algorithm);
            if (profile == 0 || profile != frame.payload[selection_len - 1] ||
                !nasfs_handshake_offer_contains(
                    client->options->kex_algorithms,
                    client->negotiated_kex_algorithm) ||
                !nasfs_handshake_offer_contains(
                    client->options->cipher_algorithms,
                    client->negotiated_cipher_algorithm) ||
                strcmp(client->negotiated_cipher_algorithm,
                       NASFS_CONTROL_CIPHER_XCHACHA20POLY1305) != 0) {
              free(public_key);
              close_connection((uv_handle_t*)stream);
              return;
            }

            kem = OQS_KEM_new(client->negotiated_kex_algorithm);
            if (kem && public_key_len == kem->length_public_key) {
              size_t payload_size =
                  kem->length_ciphertext +
                  crypto_secretstream_xchacha20poly1305_HEADERBYTES;
              uint8_t* payload = malloc(payload_size);
              client->shared_secret = sodium_malloc(kem->length_shared_secret);
              client->shared_secret_len = kem->length_shared_secret;
              uint8_t key[32];
              if (payload && client->shared_secret &&
                  OQS_KEM_encaps(kem, payload, client->shared_secret,
                                 public_key) == OQS_SUCCESS &&
                  nasfs_handshake_key(key, client->shared_secret,
                                      client->shared_secret_len,
                                      client->handshake_transcript,
                                      NASFS_KEY_CLIENT_CONTROL) == 0 &&
                  crypto_secretstream_xchacha20poly1305_init_push(
                      &client->send_crypto_state,
                      payload + kem->length_ciphertext, key) == 0) {
                nasfs_handshake_hash(client->ciphertext_hash, payload,
                                     payload_size);
                client_message(client, NASFS_CLIENT_INFO,
                               "Negotiated KEX %s with control cipher %s.\n",
                               client->negotiated_kex_algorithm,
                               client->negotiated_cipher_algorithm);
                client_message(
                    client, NASFS_CLIENT_INFO,
                    "Received public key. Sending ciphertext and stream "
                    "header.\n");
                send_command(stream, NASFS_CMD_PQC_CIPHERTEXT, payload,
                             payload_size, 0);
              } else {
                close_connection((uv_handle_t*)stream);
              }
              sodium_memzero(key, sizeof(key));
              free(payload);
              OQS_KEM_free(kem);
            } else {
              if (kem) {
                OQS_KEM_free(kem);
              }
              close_connection((uv_handle_t*)stream);
            }
            free(public_key);
          } else if (frame.type == NASFS_CMD_READY) {
            size_t header_len =
                crypto_secretstream_xchacha20poly1305_HEADERBYTES;
            uint8_t key[32], expected[32];
            int invalid =
                !client->shared_secret ||
                frame.payload_len != header_len + sizeof(expected) ||
                nasfs_handshake_key(
                    key, client->shared_secret, client->shared_secret_len,
                    client->handshake_transcript, NASFS_KEY_SERVER_FINISHED) ||
                nasfs_handshake_finished(expected, key, client->ciphertext_hash,
                                         frame.payload, header_len) ||
                sodium_memcmp(expected, frame.payload + header_len,
                              sizeof(expected)) ||
                nasfs_handshake_key(
                    key, client->shared_secret, client->shared_secret_len,
                    client->handshake_transcript, NASFS_KEY_SERVER_CONTROL) ||
                crypto_secretstream_xchacha20poly1305_init_pull(
                    &client->recv_crypto_state, frame.payload, key) ||
                nasfs_handshake_key(client->auth_context, client->shared_secret,
                                    client->shared_secret_len,
                                    client->handshake_transcript,
                                    NASFS_KEY_CLIENT_AUTH);
            sodium_memzero(key, sizeof(key));
            if (invalid) {
              client_message(client, NASFS_CLIENT_ERROR,
                             "Server handshake confirmation failed\n");
              close_connection((uv_handle_t*)stream);
              return;
            }
            sodium_free(client->shared_secret);
            client->shared_secret = NULL;
            client->is_secure = 1;
            client_message(
                client, NASFS_CLIENT_INFO,
                "PQC Handshake successful. Channel is now secure. Sending "
                "AUTH...\n");
            if (nasfs_auth_requires_password(client->options->auth_method)) {
              send_pake_hello(stream);
            } else {
              send_auth(stream, NULL);
            }
          } else if (frame.type == NASFS_CMD_ERROR) {
            client_message(client, NASFS_CLIENT_ERROR,
                           "Handshake failed: %.*s\n", (int)frame.payload_len,
                           (const char*)frame.payload);
            close_connection((uv_handle_t*)stream);
          } else {
            close_connection((uv_handle_t*)stream);
          }
        } else {
          unsigned long long decrypted_len;
          nasfs_frame_t plain_frame = frame;
          unsigned char* decrypted_payload = NULL;

          if (nasfs_control_command(frame.type)) {
            decrypted_payload = malloc(frame.payload_len);
            if (!decrypted_payload) {
              close_connection((uv_handle_t*)stream);
              return;
            }
            uint8_t command = (uint8_t)frame.type;
            uint8_t tag;
            if (crypto_secretstream_xchacha20poly1305_pull(
                    &client->recv_crypto_state, decrypted_payload,
                    &decrypted_len, &tag, frame.payload, frame.payload_len,
                    &command, sizeof(command)) != 0 ||
                tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE) {
              free(decrypted_payload);
              close_connection((uv_handle_t*)stream);
              return;
            }
            plain_frame.payload = decrypted_payload;
            plain_frame.payload_len = decrypted_len;
          }

          if (client->auth_state != AUTH_COMPLETE &&
              plain_frame.type != NASFS_CMD_ERROR &&
              !(client->auth_state == AUTH_WAIT_PAKE &&
                plain_frame.type == NASFS_CMD_PAKE_RESPONSE) &&
              !(client->auth_state == AUTH_WAIT_ACK &&
                plain_frame.type == NASFS_CMD_AUTH_ACK)) {
            free(decrypted_payload);
            close_connection((uv_handle_t*)stream);
            return;
          }

          if (client->read_session && client->auth_state == AUTH_COMPLETE &&
              !client->read_pending) {
            free(decrypted_payload);
            close_connection((uv_handle_t*)stream);
            return;
          }

          switch (plain_frame.type) {
            case NASFS_CMD_PAKE_RESPONSE:
              if (client->auth_state != AUTH_WAIT_PAKE ||
                  plain_frame.payload_len != NASFS_PAKE_POINTBYTES) {
                client_message(client, NASFS_CLIENT_ERROR,
                               "PAKE: bad response length\n");
                client->client_exit_code = 1;
                close_connection((uv_handle_t*)stream);
                break;
              }
              send_auth(stream, plain_frame.payload);
              break;

            case NASFS_CMD_AUTH_ACK:
              if (client->auth_state != AUTH_WAIT_ACK ||
                  plain_frame.payload_len != 0) {
                close_connection((uv_handle_t*)stream);
                break;
              }
              client->auth_state = AUTH_COMPLETE;
              if (client->resume_after_auth) {
                client->resume_after_auth = 0;
                send_resume_request(stream);
              } else if (!client->read_session) {
                start_next_operation(stream);
              }
              break;
            case NASFS_CMD_PUT_ACK:
              if (transfer->current_op != NASFS_CLIENT_PUT ||
                  !transfer->put_ack_pending ||
                  plain_frame.payload_len !=
                      (transfer->resume_fd >= 0 ? 8u : 0u) ||
                  (transfer->resume_fd < 0 && transfer->local_fd < 0)) {
                close_connection((uv_handle_t*)stream);
                break;
              }
              transfer->put_ack_pending = 0;
              if (transfer->resume_fd >= 0) {
                transfer->replay_position =
                    protocol_load_u64(plain_frame.payload);
                if (transfer->replay_position >
                    nasfs_version_record_count(&transfer->header)) {
                  close_connection((uv_handle_t*)stream);
                  break;
                }
                replay_upload(stream);
              } else {
                do_put_read_chunk(stream);
              }
              break;
            case NASFS_CMD_RESOLVED:
              start_resolved_operation(stream, &plain_frame);
              break;
            case NASFS_CMD_COLLECTED:
              if (transfer->current_op != NASFS_CLIENT_COLLECT ||
                  plain_frame.payload_len != 0) {
                close_connection((uv_handle_t*)stream);
                break;
              }
              client->results[client->batch_idx - 1].outcome =
                  NASFS_CLIENT_COLLECTED;
              report_event(client, NASFS_CLIENT_COMPLETED, 0);
              start_next_operation(stream);
              break;
            case NASFS_CMD_PUT_RESULT: {
              if ((!transfer->put_result_pending &&
                   !transfer->put_ack_pending) ||
                  plain_frame.payload_len != 1 ||
                  plain_frame.payload[0] > NASFS_PUT_UNCERTAIN ||
                  (!transfer->put_result_pending && transfer->resume_fd < 0 &&
                   plain_frame.payload[0] == NASFS_PUT_PUBLISHED) ||
                  plain_frame.payload[0] == NASFS_PUT_UNCERTAIN) {
                close_connection((uv_handle_t*)stream);
                break;
              }
              transfer->put_result_pending = 0;
              nasfs_client_result_t* result =
                  &client->results[client->batch_idx - 1];
              uint8_t status = plain_frame.payload[0];
              if (status == NASFS_PUT_PUBLISHED) {
                result->outcome = NASFS_CLIENT_PUT_PUBLISHED;
                result->version = transfer->version;
                report_event(client, NASFS_CLIENT_COMPLETED,
                             transfer->file_offset);
                start_next_operation(stream);
              } else {
                result->outcome =
                    status == NASFS_PUT_CONFLICT ? NASFS_CLIENT_CONFLICT
                    : status == NASFS_PUT_QUOTA  ? NASFS_CLIENT_QUOTA
                                                 : NASFS_CLIENT_REJECTED;
                const char* reason =
                    status == NASFS_PUT_CONFLICT ? "version conflict"
                    : status == NASFS_PUT_QUOTA ? "quota exceeded; run collect "
                                                  "to reclaim expired versions"
                                                : "publication rejected";
                client_message(client, NASFS_CLIENT_ERROR,
                               "Server could not publish '%s': %s\n",
                               transfer->remote_filename, reason);
                close_connection((uv_handle_t*)stream);
              }
              break;
            }
            case NASFS_CMD_GET_ACK:
              if (begin_download(client, &plain_frame) < 0) fail_read(stream);
              break;
            case NASFS_CMD_GET_INDEX:
              if (receive_index(transfer, &plain_frame) < 0) {
                client_message(client, NASFS_CLIENT_ERROR,
                               "File manifest index mismatch\n");
                fail_read(stream);
              } else if (transfer->index_verified && transfer->resume_blocks &&
                         replay_download_prefix(stream) < 0) {
                fail_read(stream);
              }
              break;
            case NASFS_CMD_GET_BLOCK_META:
              if (receive_block_meta(transfer, &plain_frame) < 0)
                fail_read(stream);
              break;
            case NASFS_CMD_GET_DATA:
              if (receive_block(stream, &plain_frame) < 0) fail_read(stream);
              break;
            case NASFS_CMD_GET_REPAIR_DATA:
              if (receive_repair_row(transfer, &plain_frame) < 0)
                fail_read(stream);
              break;
            case NASFS_CMD_GET_REPAIR_DONE:
              if (complete_repair(stream, &plain_frame) < 0) fail_read(stream);
              break;
            case NASFS_CMD_GET_DONE:
              if (verify_download(client, &plain_frame) < 0) {
                fail_read(stream);
                break;
              }
              if (client->read_session) {
                client->read_status = NASFS_CLIENT_READ_OK;
                client->read_pending = 0;
                report_event(client, NASFS_CLIENT_COMPLETED,
                             transfer->file_offset);
                break;
              }
              client->results[client->batch_idx - 1].outcome =
                  NASFS_CLIENT_GET_PUBLISHED;
              client->results[client->batch_idx - 1].version =
                  transfer->version;
              report_event(client, NASFS_CLIENT_COMPLETED,
                           transfer->file_offset);
              start_next_operation(stream);
              break;
            case NASFS_CMD_ERROR:
              if (client->read_session && transfer->get_ack_pending &&
                  error_is(&plain_frame, "Version unavailable")) {
                transfer->get_ack_pending = 0;
                client->read_status = NASFS_CLIENT_READ_NOT_FOUND;
                client->read_pending = 0;
                break;
              }
              if (client->read_session &&
                  error_is(&plain_frame, "Authentication failed"))
                client->read_status = NASFS_CLIENT_READ_ACCESS;
              if (transfer->current_op == NASFS_CLIENT_PUT &&
                  transfer->put_ack_pending)
                client->results[client->batch_idx - 1].outcome =
                    NASFS_CLIENT_REJECTED;
              client_message(client, NASFS_CLIENT_ERROR, "Server error: %.*s\n",
                             (int)plain_frame.payload_len,
                             (const char*)plain_frame.payload);
              client->client_exit_code = 1;
              close_connection((uv_handle_t*)stream);
              break;
            default:
              close_connection((uv_handle_t*)stream);
              break;
          }

          free(decrypted_payload);
          if (uv_is_closing((uv_handle_t*)stream)) return;
        }
        memmove(client->client_recv_buffer,
                client->client_recv_buffer + consumed,
                client->client_recv_length - consumed);
        client->client_recv_length -= consumed;
      } else {
        if (consumed < 0) close_connection((uv_handle_t*)stream);
        break;
      }
    }
  } else if (nread < 0) {
    if (!client->is_secure) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Connection ended before the NASFS handshake completed\n");
    }
    close_connection((uv_handle_t*)stream);
  }
}

static void on_connect(uv_connect_t* req, int status) {
  nasfs_client_t* client = req->handle->data;
  if (status < 0) {
    client_message(client, NASFS_CLIENT_ERROR, "Connection error: %s\n",
                   uv_strerror(status));
    close_connection((uv_handle_t*)req->handle);
    return;
  }
  client_message(client, NASFS_CLIENT_INFO,
                 "Connected to server. Initiating PQC Handshake...\n");
  {
    uint8_t* hello_payload;
    size_t hello_payload_len = 0;

    hello_payload = nasfs_handshake_pack_client_hello(
        client->options->kex_algorithms, client->options->cipher_algorithms,
        &hello_payload_len);
    if (!hello_payload) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Failed to build PQC hello payload\n");
      close_connection((uv_handle_t*)req->handle);
      return;
    }

    uint8_t* with_nonce =
        realloc(hello_payload, hello_payload_len + NASFS_HANDSHAKE_NONCE);
    if (!with_nonce) {
      free(hello_payload);
      close_connection((uv_handle_t*)req->handle);
      return;
    }
    hello_payload = with_nonce;
    memmove(hello_payload + NASFS_HANDSHAKE_NONCE, hello_payload,
            hello_payload_len);
    randombytes_buf(hello_payload, NASFS_HANDSHAKE_NONCE);
    hello_payload_len += NASFS_HANDSHAKE_NONCE;
    nasfs_handshake_hash(client->hello_hash, hello_payload, hello_payload_len);
    send_command(req->handle, NASFS_CMD_HELLO, hello_payload, hello_payload_len,
                 0);
    free(hello_payload);
  }
  if (!uv_is_closing((uv_handle_t*)req->handle)) {
    int rc = uv_read_start(req->handle, alloc_buffer, on_read);
    if (rc < 0) {
      client_message(client, NASFS_CLIENT_ERROR, "Read start failed: %s\n",
                     uv_strerror(rc));
      close_connection((uv_handle_t*)req->handle);
    }
  }
}

static void connect_to_server(nasfs_client_t* client) {
  client->last_activity = uv_now(client->loop);
  int rc =
      uv_tcp_connect(&client->connect_request, client->socket,
                     (const struct sockaddr*)&client->destination, on_connect);
  if (rc < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Connection submission failed: %s\n", uv_strerror(rc));
    close_connection((uv_handle_t*)client->socket);
  } else {
    client_message(client, NASFS_CLIENT_INFO, "Connecting to %s:%d...\n",
                   client->options->ip, client->options->port);
  }
}

static int valid_client_options(const nasfs_client_options_t* options,
                                int transferring) {
  if (!options) return 0;
  if (!options->ip || options->port < 1 || options->port > 65535 ||
      !options->kex_algorithms || !options->cipher_algorithms ||
      !options->auth_method || !options->auth_user ||
      (transferring &&
       (!options->encryption_password || !*options->encryption_password)) ||
      !options->block_size || options->block_size > NASFS_VERSION_MAX_BLOCK ||
      options->block_size < NASFS_VERSION_MIN_BLOCK || sodium_init() < 0) {
    if (options->notify)
      options->notify(options->callback_data, NASFS_CLIENT_ERROR, 0, 0,
                      "Invalid NASFS client options\n");
    return 0;
  }
  return 1;
}

static nasfs_client_t* allocate_client(const nasfs_client_options_t* options) {
  void* memory;
  if (posix_memalign(&memory, _Alignof(nasfs_client_t),
                     sizeof(nasfs_client_t)) != 0)
    return NULL;
  nasfs_client_t* client = memory;
  memset(client, 0, sizeof(*client));
  client->options = options;
  reset_transfer(&client->transfer);
  return client;
}

static int prepare_credentials(nasfs_client_t* client,
                               nasfs_client_operation_t operation) {
  const nasfs_client_options_t* options = client->options;
  int is_upload = operation == NASFS_CLIENT_PUT;
  int transferring = is_upload || operation == NASFS_CLIENT_GET;
  if (transferring) {
    uint8_t master_salt[crypto_pwhash_SALTBYTES];
    if (load_master_salt(client, master_salt, is_upload) < 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Cannot load or save ~/.nasfs/master.salt: %s\n",
                     strerror(errno));
      return -1;
    }
    if (crypto_engine_derive_key(
            NASFS_KDF_ARGON2ID, options->encryption_password,
            strlen(options->encryption_password), master_salt,
            sizeof(master_salt), client->master_key,
            sizeof(client->master_key)) != 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Failed to derive master key\n");
      return -1;
    }
  }

  if (!nasfs_auth_requires_password(client->options->auth_method) &&
      !nasfs_auth_requires_publickey(client->options->auth_method)) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Invalid NASFS_AUTH_METHOD: %s\n",
                   client->options->auth_method);
    return -1;
  }
  if (!*options->auth_user ||
      (nasfs_auth_requires_password(options->auth_method) &&
       strlen(options->auth_user) > NASFS_AUTH_USERNAME_MAX)) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "Invalid NASFS_AUTH_USER for the selected method\n");
    return -1;
  }
  if (nasfs_auth_requires_password(client->options->auth_method) &&
      (!client->options->auth_password ||
       client->options->auth_password[0] == '\0')) {
    client_message(
        client, NASFS_CLIENT_ERROR,
        "NASFS_AUTH_PASSWORD required for the selected authentication "
        "method\n");
    return -1;
  }

  if (transferring && client->options->auth_password &&
      strcmp(options->encryption_password, client->options->auth_password) ==
          0) {
    client_message(
        client, NASFS_CLIENT_ERROR,
        "File encryption password must differ from the login password\n");
    return -1;
  }
  if (is_upload) {
    uint8_t seed[crypto_sign_SEEDBYTES];
    if (nasfs_handshake_read_key(options->author_key, seed, 1) < 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Expected a private NASFS_AUTHOR_SIGNING_SEED file\n");
      return -1;
    }
    int result = crypto_sign_seed_keypair(client->author_public,
                                          client->author_secret, seed);
    sodium_memzero(seed, sizeof(seed));
    if (result != 0) return -1;
  } else if (transferring) {
    if (nasfs_handshake_read_key(options->author_key, client->author_public,
                                 0) < 0) {
      client_message(client, NASFS_CLIENT_ERROR,
                     "Expected a trusted NASFS_AUTHOR_PUBLIC_KEY file\n");
      return -1;
    }
  }

  return 0;
}

static int open_client_connection(nasfs_client_t* client) {
  const nasfs_client_options_t* options = client->options;
  int rc = uv_loop_init(&client->event_loop);
  if (rc < 0) return -1;
  client->loop = &client->event_loop;
  client->socket = &client->sockets[0];
  rc = uv_tcp_init(client->loop, client->socket);
  if (rc < 0) {
    client_message(client, NASFS_CLIENT_ERROR,
                   "TCP initialization failed: %s\n", uv_strerror(rc));
    uv_loop_close(client->loop);
    client->loop = NULL;
    return -1;
  }

  client->socket->data = client;
  if (!client->read_session && options->watch_signals) {
    rc = uv_signal_init(client->loop, &client->interrupt_watcher);
    if (rc == 0) {
      client->interrupt_watcher.data = client->socket;
      rc =
          uv_signal_start(&client->interrupt_watcher, on_client_signal, SIGINT);
    }
    if (rc == 0) rc = uv_signal_init(client->loop, &client->terminate_watcher);
    if (rc == 0) {
      client->terminate_watcher.data = client->socket;
      rc = uv_signal_start(&client->terminate_watcher, on_client_signal,
                           SIGTERM);
    }
  }
  if (rc == 0) rc = uv_timer_init(client->loop, &client->idle_timer);
  if (rc == 0) {
    client->idle_timer.data = client->socket;
    client->last_activity = uv_now(client->loop);
    rc = uv_timer_start(&client->idle_timer, on_client_timeout, 100, 100);
  }

  if (rc == 0)
    rc = uv_ip4_addr(options->ip, options->port, &client->destination);
  if (rc == 0 && load_server_key(client, &client->destination) < 0) {
    if (client->read_session) client->read_status = NASFS_CLIENT_READ_ACCESS;
    rc = UV_EACCES;
  }
  if (rc < 0) {
    client_message(client, NASFS_CLIENT_ERROR, "Connection setup failed: %s\n",
                   uv_strerror(rc));
    close_connection((uv_handle_t*)client->socket);
  } else {
    connect_to_server(client);
  }

  return 0;
}

static void drain_client_loop(nasfs_client_t* client) {
  /* An accepted fs request may outlive TCP close and still reference socket. */
  uv_run(client->loop, UV_RUN_DEFAULT);
  int rc = uv_loop_close(client->loop);
  if (rc < 0) {
    client_message(client, NASFS_CLIENT_ERROR, "Event loop close failed: %s\n",
                   uv_strerror(rc));
    client->client_exit_code = 1;
  }
}

static void free_client(nasfs_client_t* client) {
  nasfs_read_cache_destroy(client->read_cache);
  free(client->client_recv_buffer);
  if (client->shared_secret) sodium_free(client->shared_secret);
  free(client->negotiated_kex_algorithm);
  free(client->negotiated_cipher_algorithm);
  sodium_memzero(client, sizeof(*client));
  free(client);
}

int nasfs_client_run(const nasfs_client_options_t* options,
                     const nasfs_client_request_t* requests,
                     nasfs_client_result_t* output, size_t count) {
  if (!output || !count || count > NASFS_MAX_BATCH) return 1;
  memset(output, 0, count * sizeof(*output));
  if (!options || !requests) return 1;
  nasfs_client_operation_t operation = requests[0].operation;
  int is_upload = operation == NASFS_CLIENT_PUT;
  int transferring = is_upload || operation == NASFS_CLIENT_GET;
  if (operation < NASFS_CLIENT_PUT || operation > NASFS_CLIENT_COLLECT ||
      !valid_client_options(options, transferring))
    return 1;
  for (size_t i = 0; i < count; i++) {
    const nasfs_client_request_t* op = &requests[i];
    if (op->operation != operation || (transferring && !op->local_path) ||
        (op->checkpoint && operation != NASFS_CLIENT_PUT &&
         (operation != NASFS_CLIENT_GET || !op->version || op->offset != 0 ||
          op->length != UINT64_MAX ||
          strcmp(op->checkpoint, op->local_path) == 0)) ||
        ((operation != NASFS_CLIENT_COLLECT && !op->version) &&
         (!op->remote_name || !*op->remote_name ||
          strlen(op->remote_name) > 255)) ||
        (op->version && operation != NASFS_CLIENT_GET) ||
        (op->version && options->expected_digest &&
         sodium_memcmp(op->version->digest, options->expected_digest, 32) != 0))
      return 1;
  }
  nasfs_client_t* client = allocate_client(options);
  if (!client) return 1;
  client->batch_queue = requests;
  client->batch_count = count;
  client->results = output;
  int result = 1;
  if (prepare_credentials(client, operation) == 0 &&
      open_client_connection(client) == 0) {
    drain_client_loop(client);
    result = client->client_exit_code;
  }
  free_client(client);
  return result;
}

nasfs_client_read_status_t nasfs_client_session_open(
    const nasfs_client_options_t* options, nasfs_client_session_t** session) {
  if (!session) return NASFS_CLIENT_READ_FAILED;
  *session = NULL;
  if (!valid_client_options(options, 1)) return NASFS_CLIENT_READ_FAILED;
  nasfs_client_t* client = allocate_client(options);
  if (!client) return NASFS_CLIENT_READ_FAILED;
  client->read_session = 1;
  client->read_status = NASFS_CLIENT_READ_FAILED;
  if (prepare_credentials(client, NASFS_CLIENT_GET) == 0 &&
      open_client_connection(client) == 0) {
    while (client->auth_state != AUTH_COMPLETE &&
           !uv_is_closing((uv_handle_t*)client->socket))
      uv_run(client->loop, UV_RUN_ONCE);
    if (!uv_is_closing((uv_handle_t*)client->socket)) {
      *session = client;
      return NASFS_CLIENT_READ_OK;
    }
  }
  nasfs_client_read_status_t result = client->read_status;
  nasfs_client_session_close(client);
  return result;
}

static nasfs_client_read_status_t read_session_status(nasfs_client_t* client) {
  if (!client || client->read_pending) return NASFS_CLIENT_READ_FAILED;
  if (!uv_is_closing((uv_handle_t*)client->socket) &&
      client->options->should_cancel &&
      client->options->should_cancel(client->options->callback_data))
    return NASFS_CLIENT_READ_CANCELLED;
  uv_run(client->loop, UV_RUN_NOWAIT);
  if (uv_is_closing((uv_handle_t*)client->socket))
    return client->read_status == NASFS_CLIENT_READ_CANCELLED
               ? NASFS_CLIENT_READ_CANCELLED
               : NASFS_CLIENT_READ_FAILED;
  return NASFS_CLIENT_READ_OK;
}

static void begin_session_read(nasfs_client_t* client) {
  reset_transfer(&client->transfer);
  client->transfer.current_op = NASFS_CLIENT_GET;
  client->read_status = NASFS_CLIENT_READ_FAILED;
  client->read_pending = 1;
  report_event(client, NASFS_CLIENT_STARTED, 0);
}

static nasfs_client_read_status_t await_session_read(nasfs_client_t* client) {
  while (client->read_pending && !uv_is_closing((uv_handle_t*)client->socket))
    uv_run(client->loop, UV_RUN_ONCE);
  client->read_pending = 0;
  client->receiving_get = 0;
  close_ecc(&client->transfer);
  client->transfer.output_buffer = NULL;
  return client->read_status;
}

nasfs_client_read_status_t nasfs_client_file_open(
    nasfs_client_session_t* session, const char* name,
    nasfs_client_file_t** file) {
  if (!file) return NASFS_CLIENT_READ_FAILED;
  *file = NULL;
  if (!name || !*name || strlen(name) > 255) return NASFS_CLIENT_READ_FAILED;
  nasfs_client_read_status_t status = read_session_status(session);
  if (status != NASFS_CLIENT_READ_OK) return status;

  nasfs_client_file_t* handle = malloc(sizeof(*handle));
  if (!handle) return NASFS_CLIENT_READ_FAILED;
  begin_session_read(session);
  session->transfer.resolve_pending = 1;
  session->transfer.metadata_only = 1;
  send_command((uv_stream_t*)session->socket, NASFS_CMD_RESOLVE,
               (const uint8_t*)name, strlen(name) + 1, 1);
  status = await_session_read(session);
  if (status != NASFS_CLIENT_READ_OK) {
    free(handle);
    return status;
  }

  const client_transfer_t* transfer = &session->transfer;
  handle->info = (nasfs_client_read_info_t){
      .version = transfer->version,
      .size = transfer->header.size,
      .block_size = transfer->header.block_size,
      .cipher = transfer->header.cipher,
      .hash = transfer->header.hash,
      .ecc = transfer->header.ecc,
  };
  handle->session = session;
  handle->next = session->open_files;
  session->open_files = handle;
  *file = handle;
  return NASFS_CLIENT_READ_OK;
}

void nasfs_client_file_info(const nasfs_client_file_t* file,
                            nasfs_client_read_info_t* info) {
  if (file && info) *info = file->info;
}

static nasfs_client_read_status_t fetch_verified_range(
    nasfs_client_file_t* file, uint64_t offset, uint8_t* temporary,
    size_t length) {
  nasfs_client_t* client = file->session;
  begin_session_read(client);
  client->transfer.version = file->info.version;
  client->transfer.start = offset;
  client->transfer.length = length;
  client->transfer.output_buffer = temporary;
  send_get_req((uv_stream_t*)client->socket);
  return await_session_read(client);
}

/* The private buffer covers complete blocks, with EOF capping the last one. */
static nasfs_client_read_status_t read_cached_blocks(nasfs_client_file_t* file,
                                                     uint64_t offset,
                                                     uint8_t* temporary,
                                                     size_t length) {
  nasfs_client_t* client = file->session;
  nasfs_read_cache_t* cache = client->read_cache;
  size_t block_size = file->info.block_size;
  uint64_t end = offset + length;
  uint64_t last = (end - 1) / block_size;
  while (offset < end) {
    nasfs_client_read_status_t status = read_session_status(client);
    if (status != NASFS_CLIENT_READ_OK) return status;
    size_t count =
        end - offset < block_size ? (size_t)(end - offset) : block_size;
    nasfs_read_cache_key_t key = {.version = file->info.version,
                                  .block = offset / block_size};
    const uint8_t* block = nasfs_read_cache_lookup(cache, &key);
    if (block) {
      memcpy(temporary, block, count);
    } else {
      uint64_t last_missing = nasfs_read_cache_extend_miss(cache, key, last);
      uint64_t run_end =
          last_missing == last ? end : (last_missing + 1) * block_size;
      count = (size_t)(run_end - offset);
      status = fetch_verified_range(file, offset, temporary, count);
      if (status != NASFS_CLIENT_READ_OK) return status;
      /* Consume the hit that ended the miss run before insertion can evict it. */
      size_t hit_bytes = 0;
      if (run_end < end) {
        nasfs_read_cache_key_t hit = key;
        hit.block = last_missing + 1;
        block = nasfs_read_cache_lookup(cache, &hit);
        hit_bytes = end - run_end < block_size ? (size_t)(end - run_end)
                                               : block_size;
        memcpy(temporary + count, block, hit_bytes);
      }
      size_t position = 0;
      while (position < count) {
        size_t bytes =
            count - position < block_size ? count - position : block_size;
        nasfs_read_cache_insert(cache, &key, temporary + position, bytes);
        position += bytes;
        key.block++;
      }
      count += hit_bytes;
    }
    temporary += count;
    offset += count;
  }
  return NASFS_CLIENT_READ_OK;
}

nasfs_client_read_status_t nasfs_client_file_read(nasfs_client_file_t* file,
                                                  uint64_t offset, void* buffer,
                                                  size_t length,
                                                  size_t* read_bytes) {
  if (!read_bytes) return NASFS_CLIENT_READ_FAILED;
  *read_bytes = 0;
  if (!file || (!buffer && length)) return NASFS_CLIENT_READ_FAILED;
  nasfs_client_t* client = file->session;
  nasfs_client_read_status_t status = read_session_status(client);
  if (status != NASFS_CLIENT_READ_OK) return status;

  if (offset >= file->info.size || !length) return NASFS_CLIENT_READ_OK;
  uint64_t available = file->info.size - offset;
  if (length > available) length = (size_t)available;
  uint64_t read_start = offset;
  uint64_t read_end = offset + length;
  if (client->read_cache) {
    size_t block_size = file->info.block_size;
    read_start -= read_start % block_size;
    if (read_end % block_size) {
      uint64_t padding = block_size - read_end % block_size;
      uint64_t tail = file->info.size - read_end;
      read_end += padding < tail ? padding : tail;
    }
  }
  if (read_end - read_start > SIZE_MAX) return NASFS_CLIENT_READ_FAILED;
  size_t buffer_length = (size_t)(read_end - read_start);
  uint8_t* temporary = malloc(buffer_length);
  if (!temporary) return NASFS_CLIENT_READ_FAILED;

  status = client->read_cache
               ? read_cached_blocks(file, read_start, temporary, buffer_length)
               : fetch_verified_range(file, offset, temporary, length);
  if (status == NASFS_CLIENT_READ_OK) {
    memcpy(buffer, temporary + (size_t)(offset - read_start), length);
    *read_bytes = length;
  }
  sodium_memzero(temporary, buffer_length);
  free(temporary);
  return status;
}

void nasfs_client_file_close(nasfs_client_file_t* file) {
  if (!file) return;
  nasfs_client_file_t** link = &file->session->open_files;
  while (*link != file) link = &(*link)->next;
  *link = file->next;
  free(file);
}

void nasfs_client_session_close(nasfs_client_session_t* session) {
  if (!session) return;
  if (session->loop) {
    session->client_finished = 1;
    close_connection((uv_handle_t*)session->socket);
    drain_client_loop(session);
  }
  while (session->open_files) nasfs_client_file_close(session->open_files);
  free_client(session);
}

int nasfs_client_session_configure_cache(nasfs_client_session_t* session,
                                         size_t limit) {
  return nasfs_client_session_configure_cache_policy(session, limit,
                                                     NASFS_CLIENT_CACHE_LRU);
}

int nasfs_client_session_configure_cache_policy(
    nasfs_client_session_t* session, size_t limit,
    nasfs_client_cache_policy_t policy) {
  if (!session || session->read_pending ||
      (policy != NASFS_CLIENT_CACHE_LRU && policy != NASFS_CLIENT_CACHE_2Q))
    return -1;
  nasfs_read_cache_t* cache =
      limit ? nasfs_read_cache_create(limit, policy) : NULL;
  if (limit && !cache) return -1;
  nasfs_read_cache_destroy(session->read_cache);
  session->read_cache = cache;
  return 0;
}

void nasfs_client_session_read_stats(const nasfs_client_session_t* session,
                                     nasfs_client_read_stats_t* stats) {
  if (!session || !stats) return;
  *stats = (nasfs_client_read_stats_t){
      .get_requests = session->read_get_requests,
      .received_bytes = session->read_received_bytes,
      .sent_bytes = session->read_sent_bytes,
  };
  nasfs_read_cache_stats(session->read_cache, stats);
}
