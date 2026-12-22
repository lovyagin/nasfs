#ifndef NASFS_READ_CACHE_H
#define NASFS_READ_CACHE_H

#include "nasfs_client.h"

typedef struct {
  nasfs_client_version_t version;
  uint64_t block;
} nasfs_read_cache_key_t;

typedef struct nasfs_read_cache nasfs_read_cache_t;

nasfs_read_cache_t* nasfs_read_cache_create(size_t limit,
                                            nasfs_client_cache_policy_t policy);
void nasfs_read_cache_destroy(nasfs_read_cache_t* cache);

const uint8_t* nasfs_read_cache_lookup(nasfs_read_cache_t* cache,
                                       const nasfs_read_cache_key_t* key);
/* Extend an already counted miss through adjacent absent blocks. */
uint64_t nasfs_read_cache_extend_miss(nasfs_read_cache_t* cache,
                                      nasfs_read_cache_key_t key,
                                      uint64_t last);
void nasfs_read_cache_insert(nasfs_read_cache_t* cache,
                             const nasfs_read_cache_key_t* key,
                             const uint8_t* bytes, size_t length);
void nasfs_read_cache_stats(const nasfs_read_cache_t* cache,
                            nasfs_client_read_stats_t* stats);

#endif
