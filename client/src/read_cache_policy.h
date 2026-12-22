#ifndef NASFS_READ_CACHE_POLICY_H
#define NASFS_READ_CACHE_POLICY_H

#include "read_cache.h"

typedef struct nasfs_cache_entry {
  nasfs_read_cache_key_t key;
  size_t allocation;
  struct nasfs_cache_entry* bucket_next;
  struct nasfs_cache_entry* previous;
  struct nasfs_cache_entry* next;
  uint8_t bytes[];
} nasfs_cache_entry_t;

typedef struct {
  size_t state_size;
  void (*insert)(void* state, nasfs_cache_entry_t* entry);
  void (*hit)(void* state, nasfs_cache_entry_t* entry);
  nasfs_cache_entry_t* (*evict)(void* state);
} nasfs_read_cache_policy_t;

extern const nasfs_read_cache_policy_t nasfs_read_cache_lru;

#endif
