#ifndef NASFS_READ_CACHE_POLICY_H
#define NASFS_READ_CACHE_POLICY_H

#include "read_cache.h"

typedef struct nasfs_cache_entry {
  nasfs_read_cache_key_t key;
  size_t allocation;
  struct nasfs_cache_entry* bucket_next;
  struct nasfs_cache_entry* previous;
  struct nasfs_cache_entry* next;
  int frequent;
  uint8_t bytes[];
} nasfs_cache_entry_t;

typedef struct {
  nasfs_cache_entry_t* newest;
  nasfs_cache_entry_t* oldest;
} nasfs_cache_queue_t;

static inline void nasfs_cache_queue_prepend(nasfs_cache_queue_t* queue,
                                             nasfs_cache_entry_t* entry) {
  entry->previous = NULL;
  entry->next = queue->newest;
  if (entry->next)
    entry->next->previous = entry;
  else
    queue->oldest = entry;
  queue->newest = entry;
}

static inline void nasfs_cache_queue_remove(nasfs_cache_queue_t* queue,
                                            nasfs_cache_entry_t* entry) {
  if (entry->previous)
    entry->previous->next = entry->next;
  else
    queue->newest = entry->next;
  if (entry->next)
    entry->next->previous = entry->previous;
  else
    queue->oldest = entry->previous;
}

static inline nasfs_cache_entry_t* nasfs_cache_queue_pop(
    nasfs_cache_queue_t* queue) {
  nasfs_cache_entry_t* entry = queue->oldest;
  if (entry) nasfs_cache_queue_remove(queue, entry);
  return entry;
}

typedef struct {
  size_t state_size;
  void (*initialize)(void* state, size_t entry_budget);
  void (*insert)(void* state, nasfs_cache_entry_t* entry);
  void (*hit)(void* state, nasfs_cache_entry_t* entry);
  nasfs_cache_entry_t* (*evict)(void* state, size_t incoming);
} nasfs_read_cache_policy_t;

extern const nasfs_read_cache_policy_t nasfs_read_cache_lru;
extern const nasfs_read_cache_policy_t nasfs_read_cache_two_queues;

#endif
