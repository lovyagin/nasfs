#include "read_cache_policy.h"

static void insert(void* state, nasfs_cache_entry_t* entry) {
  nasfs_cache_queue_prepend(state, entry);
}

static void hit(void* state, nasfs_cache_entry_t* entry) {
  nasfs_cache_queue_t* queue = state;
  if (queue->newest == entry) return;
  nasfs_cache_queue_remove(queue, entry);
  nasfs_cache_queue_prepend(queue, entry);
}

static nasfs_cache_entry_t* evict(void* state, size_t incoming) {
  (void)incoming;
  return nasfs_cache_queue_pop(state);
}

const nasfs_read_cache_policy_t nasfs_read_cache_lru = {
    .state_size = sizeof(nasfs_cache_queue_t),
    .insert = insert,
    .hit = hit,
    .evict = evict,
};
