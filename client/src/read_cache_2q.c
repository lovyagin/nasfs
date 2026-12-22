#include "read_cache_policy.h"

typedef struct {
  nasfs_cache_queue_t probation;
  nasfs_cache_queue_t frequent;
  size_t probation_bytes;
  size_t probation_target;
} two_queues_t;

static void initialize(void* state, size_t entry_budget) {
  two_queues_t* queues = state;
  queues->probation_target = entry_budget / 4;
}

static void insert(void* state, nasfs_cache_entry_t* entry) {
  two_queues_t* queues = state;
  entry->frequent = 0;
  nasfs_cache_queue_prepend(&queues->probation, entry);
  queues->probation_bytes += entry->allocation;
}

static void hit(void* state, nasfs_cache_entry_t* entry) {
  two_queues_t* queues = state;
  if (entry->frequent) {
    if (queues->frequent.newest == entry) return;
    nasfs_cache_queue_remove(&queues->frequent, entry);
  } else {
    nasfs_cache_queue_remove(&queues->probation, entry);
    queues->probation_bytes -= entry->allocation;
    entry->frequent = 1;
  }
  nasfs_cache_queue_prepend(&queues->frequent, entry);
}

static nasfs_cache_entry_t* evict(void* state, size_t incoming) {
  two_queues_t* queues = state;
  size_t reserved = incoming < queues->probation_target
                        ? queues->probation_target - incoming
                        : 0;
  if (queues->probation.oldest &&
      (!queues->frequent.oldest || queues->probation_bytes > reserved)) {
    nasfs_cache_entry_t* entry = nasfs_cache_queue_pop(&queues->probation);
    queues->probation_bytes -= entry->allocation;
    return entry;
  }
  return nasfs_cache_queue_pop(&queues->frequent);
}

const nasfs_read_cache_policy_t nasfs_read_cache_two_queues = {
    .state_size = sizeof(two_queues_t),
    .initialize = initialize,
    .insert = insert,
    .hit = hit,
    .evict = evict,
};
