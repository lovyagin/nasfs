#include "read_cache_policy.h"

typedef struct {
  nasfs_cache_entry_t* newest;
  nasfs_cache_entry_t* oldest;
} lru_t;

static void insert(void* state, nasfs_cache_entry_t* entry) {
  lru_t* lru = state;
  entry->previous = NULL;
  entry->next = lru->newest;
  if (lru->newest)
    lru->newest->previous = entry;
  else
    lru->oldest = entry;
  lru->newest = entry;
}

static void hit(void* state, nasfs_cache_entry_t* entry) {
  lru_t* lru = state;
  if (lru->newest == entry) return;
  entry->previous->next = entry->next;
  if (entry->next)
    entry->next->previous = entry->previous;
  else
    lru->oldest = entry->previous;
  insert(state, entry);
}

static nasfs_cache_entry_t* evict(void* state) {
  lru_t* lru = state;
  nasfs_cache_entry_t* entry = lru->oldest;
  if (!entry) return NULL;
  lru->oldest = entry->previous;
  if (lru->oldest)
    lru->oldest->next = NULL;
  else
    lru->newest = NULL;
  return entry;
}

const nasfs_read_cache_policy_t nasfs_read_cache_lru = {
    .state_size = sizeof(lru_t),
    .insert = insert,
    .hit = hit,
    .evict = evict,
};
