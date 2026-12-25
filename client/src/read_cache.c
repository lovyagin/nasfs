#include <sodium.h>
#include <stdlib.h>
#include <string.h>

#include "read_cache_policy.h"

struct nasfs_read_cache {
  size_t limit;
  size_t base_allocation;
  size_t allocated;
  size_t bucket_count;
  uint64_t hits;
  uint64_t misses;
  uint64_t evictions;
  const nasfs_read_cache_policy_t* policy;
  void* policy_state;
  nasfs_cache_entry_t* buckets[];
};

static size_t bucket_for(const nasfs_read_cache_t* cache,
                         const nasfs_read_cache_key_t* key) {
  uint64_t hash = key->block;
  for (size_t i = 0; i < sizeof(key->version.id); i++)
    hash = (hash ^ key->version.id[i]) * UINT64_C(1099511628211);
  for (size_t i = 0; i < sizeof(key->version.digest); i++)
    hash = (hash ^ key->version.digest[i]) * UINT64_C(1099511628211);
  return (size_t)(hash % cache->bucket_count);
}

static int keys_equal(const nasfs_read_cache_key_t* first,
                      const nasfs_read_cache_key_t* second) {
  return first->block == second->block &&
         memcmp(first->version.id, second->version.id,
                sizeof(first->version.id)) == 0 &&
         memcmp(first->version.digest, second->version.digest,
                sizeof(first->version.digest)) == 0;
}

nasfs_read_cache_t* nasfs_read_cache_create(
    size_t limit, nasfs_client_cache_policy_t selected) {
  const nasfs_read_cache_policy_t* policy = selected == NASFS_CLIENT_CACHE_2Q
                                                ? &nasfs_read_cache_two_queues
                                                : &nasfs_read_cache_lru;
  size_t bucket_count = limit / (4 * NASFS_VERSION_MIN_BLOCK);
  if (!bucket_count) bucket_count = 1;
  if (bucket_count > 4096) bucket_count = 4096;
  size_t allocation =
      sizeof(nasfs_read_cache_t) + bucket_count * sizeof(nasfs_cache_entry_t*);
  if (allocation + policy->state_size > limit) return NULL;
  nasfs_read_cache_t* cache = calloc(1, allocation);
  if (!cache) return NULL;
  cache->policy_state = calloc(1, policy->state_size);
  if (!cache->policy_state) {
    free(cache);
    return NULL;
  }
  cache->limit = limit;
  cache->base_allocation = allocation + policy->state_size;
  cache->allocated = cache->base_allocation;
  cache->bucket_count = bucket_count;
  cache->policy = policy;
  if (policy->initialize)
    policy->initialize(cache->policy_state, limit - cache->base_allocation);
  return cache;
}

static void free_entry(nasfs_cache_entry_t* entry) {
  sodium_memzero(entry->bytes, entry->allocation - sizeof(*entry));
  free(entry);
}

void nasfs_read_cache_destroy(nasfs_read_cache_t* cache) {
  if (!cache) return;
  for (size_t i = 0; i < cache->bucket_count; i++) {
    nasfs_cache_entry_t* entry = cache->buckets[i];
    while (entry) {
      nasfs_cache_entry_t* next = entry->bucket_next;
      free_entry(entry);
      entry = next;
    }
  }
  free(cache->policy_state);
  free(cache);
}

static nasfs_cache_entry_t* find_entry(const nasfs_read_cache_t* cache,
                                       const nasfs_read_cache_key_t* key) {
  size_t bucket = bucket_for(cache, key);
  for (nasfs_cache_entry_t* entry = cache->buckets[bucket]; entry;
       entry = entry->bucket_next) {
    if (keys_equal(&entry->key, key)) return entry;
  }
  return NULL;
}

const uint8_t* nasfs_read_cache_lookup(nasfs_read_cache_t* cache,
                                       const nasfs_read_cache_key_t* key) {
  nasfs_cache_entry_t* entry = find_entry(cache, key);
  if (!entry) {
    cache->misses++;
    return NULL;
  }
  cache->policy->hit(cache->policy_state, entry);
  cache->hits++;
  return entry->bytes;
}

uint64_t nasfs_read_cache_extend_miss(nasfs_read_cache_t* cache,
                                      nasfs_read_cache_key_t key,
                                      uint64_t last) {
  while (key.block < last) {
    key.block++;
    if (find_entry(cache, &key)) return key.block - 1;
    cache->misses++;
  }
  return last;
}

static int evict(nasfs_read_cache_t* cache, size_t incoming) {
  nasfs_cache_entry_t* oldest =
      cache->policy->evict(cache->policy_state, incoming);
  if (!oldest) return -1;
  size_t bucket = bucket_for(cache, &oldest->key);
  nasfs_cache_entry_t** link = &cache->buckets[bucket];
  while (*link != oldest) link = &(*link)->bucket_next;
  *link = oldest->bucket_next;
  cache->allocated -= oldest->allocation;
  cache->evictions++;
  free_entry(oldest);
  return 0;
}

void nasfs_read_cache_insert(nasfs_read_cache_t* cache,
                             const nasfs_read_cache_key_t* key,
                             const uint8_t* bytes, size_t length) {
  if (length > SIZE_MAX - sizeof(nasfs_cache_entry_t)) return;
  size_t allocation = sizeof(nasfs_cache_entry_t) + length;
  if (allocation > cache->limit - cache->base_allocation) return;
  while (allocation > cache->limit - cache->allocated)
    if (evict(cache, allocation) < 0) return;

  nasfs_cache_entry_t* entry = malloc(allocation);
  if (!entry) return;
  entry->key = *key;
  entry->allocation = allocation;
  memcpy(entry->bytes, bytes, length);
  size_t bucket = bucket_for(cache, key);
  entry->bucket_next = cache->buckets[bucket];
  cache->buckets[bucket] = entry;
  cache->allocated += allocation;
  cache->policy->insert(cache->policy_state, entry);
}

void nasfs_read_cache_stats(const nasfs_read_cache_t* cache,
                            nasfs_client_read_stats_t* stats) {
  if (!cache) return;
  stats->cache_hits = cache->hits;
  stats->cache_misses = cache->misses;
  stats->cache_evictions = cache->evictions;
  stats->cache_memory_bytes = cache->allocated;
  stats->cache_limit_bytes = cache->limit;
}
