/*
 * v5 Memory flow: Lookup loads ONE FlowHot cache line (64B). FlowState is loaded
 * only when needed (create or update). Eviction passes state_index only; no FlowState copy.
 */
#include <l1_native/flow_table.hpp>
#include <l1_native/numa.hpp>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>
#if defined(_WIN32) || defined(__MINGW32__)
#include <malloc.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define L1_PREFETCH(addr, rw, locality) __builtin_prefetch((addr), (rw), (locality))
#else
#define L1_PREFETCH(addr, rw, locality) (void)0
#endif

#if defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace l1_native {

static inline uint64_t pack_head(uint32_t idx, uint32_t tag) {
    return (static_cast<uint64_t>(tag) << 32) | idx;
}
static inline uint32_t head_index(uint64_t h) {
    return static_cast<uint32_t>(h & 0xFFFFFFFFu);
}
static inline uint32_t head_tag(uint64_t h) {
    return static_cast<uint32_t>(h >> 32);
}

#if defined(__linux__)
static std::size_t page_size() {
    static std::size_t s = 0;
    if (s == 0) s = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
    return s > 0 ? s : 4096;
}
#endif

void* FlowTable::alloc_region(std::size_t size, bool& used_numa) {
    used_numa = false;
    if (numa_node_ >= 0 && numa_available()) {
        void* p = numa_alloc_onnode(size, numa_node_);
        if (p) { used_numa = true; return p; }
    }
#if defined(__linux__)
    if (use_huge_pages_) {
        std::size_t ps = page_size();
        page_size_used_ = ps;
        std::size_t aligned = (size + ps - 1) & ~(ps - 1);
#ifdef MAP_HUGETLB
        void* p = mmap(nullptr, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
        if (p != MAP_FAILED) {
            huge_page_status_ = 1;
            return p;
        }
#endif
        void* p2 = mmap(nullptr, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p2 != MAP_FAILED) {
            madvise(p2, aligned, MADV_HUGEPAGE);
            huge_page_status_ = 2;
            return p2;
        }
        huge_page_status_ = 0;
        return nullptr;
    }
#endif
#if (defined(_WIN32) || defined(__MINGW32__)) && !defined(__MINGW64_VERSION_MAJOR)
    std::size_t raw = size + 64 + sizeof(void*);
    void* raw_ptr = std::malloc(raw);
    if (!raw_ptr) return nullptr;
    char* base = static_cast<char*>(raw_ptr) + sizeof(void*);
    std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(base);
    std::uintptr_t aligned_addr = (addr + 63) & ~static_cast<std::uintptr_t>(63);
    char* aligned_ptr = reinterpret_cast<char*>(aligned_addr);
    *(reinterpret_cast<void**>(aligned_ptr - sizeof(void*))) = raw_ptr;
    return aligned_ptr;
#elif defined(_WIN32) || defined(__MINGW32__)
    return _aligned_malloc(size, 64);
#else
    return std::aligned_alloc(64, size);
#endif
}

void FlowTable::free_region(void* p, std::size_t size, bool used_numa) {
    (void)size;
    if (!p) return;
    if (used_numa) { numa_free(p); return; }
#if defined(__linux__)
    if (use_huge_pages_) {
        std::size_t ps = page_size();
        std::size_t aligned = (size + ps - 1) & ~(ps - 1);
        munmap(p, aligned);
        return;
    }
#endif
#if (defined(_WIN32) || defined(__MINGW32__)) && !defined(__MINGW64_VERSION_MAJOR)
    void* raw = *(reinterpret_cast<void**>(static_cast<char*>(p) - sizeof(void*)));
    std::free(raw);
#elif defined(_WIN32) || defined(__MINGW32__)
    _aligned_free(p);
#else
    std::free(p);
#endif
}

FlowTable::FlowTable(std::size_t capacity, bool use_huge_pages, int numa_node, std::size_t eviction_queue_capacity)
    : free_head_(pack_head(0xFFFFFFFFu, 0)), free_count_(0),
      hot_(nullptr), states_(nullptr), capacity_(capacity),
      state_capacity_(capacity + eviction_queue_capacity), size_(0),
      clock_head_(LRU_NIL), clock_tail_(LRU_NIL), current_generation_(0),
      metrics_(nullptr), max_probe_cb_(nullptr), probe_ctx_(nullptr),
      use_huge_pages_(use_huge_pages), numa_node_(numa_node),
      region_hot_(nullptr), region_states_(nullptr), region_hot_size_(0), region_states_size_(0),
      region_hot_numa_(false), region_states_numa_(false), huge_page_status_(0), page_size_used_(0) {
    region_hot_size_ = capacity_ * sizeof(FlowHot);
    region_states_size_ = state_capacity_ * sizeof(FlowState);
    hot_ = static_cast<FlowHot*>(alloc_region(region_hot_size_, region_hot_numa_));
    region_hot_ = hot_;
    states_ = static_cast<FlowState*>(alloc_region(region_states_size_, region_states_numa_));
    region_states_ = states_;
#if defined(__linux__)
    if (page_size_used_ == 0) page_size_used_ = static_cast<std::size_t>(page_size());
#endif
    if (page_size_used_ == 0) page_size_used_ = 4096;
    if (!hot_ || !states_) {
        free_region(region_hot_, region_hot_size_, region_hot_numa_);
        free_region(region_states_, region_states_size_, region_states_numa_);
        throw std::bad_alloc();
    }
    std::memset(hot_, 0, region_hot_size_);
    for (std::size_t i = 0; i < state_capacity_; ++i) {
        states_[i].next_free = (i + 1 < state_capacity_) ? static_cast<uint32_t>(i + 1) : 0xFFFFFFFFu;
        states_[i].slot_epoch.store(0, std::memory_order_release);
    }
    free_head_.store(pack_head(0, 0), std::memory_order_release);
    free_count_.store(state_capacity_, std::memory_order_release);
}

FlowTable::~FlowTable() {
    free_region(region_hot_, region_hot_size_, region_hot_numa_);
    free_region(region_states_, region_states_size_, region_states_numa_);
}

std::size_t FlowTable::slot_index(uint64_t hash) const noexcept {
    return static_cast<std::size_t>(hash % capacity_);
}

uint32_t FlowTable::acquire_slot() {
    while (true) {
        uint64_t old = free_head_.load(std::memory_order_acquire);
        uint32_t idx = head_index(old);
        if (idx == 0xFFFFFFFFu) return UINT32_MAX;
        uint32_t next = states_[idx].next_free;
        uint32_t tag = head_tag(old);
        uint64_t desired = pack_head(next, tag + 1);
        if (free_head_.compare_exchange_weak(old, desired, std::memory_order_acq_rel, std::memory_order_acquire)) {
            free_count_.fetch_sub(1, std::memory_order_relaxed);
            return idx;
        }
    }
}

void FlowTable::release_slot(uint32_t idx) {
    assert(idx != 0xFFFFFFFFu && idx < state_capacity_);
    while (true) {
        uint64_t old = free_head_.load(std::memory_order_acquire);
        uint32_t old_idx = head_index(old);
        uint32_t old_tag = head_tag(old);
        states_[idx].next_free = old_idx;
        uint64_t desired = pack_head(idx, old_tag + 1);
        if (free_head_.compare_exchange_weak(old, desired, std::memory_order_acq_rel, std::memory_order_acquire)) {
            free_count_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
}

#ifdef L1_DEBUG_FREELIST
void FlowTable::debug_verify_free_list() const {
    std::vector<uint32_t> seen(state_capacity_, 0);
    uint64_t h = free_head_.load(std::memory_order_acquire);
    uint32_t idx = static_cast<uint32_t>(h & 0xFFFFFFFFu);
    while (idx != 0xFFFFFFFFu) {
        assert(idx < state_capacity_ && "free list index in range");
        assert(seen[idx] == 0 && "free list duplicate");
        seen[idx] = 1;
        idx = states_[idx].next_free;
    }
}
#endif

void FlowTable::release_state_index(uint32_t state_index) {
    release_slot(state_index);
}

void FlowTable::release_state_index_safe(uint32_t state_index) {
    if (state_index >= state_capacity_) return;
    FlowState& s = states_[state_index];
    uint32_t expected = s.slot_epoch.load(std::memory_order_acquire);
    if (expected == 0) {
        assert(0 && "release_state_index_safe: double release or invalid slot");
        return;
    }
    while (!s.slot_epoch.compare_exchange_strong(expected, 0, std::memory_order_acq_rel, std::memory_order_acquire)) {
        if (expected == 0) {
            assert(0 && "release_state_index_safe: double release");
            return;
        }
    }
    release_slot(state_index);
}

FlowState* FlowTable::state_at(uint32_t state_index) noexcept {
    if (state_index >= state_capacity_) return nullptr;
    return &states_[state_index];
}

void FlowTable::activate_and_update_cold(uint32_t state_index, const PacketInfo* info, const HotState* hot) {
    if (state_index >= state_capacity_ || !info || !hot) return;
    FlowState* state = &states_[state_index];
    assert(state->generation_id != 0 && "generation_id must never be 0 (wrap sentinel)");
    if (state->_pad_gen != state->generation_id) {
        std::memset(&state->cold, 0, sizeof(ColdState));
        state->_pad_gen = state->generation_id;
    }
    cold_state_update(&state->cold, info, hot);
}

void FlowTable::clock_remove(uint32_t slot_idx) {
    if (slot_idx >= capacity_) return;
    FlowHot& e = hot_[slot_idx];
    uint32_t p = e.clock_prev;
    uint32_t n = e.clock_next;
    if (p != LRU_NIL) hot_[p].clock_next = n;
    else clock_head_ = n;
    if (n != LRU_NIL) hot_[n].clock_prev = p;
    else clock_tail_ = p;
    e.clock_prev = LRU_NIL;
    e.clock_next = LRU_NIL;
}

void FlowTable::clock_push_head(uint32_t slot_idx) {
    if (slot_idx >= capacity_) return;
    FlowHot& e = hot_[slot_idx];
    e.clock_next = clock_head_;
    e.clock_prev = LRU_NIL;
    if (clock_head_ != LRU_NIL) hot_[clock_head_].clock_prev = slot_idx;
    else clock_tail_ = slot_idx;
    clock_head_ = slot_idx;
}

void FlowTable::evict_slot(uint32_t slot_idx, EvictionReason reason, void (*on_evict)(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason), void* ctx) {
    FlowHot& e = hot_[slot_idx];
    if (!e.used) return;
    uint32_t si = e.state_index;
    clock_remove(slot_idx);
    if (metrics_) {
        metrics_->evictions_total.fetch_add(1, std::memory_order_relaxed);
        if (reason == EvictionReason::Capacity)
            metrics_->evictions_capacity.fetch_add(1, std::memory_order_relaxed);
        else
            metrics_->evictions_idle.fetch_add(1, std::memory_order_relaxed);
    }
    e.used = 0;
    size_--;
    if (metrics_) metrics_->active_flows.store(static_cast<uint64_t>(size_), std::memory_order_relaxed);
    FlowState* state = &states_[si];
    state->hot = e.hot_state;
    if (on_evict) {
        on_evict(ctx, &e.key, si, reason);
        /* ownership transferred; inference thread calls release_state_index_safe when done */
    } else {
        /* immediate reclaim path: no callback → must release slot to prevent state leak */
        release_state_index_safe(si);
    }
}

FlowHot* FlowTable::find(const FlowKey& key) noexcept {
    uint64_t h = hash_flow_key(key);
    std::size_t home = slot_index(h);
    uint32_t psl = 0;
    for (std::size_t i = 0; i < capacity_; ++i) {
        std::size_t idx = (home + i) % capacity_;
        if (i + 1 < capacity_) L1_PREFETCH(&hot_[(home + i + 1) % capacity_], 0, 3);
        FlowHot& e = hot_[idx];
        if (!e.used) return nullptr;
        if (e.key == key)
            return &hot_[idx];
        if (static_cast<int32_t>(e.hash_psl) < static_cast<int32_t>(psl)) return nullptr;
        psl++;
    }
    return nullptr;
}

/*
 * v7: No recursion. If no state slot available we evict one (to make progress)
 * and return nullptr; caller drops flow. Stack depth constant.
 * HOT PATH DISCIPLINE: Returns FlowHot* only. Cold FlowState is not touched here.
 * Ownership: insert_state_idx holds a state slot whenever we are relocating (Robin Hood swap).
 * Any return nullptr after displacement began must release it. Return pointer must always
 * be the slot containing the requested key (original_slot), not the last slot we wrote.
 */
FlowHot* FlowTable::find_or_create(const FlowKey& key, double ts, bool* created) {
    (void)ts;
    if (created) *created = false;
    FlowKey insert_key = key;
    uint32_t insert_state_idx = UINT32_MAX;
    uint32_t insert_psl = 0;
    std::size_t home = slot_index(hash_flow_key(insert_key));
    uint32_t max_probe = 0;
    static constexpr uint32_t INVALID_SLOT = 0xFFFFFFFFu;
    uint32_t original_slot = INVALID_SLOT; /* slot that holds the requested key; return &hot_[original_slot] */

    for (std::size_t step = 0; step < capacity_; ++step) {
        std::size_t idx = (home + step) % capacity_;
        if (step + 1 < capacity_) L1_PREFETCH(&hot_[(home + step + 1) % capacity_], 0, 3);
        FlowHot& e = hot_[idx];
        if (step > max_probe) max_probe = static_cast<uint32_t>(step);
        if (!e.used) {
            if (insert_state_idx == UINT32_MAX) {
                insert_state_idx = acquire_slot();
                if (insert_state_idx == UINT32_MAX) {
                    evict_capacity_one(nullptr, nullptr);
                    return nullptr;
                }
                /* Invariant: generation_id is never 0. 0 is reserved sentinel meaning "cold inactive". _pad_gen == 0 implies cold not activated. */
                {
                    uint32_t next = ++current_generation_;
                    if (next == 0) next = ++current_generation_;
                    states_[insert_state_idx].generation_id = next;
                    states_[insert_state_idx].slot_epoch.store(next, std::memory_order_release);
                }
                assert(states_[insert_state_idx].generation_id != 0);
                states_[insert_state_idx]._pad_gen = 0;
                states_[insert_state_idx].cold.mini.proto_tcp = 0;
                states_[insert_state_idx].cold.mini.proto_udp = 0;
                states_[insert_state_idx].cold.mini.proto_icmp = 0;
                if (created) *created = true;
            }
            /* Only update original_slot when placing the user's key (loopback can evict it from previous slot). */
            if (insert_key == key)
                original_slot = static_cast<uint32_t>(idx);
            e.key = insert_key;
            e.state_index = insert_state_idx;
            e.hash_psl = static_cast<uint32_t>(step);
            e.generation_id = states_[insert_state_idx].generation_id;
            hot_state_init(&e.hot_state);
            e.used = 1;
            e.hot_bit = 0;
            e.clock_prev = LRU_NIL;
            e.clock_next = LRU_NIL;
            size_++;
            clock_push_head(static_cast<uint32_t>(idx));
            if (metrics_) {
                uint64_t sz = static_cast<uint64_t>(size_);
                metrics_->active_flows.store(sz, std::memory_order_relaxed);
                uint64_t peak = metrics_->peak_state_count.load(std::memory_order_relaxed);
                while (peak < sz && !metrics_->peak_state_count.compare_exchange_weak(peak, sz, std::memory_order_relaxed)) {}
            }
            if (max_probe_cb_) max_probe_cb_(probe_ctx_, max_probe + 1);
#ifdef L1_DEBUG_TABLE
            assert(original_slot != INVALID_SLOT && hot_[original_slot].key == key && free_state_count() <= state_capacity_);
#endif
            return &hot_[original_slot];
        }
        if (e.key == insert_key) {
            if (!e.hot_bit) e.hot_bit = 1;
            if (max_probe_cb_) max_probe_cb_(probe_ctx_, max_probe + 1);
            return &hot_[idx];
        }
        if (static_cast<int32_t>(e.hash_psl) < static_cast<int32_t>(step)) {
            if (insert_state_idx == UINT32_MAX) {
                insert_state_idx = acquire_slot();
                if (insert_state_idx == UINT32_MAX) {
                    evict_capacity_one(nullptr, nullptr);
                    return nullptr;
                }
                /* Invariant: generation_id is never 0. 0 is reserved sentinel meaning "cold inactive". _pad_gen == 0 implies cold not activated. */
                {
                    uint32_t next = ++current_generation_;
                    if (next == 0) next = ++current_generation_;
                    states_[insert_state_idx].generation_id = next;
                    states_[insert_state_idx].slot_epoch.store(next, std::memory_order_release);
                }
                assert(states_[insert_state_idx].generation_id != 0);
                states_[insert_state_idx]._pad_gen = 0;
                states_[insert_state_idx].cold.mini.proto_tcp = 0;
                states_[insert_state_idx].cold.mini.proto_udp = 0;
                states_[insert_state_idx].cold.mini.proto_icmp = 0;
                if (created) *created = true;
            }
            /* Loopback displacement: if we are about to evict the user's key from this slot, invalidate. */
            if (e.key == key)
                original_slot = INVALID_SLOT;
            /* If we are placing the user's key via swap, record this slot. */
            if (insert_key == key)
                original_slot = static_cast<uint32_t>(idx);
            std::swap(e.key, insert_key);
            std::swap(e.state_index, insert_state_idx);
            uint32_t old_psl = e.hash_psl;
            e.hash_psl = static_cast<uint32_t>(step);
            insert_psl = old_psl + 1;
            e.generation_id = states_[e.state_index].generation_id;
            hot_state_init(&e.hot_state);
            e.used = 1;
            e.hot_bit = 0;
            home = slot_index(hash_flow_key(insert_key));
            step = static_cast<std::size_t>(insert_psl) - 1;
        }
    }
#ifdef L1_DEBUG_TABLE
    assert(original_slot == INVALID_SLOT || hot_[original_slot].key == key);
#endif
    if (original_slot != INVALID_SLOT) {
        if (insert_state_idx != UINT32_MAX)
            release_state_index_safe(insert_state_idx);
        return &hot_[original_slot];
    }

    if (insert_state_idx != UINT32_MAX)
        release_state_index_safe(insert_state_idx);

    /* Do not evict on failure: avoids table-shrinkage DoS (attacker cannot drain table by repeated failed inserts). */
#ifdef L1_DEBUG_TABLE
    assert(free_state_count() <= state_capacity_);
#endif
    return nullptr;
}

void FlowTable::evict_capacity_one(void (*on_evict)(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason), void* ctx) {
    uint32_t tail = clock_tail_slot();
    if (tail != LRU_NIL && hot_[tail].used)
        evict_slot(tail, EvictionReason::Capacity, on_evict, ctx);
#ifdef L1_DEBUG_FREELIST
    assert(free_state_count() <= state_capacity_);
#endif
}

void FlowTable::evict_idle_batch(double now_ts, double idle_sec, std::size_t max_evict, void (*on_evict)(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason), void* ctx) {
    double cutoff = now_ts - idle_sec;
    uint32_t slot = clock_tail_slot();
    std::size_t evicted = 0;
    while (evicted < max_evict && slot != LRU_NIL) {
        FlowHot& e = hot_[slot];
        uint32_t next = e.clock_next;
        if (!e.used) { slot = next; continue; }
        if (e.hot_state.last_ts <= cutoff) {
            if (e.hot_bit) {
                e.hot_bit = 0;
                slot = next;
                continue;
            }
            evict_slot(slot, EvictionReason::Idle, on_evict, ctx);
            evicted++;
        }
        slot = next;
    }
#ifdef L1_DEBUG_FREELIST
    assert(free_state_count() <= state_capacity_);
#endif
}

} // namespace l1_native
