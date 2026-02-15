#pragma once

#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/metrics.hpp>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace l1_native {

enum class EvictionReason { Idle, Capacity };

static constexpr uint32_t LRU_NIL = 0xFFFFFFFFu;

/*
 * HOT PATH DISCIPLINE:
 * Per-packet updates touch FlowHot only (hot_state).
 * Cold FlowState is accessed only during eviction (consolidation) and feature extraction in inference thread.
 * Dependent DRAM loads per hit: 1.
 */
/*
 * FlowHot: Tier 1 hot path. ≤128 bytes. First 64B metadata, second 64B embedded HotState.
 * Per-packet we touch only this; no pointer chase to ColdState.
 */
struct alignas(64) FlowHot {
    FlowKey key;
    uint32_t state_index;
    uint32_t hash_psl;
    uint32_t generation_id;
    uint8_t hot_bit;
    uint8_t used;
    uint8_t promoted;
    uint8_t _pad1;
    uint32_t clock_prev;
    uint32_t clock_next;
    char _pad2[20];
    HotState hot_state;
};
static_assert(sizeof(FlowHot) <= 128, "FlowHot must be at most 128 bytes");
static_assert(sizeof(FlowHot) == 128, "FlowHot must be exactly 128 bytes (64 metadata + 64 HotState)");

class FlowTable {
public:
    FlowTable(std::size_t capacity, bool use_huge_pages = false, int numa_node = -1, std::size_t eviction_queue_capacity = 4096);
    ~FlowTable();

    FlowTable(const FlowTable&) = delete;
    FlowTable& operator=(const FlowTable&) = delete;

    /// Returns FlowHot* for hot-path update. No pointer chase to FlowState.
    /// On slot failure: one eviction attempt, then return nullptr. No recursion.
    FlowHot* find_or_create(const FlowKey& key, double ts, bool* created);
    FlowHot* find(const FlowKey& key) noexcept;
    /// Cold storage access: eviction and inference only. Not used in packet path.
    FlowState* state_at(uint32_t state_index) noexcept;
    /// Safe release: CAS slot_epoch to 0 then push to free list. Prevents double-release and dangling hot refs. Use this instead of release_state_index.
    void release_state_index_safe(uint32_t state_index);
    /// Stride path only (e.g. every 8th packet). Activates cold if needed (memset once), then cold_state_update. Not hot path.
    void activate_and_update_cold(uint32_t state_index, const PacketInfo* info, const HotState* hot);
    void evict_idle_batch(double now_ts, double idle_sec, std::size_t max_evict, void (*on_evict)(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason), void* ctx);
    void evict_capacity_one(void (*on_evict)(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason), void* ctx);
    void set_metrics(FlowTableMetrics* m) noexcept { metrics_ = m; }
    void set_max_probe_callback(void (*cb)(void* ctx, uint32_t probe_len), void* ctx) noexcept { max_probe_cb_ = cb; probe_ctx_ = ctx; }
    std::size_t size() const noexcept { return size_; }
    std::size_t capacity() const noexcept { return capacity_; }
    std::size_t state_capacity() const noexcept { return state_capacity_; }
    std::size_t free_state_count() const noexcept { return free_count_.load(std::memory_order_relaxed); }
    int huge_page_status() const noexcept { return huge_page_status_; }
    std::size_t page_size_used() const noexcept { return page_size_used_; }
#ifdef L1_TEST_HOOKS
    /// Test only: inject generation for --test-gen-wrap (verify generation_id never 0 after wrap).
    void set_current_generation_for_test(uint32_t v) noexcept { current_generation_ = v; }
#endif
#ifdef L1_DEBUG_FREELIST
    /// Debug only: walk free list and assert each index in range and present exactly once.
    void debug_verify_free_list() const;
#endif

private:
    std::size_t slot_index(uint64_t hash) const noexcept;
    uint32_t acquire_slot();
    void clock_remove(uint32_t slot_idx);
    void clock_push_head(uint32_t slot_idx);
    uint32_t clock_tail_slot() const noexcept { return clock_tail_; }
    void evict_slot(uint32_t slot_idx, EvictionReason reason, void (*on_evict)(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason), void* ctx);

    void* alloc_region(std::size_t size, bool& used_numa);
    void free_region(void* p, std::size_t size, bool used_numa);
    void release_slot(uint32_t idx);
    void release_state_index(uint32_t state_index); /* internal; use release_state_index_safe */

    using free_head_t = uint64_t; /* high 32 = tag, low 32 = index; 0xFFFFFFFF = nil */
    std::atomic<free_head_t> free_head_;
    std::atomic<std::size_t> free_count_;
    FlowHot* hot_;
    FlowState* states_;
    std::size_t capacity_;
    std::size_t state_capacity_;
    std::size_t size_;
    uint32_t clock_head_;
    uint32_t clock_tail_;
    uint32_t current_generation_;
    FlowTableMetrics* metrics_;
    void (*max_probe_cb_)(void* ctx, uint32_t probe_len);
    void* probe_ctx_;
    bool use_huge_pages_;
    int numa_node_;
    void* region_hot_;
    void* region_states_;
    std::size_t region_hot_size_;
    std::size_t region_states_size_;
    bool region_hot_numa_;
    bool region_states_numa_;
    int huge_page_status_;
    std::size_t page_size_used_;
};

} // namespace l1_native
