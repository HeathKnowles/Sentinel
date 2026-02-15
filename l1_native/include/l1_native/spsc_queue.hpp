#pragma once

#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace l1_native {

struct FeatureMessage {
    FlowKey key;
    float features[NUM_FEATURES];
};

struct alignas(64) PaddedAtomicSizeT_SPSC {
    std::atomic<std::size_t> value{0};
    char pad[64 - sizeof(std::atomic<std::size_t>)];
};
static_assert(alignof(PaddedAtomicSizeT_SPSC) == 64, "PaddedAtomicSizeT_SPSC must be 64B aligned for cache isolation");
static_assert(sizeof(PaddedAtomicSizeT_SPSC) == 64, "PaddedAtomicSizeT_SPSC must be one cache line");

class SPSCQueue {
public:
    explicit SPSCQueue(std::size_t capacity);
    ~SPSCQueue();

    SPSCQueue(const SPSCQueue&) = delete;
    SPSCQueue& operator=(const SPSCQueue&) = delete;

    bool push(const FeatureMessage* msg);
    bool pop(FeatureMessage* out);
    bool empty() const noexcept;
    std::size_t size() const noexcept;
    std::size_t capacity() const noexcept { return cap_; }
    std::size_t drops() const noexcept { return drops_.value.load(std::memory_order_relaxed); }
    void count_drop() noexcept { drops_.value.fetch_add(1, std::memory_order_relaxed); }

private:
    static std::size_t next_pow2(std::size_t n) noexcept;

    FeatureMessage* ring_;
    std::size_t cap_;
    std::size_t mask_;
    PaddedAtomicSizeT_SPSC head_;
    PaddedAtomicSizeT_SPSC tail_;
    PaddedAtomicSizeT_SPSC drops_;
};

} // namespace l1_native
