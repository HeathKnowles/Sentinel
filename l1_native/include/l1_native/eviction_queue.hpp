#pragma once

#include <l1_native/flow_key.hpp>
#include <atomic>
#include <cstddef>
namespace l1_native {

struct EvictionMessage {
    uint32_t state_index;
    FlowKey key;
};

struct alignas(64) PaddedAtomicSizeT {
    std::atomic<std::size_t> value{0};
    char pad[64 - sizeof(std::atomic<std::size_t>)];
};
static_assert(alignof(PaddedAtomicSizeT) == 64, "PaddedAtomicSizeT must be 64B aligned for cache isolation");
static_assert(sizeof(PaddedAtomicSizeT) == 64, "PaddedAtomicSizeT must be one cache line");

class EvictionQueue {
public:
    explicit EvictionQueue(std::size_t capacity);
    ~EvictionQueue();
    EvictionQueue(const EvictionQueue&) = delete;
    EvictionQueue& operator=(const EvictionQueue&) = delete;

    bool push(const EvictionMessage* msg);
    bool pop(EvictionMessage* out);
    bool empty() const noexcept;
    std::size_t size() const noexcept;
    std::size_t capacity() const noexcept { return cap_; }
    std::size_t drops() const noexcept { return drops_.value.load(std::memory_order_relaxed); }
    void count_drop() noexcept { drops_.value.fetch_add(1, std::memory_order_relaxed); }

private:
    static std::size_t next_pow2(std::size_t n) noexcept;

    EvictionMessage* ring_;
    std::size_t cap_;
    std::size_t mask_;
    PaddedAtomicSizeT head_;
    PaddedAtomicSizeT tail_;
    PaddedAtomicSizeT drops_;
};

} // namespace l1_native
