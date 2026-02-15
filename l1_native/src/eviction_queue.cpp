#include <l1_native/eviction_queue.hpp>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#if defined(_WIN32) || defined(__MINGW32__) && defined(__MINGW64_VERSION_MAJOR)
#include <malloc.h>
#endif

namespace l1_native {

#if (defined(_WIN32) || defined(__MINGW32__)) && !defined(__MINGW64_VERSION_MAJOR)
static void* eviction_aligned_alloc(std::size_t alignment, std::size_t size) {
    if (alignment < sizeof(void*)) alignment = sizeof(void*);
    std::size_t raw = size + alignment + sizeof(void*);
    void* raw_ptr = std::malloc(raw);
    if (!raw_ptr) return nullptr;
    char* base = static_cast<char*>(raw_ptr) + sizeof(void*);
    std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(base);
    std::uintptr_t aligned_addr = (addr + alignment - 1) & ~static_cast<std::uintptr_t>(alignment - 1);
    char* aligned_ptr = reinterpret_cast<char*>(aligned_addr);
    *(reinterpret_cast<void**>(aligned_ptr - sizeof(void*))) = raw_ptr;
    return aligned_ptr;
}
static void eviction_aligned_free(void* p) {
    if (!p) return;
    void* raw = *(reinterpret_cast<void**>(static_cast<char*>(p) - sizeof(void*)));
    std::free(raw);
}
#elif defined(_WIN32) || defined(__MINGW32__)
static void* eviction_aligned_alloc(std::size_t alignment, std::size_t size) {
    return _aligned_malloc(size, alignment);
}
static void eviction_aligned_free(void* p) { _aligned_free(p); }
#else
static void* eviction_aligned_alloc(std::size_t alignment, std::size_t size) {
    return std::aligned_alloc(alignment, size);
}
static void eviction_aligned_free(void* p) { std::free(p); }
#endif

std::size_t EvictionQueue::next_pow2(std::size_t n) noexcept {
    if (n == 0) return 1;
    n--;
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
#if (__SIZEOF_SIZE_T__ >= 8)
    n |= n >> 32;
#endif
    return n + 1;
}

EvictionQueue::EvictionQueue(std::size_t capacity)
    : ring_(nullptr), cap_(next_pow2(capacity)), mask_(cap_ - 1) {
    if (cap_ < 2) cap_ = 2;
    mask_ = cap_ - 1;
    void* p = eviction_aligned_alloc(64, cap_ * sizeof(EvictionMessage));
    if (!p) throw std::bad_alloc();
    ring_ = static_cast<EvictionMessage*>(p);
    std::memset(ring_, 0, cap_ * sizeof(EvictionMessage));
}

EvictionQueue::~EvictionQueue() {
    eviction_aligned_free(ring_);
}

bool EvictionQueue::push(const EvictionMessage* msg) {
    if (!msg) return false;
    std::size_t t = tail_.value.load(std::memory_order_relaxed);
    std::size_t next = (t + 1) & mask_;
    if (next == head_.value.load(std::memory_order_acquire)) {
        drops_.value.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    ring_[t] = *msg;
    tail_.value.store(next, std::memory_order_release);
    return true;
}

bool EvictionQueue::pop(EvictionMessage* out) {
    if (!out) return false;
    std::size_t h = head_.value.load(std::memory_order_relaxed);
    if (h == tail_.value.load(std::memory_order_acquire))
        return false;
    *out = ring_[h];
    head_.value.store((h + 1) & mask_, std::memory_order_release);
    return true;
}

bool EvictionQueue::empty() const noexcept {
    return head_.value.load(std::memory_order_relaxed) == tail_.value.load(std::memory_order_relaxed);
}

std::size_t EvictionQueue::size() const noexcept {
    std::size_t t = tail_.value.load(std::memory_order_acquire);
    std::size_t h = head_.value.load(std::memory_order_acquire);
    return (t - h) & mask_;
}

} // namespace l1_native
