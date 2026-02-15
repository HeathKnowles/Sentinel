#include "l1_native/memory_pool.hpp"
#include <cstdint>
#include <cstdlib>
#include <stdexcept>

namespace l1_native {

#if (defined(_WIN32) || defined(__MINGW32__)) && !defined(__MINGW64_VERSION_MAJOR)
/* MinGW32 (e.g. MinGW.org) may not provide _aligned_malloc. Portable fallback. */
static void* aligned_alloc_impl(std::size_t alignment, std::size_t size) {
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
static void aligned_free_impl(void* p) {
    if (!p) return;
    void* raw = *(reinterpret_cast<void**>(static_cast<char*>(p) - sizeof(void*)));
    std::free(raw);
}
#elif defined(_WIN32) || defined(__MINGW32__)
#include <malloc.h>
static void* aligned_alloc_impl(std::size_t alignment, std::size_t size) {
    return _aligned_malloc(size, alignment);
}
static void aligned_free_impl(void* p) { _aligned_free(p); }
#else
static void* aligned_alloc_impl(std::size_t alignment, std::size_t size) {
    return std::aligned_alloc(alignment, size);
}
static void aligned_free_impl(void* p) { std::free(p); }
#endif

Arena::Arena(std::size_t block_size, std::size_t align)
    : block_size_(block_size), align_(align), allocated_(0), current_(nullptr) {
    if (align_ < sizeof(void*)) align_ = sizeof(void*);
}

Arena::~Arena() {
    while (current_) {
        Block* b = current_;
        current_ = b->next;
        aligned_free_impl(b);
    }
}

void Arena::grow(std::size_t size, std::size_t align) {
    std::size_t total = sizeof(Block) - 1 + block_size_;
    if (size + align > block_size_) total = sizeof(Block) - 1 + size + align;
    std::size_t al = align_ > sizeof(Block) ? align_ : 64;
    void* p = aligned_alloc_impl(al, total);
    if (!p) throw std::bad_alloc();
    Block* b = static_cast<Block*>(p);
    b->next = current_;
    b->used = 0;
    b->cap = total - (sizeof(Block) - 1);
    current_ = b;
}

void* Arena::allocate(std::size_t size, std::size_t align) {
    if (align < align_) align = align_;
    std::size_t mask = align - 1;
    std::size_t off = current_ ? (current_->used + mask) & ~mask : 0;
    if (!current_ || off + size > current_->cap) {
        grow(size, align);
        off = (current_->used + mask) & ~mask;
    }
    void* r = current_->data + off;
    current_->used = off + size;
    allocated_ += size;
    return r;
}

void Arena::reset() noexcept {
    Block* b = current_;
    while (b) { b->used = 0; b = b->next; }
    allocated_ = 0;
}

} // namespace l1_native
