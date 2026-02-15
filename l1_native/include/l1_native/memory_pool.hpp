#pragma once

#include <cstddef>
#include <cstdint>
#include <new>

namespace l1_native {

class Arena {
public:
    explicit Arena(std::size_t block_size, std::size_t align = 64);
    ~Arena();
    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    void* allocate(std::size_t size, std::size_t align);
    void reset() noexcept;
    std::size_t bytes_allocated() const noexcept { return allocated_; }

private:
    struct Block {
        Block* next;
        std::size_t used;
        std::size_t cap;
        alignas(64) char data[1];
    };
    void grow(std::size_t size, std::size_t align);
    std::size_t block_size_;
    std::size_t align_;
    std::size_t allocated_;
    Block* current_;
};

template<typename T>
class Pool {
public:
    explicit Pool(Arena* arena, std::size_t capacity)
        : arena_(arena), capacity_(capacity), count_(0) {}
    T* acquire() {
        if (count_ >= capacity_) return nullptr;
        void* p = arena_->allocate(sizeof(T), alignof(T));
        if (!p) return nullptr;
        ++count_;
        return new (p) T();
    }
    void release(T* p) noexcept {
        if (p) { p->~T(); --count_; }
    }
    std::size_t count() const noexcept { return count_; }
    std::size_t capacity() const noexcept { return capacity_; }

private:
    Arena* arena_;
    std::size_t capacity_;
    std::size_t count_;
};

} // namespace l1_native
