#pragma once

#include <cstddef>
#include <cstdint>

namespace l1_native {

bool numa_available() noexcept;
int numa_node_of_cpu(unsigned int cpu) noexcept;
void* numa_alloc_onnode(std::size_t size, int node) noexcept;
void numa_free(void* ptr) noexcept;

} // namespace l1_native
