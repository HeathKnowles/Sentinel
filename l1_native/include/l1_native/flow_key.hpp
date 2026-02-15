#pragma once

#include <cstddef>
#include <cstdint>

namespace l1_native {

struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  _pad[3];

    bool operator==(const FlowKey& o) const noexcept {
        return src_ip == o.src_ip && dst_ip == o.dst_ip &&
               src_port == o.src_port && dst_port == o.dst_port && proto == o.proto;
    }
};

static_assert(sizeof(FlowKey) == 16, "FlowKey must be 16 bytes");
static_assert(alignof(FlowKey) >= 4, "FlowKey alignment");

inline uint64_t hash_flow_key(const FlowKey& k) noexcept {
    uint64_t h = (uint64_t)k.src_ip * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)k.dst_ip * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)k.src_port * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)k.dst_port * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)k.proto * 0x9e3779b97f4a7c15ULL;
    return h;
}

struct FlowKeyHash {
    uint64_t operator()(const FlowKey& k) const noexcept { return hash_flow_key(k); }
};

} // namespace l1_native
