#pragma once

#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <cstddef>
#include <cstdint>

namespace l1_native {

bool parse_packet(const unsigned char* raw, std::size_t len, double ts,
                  FlowKey* out_key, PacketInfo* out_info) noexcept;

} // namespace l1_native
