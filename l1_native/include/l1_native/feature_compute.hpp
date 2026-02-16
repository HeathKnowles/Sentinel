#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace l1_native {

static_assert(sizeof(float) == 4, "float must be 4 bytes for L2 contract");

constexpr std::size_t NUM_FEATURES = 20;
constexpr std::size_t NUM_PORT_BUCKETS = 64;
constexpr std::size_t NUM_IP_BUCKETS = 64;
constexpr std::size_t NUM_TIME_BUCKETS = 10;
constexpr std::size_t NUM_TCP_FLAG_BUCKETS = 16;
constexpr std::size_t UNIQUE_IP_SLOTS = 64;

constexpr uint32_t STATE_EXTENDED_UPDATE_STRIDE = 8;

struct PacketInfo {
    double ts;
    uint32_t size;
    uint8_t protocol;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tcp_flags;
    uint8_t _pad[2];
};

/*
 * HotState: per-packet only. No histograms, no bucket arrays, no IP slot tables.
 * 80 bytes. Embedded in FlowHot. Touched every packet.
 * size_sum/size_M2: Welford online variance for packet length.
 */
struct HotState {
    uint64_t n;
    uint64_t total_bytes;
    double last_ts;
    double first_ts;
    uint8_t tcp_syn;
    uint8_t tcp_ack;
    uint8_t tcp_rst;
    uint8_t tcp_fin;
    uint8_t proto_tcp;
    uint8_t proto_udp;
    uint8_t proto_icmp;
    uint8_t _pad_proto;
    uint64_t ia_n;
    double ia_sum;
    double ia_M2;
    double size_sum;   /* sum of packet sizes for Welford */
    double size_M2;    /* sum of squared differences for packet_length_variance */
};
static_assert(sizeof(HotState) == 80, "HotState must be exactly 80 bytes");

/*
 * ColdMin: minimal protocol counters zeroed on allocation only. Ensures consistent
 * protocol ratios for short flows; full ColdState memset remains on first stride.
 */
struct ColdMin {
    uint32_t proto_tcp;
    uint32_t proto_udp;
    uint32_t proto_icmp;
};

/*
 * ColdState: deferred analysis. Updated only on STRIDE, promotion, or eviction.
 * mini is zeroed on allocation; rest memset on first activate_and_update_cold.
 */
struct ColdState {
    ColdMin mini;
    uint32_t tcp_flag_total;
    uint32_t tcp_flag_counts[NUM_TCP_FLAG_BUCKETS];
    uint32_t num_unique_src_ips;
    uint32_t unique_src_ip_slots[UNIQUE_IP_SLOTS];
    uint32_t src_ip_bucket_counts[NUM_IP_BUCKETS];
    uint32_t src_port_bucket_counts[NUM_PORT_BUCKETS];
    uint32_t dst_port_bucket_counts[NUM_PORT_BUCKETS];
    double ia_M2;
    double _pad_ia;
    uint32_t time_bucket_counts[NUM_TIME_BUCKETS];
    uint32_t _pad_tb;
};
static_assert(sizeof(ColdState) >= 1024 && sizeof(ColdState) <= 2048, "ColdState size bounds");

/*
 * FlowState: slot layout for L2 feature export. generation_id for zero-memset model.
 * flow_state_compute_features reads hot + cold to produce same 20 floats (contract unchanged).
 * _pad_gen used as cold_generation: cold is valid only when _pad_gen == generation_id (no memset).
 */
struct FlowState {
    uint32_t generation_id;
    uint32_t _pad_gen; /* cold_generation; 0 on allocate, never set to generation_id in hot path */
    HotState hot;
    ColdState cold;
    uint32_t next_free; /* for lock-free free list; only valid when slot is free */
    std::atomic<uint32_t> slot_epoch; /* 0 == free/invalid; non-zero == owned (generation_id). Used by release_state_index_safe to prevent double-release. */
};
static_assert(sizeof(FlowState) >= 1024 && sizeof(FlowState) <= 4096, "FlowState size bounds");
static_assert(alignof(FlowState) >= 4, "FlowState alignment");

void hot_state_init(HotState* h) noexcept;
void hot_state_update(HotState* h, const PacketInfo* p) noexcept;

void cold_state_init(ColdState* c) noexcept;
void cold_state_update(ColdState* c, const PacketInfo* p, const HotState* h) noexcept;

void flow_state_init(FlowState* s) noexcept;
void flow_state_update(FlowState* s, const PacketInfo* p) noexcept;
void flow_state_compute_features(const FlowState* s, float out[NUM_FEATURES]) noexcept;

} // namespace l1_native
