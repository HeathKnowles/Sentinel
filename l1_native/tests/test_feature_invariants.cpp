/*
 * Feature invariants: for any evicted flow, syn_ratio in [0,1], tcp_ratio in [0,1], syn_ratio <= tcp_ratio.
 * Covers 1, 5, 8, >8 packets and edge cases (syn-only, udp-only, mixed).
 */
#include <l1_native/flow_table.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/flow_key.hpp>
#include <l1_native/packet_parse.hpp>
#include <l1_native/eviction_queue.hpp>
#include <l1_native/schema_verify.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>

static void feed_packets(l1_native::FlowTable& table, unsigned char* pkt, std::size_t pkt_len, int count, double ts, uint8_t protocol, uint8_t tcp_flags) {
    pkt[23] = protocol;
    if (pkt_len >= 14 + 20 + 20) pkt[14 + 20 + 13] = tcp_flags; /* TCP flags byte */
    l1_native::FlowKey key;
    l1_native::PacketInfo info;
    for (int i = 0; i < count; ++i) {
        if (!l1_native::parse_packet(pkt, pkt_len, ts, &key, &info)) continue;
        l1_native::FlowHot* e = table.find_or_create(key, ts, nullptr);
        if (e) {
            l1_native::hot_state_update(&e->hot_state, &info);
            if ((e->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
                table.activate_and_update_cold(e->state_index, &info, &e->hot_state);
        }
        ts += 0.001;
    }
}

static void assert_invariants(const float feats[l1_native::NUM_FEATURES]) {
    assert(feats[4] >= -0.001f && feats[4] <= 1.001f && "tcp_ratio in [0,1]");
    assert(feats[8] >= -0.001f && feats[8] <= 1.001f && "syn_ratio in [0,1]");
    assert(feats[8] <= feats[4] + 0.001f && "syn_ratio <= tcp_ratio");
}

static void run_one(l1_native::FlowTable& table, l1_native::EvictionQueue&, unsigned char* pkt, std::size_t pkt_len,
                    int pkt_count, uint8_t protocol, uint8_t tcp_flags, const char* label) {
    uint32_t evicted = 0xFFFFFFFFu;
    auto on_evict = [](void* v, const l1_native::FlowKey*, uint32_t state_index, l1_native::EvictionReason) {
        uint32_t* p = static_cast<uint32_t*>(v);
        *p = state_index;
    };
    double ts = 0.0;
    feed_packets(table, pkt, pkt_len, pkt_count, ts, protocol, tcp_flags);
    table.evict_idle_batch(ts + 1.0, 0.0, 10, on_evict, &evicted);
    if (evicted != 0xFFFFFFFFu) {
        l1_native::FlowState* state = table.state_at(evicted);
        assert(state);
        float feats[l1_native::NUM_FEATURES];
        l1_native::flow_state_compute_features(state, feats);
        assert_invariants(feats);
        table.release_state_index_safe(evicted);
    }
    std::fprintf(stderr, "  %s: ok\n", label);
}

int main() {
#ifdef L1_NATIVE_WINDOWS_NONPRODUCTION
    std::fprintf(stderr, "Windows: skipping test_feature_invariants. Run on Linux.\n");
    return 0;
#endif
    l1_native::verify_schema_hash_startup(true);
    l1_native::FlowTable table(128, false, -1, 128);
    l1_native::EvictionQueue queue(128);
    unsigned char pkt[64] = {0};
    pkt[12] = 0x08; pkt[13] = 0x00;
    pkt[14] = 0x45;
    pkt[26] = 0xC0; pkt[27] = 0xA8; pkt[28] = 0x01; pkt[29] = 0x01;
    pkt[30] = 0xC0; pkt[31] = 0xA8; pkt[32] = 0x01; pkt[33] = 0x02;
    pkt[34] = 0x30; pkt[35] = 0x39;
    pkt[36] = 0x00; pkt[37] = 0x50;
    const std::size_t pkt_len = 14 + 20 + 20;

    std::fprintf(stderr, "test_feature_invariants: 1 pkt (TCP SYN)\n");
    run_one(table, queue, pkt, pkt_len, 1, 6, 2, "1_pkt_syn");
    pkt[29]++; /* new flow */
    std::fprintf(stderr, "test_feature_invariants: 5 pkts TCP\n");
    run_one(table, queue, pkt, pkt_len, 5, 6, 0x12, "5_pkt_tcp");
    pkt[29]++;
    std::fprintf(stderr, "test_feature_invariants: 8 pkts (stride boundary)\n");
    run_one(table, queue, pkt, pkt_len, 8, 6, 0x10, "8_pkt_tcp");
    pkt[29]++;
    std::fprintf(stderr, "test_feature_invariants: 12 pkts mixed flags\n");
    run_one(table, queue, pkt, pkt_len, 12, 6, 0x11, "12_pkt_tcp");
    pkt[29]++;
    std::fprintf(stderr, "test_feature_invariants: udp-only\n");
    run_one(table, queue, pkt, pkt_len, 5, 17, 0, "udp_only");
    pkt[29]++;
    std::fprintf(stderr, "test_feature_invariants: syn-only (1 SYN)\n");
    run_one(table, queue, pkt, pkt_len, 1, 6, 2, "syn_only");
    pkt[29]++;
    std::fprintf(stderr, "test_feature_invariants: mixed TCP+UDP (two flows in table; evict one)\n");
    feed_packets(table, pkt, pkt_len, 3, 0.0, 6, 0x10);
    pkt[29]++;
    feed_packets(table, pkt, pkt_len, 4, 1.0, 17, 0);
    uint32_t evicted = 0xFFFFFFFFu;
    auto on_evict = [](void* v, const l1_native::FlowKey*, uint32_t state_index, l1_native::EvictionReason) {
        uint32_t* p = static_cast<uint32_t*>(v);
        *p = state_index;
    };
    table.evict_idle_batch(2.0, 0.0, 10, on_evict, &evicted);
    if (evicted != 0xFFFFFFFFu) {
        l1_native::FlowState* state = table.state_at(evicted);
        if (state) {
            float feats[l1_native::NUM_FEATURES];
            l1_native::flow_state_compute_features(state, feats);
            assert_invariants(feats);
        }
        table.release_state_index_safe(evicted);
    }
    std::fprintf(stderr, "  mixed: ok\n");

    std::fprintf(stderr, "test_feature_invariants: all passed\n");
    return 0;
}
