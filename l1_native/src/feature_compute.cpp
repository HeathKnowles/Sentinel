/*
 * Tier 1 (HotState) per-packet; Tier 2 (ColdState) on STRIDE/promotion/eviction only.
 * 20-float feature contract unchanged for L2.
 */
#include <l1_native/feature_compute.hpp>
#include <cmath>
#include <cstring>
#include <algorithm>
#if defined(FEATURE_FAST_MATH)
#include <atomic>
#endif

namespace l1_native {

static inline double sanitize(double v) noexcept {
    if (!std::isfinite(v)) return 0.0;
    if (v < -1e38 || v > 1e38) return 0.0;
    return v;
}

static inline float sanitize_f(float v) noexcept {
    if (!std::isfinite(v)) return 0.0f;
    if (v < -1e38f || v > 1e38f) return 0.0f;
    return v;
}

#if defined(FEATURE_FAST_MATH)
static constexpr std::size_t LOG2_TABLE_SIZE = 65537;
static float log2_table[LOG2_TABLE_SIZE];
static std::atomic<bool> log2_table_inited{false};

static void init_log2_table() noexcept {
    if (log2_table_inited.load(std::memory_order_acquire)) return;
    log2_table[0] = 0.0f;
    for (std::size_t i = 1; i < LOG2_TABLE_SIZE; ++i)
        log2_table[i] = static_cast<float>(std::log2(static_cast<double>(i)));
    log2_table_inited.store(true, std::memory_order_release);
}

static float fast_log2(uint64_t c) noexcept {
    if (c == 0) return 0.0f;
    unsigned int k = 0;
    while (c >= LOG2_TABLE_SIZE) { c >>= 1; ++k; }
    return log2_table[static_cast<std::size_t>(c)] + static_cast<float>(k);
}

static double entropy_from_buckets(const uint32_t* counts, std::size_t n_buckets, uint64_t total) noexcept {
    if (total == 0) return 0.0;
    init_log2_table();
    double inv_total = 1.0 / static_cast<double>(total);
    double e = 0.0;
    float log2_total = fast_log2(total);
    for (std::size_t i = 0; i < n_buckets; ++i) {
        uint32_t c = counts[i];
        if (c > 0) {
            double p = static_cast<double>(c) * inv_total;
            float log2_c = fast_log2(c);
            e -= p * (static_cast<double>(log2_c) - static_cast<double>(log2_total));
        }
    }
    return e;
}
#else
[[maybe_unused]]
static double entropy_from_buckets(const uint32_t* counts, std::size_t n_buckets, uint64_t total) noexcept {
    if (total == 0) return 0.0;
    double e = 0.0;
    for (std::size_t i = 0; i < n_buckets; ++i) {
        uint32_t c = counts[i];
        if (c > 0) {
            double p = static_cast<double>(c) / static_cast<double>(total);
            e -= p * std::log2(p);
        }
    }
    return e;
}
#endif

[[maybe_unused]]
static double ratio(uint32_t count, uint64_t total) noexcept {
    if (total == 0) return 0.0;
    return static_cast<double>(count) / static_cast<double>(total);
}

void hot_state_init(HotState* h) noexcept {
    std::memset(h, 0, sizeof(HotState));
    h->last_ts = -1.0;
}

void hot_state_update(HotState* h, const PacketInfo* p) noexcept {
    double ts = p->ts;
    uint32_t size = p->size;
    uint8_t proto = p->protocol;
    uint8_t tcp_flags = p->tcp_flags;

    if (h->n == 0) {
        h->first_ts = ts;
        h->last_ts = ts;
    } else {
        if (ts < h->first_ts) h->first_ts = ts;
        if (ts > h->last_ts) h->last_ts = ts;
        double ia = ts - h->last_ts;
        h->last_ts = ts;
        double ia_mean_old = (h->ia_n > 0) ? (h->ia_sum / static_cast<double>(h->ia_n)) : 0.0;
        h->ia_n++;
        h->ia_sum += ia;
        double ia_mean_new = h->ia_sum / static_cast<double>(h->ia_n);
        double delta = ia - ia_mean_old;
        h->ia_M2 += delta * (ia - ia_mean_new);
    }

    h->n++;
    h->total_bytes += size;

    /* Welford online variance for packet size */
    {
        double sz = static_cast<double>(size);
        if (h->n == 1) {
            h->size_sum = sz;
            h->size_M2 = 0.0;
        } else {
            double mean_old = h->size_sum / static_cast<double>(h->n - 1);
            h->size_sum += sz;
            double mean_new = h->size_sum / static_cast<double>(h->n);
            h->size_M2 += (sz - mean_old) * (sz - mean_new);
        }
    }

    if (proto == 6) {
        if (tcp_flags & 2 && h->tcp_syn < 255) h->tcp_syn++;
        if (tcp_flags & 16 && h->tcp_ack < 255) h->tcp_ack++;
        if (tcp_flags & 4 && h->tcp_rst < 255) h->tcp_rst++;
        if (tcp_flags & 1 && h->tcp_fin < 255) h->tcp_fin++;
    }
    if (proto == 6 && h->proto_tcp < 255) h->proto_tcp++;
    else if (proto == 17 && h->proto_udp < 255) h->proto_udp++;
    else if (proto == 1 && h->proto_icmp < 255) h->proto_icmp++;
}

static uint32_t ip_slot_find_or_insert(uint32_t* slots, std::size_t n_slots, uint32_t ip, uint32_t* out_unique) noexcept {
    uint64_t h = static_cast<uint64_t>(ip) * 0x9e3779b97f4a7c15ULL;
    std::size_t idx = static_cast<std::size_t>(h % n_slots);
    for (std::size_t k = 0; k < n_slots; ++k) {
        std::size_t i = (idx + k) % n_slots;
        if (slots[i] == ip) return 1;
        if (slots[i] == 0) {
            slots[i] = ip;
            *out_unique += 1;
            return 1;
        }
    }
    return 0;
}

void cold_state_init(ColdState* c) noexcept {
    std::memset(c, 0, sizeof(ColdState));
}

void cold_state_update(ColdState* c, const PacketInfo* p, const HotState* h) noexcept {
    uint8_t proto = p->protocol;
    uint32_t src_ip = p->src_ip;
    uint16_t src_port = p->src_port;
    uint16_t dst_port = p->dst_port;
    uint8_t tcp_flags = p->tcp_flags;
    double ts = p->ts;

    if (proto == 6) c->mini.proto_tcp++;
    else if (proto == 17) c->mini.proto_udp++;
    else if (proto == 1) c->mini.proto_icmp++;

    if (proto == 6) {
        uint32_t fidx = tcp_flags & 0x0Fu;
        if (fidx >= NUM_TCP_FLAG_BUCKETS) fidx = NUM_TCP_FLAG_BUCKETS - 1;
        c->tcp_flag_counts[fidx]++;
        c->tcp_flag_total++;
    }

    ip_slot_find_or_insert(c->unique_src_ip_slots, UNIQUE_IP_SLOTS, src_ip, &c->num_unique_src_ips);

    {
        uint64_t hv = static_cast<uint64_t>(src_ip) * 0x9e3779b97f4a7c15ULL;
        std::size_t bi = static_cast<std::size_t>(hv % NUM_IP_BUCKETS);
        c->src_ip_bucket_counts[bi]++;
    }
    {
        std::size_t bi = static_cast<std::size_t>(src_port) * NUM_PORT_BUCKETS / 65536;
        if (bi >= NUM_PORT_BUCKETS) bi = NUM_PORT_BUCKETS - 1;
        c->src_port_bucket_counts[bi]++;
    }
    {
        std::size_t bi = static_cast<std::size_t>(dst_port) * NUM_PORT_BUCKETS / 65536;
        if (bi >= NUM_PORT_BUCKETS) bi = NUM_PORT_BUCKETS - 1;
        c->dst_port_bucket_counts[bi]++;
    }

    double duration = h->last_ts - h->first_ts;
    if (duration < 1e-9) duration = 1e-9;
    double bucket_size = duration / static_cast<double>(NUM_TIME_BUCKETS);
    std::size_t tbi = static_cast<std::size_t>((ts - h->first_ts) / bucket_size);
    if (tbi >= NUM_TIME_BUCKETS) tbi = NUM_TIME_BUCKETS - 1;
    c->time_bucket_counts[tbi]++;
}

void flow_state_init(FlowState* s) noexcept {
    s->generation_id = 0;
    s->_pad_gen = 0;
    hot_state_init(&s->hot);
    cold_state_init(&s->cold);
}

void flow_state_update(FlowState* s, const PacketInfo* p) noexcept {
    hot_state_update(&s->hot, p);
    if ((s->hot.n & (STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
        cold_state_update(&s->cold, p, &s->hot);
}

void flow_state_compute_features(const FlowState* s, float out[NUM_FEATURES]) noexcept {
    const HotState* hot = &s->hot;
    uint64_t n = hot->n;
    if (n == 0) {
        for (std::size_t i = 0; i < NUM_FEATURES; ++i) out[i] = 0.0f;
        return;
    }

    double total_bytes = static_cast<double>(hot->total_bytes);
    double flow_duration_sec = hot->last_ts - hot->first_ts;
    if (flow_duration_sec < 1e-9) flow_duration_sec = 1e-9;

    double pps = static_cast<double>(n) / flow_duration_sec;
    double bps = total_bytes / flow_duration_sec;
    double avg_pkt_size = total_bytes / static_cast<double>(n);
    double flow_duration_ms = flow_duration_sec * 1000.0;

    double packet_length_variance = (n > 1) ? (hot->size_M2 / static_cast<double>(n - 1)) : 0.0;

    double inter_arrival_mean = 0.0, inter_arrival_variance = 0.0;
    if (hot->ia_n > 0) {
        inter_arrival_mean = (hot->ia_sum / static_cast<double>(hot->ia_n)) * 1000.0;  /* ms */
        double var_ia = (hot->ia_n > 1) ? (hot->ia_M2 / static_cast<double>(hot->ia_n - 1)) : 0.0;
        inter_arrival_variance = var_ia * 1e6;
    }
    double flow_iat_std = std::sqrt(inter_arrival_variance);

    /* L2 contract: exactly 20 floats, unidirectional (no backward/down_up). Order fixed. */
    out[0]  = sanitize_f(static_cast<float>(pps));                    /* flow_packets_per_s */
    out[1]  = sanitize_f(static_cast<float>(bps));                    /* flow_bytes_per_s */
    out[2]  = sanitize_f(static_cast<float>(flow_duration_ms));       /* flow_duration */
    out[3]  = sanitize_f(static_cast<float>(avg_pkt_size));            /* avg_packet_size */
    out[4]  = sanitize_f(static_cast<float>(packet_length_variance));  /* packet_length_variance */
    out[5]  = sanitize_f(static_cast<float>(inter_arrival_mean));      /* flow_iat_mean */
    out[6]  = sanitize_f(static_cast<float>(flow_iat_std));            /* flow_iat_std */
    out[7]  = sanitize_f(static_cast<float>(hot->tcp_syn));            /* syn_flag_count */
    out[8]  = sanitize_f(static_cast<float>(hot->tcp_ack));            /* ack_flag_count */
    out[9]  = sanitize_f(static_cast<float>(hot->tcp_rst));            /* rst_flag_count */
    out[10] = sanitize_f(static_cast<float>(hot->tcp_fin));            /* fin_flag_count */
    out[11] = 0.0f;                                                    /* active_mean (placeholder) */
    out[12] = 0.0f;                                                    /* active_std */
    out[13] = 0.0f;                                                    /* idle_mean */
    out[14] = 0.0f;                                                    /* idle_std */
    out[15] = sanitize_f(static_cast<float>(n));                       /* total_fwd_packets */
    out[16] = 0.0f;                                                    /* total_backward_packets (unidirectional) */
    out[17] = 0.0f;                                                    /* down_up_ratio (unidirectional) */
    out[18] = sanitize_f(static_cast<float>(pps));                    /* fwd_packets_per_s */
    out[19] = 0.0f;                                                    /* bwd_packets_per_s (unidirectional) */
    static_assert(NUM_FEATURES == 20, "L2 contract: exactly 20 features");
}

} // namespace l1_native
