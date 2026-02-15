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

/* Generation-based lazy cold: cold is valid only when _pad_gen == generation_id.
 * _pad_gen set to generation_id when cold is first activated (activate_and_update_cold).
 * If not yet activated, use zero_cold so features are logically zero. */
static const ColdState zero_cold{};

void flow_state_compute_features(const FlowState* s, float out[NUM_FEATURES]) noexcept {
    const HotState* hot = &s->hot;
    const ColdState* cold = (s->_pad_gen == s->generation_id) ? &s->cold : &zero_cold;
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

    uint32_t proto_tcp = cold->mini.proto_tcp;
    uint32_t proto_udp = cold->mini.proto_udp;
    uint32_t proto_icmp = cold->mini.proto_icmp;
    uint64_t proto_total_cold = static_cast<uint64_t>(proto_tcp) + proto_udp + proto_icmp;
    double tcp_ratio, udp_ratio, icmp_ratio;
    uint32_t proto_counts[4];
    if (proto_total_cold > 0) {
        tcp_ratio = ratio(proto_tcp, n);
        udp_ratio = ratio(proto_udp, n);
        icmp_ratio = ratio(proto_icmp, n);
        proto_counts[0] = static_cast<uint32_t>(n - proto_tcp - proto_udp - proto_icmp);
        proto_counts[1] = proto_icmp;
        proto_counts[2] = proto_tcp;
        proto_counts[3] = proto_udp;
    } else {
        uint32_t hot_tcp = hot->proto_tcp, hot_udp = hot->proto_udp, hot_icmp = hot->proto_icmp;
        uint64_t proto_total_hot = static_cast<uint64_t>(hot_tcp) + hot_udp + hot_icmp;
        if (proto_total_hot > 0) {
            tcp_ratio = static_cast<double>(hot_tcp) / static_cast<double>(n);
            udp_ratio = static_cast<double>(hot_udp) / static_cast<double>(n);
            icmp_ratio = static_cast<double>(hot_icmp) / static_cast<double>(n);
        } else {
            tcp_ratio = udp_ratio = icmp_ratio = 0.0;
        }
        proto_counts[0] = static_cast<uint32_t>(n) - hot_tcp - hot_udp - hot_icmp;
        proto_counts[1] = hot_icmp;
        proto_counts[2] = hot_tcp;
        proto_counts[3] = hot_udp;
    }
    uint64_t proto_total = n;
    double protocol_entropy = 0.0;
    if (proto_total > 0) {
#if defined(FEATURE_FAST_MATH)
        init_log2_table();
        double inv_total = 1.0 / static_cast<double>(proto_total);
        float log2_pt = fast_log2(proto_total);
        for (int i = 0; i < 4; ++i) {
            uint64_t c = proto_counts[i];
            if (c > 0) {
                double p = static_cast<double>(c) * inv_total;
                protocol_entropy -= p * (static_cast<double>(fast_log2(c)) - static_cast<double>(log2_pt));
            }
        }
#else
        for (int i = 0; i < 4; ++i) {
            if (proto_counts[i] > 0) {
                double p = static_cast<double>(proto_counts[i]) / static_cast<double>(proto_total);
                protocol_entropy -= p * std::log2(p);
            }
        }
#endif
    }

    double syn_ratio = ratio(hot->tcp_syn, n);
    double ack_ratio = ratio(hot->tcp_ack, n);
    double rst_ratio = ratio(hot->tcp_rst, n);
    double fin_ratio = ratio(hot->tcp_fin, n);
    uint64_t tcp_flag_total = cold->tcp_flag_total ? cold->tcp_flag_total : 1;
    double tcp_flags_entropy = entropy_from_buckets(cold->tcp_flag_counts, NUM_TCP_FLAG_BUCKETS, tcp_flag_total);

    double unique_src_ips = static_cast<double>(cold->num_unique_src_ips);
    double src_ip_entropy = entropy_from_buckets(cold->src_ip_bucket_counts, NUM_IP_BUCKETS, n);
    double src_port_entropy = entropy_from_buckets(cold->src_port_bucket_counts, NUM_PORT_BUCKETS, n);
    double dst_port_entropy = entropy_from_buckets(cold->dst_port_bucket_counts, NUM_PORT_BUCKETS, n);

    double inter_arrival_mean = 0.0, inter_arrival_variance = 0.0;
    if (hot->ia_n > 0) {
        inter_arrival_mean = (hot->ia_sum / static_cast<double>(hot->ia_n)) * 1000.0;
        double var_ia = (hot->ia_n > 1) ? (hot->ia_M2 / static_cast<double>(hot->ia_n - 1)) : 0.0;
        inter_arrival_variance = var_ia * 1e6;
    }

    double packet_count_variance = 0.0;
    {
        uint64_t sum = 0;
        for (std::size_t i = 0; i < NUM_TIME_BUCKETS; ++i) sum += cold->time_bucket_counts[i];
        double mean_c = static_cast<double>(sum) / static_cast<double>(NUM_TIME_BUCKETS);
        double var = 0.0;
        for (std::size_t i = 0; i < NUM_TIME_BUCKETS; ++i) {
            double d = static_cast<double>(cold->time_bucket_counts[i]) - mean_c;
            var += d * d;
        }
        packet_count_variance = var / static_cast<double>(NUM_TIME_BUCKETS);
    }

    /* L2 contract: 20 floats, order fixed. HotState-only: 0,1,2,3,8,9,10,11,17,18. ColdState-derived: 4,5,6,7,12,13,14,15,16,19. All 20 logically active when cold activated. */
    out[0]  = sanitize_f(static_cast<float>(pps));
    out[1]  = sanitize_f(static_cast<float>(bps));
    out[2]  = sanitize_f(static_cast<float>(avg_pkt_size));
    out[3]  = sanitize_f(static_cast<float>(flow_duration_ms));
    out[4]  = sanitize_f(static_cast<float>(tcp_ratio));
    out[5]  = sanitize_f(static_cast<float>(udp_ratio));
    out[6]  = sanitize_f(static_cast<float>(icmp_ratio));
    out[7]  = sanitize_f(static_cast<float>(protocol_entropy));
    out[8]  = sanitize_f(static_cast<float>(syn_ratio));
    out[9]  = sanitize_f(static_cast<float>(ack_ratio));
    out[10] = sanitize_f(static_cast<float>(rst_ratio));
    out[11] = sanitize_f(static_cast<float>(fin_ratio));
    out[12] = sanitize_f(static_cast<float>(tcp_flags_entropy));
    out[13] = sanitize_f(static_cast<float>(unique_src_ips));
    out[14] = sanitize_f(static_cast<float>(src_ip_entropy));
    out[15] = sanitize_f(static_cast<float>(src_port_entropy));
    out[16] = sanitize_f(static_cast<float>(dst_port_entropy));
    out[17] = sanitize_f(static_cast<float>(inter_arrival_mean));
    out[18] = sanitize_f(static_cast<float>(inter_arrival_variance));
    out[19] = sanitize_f(static_cast<float>(packet_count_variance));
    static_assert(NUM_FEATURES == 20, "L2 contract: exactly 20 features");
}

} // namespace l1_native
