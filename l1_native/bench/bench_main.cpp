#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/flow_table.hpp>
#include <l1_native/eviction_queue.hpp>
#include <l1_native/packet_parse.hpp>
#include <l1_native/schema_verify.hpp>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>
#if defined(__linux__) || (defined(__MINGW32__) && defined(__MINGW64_VERSION_MAJOR))
#include <thread>
#define L1_BENCH_HAS_THREAD 1
#else
#define L1_BENCH_HAS_THREAD 0
#endif

static uint64_t ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

static void run_throughput_bench(std::size_t max_flows, std::size_t total_packets, unsigned seed) {
    l1_native::FlowTable table(max_flows);
    std::mt19937 rng(seed);
    std::uniform_int_distribution<uint32_t> ip(1, 0xFFFFFFFE);
    std::uniform_int_distribution<uint16_t> port(1, 65535);
    std::uniform_int_distribution<int> proto(1, 17);
    double ts = 0.0;
    const double ts_inc = 1e-6;
    std::vector<unsigned char> pkt_buf(128, 0);
    unsigned char* p = pkt_buf.data();
    p[12] = 0x08; p[13] = 0x00;
    p[14] = 0x45; p[15] = 0x00;
    p[26] = 0xC0; p[27] = 0xA8; p[28] = 0x01; p[29] = 0x01;
    p[30] = 0xC0; p[31] = 0xA8; p[32] = 0x01; p[33] = 0x02;
    p[23] = 6;
    std::size_t created = 0, updated = 0;
    uint64_t t0 = ns();
    for (std::size_t i = 0; i < total_packets; ++i) {
        uint32_t src = ip(rng), dst = ip(rng);
        uint16_t sp = port(rng), dp = port(rng);
        int pr = (proto(rng) % 3 == 0) ? 17 : 6;
        p[26] = static_cast<unsigned char>((src >> 24) & 0xFF); p[27] = static_cast<unsigned char>((src >> 16) & 0xFF); p[28] = static_cast<unsigned char>((src >> 8) & 0xFF); p[29] = static_cast<unsigned char>(src & 0xFF);
        p[30] = static_cast<unsigned char>((dst >> 24) & 0xFF); p[31] = static_cast<unsigned char>((dst >> 16) & 0xFF); p[32] = static_cast<unsigned char>((dst >> 8) & 0xFF); p[33] = static_cast<unsigned char>(dst & 0xFF);
        p[23] = static_cast<unsigned char>(pr);
        p[34] = static_cast<unsigned char>((sp >> 8) & 0xFF); p[35] = static_cast<unsigned char>(sp & 0xFF);
        p[36] = static_cast<unsigned char>((dp >> 8) & 0xFF); p[37] = static_cast<unsigned char>(dp & 0xFF);
        std::size_t pkt_len = 14 + 20 + (pr == 6 ? 20 : 8);
        l1_native::FlowKey key;
        l1_native::PacketInfo info;
        if (!l1_native::parse_packet(p, pkt_len, ts, &key, &info)) continue;
        bool created_flag = false;
        l1_native::FlowHot* entry = table.find_or_create(key, ts, &created_flag);
        if (entry) {
            if (created_flag) created++; else updated++;
            l1_native::hot_state_update(&entry->hot_state, &info);
            if ((entry->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
                table.activate_and_update_cold(entry->state_index, &info, &entry->hot_state);
        }
        ts += ts_inc;
    }
    uint64_t t1 = ns();
    double sec = static_cast<double>(t1 - t0) * 1e-9;
    double pps = static_cast<double>(total_packets) / sec;
    std::printf("throughput: %lu packets in %.3f s -> %.2f Mpps\n", static_cast<unsigned long>(total_packets), sec, pps / 1e6);
    std::printf("flows: %lu created, %lu updated, table size %lu\n", static_cast<unsigned long>(created), static_cast<unsigned long>(updated), static_cast<unsigned long>(table.size()));
}

static void run_flow_churn_bench(std::size_t max_flows, std::size_t rounds, std::size_t packets_per_round, unsigned seed) {
    l1_native::FlowTable table(max_flows);
    std::mt19937 rng(seed);
    std::uniform_int_distribution<uint32_t> ip(1, 0xFFFFFFFE);
    std::uniform_int_distribution<uint16_t> port(1, 65535);
    double ts = 0.0;
    const double ts_inc = 1e-5;
    (void)ts_inc;
    std::vector<unsigned char> pkt_buf(128, 0);
    unsigned char* p = pkt_buf.data();
    p[12] = 0x08; p[13] = 0x00;
    p[14] = 0x45; p[23] = 6;
    p[26] = 0xC0; p[27] = 0xA8; p[28] = 0x01; p[29] = 0x01;
    p[30] = 0xC0; p[31] = 0xA8; p[32] = 0x01; p[33] = 0x02;
    uint64_t t0 = ns();
    std::size_t total = 0;
    const std::size_t pkt_len = 14 + 20 + 20;
    for (std::size_t r = 0; r < rounds; ++r) {
        for (std::size_t i = 0; i < packets_per_round; ++i) {
            uint32_t src = ip(rng), dst = ip(rng);
            uint16_t sp = port(rng), dp = port(rng);
            p[26] = static_cast<unsigned char>((src >> 24) & 0xFF); p[27] = static_cast<unsigned char>((src >> 16) & 0xFF); p[28] = static_cast<unsigned char>((src >> 8) & 0xFF); p[29] = static_cast<unsigned char>(src & 0xFF);
            p[30] = static_cast<unsigned char>((dst >> 24) & 0xFF); p[31] = static_cast<unsigned char>((dst >> 16) & 0xFF); p[32] = static_cast<unsigned char>((dst >> 8) & 0xFF); p[33] = static_cast<unsigned char>(dst & 0xFF);
            p[34] = static_cast<unsigned char>((sp >> 8) & 0xFF); p[35] = static_cast<unsigned char>(sp & 0xFF);
            p[36] = static_cast<unsigned char>((dp >> 8) & 0xFF); p[37] = static_cast<unsigned char>(dp & 0xFF);
            l1_native::FlowKey key;
            l1_native::PacketInfo info;
            if (!l1_native::parse_packet(p, pkt_len, ts, &key, &info)) continue;
            l1_native::FlowHot* entry = table.find_or_create(key, ts, nullptr);
            if (entry) {
                l1_native::hot_state_update(&entry->hot_state, &info);
                if ((entry->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
                    table.activate_and_update_cold(entry->state_index, &info, &entry->hot_state);
            }
            total++;
        }
        table.evict_idle_batch(ts, 1.0, 1000, nullptr, nullptr);
        ts += 0.1;
    }
    table.evict_idle_batch(ts + 1000.0, 0.0, 100000, nullptr, nullptr);
    assert(table.free_state_count() == table.state_capacity() && "flow_churn: no slot leak");
    uint64_t t1 = ns();
    double sec = static_cast<double>(t1 - t0) * 1e-9;
    std::printf("flow_churn: %lu packets in %.3f s -> %.2f Mpps, final table size %lu\n",
                static_cast<unsigned long>(total), sec, static_cast<double>(total) / sec / 1e6, static_cast<unsigned long>(table.size()));
}

static void run_5m_flow_sim(std::size_t capacity) {
    l1_native::FlowTable table(capacity);
    std::mt19937 rng(42);
    std::uniform_int_distribution<uint32_t> ip(1, 0xFFFFFFFE);
    std::uniform_int_distribution<uint16_t> port(1, 65535);
    double ts = 0.0;
    std::vector<unsigned char> pkt_buf(64, 0);
    unsigned char* p = pkt_buf.data();
    p[12] = 0x08; p[13] = 0x00;
    p[14] = 0x45; p[23] = 6;
    p[26] = 0xC0; p[27] = 0xA8; p[28] = 0x01; p[29] = 0x01;
    p[30] = 0xC0; p[31] = 0xA8; p[32] = 0x01; p[33] = 0x02;
    std::size_t inserted = 0;
    const std::size_t pkt_len = 14 + 20 + 20;
    uint64_t t0 = ns();
    for (std::size_t i = 0; i < capacity * 2; ++i) {
        uint32_t src = ip(rng), dst = ip(rng);
        uint16_t sp = port(rng), dp = port(rng);
        p[26] = static_cast<unsigned char>((src >> 24) & 0xFF); p[27] = static_cast<unsigned char>((src >> 16) & 0xFF); p[28] = static_cast<unsigned char>((src >> 8) & 0xFF); p[29] = static_cast<unsigned char>(src & 0xFF);
        p[30] = static_cast<unsigned char>((dst >> 24) & 0xFF); p[31] = static_cast<unsigned char>((dst >> 16) & 0xFF); p[32] = static_cast<unsigned char>((dst >> 8) & 0xFF); p[33] = static_cast<unsigned char>(dst & 0xFF);
        p[34] = static_cast<unsigned char>((sp >> 8) & 0xFF); p[35] = static_cast<unsigned char>(sp & 0xFF);
        p[36] = static_cast<unsigned char>((dp >> 8) & 0xFF); p[37] = static_cast<unsigned char>(dp & 0xFF);
        l1_native::FlowKey key;
        l1_native::PacketInfo info;
        if (!l1_native::parse_packet(p, pkt_len, ts, &key, &info)) continue;
        bool created = false;
        l1_native::FlowHot* entry = table.find_or_create(key, ts, &created);
        if (entry) {
            l1_native::hot_state_update(&entry->hot_state, &info);
            if ((entry->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
                table.activate_and_update_cold(entry->state_index, &info, &entry->hot_state);
            if (created) inserted++;
        }
        ts += 1e-6;
    }
    uint64_t t1 = ns();
    double sec = static_cast<double>(t1 - t0) * 1e-9;
    std::printf("5M_flow_sim: capacity %lu, inserted %lu, final size %lu, %.3f s\n",
                static_cast<unsigned long>(capacity), static_cast<unsigned long>(inserted), static_cast<unsigned long>(table.size()), sec);
    std::printf("memory_footprint_estimate: hot %.0f MiB, states %.0f MiB\n",
                (table.capacity() * sizeof(l1_native::FlowHot)) / (1024.0 * 1024.0),
                (table.capacity() * sizeof(l1_native::FlowState)) / (1024.0 * 1024.0));
}

struct LifecycleCtx {
    l1_native::FlowTable* table;
    l1_native::EvictionQueue* queue;
    std::atomic<std::size_t> flows_created{0};
    std::atomic<std::size_t> evictions{0};
    std::atomic<std::size_t> queue_push_failures{0};
    std::atomic<std::size_t> queue_depth_max{0};
};

static void lifecycle_on_evict(void* v, const l1_native::FlowKey*, uint32_t state_index, l1_native::EvictionReason) {
    LifecycleCtx* c = static_cast<LifecycleCtx*>(v);
    c->evictions.fetch_add(1, std::memory_order_relaxed);
    l1_native::EvictionMessage msg{ state_index, {} };
    if (!c->queue->push(&msg)) {
        c->queue_push_failures.fetch_add(1, std::memory_order_relaxed);
        c->table->release_state_index_safe(state_index);
    }
}

static void run_lifecycle_bench(std::size_t max_flows, std::size_t rounds, std::size_t packets_per_round, std::size_t queue_cap, unsigned seed) {
    l1_native::FlowTable table(max_flows, false, -1, queue_cap);
    l1_native::EvictionQueue eviction_queue(queue_cap);
    LifecycleCtx ctx = { &table, &eviction_queue };
    std::mt19937 rng(seed);
    std::uniform_int_distribution<uint32_t> ip(1, 0xFFFFFFFE);
    std::uniform_int_distribution<uint16_t> port(1, 65535);
    double ts = 0.0;
    std::vector<unsigned char> pkt_buf(128, 0);
    unsigned char* p = pkt_buf.data();
    p[12] = 0x08; p[13] = 0x00; p[14] = 0x45; p[23] = 6;
    p[26] = 0xC0; p[27] = 0xA8; p[28] = 0x01; p[29] = 0x01;
    p[30] = 0xC0; p[31] = 0xA8; p[32] = 0x01; p[33] = 0x02;
    const std::size_t pkt_len = 14 + 20 + 20;
    uint64_t t0 = ns();
    std::size_t total = 0, reclaimed = 0;
    for (std::size_t r = 0; r < rounds; ++r) {
        for (std::size_t i = 0; i < packets_per_round; ++i) {
            uint32_t src = ip(rng), dst = ip(rng);
            uint16_t sp = port(rng), dp = port(rng);
            p[26] = (unsigned char)((src >> 24) & 0xFF); p[27] = (unsigned char)((src >> 16) & 0xFF);
            p[28] = (unsigned char)((src >> 8) & 0xFF); p[29] = (unsigned char)(src & 0xFF);
            p[30] = (unsigned char)((dst >> 24) & 0xFF); p[31] = (unsigned char)((dst >> 16) & 0xFF);
            p[32] = (unsigned char)((dst >> 8) & 0xFF); p[33] = (unsigned char)(dst & 0xFF);
            p[34] = (unsigned char)((sp >> 8) & 0xFF); p[35] = (unsigned char)(sp & 0xFF);
            p[36] = (unsigned char)((dp >> 8) & 0xFF); p[37] = (unsigned char)(dp & 0xFF);
            l1_native::FlowKey key;
            l1_native::PacketInfo info;
            if (!l1_native::parse_packet(p, pkt_len, ts, &key, &info)) continue;
            l1_native::FlowHot* entry = table.find_or_create(key, ts, nullptr);
            if (entry) {
                l1_native::hot_state_update(&entry->hot_state, &info);
                if ((entry->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
                    table.activate_and_update_cold(entry->state_index, &info, &entry->hot_state);
            }
            total++;
        }
        table.evict_idle_batch(ts, 1.0, 500, lifecycle_on_evict, &ctx);
        l1_native::EvictionMessage msg;
        while (eviction_queue.pop(&msg)) {
            l1_native::FlowState* state = table.state_at(msg.state_index);
            if (state) {
                float feats[l1_native::NUM_FEATURES];
                l1_native::flow_state_compute_features(state, feats);
                (void)feats;
            }
            table.release_state_index_safe(msg.state_index);
            reclaimed++;
        }
        ts += 0.1;
    }
    table.evict_idle_batch(ts + 1000.0, 0.0, 100000, nullptr, nullptr);
    assert(table.free_state_count() == table.state_capacity() && "lifecycle bench: no slot leak");
    uint64_t t1 = ns();
    double sec = static_cast<double>(t1 - t0) * 1e-9;
    std::printf("lifecycle: %lu pkts, %lu evicted+reclaimed, %.2f Mpps, final size %lu\n",
                static_cast<unsigned long>(total), static_cast<unsigned long>(reclaimed), total / sec / 1e6, static_cast<unsigned long>(table.size()));
}

static void run_lifecycle_bench_concurrent(std::size_t max_flows, std::size_t rounds, std::size_t packets_per_round, std::size_t queue_cap, unsigned seed) {
#if !L1_BENCH_HAS_THREAD
    (void)max_flows; (void)rounds; (void)packets_per_round; (void)queue_cap; (void)seed;
    std::printf("lifecycle: flows_created=0 flows_evicted=0 queue_push_failures=0 queue_depth_max=0 (skipped, no std::thread)\n");
    return;
#else
    l1_native::FlowTable table(max_flows, false, -1, queue_cap);
    l1_native::EvictionQueue eviction_queue(queue_cap);
    LifecycleCtx ctx = { &table, &eviction_queue };
    std::atomic<bool> running{true};
    std::atomic<std::size_t> reclaimed{0};
    std::thread inference_thread([&table, &eviction_queue, &running, &reclaimed, &ctx]() {
        l1_native::EvictionMessage msg;
        while (running.load(std::memory_order_acquire)) {
            if (eviction_queue.pop(&msg)) {
                l1_native::FlowState* state = table.state_at(msg.state_index);
                if (state) {
                    float feats[l1_native::NUM_FEATURES];
                    l1_native::flow_state_compute_features(state, feats);
                    (void)feats;
                }
                table.release_state_index_safe(msg.state_index);
                reclaimed.fetch_add(1, std::memory_order_relaxed);
            } else {
                std::this_thread::yield();
            }
        }
        while (eviction_queue.pop(&msg)) {
            l1_native::FlowState* state = table.state_at(msg.state_index);
            if (state) {
                float feats[l1_native::NUM_FEATURES];
                l1_native::flow_state_compute_features(state, feats);
            }
            table.release_state_index_safe(msg.state_index);
            reclaimed.fetch_add(1, std::memory_order_relaxed);
        }
    });
    std::mt19937 rng(seed);
    std::uniform_int_distribution<uint32_t> ip(1, 0xFFFFFFFE);
    std::uniform_int_distribution<uint16_t> port(1, 65535);
    double ts = 0.0;
    std::vector<unsigned char> pkt_buf(128, 0);
    unsigned char* p = pkt_buf.data();
    p[12] = 0x08; p[13] = 0x00; p[14] = 0x45; p[23] = 6;
    p[26] = 0xC0; p[27] = 0xA8; p[28] = 0x01; p[29] = 0x01;
    p[30] = 0xC0; p[31] = 0xA8; p[32] = 0x01; p[33] = 0x02;
    const std::size_t pkt_len = 14 + 20 + 20;
    uint64_t t0 = ns();
    std::size_t total = 0;
    for (std::size_t r = 0; r < rounds; ++r) {
        for (std::size_t i = 0; i < packets_per_round; ++i) {
            uint32_t src = ip(rng), dst = ip(rng);
            uint16_t sp = port(rng), dp = port(rng);
            p[26] = (unsigned char)((src >> 24) & 0xFF); p[27] = (unsigned char)((src >> 16) & 0xFF);
            p[28] = (unsigned char)((src >> 8) & 0xFF); p[29] = (unsigned char)(src & 0xFF);
            p[30] = (unsigned char)((dst >> 24) & 0xFF); p[31] = (unsigned char)((dst >> 16) & 0xFF);
            p[32] = (unsigned char)((dst >> 8) & 0xFF); p[33] = (unsigned char)(dst & 0xFF);
            p[34] = (unsigned char)((sp >> 8) & 0xFF); p[35] = (unsigned char)(sp & 0xFF);
            p[36] = (unsigned char)((dp >> 8) & 0xFF); p[37] = (unsigned char)(dp & 0xFF);
            l1_native::FlowKey key;
            l1_native::PacketInfo info;
            if (!l1_native::parse_packet(p, pkt_len, ts, &key, &info)) continue;
            bool created = false;
            l1_native::FlowHot* entry = table.find_or_create(key, ts, &created);
            if (entry) {
                if (created) ctx.flows_created.fetch_add(1, std::memory_order_relaxed);
                l1_native::hot_state_update(&entry->hot_state, &info);
                if ((entry->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
                    table.activate_and_update_cold(entry->state_index, &info, &entry->hot_state);
            }
            total++;
        }
        table.evict_idle_batch(ts, 1.0, 500, lifecycle_on_evict, &ctx);
        std::size_t qs = eviction_queue.size();
        std::size_t m = ctx.queue_depth_max.load(std::memory_order_relaxed);
        while (qs > m && !ctx.queue_depth_max.compare_exchange_weak(m, qs, std::memory_order_relaxed)) {}
        ts += 0.1;
    }
    running.store(false, std::memory_order_release);
    inference_thread.join();
    table.evict_idle_batch(ts + 1000.0, 0.0, 100000, lifecycle_on_evict, &ctx);
    l1_native::EvictionMessage msg;
    while (eviction_queue.pop(&msg))
        table.release_state_index_safe(msg.state_index);
    assert(table.free_state_count() == table.state_capacity() && "lifecycle_concurrent: no slot leak");
    uint64_t t1 = ns();
    double sec = static_cast<double>(t1 - t0) * 1e-9;
    std::printf("lifecycle: flows_created=%lu flows_evicted=%lu queue_push_failures=%lu queue_depth_max=%lu\n",
                static_cast<unsigned long>(ctx.flows_created.load(std::memory_order_relaxed)),
                static_cast<unsigned long>(ctx.evictions.load(std::memory_order_relaxed)),
                static_cast<unsigned long>(ctx.queue_push_failures.load(std::memory_order_relaxed)),
                static_cast<unsigned long>(ctx.queue_depth_max.load(std::memory_order_relaxed)));
    std::printf("lifecycle_concurrent: %lu pkts, %lu reclaimed, %.2f Mpps, final size %lu free_state_count=%lu\n",
                static_cast<unsigned long>(total), static_cast<unsigned long>(reclaimed.load(std::memory_order_relaxed)), total / sec / 1e6, static_cast<unsigned long>(table.size()), static_cast<unsigned long>(table.free_state_count()));
#endif
}

int main(int argc, char** argv) {
#ifdef L1_NATIVE_WINDOWS_NONPRODUCTION
    (void)argc;
    (void)argv;
    std::printf("NON-PRODUCTION: Windows build. Bench disabled. Use Linux for validation.\n");
    return 0;
#endif
    l1_native::verify_schema_hash_startup(true);
    std::size_t max_flows = 2 * 1024 * 1024;
    std::size_t total_packets = 2 * 1000 * 1000;
    int duration_sec = 60;
    int stride = 8;
    std::size_t inference_queue_cap = 8192;
    bool concurrent = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--bench-concurrent") == 0) { concurrent = true; continue; }
        if (std::strcmp(argv[i], "--duration") == 0 && i + 1 < argc) { duration_sec = std::atoi(argv[++i]); if (duration_sec <= 0) duration_sec = 60; continue; }
        if (std::strcmp(argv[i], "--stride") == 0 && i + 1 < argc) { stride = std::atoi(argv[++i]); if (stride <= 0) stride = 8; continue; }
        if (std::strcmp(argv[i], "--inference_queue_capacity") == 0 && i + 1 < argc) { inference_queue_cap = static_cast<std::size_t>(std::atoll(argv[++i])); if (inference_queue_cap < 64) inference_queue_cap = 64; continue; }
    }
    if (argc >= 2) total_packets = static_cast<std::size_t>(std::atoll(argv[1]));
    if (argc >= 3) max_flows = static_cast<std::size_t>(std::atoll(argv[2]));
    (void)stride; /* reserved; feature compute uses STATE_EXTENDED_UPDATE_STRIDE */
    std::printf("=== L1 native bench: throughput, churn, 5M sim, lifecycle (stride+evict+reclaim)%s ===\n", concurrent ? ", concurrent" : "");
    run_throughput_bench(max_flows, total_packets, 12345);
    run_flow_churn_bench(max_flows / 2, 100, 50000, 54321);
    run_5m_flow_sim(1 * 1024 * 1024);
    run_5m_flow_sim(5 * 1024 * 1024);
    if (concurrent) {
        /* Run for duration_sec: each "round" is 0.1s sim time; run until wall-clock duration_sec */
        std::size_t rounds = static_cast<std::size_t>(duration_sec * 10);
        std::size_t packets_per_round = 20000;
        run_lifecycle_bench_concurrent(max_flows / 4, rounds, packets_per_round, inference_queue_cap, 999);
    } else {
        run_lifecycle_bench(max_flows / 4, 50, 20000, 4096, 999);
    }
    return 0;
}
