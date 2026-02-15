/*
 * Unit tests for FlowTable: lock-free free stack and short-flow feature consistency.
 * Run with TSAN: build with -fsanitize=thread and run to verify no data races.
 */
#include <l1_native/flow_table.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/flow_key.hpp>
#include <l1_native/packet_parse.hpp>
#include <l1_native/eviction_queue.hpp>
#include <l1_native/schema_verify.hpp>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#if defined(__linux__) || (defined(__MINGW32__) && defined(__MINGW64_VERSION_MAJOR))
#include <thread>
#endif
#include <vector>
#include <set>
#include <atomic>
#include <chrono>
#include <mutex>
#include <random>

static void test_single_thread_acquire_release() {
    std::fprintf(stderr, "test_single_thread_acquire_release ... ");
    const std::size_t cap = 256;
    const std::size_t queue_cap = 256;
    l1_native::FlowTable table(cap, false, -1, queue_cap);
    std::size_t state_cap = table.state_capacity();
    assert(table.free_state_count() == state_cap);
    std::vector<uint32_t> evicted_indices;
    auto on_evict = [](void* v, const l1_native::FlowKey*, uint32_t state_index, l1_native::EvictionReason) {
        std::vector<uint32_t>* vec = static_cast<std::vector<uint32_t>*>(v);
        vec->push_back(state_index);
    };
    double ts = 0.0;
    for (std::size_t i = 0; i < state_cap * 2; ++i) {
        l1_native::FlowKey key;
        key.src_ip = 0xC0A80001u + static_cast<uint32_t>(i & 0xFFFF);
        key.dst_ip = 0xC0A80002u;
        key.src_port = static_cast<uint16_t>(12345 + (i & 0xFF));
        key.dst_port = 80;
        key.proto = 6;
        l1_native::FlowHot* e = table.find_or_create(key, ts, nullptr);
        if (!e) break;
        ts += 0.001;
    }
    for (int round = 0; round < 10 && table.size() > 0; ++round)
        table.evict_idle_batch(ts + 1.0, 0.5, 10000, on_evict, &evicted_indices);
    std::set<uint32_t> unique(evicted_indices.begin(), evicted_indices.end());
    assert(unique.size() == evicted_indices.size() && "no duplicate evicted state_index");
    for (uint32_t idx : evicted_indices)
        table.release_state_index_safe(idx);
    assert(table.free_state_count() == state_cap);
    std::fprintf(stderr, "ok\n");
}

static void test_two_thread_stress() {
    std::fprintf(stderr, "test_two_thread_stress ... ");
#if defined(__linux__) || (defined(__MINGW32__) && defined(__MINGW64_VERSION_MAJOR))
    const std::size_t cap = 1024;
    l1_native::FlowTable table(cap, false, -1, 512);
    const unsigned iterations = 20000;
    std::atomic<unsigned> done{0};
    auto worker = [&table, &done, iterations]() {
        for (unsigned i = 0; i < iterations; ++i) {
            l1_native::FlowKey key;
            key.src_ip = 0xC0A80001u + (i & 0xFFFF);
            key.dst_ip = 0xC0A80002u + ((i >> 16) & 0xFF);
            key.src_port = static_cast<uint16_t>(12345 + (i & 0xFF));
            key.dst_port = 80;
            key.proto = 6;
            l1_native::FlowHot* e = table.find_or_create(key, 1.0 * i, nullptr);
            (void)e;
        }
        done.fetch_add(1, std::memory_order_release);
    };
    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();
    assert(done.load() == 2);
#else
    (void)0;
#endif
    std::fprintf(stderr, "ok\n");
}

static void test_short_flow_feature_invariants() {
    std::fprintf(stderr, "test_short_flow_feature_invariants ... ");
    l1_native::FlowTable table(64, false, -1, 64);
    l1_native::EvictionQueue queue(64);
    uint32_t evicted_index = 0xFFFFFFFFu;
    auto on_evict = [](void* v, const l1_native::FlowKey*, uint32_t state_index, l1_native::EvictionReason) {
        uint32_t* p = static_cast<uint32_t*>(v);
        *p = state_index;
    };
    unsigned char pkt[64] = {0};
    pkt[12] = 0x08; pkt[13] = 0x00;
    pkt[14] = 0x45; pkt[23] = 6;
    pkt[26] = 0xC0; pkt[27] = 0xA8; pkt[28] = 0x01; pkt[29] = 0x01;
    pkt[30] = 0xC0; pkt[31] = 0xA8; pkt[32] = 0x01; pkt[33] = 0x02;
    pkt[34] = 0x30; pkt[35] = 0x39;
    pkt[36] = 0x00; pkt[37] = 0x50;
    double ts = 0.0;
    l1_native::FlowKey key;
    l1_native::PacketInfo info;
    const std::size_t pkt_len = 14 + 20 + 20;
    for (int i = 0; i < 5; ++i) {
        if (!l1_native::parse_packet(pkt, pkt_len, ts, &key, &info)) continue;
        l1_native::FlowHot* entry = table.find_or_create(key, ts, nullptr);
        assert(entry);
        l1_native::hot_state_update(&entry->hot_state, &info);
        if ((entry->hot_state.n & (l1_native::STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
            table.activate_and_update_cold(entry->state_index, &info, &entry->hot_state);
        ts += 0.001;
    }
    table.evict_idle_batch(ts + 1.0, 0.0, 10, on_evict, &evicted_index);
    if (evicted_index != 0xFFFFFFFFu) {
        l1_native::FlowState* state = table.state_at(evicted_index);
        if (state) {
            float feats[l1_native::NUM_FEATURES];
            l1_native::flow_state_compute_features(state, feats);
            assert(feats[4] >= 0.0f && feats[4] <= 1.001f && "tcp_ratio in [0,1]");
            assert(feats[8] >= 0.0f && feats[8] <= 1.001f && "syn_ratio in [0,1]");
            assert(feats[8] <= feats[4] + 0.001f && "syn_ratio <= tcp_ratio (subclass <= class)");
        }
        table.release_state_index_safe(evicted_index);
    }
    std::fprintf(stderr, "ok\n");
}

/* ABA regression: two threads create/evict/release in a loop; assert no duplicate indices and free_state_count() == state_capacity() at end. */
static void test_aba_acquire_release_30s(int duration_sec) {
    std::fprintf(stderr, "test_aba_acquire_release_30s (%ds) ... ", duration_sec);
#if defined(__linux__) || (defined(__MINGW32__) && defined(__MINGW64_VERSION_MAJOR))
    const std::size_t cap = 512;
    const std::size_t queue_cap = 512;
    l1_native::FlowTable table(cap, false, -1, queue_cap);
    l1_native::EvictionQueue queue(queue_cap);
    struct Ctx { l1_native::FlowTable* t; l1_native::EvictionQueue* q; std::atomic<std::size_t> created{0}; };
    Ctx ctx = { &table, &queue };
    auto on_evict = [](void* v, const l1_native::FlowKey*, uint32_t state_index, l1_native::EvictionReason) {
        Ctx* c = static_cast<Ctx*>(v);
        if (!c->q->push(l1_native::EvictionMessage{state_index})) c->t->release_state_index_safe(state_index);
        else (void)0;
    };
    std::atomic<bool> stop{false};
    std::vector<uint32_t> released[2];
    std::mutex mtx[2];
    auto worker = [&](int id) {
        std::mt19937 rng(static_cast<unsigned>(id + 1));
        std::uniform_int_distribution<uint32_t> ip(1, 0xFFFFFFFE);
        std::uniform_int_distribution<uint16_t> port(1, 65535);
        double ts = 0.0;
        unsigned char pkt[64] = {0};
        pkt[12] = 0x08; pkt[13] = 0x00; pkt[14] = 0x45; pkt[23] = 6;
        pkt[26] = 0xC0; pkt[27] = 0xA8; pkt[28] = 0x01; pkt[29] = 0x01;
        pkt[30] = 0xC0; pkt[31] = 0xA8; pkt[32] = 0x01; pkt[33] = 0x02;
        const std::size_t pkt_len = 14 + 20 + 20;
        std::vector<uint32_t> my_released;
        while (!stop.load(std::memory_order_acquire)) {
            for (int i = 0; i < 50; ++i) {
                uint32_t src = 0xC0A80100u + (ip(rng) & 0xFFFF);
                uint16_t sp = static_cast<uint16_t>(port(rng));
                pkt[26] = (unsigned char)((src >> 24) & 0xFF); pkt[27] = (unsigned char)((src >> 16) & 0xFF);
                pkt[28] = (unsigned char)((src >> 8) & 0xFF); pkt[29] = (unsigned char)(src & 0xFF);
                pkt[34] = (unsigned char)((sp >> 8) & 0xFF); pkt[35] = (unsigned char)(sp & 0xFF);
                l1_native::FlowKey key;
                l1_native::PacketInfo info;
                if (!l1_native::parse_packet(pkt, pkt_len, ts, &key, &info)) continue;
                bool created = false;
                l1_native::FlowHot* e = table.find_or_create(key, ts, &created);
                if (e) { if (created) ctx.created.fetch_add(1, std::memory_order_relaxed); }
                ts += 0.001;
            }
            table.evict_idle_batch(ts, 0.0, 100, on_evict, &ctx);
            l1_native::EvictionMessage msg;
            while (queue.pop(&msg)) {
                table.release_state_index_safe(msg.state_index);
                my_released.push_back(msg.state_index);
            }
        }
        std::lock_guard<std::mutex> lock(mtx[id]);
        released[id] = std::move(my_released);
    };
    std::thread t1(worker, 0);
    std::thread t2(worker, 1);
    auto t0 = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - t0 < std::chrono::seconds(duration_sec)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    stop.store(true, std::memory_order_release);
    t1.join();
    t2.join();
    l1_native::EvictionMessage msg;
    while (queue.pop(&msg)) table.release_state_index_safe(msg.state_index);
    std::set<uint32_t> all_indices;
    for (int id = 0; id < 2; ++id) {
        std::lock_guard<std::mutex> lock(mtx[id]);
        for (uint32_t idx : released[id]) {
            assert(all_indices.find(idx) == all_indices.end() && "duplicate state_index observed (ABA?)");
            all_indices.insert(idx);
        }
    }
    assert(table.free_state_count() == table.state_capacity() && "free_state_count == state_capacity after ABA stress");
#else
    (void)0;
#endif
    std::fprintf(stderr, "ok\n");
}

static void test_verify_free_count() {
    std::fprintf(stderr, "verify_free_count: ");
    const std::size_t cap = 256;
    l1_native::FlowTable table(cap, false, -1, cap);
    std::size_t fc = table.free_state_count();
    std::size_t sc = table.state_capacity();
    if (fc == sc) {
        std::fprintf(stderr, "free_state_count()=%lu state_capacity()=%lu OK\n", static_cast<unsigned long>(fc), static_cast<unsigned long>(sc));
        return;
    }
    std::fprintf(stderr, "FAIL free_state_count()=%lu state_capacity()=%lu\n", static_cast<unsigned long>(fc), static_cast<unsigned long>(sc));
    std::exit(1);
}

static void test_gen_wrap() {
    std::fprintf(stderr, "test_gen_wrap ... ");
    l1_native::FlowTable table(64, false, -1, 64);
#ifdef L1_TEST_HOOKS
    table.set_current_generation_for_test(0xFFFFFFFFu - 1u); /* next alloc will be 0xFFFFFFFF, then ++ -> 1 */
#endif
    l1_native::FlowKey key;
    key.src_ip = 0xC0A80001u; key.dst_ip = 0xC0A80002u; key.src_port = 12345; key.dst_port = 80; key.proto = 6;
    for (int i = 0; i < 5; ++i) {
        key.src_ip = 0xC0A80001u + static_cast<uint32_t>(i);
        l1_native::FlowHot* e = table.find_or_create(key, 0.0, nullptr);
        assert(e && "find_or_create");
        assert(e->generation_id != 0 && "generation_id must never be 0");
    }
    std::fprintf(stderr, "ok (generation_id != 0)\n");
}

/* Regression: capacity and idle eviction with null callback must release slot (no state leak). */
static void test_capacity_eviction_releases_slot() {
    std::fprintf(stderr, "test_capacity_eviction_releases_slot ... ");
    const std::size_t cap = 64;
    const std::size_t queue_cap = 64;
    l1_native::FlowTable table(cap, false, -1, queue_cap);
    std::size_t state_cap = table.state_capacity();
    double ts = 0.0;
    /* Fill to capacity */
    for (std::size_t i = 0; i < cap; ++i) {
        l1_native::FlowKey key;
        key.src_ip = 0xC0A80100u + static_cast<uint32_t>(i);
        key.dst_ip = 0xC0A80002u;
        key.src_port = static_cast<uint16_t>(12345 + (i & 0xFF));
        key.dst_port = 80;
        key.proto = 6;
        l1_native::FlowHot* e = table.find_or_create(key, ts, nullptr);
        assert(e && "fill to capacity");
        ts += 0.001;
    }
    assert(table.size() == cap);
    /* Trigger capacity eviction repeatedly (find_or_create with new keys; each evicts one, returns nullptr or acquires) */
    for (std::size_t i = 0; i < 2 * cap; ++i) {
        l1_native::FlowKey key;
        key.src_ip = 0xC0A80200u + static_cast<uint32_t>(i);
        key.dst_ip = 0xC0A80002u;
        key.src_port = static_cast<uint16_t>(54321 + (i & 0xFF));
        key.dst_port = 80;
        key.proto = 6;
        table.find_or_create(key, ts, nullptr);
        ts += 0.001;
    }
    /* Evict all with null callback (must release via evict_slot fix) */
    table.evict_idle_batch(ts + 1000.0, 0.0, cap * 2, nullptr, nullptr);
    assert(table.free_state_count() == state_cap && "capacity/idle eviction with null callback must not leak slots");
    std::fprintf(stderr, "ok\n");
}

/* In debug build, second release_state_index_safe triggers assert. Run with --test-double-release to verify. */
static void test_double_release() {
    std::fprintf(stderr, "test_double_release ... ");
    l1_native::FlowTable table(16, false, -1, 16);
    l1_native::FlowKey key;
    key.src_ip = 0xC0A80001u; key.dst_ip = 0xC0A80002u; key.src_port = 12345; key.dst_port = 80; key.proto = 6;
    l1_native::FlowHot* e = table.find_or_create(key, 0.0, nullptr);
    assert(e);
    uint32_t state_index = e->state_index;
    table.evict_idle_batch(1.0, 0.0, 10, [](void*, const l1_native::FlowKey*, uint32_t, l1_native::EvictionReason){}, nullptr);
    table.release_state_index_safe(state_index);
    table.release_state_index_safe(state_index); /* second call: no-op in release, assert in debug */
    std::fprintf(stderr, "ok (in release build second call returns early; in debug build assert fires)\n");
}

int main(int argc, char** argv) {
#ifdef L1_NATIVE_WINDOWS_NONPRODUCTION
    (void)argc;
    (void)argv;
    std::fprintf(stderr, "Windows: skipping tests (NON-PRODUCTION). Run on Linux for full validation.\n");
    return 0;
#endif
    int duration_sec = 30;
    bool run_aba = false;
    bool run_gen_wrap = false;
    bool verify_free_count = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stress-threaded") == 0) run_aba = true;
        else if (std::strcmp(argv[i], "--duration") == 0 && i + 1 < argc) { duration_sec = std::atoi(argv[++i]); if (duration_sec <= 0) duration_sec = 30; }
        else if (std::strcmp(argv[i], "--test-gen-wrap") == 0) run_gen_wrap = true;
        else if (std::strcmp(argv[i], "--verify-free-count") == 0) verify_free_count = true;
    }
    l1_native::verify_schema_hash_startup(true);
    if (verify_free_count) { test_verify_free_count(); return 0; }
    if (run_gen_wrap) { test_gen_wrap(); std::fprintf(stderr, "test_gen_wrap passed\n"); return 0; }
    test_single_thread_acquire_release();
    test_capacity_eviction_releases_slot();
    test_two_thread_stress();
    test_short_flow_feature_invariants();
    test_double_release();
    if (run_aba) test_aba_acquire_release_30s(duration_sec);
    std::fprintf(stderr, "all tests passed\n");
    return 0;
}
