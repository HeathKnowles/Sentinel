#include <chrono>
#include <cstdio>
#include <l1_native/worker_thread.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/numa.hpp>

#if defined(__linux__) || (defined(__MINGW32__) && defined(__MINGW64_VERSION_MAJOR))
#define L1_NATIVE_HAS_STD_THREAD 1
#endif
#if defined(L1_NATIVE_HAS_STD_THREAD)
#include <thread>
#endif

#if defined(__linux__)
#include <dirent.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <cstring>
#include <fcntl.h>
#endif

namespace l1_native {

#if defined(L1_NATIVE_HAS_STD_THREAD)
struct WorkerThread::Impl {
    std::thread thread_;
    std::thread inference_thread_;
};
#else
struct WorkerThread::Impl {
};
#endif

unsigned int detect_rx_queue_count(const char* iface) {
#if defined(__linux__)
    char path[256];
    int n = snprintf(path, sizeof(path), "/sys/class/net/%s/queues", iface);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) return 0;
    DIR* d = opendir(path);
    if (!d) return 0;
    unsigned int count = 0;
    struct dirent* ent;
    while ((ent = readdir(d)) != nullptr) {
        if (strncmp(ent->d_name, "rx-", 3) == 0) count++;
    }
    closedir(d);
    return count;
#else
    (void)iface;
    return 0;
#endif
}

/// HOT PATH DISCIPLINE:
/// Per-packet: 1 dependent DRAM load (FlowHot). Stride packets (1/8): +1 dereference to ColdState.
void WorkerThread::on_packet(void* ctx, const FlowKey* k, const PacketInfo* info) {
    WorkerThread* w = static_cast<WorkerThread*>(ctx);
    if (!w->table_) return;
    bool created = false;
    FlowHot* entry = w->table_->find_or_create(*k, info->ts, &created);
    if (entry) {
        if (created) w->batch_flows_created_++;
        hot_state_update(&entry->hot_state, info);
        if ((entry->hot_state.n & (STATE_EXTENDED_UPDATE_STRIDE - 1)) == 0)
            w->table_->activate_and_update_cold(entry->state_index, info, &entry->hot_state);
        w->batch_packets_++;
        w->batch_packets_sum_++;
        w->last_ts_ = info->ts;
    }
}

/*
 * State index ownership: Worker owns state_index until push succeeds.
 * On successful push, inference thread owns it and will call release_state_index when done.
 * On push failure, worker MUST reclaim with release_state_index to avoid leak (zombie mode).
 * Double release is prevented: only worker (on failed push) or inference (after consume) releases.
 */
void WorkerThread::on_evict(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason) {
    WorkerThread* w = static_cast<WorkerThread*>(ctx);
    (void)reason;
    EvictionMessage msg;
    msg.state_index = state_index;
    msg.key = *k;
    if (!w->eviction_queue_->push(&msg)) {
        w->table_->release_state_index_safe(state_index);
        w->metrics_.eviction_push_fail_releases.fetch_add(1, std::memory_order_relaxed);
        w->metrics_.queue_drops.fetch_add(1, std::memory_order_relaxed);
        w->metrics_.inference_dropped.fetch_add(1, std::memory_order_relaxed);
    }
    std::size_t qs = w->eviction_queue_->size();
    uint64_t cur = w->metrics_.max_queue_depth.load(std::memory_order_relaxed);
    while (qs > cur && !w->metrics_.max_queue_depth.compare_exchange_weak(cur, static_cast<uint64_t>(qs), std::memory_order_relaxed)) {}
}

void WorkerThread::on_max_probe(void* ctx, uint32_t probe_len) {
    WorkerThread* w = static_cast<WorkerThread*>(ctx);
    uint32_t cur = w->metrics_.max_probe_length.load(std::memory_order_relaxed);
    while (probe_len > cur && !w->metrics_.max_probe_length.compare_exchange_weak(cur, probe_len, std::memory_order_relaxed)) {}
}

void WorkerThread::run_loop() {
#if defined(__linux__)
    if (config_.core_id < 256) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(config_.core_id, &cpuset);
        pthread_setaffinity_np(pthread_self(), sizeof(cpuset), &cpuset);
    }
    int cpu_id = static_cast<int>(config_.core_id);
    int numa_node = numa_node_of_cpu(config_.core_id);
    table_ = std::make_unique<FlowTable>(config_.max_flows_per_shard, config_.use_huge_pages, numa_node, config_.inference_queue_capacity > 0 ? config_.inference_queue_capacity : 4096);
    table_->set_metrics(&table_metrics_);
    table_->set_max_probe_callback(&WorkerThread::on_max_probe, this);
    std::size_t table_memory_bytes = config_.max_flows_per_shard * sizeof(FlowHot) + (config_.max_flows_per_shard + (config_.inference_queue_capacity > 0 ? config_.inference_queue_capacity : 4096)) * sizeof(FlowState) + (config_.max_flows_per_shard + (config_.inference_queue_capacity > 0 ? config_.inference_queue_capacity : 4096)) * sizeof(uint32_t);
    std::fprintf(stderr, "worker_id=%u, cpu_id=%d, numa_node=%d, table_memory_bytes=%lu\n",
                 config_.worker_id, cpu_id, numa_node, static_cast<unsigned long>(table_memory_bytes));
#ifndef NDEBUG
    std::fprintf(stderr, "DEBUG sizes: sizeof(FlowHot)=%lu sizeof(FlowState)=%lu sizeof(EvictionMessage)=%lu alignof(PaddedAtomicSizeT)=%lu sizeof(PaddedAtomicSizeT)=%lu\n",
                 static_cast<unsigned long>(sizeof(FlowHot)), static_cast<unsigned long>(sizeof(FlowState)), static_cast<unsigned long>(sizeof(EvictionMessage)),
                 static_cast<unsigned long>(alignof(PaddedAtomicSizeT)), static_cast<unsigned long>(sizeof(PaddedAtomicSizeT)));
#endif
    if (numa_available() && numa_node >= 0) {
        int cpu_node = numa_node_of_cpu(config_.core_id);
        if (cpu_node != numa_node) {
            std::fprintf(stderr, "FATAL: thread CPU node %d != memory NUMA node %d\n", cpu_node, numa_node);
            std::abort();
        }
    }
    {
        const char* hp = "disabled";
        if (config_.use_huge_pages && table_) {
            int s = table_->huge_page_status();
            hp = (s == 1) ? "enabled" : (s == 2) ? "fallback" : "disabled";
        }
        std::fprintf(stderr, "Hugepages: %s. Page size used: %lu\n", hp, static_cast<unsigned long>(table_ ? table_->page_size_used() : 0u));
    }
    eviction_queue_ = std::make_unique<EvictionQueue>(config_.inference_queue_capacity > 0 ? config_.inference_queue_capacity : 4096);
    if (config_.capture_mode == CaptureMode::af_xdp) {
        capture_xdp_ = std::make_unique<PacketCaptureXdp>();
        capture_xdp_->set_metrics(&capture_metrics_);
        if (!capture_xdp_->init(config_.iface, config_.rx_queue_id, 2048, 4096)) {
            init_ok_.store(false, std::memory_order_release);
            inited_.store(true, std::memory_order_release);
            return;
        }
    } else {
        capture_ = std::make_unique<PacketCapture>();
        capture_->set_metrics(&capture_metrics_);
        if (!capture_->init(config_.iface, config_.block_size_kb, config_.block_nr, 2048, config_.fanout_id)) {
            init_ok_.store(false, std::memory_order_release);
            inited_.store(true, std::memory_order_release);
            return;
        }
    }
#else
    table_ = std::make_unique<FlowTable>(config_.max_flows_per_shard, config_.use_huge_pages, -1, config_.inference_queue_capacity > 0 ? config_.inference_queue_capacity : 4096);
    table_->set_metrics(&table_metrics_);
    table_->set_max_probe_callback(&WorkerThread::on_max_probe, this);
    {
        const char* hp = "disabled";
        if (config_.use_huge_pages && table_) {
            int s = table_->huge_page_status();
            hp = (s == 1) ? "enabled" : (s == 2) ? "fallback" : "disabled";
        }
        std::fprintf(stderr, "Hugepages: %s. Page size used: %lu\n", hp, static_cast<unsigned long>(table_ ? table_->page_size_used() : 0u));
    }
    eviction_queue_ = std::make_unique<EvictionQueue>(config_.inference_queue_capacity > 0 ? config_.inference_queue_capacity : 4096);
    capture_ = std::make_unique<PacketCapture>();
    capture_->set_metrics(&capture_metrics_);
    if (!capture_->init(config_.iface, config_.block_size_kb, config_.block_nr, 2048, config_.fanout_id)) {
        init_ok_.store(false, std::memory_order_release);
        inited_.store(true, std::memory_order_release);
        return;
    }
#endif
    init_ok_.store(true, std::memory_order_release);
    inited_.store(true, std::memory_order_release);

    const std::size_t max_evict_per_batch = 256;
    while (running_.load(std::memory_order_relaxed)) {
        batch_packets_ = 0;
        batch_flows_created_ = 0;
        batch_packets_sum_ = 0;
        auto t_hot0 = std::chrono::steady_clock::now();
        int n = config_.capture_mode == CaptureMode::af_xdp && capture_xdp_
            ? capture_xdp_->process_ring(config_.batch_timeout_ms, &WorkerThread::on_packet, this)
            : (capture_ ? capture_->process_ring(config_.batch_timeout_ms, &WorkerThread::on_packet, this) : 0);
        auto t_hot1 = std::chrono::steady_clock::now();
        uint64_t hot_ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t_hot1 - t_hot0).count());
        metrics_.worker_hotpath_ns.store(hot_ns, std::memory_order_relaxed);
        metrics_.packets_processed.fetch_add(batch_packets_, std::memory_order_relaxed);
        metrics_.flows_created.fetch_add(batch_flows_created_, std::memory_order_relaxed);
        metrics_.batch_packets_sum.fetch_add(batch_packets_sum_, std::memory_order_relaxed);
        metrics_.ring_drops.store(capture_metrics_.ring_packets_dropped.load(std::memory_order_relaxed), std::memory_order_relaxed);
        if (n > 0) {
            metrics_.batch_count.fetch_add(1, std::memory_order_relaxed);
            auto t_stall0 = std::chrono::steady_clock::now();
            table_->evict_idle_batch(last_ts_, config_.idle_evict_sec, max_evict_per_batch, &WorkerThread::on_evict, this);
            auto t_stall1 = std::chrono::steady_clock::now();
            uint64_t stall_ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t_stall1 - t_stall0).count());
            uint64_t ev_ns = stall_ns;
            metrics_.eviction_time_ns.store(ev_ns, std::memory_order_relaxed);
            metrics_.worker_stall_ns.store(stall_ns, std::memory_order_relaxed);
            uint64_t cur_max = metrics_.max_eviction_time_ns.load(std::memory_order_relaxed);
            while (ev_ns > cur_max && !metrics_.max_eviction_time_ns.compare_exchange_weak(cur_max, ev_ns, std::memory_order_relaxed)) {}
        }
        std::size_t free_states = table_->free_state_count();
        std::size_t state_cap = table_->state_capacity();
        if (free_states == 0) {
            std::fprintf(stderr, "WARNING: worker_id=%u free_state_count=0 (state exhaustion). Dropping new flows until evictions free slots.\n", config_.worker_id);
        }
        if (state_cap > 0 && free_states < state_cap / 20) {
            std::fprintf(stderr, "WARNING: worker_id=%u free_state_count=%lu below 5%% of state_capacity=%lu\n",
                         config_.worker_id, static_cast<unsigned long>(free_states), static_cast<unsigned long>(state_cap));
        }
    }
}

void WorkerThread::run_inference_loop() {
    EvictionMessage msg;
    float feats[NUM_FEATURES];
    while (running_.load(std::memory_order_relaxed)) {
        EvictionQueue* q = eviction_queue_.get();
        if (q && q->pop(&msg) && table_) {
            FlowState* state = table_->state_at(msg.state_index);
            if (state) {
                flow_state_compute_features(state, feats);
                if (inference_cb_) inference_cb_(&msg.key, feats);
                metrics_.inference_processed.fetch_add(1, std::memory_order_relaxed);
            }
            table_->release_state_index_safe(msg.state_index);
        } else {
#if defined(L1_NATIVE_HAS_STD_THREAD)
            std::this_thread::yield();
#endif
        }
    }
}

WorkerThread::WorkerThread(const WorkerConfig& config)
    : config_(config), impl_(std::make_unique<Impl>()) {
}

WorkerThread::~WorkerThread() {
    stop();
    join();
#if defined(L1_NATIVE_HAS_STD_THREAD)
    if (impl_ && impl_->inference_thread_.joinable()) impl_->inference_thread_.join();
#endif
}

bool WorkerThread::start() {
#if !defined(L1_NATIVE_HAS_STD_THREAD)
    (void)impl_;
    inited_.store(true, std::memory_order_release);
    init_ok_.store(false, std::memory_order_release);
    return false;
#else
    running_.store(true, std::memory_order_relaxed);
    impl_->thread_ = std::thread(&WorkerThread::run_loop, this);
    for (int i = 0; i < 5000; ++i) {
        if (inited_.load(std::memory_order_acquire)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    if (!inited_.load(std::memory_order_acquire)) return false;
    if (!init_ok_.load(std::memory_order_acquire)) return false;
    impl_->inference_thread_ = std::thread(&WorkerThread::run_inference_loop, this);
    return true;
#endif
}

void WorkerThread::stop() {
    running_.store(false, std::memory_order_relaxed);
    if (capture_xdp_) capture_xdp_->stop();
    if (capture_) capture_->stop();
}

void WorkerThread::join() {
#if defined(L1_NATIVE_HAS_STD_THREAD)
    if (impl_ && impl_->thread_.joinable()) impl_->thread_.join();
#endif
}

} // namespace l1_native
