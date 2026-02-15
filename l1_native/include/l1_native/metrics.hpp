#pragma once

#include <cstddef>
#include <cstdint>
#include <atomic>

namespace l1_native {

struct CaptureMetrics {
    std::atomic<uint64_t> ring_packets_total{0};
    std::atomic<uint64_t> ring_packets_processed{0};
    std::atomic<uint64_t> ring_packets_dropped{0};
};

struct FlowTableMetrics {
    std::atomic<uint64_t> active_flows{0};
    std::atomic<uint64_t> evictions_total{0};
    std::atomic<uint64_t> evictions_idle{0};
    std::atomic<uint64_t> evictions_capacity{0};
    std::atomic<uint64_t> peak_state_count{0};
};

struct PerformanceMetrics {
    std::atomic<uint64_t> packets_last_interval{0};
    std::atomic<uint64_t> flows_evicted_last_interval{0};
    std::atomic<uint64_t> batch_count{0};
    std::atomic<uint64_t> batch_packets_sum{0};
};

struct WorkerMetrics {
    std::atomic<uint64_t> packets_processed{0};
    std::atomic<uint64_t> flows_created{0};
    std::atomic<uint64_t> evictions_idle{0};
    std::atomic<uint64_t> evictions_capacity{0};
    std::atomic<uint64_t> queue_drops{0};
    std::atomic<uint64_t> ring_drops{0};
    std::atomic<uint64_t> batch_packets_sum{0};
    std::atomic<uint64_t> batch_count{0};
    std::atomic<uint32_t> max_probe_length{0};
    std::atomic<uint64_t> inference_processed{0};
    std::atomic<uint64_t> inference_dropped{0};
    std::atomic<uint64_t> max_queue_depth{0};
    std::atomic<uint64_t> eviction_time_ns{0};
    std::atomic<uint64_t> max_eviction_time_ns{0};
    std::atomic<uint64_t> worker_hotpath_ns{0};
    std::atomic<uint64_t> worker_stall_ns{0};
    std::atomic<uint64_t> eviction_push_fail_releases{0};
};

struct MetricsSnapshot {
    uint64_t ring_packets_total;
    uint64_t ring_packets_processed;
    uint64_t ring_packets_dropped;
    uint64_t active_flows;
    uint64_t evictions_total;
    uint64_t evictions_idle;
    uint64_t evictions_capacity;
    uint64_t packets_per_second;
    uint64_t flows_per_second;
    double average_batch_size;
    uint64_t flowtable_memory_bytes;
    uint64_t peak_state_count;
};

void snapshot_metrics(const CaptureMetrics* cap, const FlowTableMetrics* ft,
                      const PerformanceMetrics* perf, uint64_t interval_sec,
                      std::size_t flowtable_capacity, std::size_t flowtable_size,
                      MetricsSnapshot* out);

} // namespace l1_native
