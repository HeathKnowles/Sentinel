#include <l1_native/metrics.hpp>
#include <l1_native/flow_table.hpp>
#include <l1_native/feature_compute.hpp>

namespace l1_native {

void snapshot_metrics(const CaptureMetrics* cap, const FlowTableMetrics* ft,
                      const PerformanceMetrics* perf, uint64_t interval_sec,
                      std::size_t flowtable_capacity, std::size_t flowtable_size,
                      MetricsSnapshot* out) {
    if (!out) return;
    out->ring_packets_total = cap ? cap->ring_packets_total.load(std::memory_order_relaxed) : 0;
    out->ring_packets_processed = cap ? cap->ring_packets_processed.load(std::memory_order_relaxed) : 0;
    out->ring_packets_dropped = cap ? cap->ring_packets_dropped.load(std::memory_order_relaxed) : 0;
    out->active_flows = ft ? ft->active_flows.load(std::memory_order_relaxed) : flowtable_size;
    out->evictions_total = ft ? ft->evictions_total.load(std::memory_order_relaxed) : 0;
    out->evictions_idle = ft ? ft->evictions_idle.load(std::memory_order_relaxed) : 0;
    out->evictions_capacity = ft ? ft->evictions_capacity.load(std::memory_order_relaxed) : 0;
    out->peak_state_count = ft ? ft->peak_state_count.load(std::memory_order_relaxed) : 0;
    if (interval_sec > 0) {
        out->packets_per_second = perf ? (perf->packets_last_interval.load(std::memory_order_relaxed) / interval_sec) : 0;
        out->flows_per_second = perf ? (perf->flows_evicted_last_interval.load(std::memory_order_relaxed) / interval_sec) : 0;
    } else {
        out->packets_per_second = 0;
        out->flows_per_second = 0;
    }
    uint64_t bc = perf ? perf->batch_count.load(std::memory_order_relaxed) : 0;
    uint64_t bps = perf ? perf->batch_packets_sum.load(std::memory_order_relaxed) : 0;
    out->average_batch_size = (bc > 0) ? static_cast<double>(bps) / static_cast<double>(bc) : 0.0;
    out->flowtable_memory_bytes = flowtable_capacity * sizeof(FlowHot)
        + flowtable_capacity * sizeof(FlowState)
        + flowtable_capacity * sizeof(uint32_t);
}

} // namespace l1_native
