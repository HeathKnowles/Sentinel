#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/flow_table.hpp>
#include <l1_native/packet_capture.hpp>
#include <l1_native/packet_capture_xdp.hpp>
#include <l1_native/eviction_queue.hpp>
#include <l1_native/metrics.hpp>

namespace l1_native {

using InferenceCallback = std::function<void(const FlowKey* key, const float* features)>;

enum class CaptureMode { af_packet = 0, af_xdp = 1 };

struct WorkerConfig {
    const char* iface;
    std::size_t max_flows_per_shard;
    double idle_evict_sec;
    unsigned int block_size_kb;
    unsigned int block_nr;
    int batch_timeout_ms;
    uint16_t fanout_id;
    unsigned int core_id;
    unsigned int worker_id;
    std::size_t inference_queue_capacity;
    bool use_huge_pages;
    CaptureMode capture_mode = CaptureMode::af_packet;
    unsigned int rx_queue_id = 0;
};

class WorkerThread {
public:
    explicit WorkerThread(const WorkerConfig& config);
    ~WorkerThread();

    WorkerThread(const WorkerThread&) = delete;
    WorkerThread& operator=(const WorkerThread&) = delete;

    bool start();
    void stop();
    void join();
    EvictionQueue* eviction_queue() noexcept { return eviction_queue_.get(); }
    WorkerMetrics* metrics() noexcept { return &metrics_; }
    std::size_t flow_count() const noexcept { return table_ ? table_->size() : 0; }
    void set_inference_callback(InferenceCallback cb) { inference_cb_ = std::move(cb); }
    bool inited() const noexcept { return inited_.load(std::memory_order_acquire); }
    bool init_ok() const noexcept { return init_ok_.load(std::memory_order_acquire); }

private:
    static void on_packet(void* ctx, const FlowKey* k, const PacketInfo* info);
    static void on_evict(void* ctx, const FlowKey* k, uint32_t state_index, EvictionReason reason);
    static void on_max_probe(void* ctx, uint32_t probe_len);
    void run_loop();
    void run_inference_loop();

    WorkerConfig config_;
    std::unique_ptr<PacketCapture> capture_;
    std::unique_ptr<PacketCaptureXdp> capture_xdp_;
    std::unique_ptr<FlowTable> table_;
    std::unique_ptr<EvictionQueue> eviction_queue_;
    WorkerMetrics metrics_;
    uint64_t batch_packets_{0};
    uint64_t batch_flows_created_{0};
    uint64_t batch_packets_sum_{0};
    CaptureMetrics capture_metrics_;
    FlowTableMetrics table_metrics_;
    std::atomic<bool> running_{false};
    std::atomic<bool> inited_{false};
    std::atomic<bool> init_ok_{false};
    struct Impl;
    std::unique_ptr<Impl> impl_;
    double last_ts_{0.0};
    InferenceCallback inference_cb_;
};

unsigned int detect_rx_queue_count(const char* iface);

} // namespace l1_native
