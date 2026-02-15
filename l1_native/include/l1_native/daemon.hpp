#pragma once

#include <l1_native/worker_thread.hpp>
#include <l1_native/metrics.hpp>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace l1_native {

struct DaemonConfig {
    const char* iface;
    std::size_t max_flows;
    double idle_evict_sec;
    unsigned int block_size_kb;
    unsigned int block_nr;
    int batch_timeout_ms;
    unsigned int num_threads;
    std::size_t inference_queue_capacity;
    bool use_huge_pages;
    CaptureMode capture_mode;
};

using InferenceCallback = std::function<void(const FlowKey* key, const float* features)>;

class Daemon {
public:
    explicit Daemon(const DaemonConfig& config);
    ~Daemon();
    Daemon(const Daemon&) = delete;
    Daemon& operator=(const Daemon&) = delete;

    bool start();
    void stop();
    void run();
    void set_inference_callback(InferenceCallback cb);
    std::size_t flow_count() const noexcept;
    const std::vector<std::unique_ptr<WorkerThread>>& workers() const noexcept { return workers_; }

private:
    DaemonConfig config_;
    std::vector<std::unique_ptr<WorkerThread>> workers_;
    InferenceCallback inference_cb_;
    std::atomic<bool> running_{false};
};

} // namespace l1_native
