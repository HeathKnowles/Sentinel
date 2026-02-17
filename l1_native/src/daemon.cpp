#include <l1_native/daemon.hpp>
#include <l1_native/spsc_queue.hpp>

namespace l1_native {

Daemon::Daemon(const DaemonConfig& config)
    : config_(config) {
    unsigned int n = config_.num_threads;
    if (n == 0) {
        n = detect_rx_queue_count(config_.iface);
        if (n == 0) n = 1;
    }
    std::size_t flows_per_shard = config_.max_flows / static_cast<std::size_t>(n);
    if (flows_per_shard == 0) flows_per_shard = config_.max_flows;
    // Only use fanout for multi-threaded capture
    const uint16_t fanout_id = (n > 1) ? 1 : 0;
    workers_.reserve(n);
    for (unsigned int i = 0; i < n; ++i) {
        WorkerConfig wc;
        wc.iface = config_.iface;
        wc.max_flows_per_shard = flows_per_shard;
        wc.idle_evict_sec = config_.idle_evict_sec;
        wc.block_size_kb = config_.block_size_kb;
        wc.block_nr = config_.block_nr;
        wc.batch_timeout_ms = config_.batch_timeout_ms;
        wc.fanout_id = fanout_id;
        wc.core_id = i;
        wc.worker_id = i;
        wc.inference_queue_capacity = config_.inference_queue_capacity;
        wc.use_huge_pages = config_.use_huge_pages;
        wc.capture_mode = config_.capture_mode;
        wc.rx_queue_id = i;
        workers_.push_back(std::make_unique<WorkerThread>(wc));
    }
}

void Daemon::set_inference_callback(InferenceCallback cb) {
    inference_cb_ = std::move(cb);
    for (auto& w : workers_) w->set_inference_callback(inference_cb_);
}

Daemon::~Daemon() {
    stop();
}

bool Daemon::start() {
    for (auto& w : workers_) w->set_inference_callback(inference_cb_);
    running_.store(true, std::memory_order_relaxed);
    for (auto& w : workers_) {
        if (!w->start()) return false;
    }
    return true;
}

void Daemon::stop() {
    running_.store(false, std::memory_order_relaxed);
    for (auto& w : workers_) w->stop();
    for (auto& w : workers_) w->join();
}

std::size_t Daemon::flow_count() const noexcept {
    std::size_t n = 0;
    for (const auto& w : workers_) n += w->flow_count();
    return n;
}

void Daemon::run() {
}

} // namespace l1_native
