#pragma once

#include <functional>
#include <memory>
#include <atomic>
#include <thread>
#include <mutex>
#include <chrono>

// Forward declare l1_native types
namespace l1_native {
    class Daemon;
    struct FlowKey;
}

namespace sentinel {

/**
 * FlowRecord - Complete flow information with features
 */
struct FlowRecord {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    float features[20];
    uint64_t timestamp_us;
};

using FlowCallback = std::function<void(const FlowRecord&)>;

/**
 * PacketProcessor - Wrapper around l1_native daemon
 * 
 * Responsibilities:
 * - Capture packets from network interface
 * - Aggregate into flows (5-tuple)
 * - Extract 20 statistical features
 * - Call callback with complete flow records
 */
class PacketProcessor {
public:
    struct Config {
        std::string interface;
        size_t max_flows;
        double idle_evict_sec;
        unsigned int num_threads;
        bool use_huge_pages;
    };
    
    struct Statistics {
        uint64_t flows_total = 0;
        uint64_t flows_active = 0;
        uint64_t flows_evicted = 0;
        uint64_t packets_captured = 0;
    };
    
    explicit PacketProcessor(const Config& config);
    ~PacketProcessor();
    
    // Set callback for flow updates
    void set_flow_callback(FlowCallback callback);
    
    // Lifecycle
    bool start();
    void stop();
    bool is_running() const { return running_.load(); }
    
    // Statistics
    Statistics get_statistics() const;
    
private:
    Config config_;
    std::atomic<bool> running_{false};
    FlowCallback flow_callback_;
    std::mutex callback_mutex_;
    
    // Actual l1_native daemon
    l1_native::Daemon* daemon_;
    
    std::thread capture_thread_;
    void handle_inference(const l1_native::FlowKey* key, const float* features);
    
    Statistics stats_;
};

} // namespace sentinel
