#pragma once

#include <cstdint>
#include <atomic>
#include <chrono>
#include <string>

namespace sentinel {

/**
 * MetricsCollector - System-wide metrics and monitoring
 * 
 * Collects and aggregates metrics from all components
 */
class MetricsCollector {
public:
    struct Statistics {
        uint64_t flows_created = 0;
        uint64_t flows_evicted = 0;
        uint64_t ml_inferences = 0;
        uint64_t attacks_detected = 0;
        uint64_t sdn_rules_deployed = 0;
        uint64_t xdp_drops = 0;
        uint64_t avg_inference_us = 0;
        uint64_t uptime_seconds = 0;
    };
    
    MetricsCollector();
    
    // Record events
    void record_flow_created();
    void record_flow_evicted();
    void record_ml_inference(uint64_t latency_us);
    void record_attack_detected();
    void record_sdn_rule_deployed();
    void record_xdp_drop();
    
    // Get aggregated metrics
    Statistics get_statistics() const;
    void reset_statistics();
    void print_statistics() const;
    
private:
    struct AtomicStats {
        std::atomic<uint64_t> flows_created{0};
        std::atomic<uint64_t> flows_evicted{0};
        std::atomic<uint64_t> ml_inferences{0};
        std::atomic<uint64_t> total_inference_us{0};
        std::atomic<uint64_t> attacks_detected{0};
        std::atomic<uint64_t> sdn_rules_deployed{0};
        std::atomic<uint64_t> xdp_drops{0};
    };
    
    AtomicStats stats_;
    std::chrono::system_clock::time_point start_time_;
    
    std::string format_uptime(uint64_t seconds) const;
};

} // namespace sentinel
