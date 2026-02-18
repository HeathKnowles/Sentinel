#include "metrics_collector.hpp"
#include <iostream>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace sentinel {

MetricsCollector::MetricsCollector() {
    start_time_ = std::chrono::system_clock::now();
}

void MetricsCollector::record_flow_created() {
    stats_.flows_created.fetch_add(1, std::memory_order_relaxed);
}

void MetricsCollector::record_flow_evicted() {
    stats_.flows_evicted.fetch_add(1, std::memory_order_relaxed);
}

void MetricsCollector::record_ml_inference(uint64_t latency_us) {
    stats_.ml_inferences.fetch_add(1, std::memory_order_relaxed);
    stats_.total_inference_us.fetch_add(latency_us, std::memory_order_relaxed);
}

void MetricsCollector::record_attack_detected() {
    stats_.attacks_detected.fetch_add(1, std::memory_order_relaxed);
}

void MetricsCollector::record_sdn_rule_deployed() {
    stats_.sdn_rules_deployed.fetch_add(1, std::memory_order_relaxed);
}

void MetricsCollector::record_xdp_drop() {
    stats_.xdp_drops.fetch_add(1, std::memory_order_relaxed);
}

MetricsCollector::Statistics MetricsCollector::get_statistics() const {
    Statistics stats;
    stats.flows_created = stats_.flows_created.load(std::memory_order_relaxed);
    stats.flows_evicted = stats_.flows_evicted.load(std::memory_order_relaxed);
    stats.ml_inferences = stats_.ml_inferences.load(std::memory_order_relaxed);
    stats.attacks_detected = stats_.attacks_detected.load(std::memory_order_relaxed);
    stats.sdn_rules_deployed = stats_.sdn_rules_deployed.load(std::memory_order_relaxed);
    stats.xdp_drops = stats_.xdp_drops.load(std::memory_order_relaxed);
    
    uint64_t total_us = stats_.total_inference_us.load(std::memory_order_relaxed);
    stats.avg_inference_us = stats.ml_inferences > 0 ? 
        (total_us / stats.ml_inferences) : 0;
    
    auto now = std::chrono::system_clock::now();
    stats.uptime_seconds = std::chrono::duration_cast<std::chrono::seconds>(
        now - start_time_).count();
    
    return stats;
}

void MetricsCollector::reset_statistics() {
    stats_.flows_created.store(0, std::memory_order_relaxed);
    stats_.flows_evicted.store(0, std::memory_order_relaxed);
    stats_.ml_inferences.store(0, std::memory_order_relaxed);
    stats_.total_inference_us.store(0, std::memory_order_relaxed);
    stats_.attacks_detected.store(0, std::memory_order_relaxed);
    stats_.sdn_rules_deployed.store(0, std::memory_order_relaxed);
    stats_.xdp_drops.store(0, std::memory_order_relaxed);
    
    start_time_ = std::chrono::system_clock::now();
}

std::string MetricsCollector::format_uptime(uint64_t seconds) const {
    uint64_t days = seconds / 86400;
    uint64_t hours = (seconds % 86400) / 3600;
    uint64_t minutes = (seconds % 3600) / 60;
    uint64_t secs = seconds % 60;
    
    std::ostringstream oss;
    if (days > 0) {
        oss << days << "d ";
    }
    if (hours > 0 || days > 0) {
        oss << hours << "h ";
    }
    if (minutes > 0 || hours > 0 || days > 0) {
        oss << minutes << "m ";
    }
    oss << secs << "s";
    
    return oss.str();
}

void MetricsCollector::print_statistics() const {
    auto stats = get_statistics();
    
    std::cout << "════════════════ Metrics ════════════════" << std::endl;
    std::cout << "Uptime:               " << format_uptime(stats.uptime_seconds) << std::endl;
    std::cout << "Flows created:        " << stats.flows_created << std::endl;
    std::cout << "  Evicted:            " << stats.flows_evicted << std::endl;
    std::cout << "ML inferences:        " << stats.ml_inferences << std::endl;
    std::cout << "  Avg latency:        " << stats.avg_inference_us << " μs" << std::endl;
    std::cout << "Attacks detected:     " << stats.attacks_detected << std::endl;
    std::cout << "SDN rules deployed:   " << stats.sdn_rules_deployed << std::endl;
    std::cout << "XDP drops:            " << stats.xdp_drops << std::endl;
    std::cout << "════════════════════════════════════════" << std::endl;
}

} // namespace sentinel
