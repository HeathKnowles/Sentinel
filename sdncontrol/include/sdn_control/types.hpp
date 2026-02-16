#pragma once

#include <cstdint>
#include <string>
#include <chrono>

namespace sdn_control {

// Verdict from ML engine (matches ml_engine format)
struct Verdict {
    uint32_t src_ip;           // Host byte order
    uint32_t dst_ip;           // Host byte order
    uint16_t src_port;         // Host byte order
    uint16_t dst_port;         // Host byte order
    uint8_t  protocol;
    bool     is_malicious;
    float    confidence;
    int64_t  timestamp_us;
    int64_t  inference_latency_us;
    
    std::string src_ip_str() const;
    std::string dst_ip_str() const;
    std::string protocol_str() const;
};

// Flow rule identifier (5-tuple)
struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    
    bool operator==(const FlowKey& other) const;
    bool operator<(const FlowKey& other) const;
    std::string to_string() const;
    
    static FlowKey from_verdict(const Verdict& v);
};

// Mitigation action type
enum class MitigationAction {
    NONE = 0,
    RATE_LIMIT = 1,
    BLOCK_FLOW = 2,
    BLOCK_SOURCE_IP = 3,
    REDIRECT = 4
};

std::string to_string(MitigationAction action);

// Mitigation policy decision
struct MitigationDecision {
    FlowKey flow_key;
    MitigationAction action;
    uint32_t priority;
    uint32_t timeout_seconds;
    uint64_t rate_limit_kbps;  // For RATE_LIMIT action
    std::string redirect_url;   // For REDIRECT action
    float confidence;
    std::chrono::steady_clock::time_point created_at;
};

// Configuration
struct Config {
    // OpenDaylight settings
    std::string odl_host = "localhost";
    uint16_t odl_port = 8181;
    std::string odl_username = "admin";
    std::string odl_password = "admin";
    std::string odl_topology = "flow:1";  // Default switch
    
    // Policy thresholds
    float block_threshold = 0.9f;          // Confidence to block
    float rate_limit_threshold = 0.75f;    // Confidence to rate limit
    uint32_t max_flows_per_ip = 100;       // Max concurrent flows per IP
    
    // Timeout settings
    uint32_t min_timeout_sec = 60;         // Minimum mitigation timeout
    uint32_t max_timeout_sec = 3600;       // Maximum mitigation timeout
    uint32_t default_timeout_sec = 300;    // Default timeout
    
    // Adaptive timeout parameters
    float timeout_increase_factor = 1.5f;  // Multiply on repeated attacks
    float timeout_decrease_factor = 0.8f;  // Multiply on false positives
    uint32_t repeat_attack_window_sec = 600;  // Window to detect repeats
    
    // Cache settings
    uint32_t max_cache_entries = 100000;
    uint32_t cache_cleanup_interval_sec = 60;
    
    // Rate limiting
    uint32_t rate_limit_default_kbps = 1000;
    
    // Logging
    std::string log_path = "sdncontrol/logs/decisions.jsonl";
    bool enable_logging = true;
    int log_level = 1;  // 0=error, 1=info, 2=debug
};

// Statistics
struct Statistics {
    uint64_t total_verdicts = 0;
    uint64_t malicious_verdicts = 0;
    uint64_t benign_verdicts = 0;
    uint64_t rules_installed = 0;
    uint64_t rules_failed = 0;
    uint64_t rules_active = 0;
    uint64_t rules_expired = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
    int64_t total_odl_latency_us = 0;
    
    double malicious_rate() const {
        return total_verdicts > 0 ? 
            static_cast<double>(malicious_verdicts) / total_verdicts : 0.0;
    }
    
    double success_rate() const {
        uint64_t total = rules_installed + rules_failed;
        return total > 0 ? 
            static_cast<double>(rules_installed) / total : 0.0;
    }
    
    double avg_odl_latency_ms() const {
        return rules_installed > 0 ?
            static_cast<double>(total_odl_latency_us) / (rules_installed * 1000.0) : 0.0;
    }
};

} // namespace sdn_control
