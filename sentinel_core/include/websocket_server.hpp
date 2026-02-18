#pragma once

#include <string>
#include <memory>
#include <functional>
#include <vector>
#include <mutex>
#include <chrono>
#include <atomic>
#include <set>

namespace sentinel {

// Activity log entry
struct ActivityLog {
    enum class Action {
        BLOCK,
        RATE_LIMIT,
        MONITOR,
        WHITELIST
    };
    
    std::chrono::system_clock::time_point timestamp;
    Action action;
    uint32_t target_ip;
    std::string target_cidr;
    std::string reason;
    uint64_t request_count;
    int duration_seconds;
    int rate_limit;
};

// Real-time metrics snapshot
struct MetricsSnapshot {
    // Traffic metrics
    uint64_t packets_per_second;
    uint64_t bytes_per_second;
    uint64_t total_packets;
    uint64_t total_bytes;
    
    // Connection metrics
    uint64_t active_flows;
    uint64_t flows_created;
    uint64_t flows_evicted;
    
    // Protocol distribution
    uint64_t tcp_count;
    uint64_t udp_count;
    uint64_t icmp_count;
    uint64_t other_count;
    
    // ML metrics
    uint64_t ml_inferences;
    uint64_t attacks_detected;
    double avg_inference_latency_ms;
    
    // Mitigation metrics
    uint64_t blocked_ips;
    uint64_t rate_limited_ips;
    uint64_t monitored_ips;
    uint64_t whitelisted_ips;
    
    // System metrics
    uint64_t uptime_seconds;
    double cpu_usage_percent;
    uint64_t memory_usage_mb;
};

// Top source IP entry
struct TopSourceIP {
    uint32_t ip;
    uint64_t packet_count;
    uint64_t byte_count;
    bool is_malicious;
};

// Feature importance for ML
struct FeatureImportance {
    std::string feature_name;
    double importance_score;
};

class WebSocketServer {
public:
    WebSocketServer(int port = 9001);
    ~WebSocketServer();
    
    // Start/stop server
    bool start();
    void stop();
    
    // Update metrics (called by sentinel core)
    void update_metrics(const MetricsSnapshot& metrics);
    void add_activity_log(const ActivityLog& log);
    void update_top_sources(const std::vector<TopSourceIP>& sources);
    void update_feature_importance(const std::vector<FeatureImportance>& features);
    
    // Track mitigation lists
    void add_blocked_ip(uint32_t ip, const std::string& reason);
    void add_rate_limited_ip(uint32_t ip, int rate_limit, const std::string& reason);
    void add_monitored_ip(uint32_t ip, const std::string& reason);
    void add_whitelisted_ip(uint32_t ip, const std::string& reason);
    
    // Remove from lists
    void remove_blocked_ip(uint32_t ip);
    void remove_rate_limited_ip(uint32_t ip);
    void remove_monitored_ip(uint32_t ip);
    void remove_whitelisted_ip(uint32_t ip);
    
    bool is_running() const { return running_.load(); }
    
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    
    int port_;
    std::atomic<bool> running_{false};
    std::chrono::system_clock::time_point start_time_;
    
    // Metrics storage
    std::mutex metrics_mutex_;
    MetricsSnapshot current_metrics_;
    MetricsSnapshot previous_metrics_;
    std::chrono::steady_clock::time_point last_update_;
    
    // Activity logs (keep last 100)
    std::mutex logs_mutex_;
    std::vector<ActivityLog> activity_logs_;
    static constexpr size_t MAX_LOGS = 100;
    
    // Top sources
    std::mutex sources_mutex_;
    std::vector<TopSourceIP> top_sources_;
    
    // Feature importance
    std::mutex features_mutex_;
    std::vector<FeatureImportance> feature_importance_;
    
    // Mitigation lists
    struct IPListEntry {
        uint32_t ip;
        std::string cidr;
        std::string reason;
        std::chrono::system_clock::time_point added_time;
        int rate_limit;  // for rate limited IPs
    };
    
    std::mutex blocked_mutex_;
    std::vector<IPListEntry> blocked_ips_;
    
    std::mutex rate_limited_mutex_;
    std::vector<IPListEntry> rate_limited_ips_;
    
    std::mutex monitored_mutex_;
    std::vector<IPListEntry> monitored_ips_;
    
    std::mutex whitelisted_mutex_;
    std::vector<IPListEntry> whitelisted_ips_;
    
    // Helper methods
    std::string serialize_metrics_json();
    std::string serialize_activity_logs_json();
    std::string serialize_top_sources_json();
    std::string serialize_feature_importance_json();
    std::string serialize_blocked_ips_json();
    std::string serialize_rate_limited_ips_json();
    std::string serialize_monitored_ips_json();
    std::string serialize_whitelisted_ips_json();
    std::string serialize_protocol_distribution_json();
    std::string ip_to_string(uint32_t ip);
    std::string format_timestamp(const std::chrono::system_clock::time_point& tp);
    
    void broadcast_message(const std::string& message);
    void run_server();
};

} // namespace sentinel
