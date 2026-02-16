#pragma once

#include <ml_engine/types.hpp>
#include <string>
#include <unordered_set>
#include <chrono>
#include <memory>

namespace ml_engine {

class EBPFController {
public:
    explicit EBPFController(const Config& config);
    ~EBPFController();
    
    // Initialize and open BPF map
    bool initialize();
    
    // Add IP to blacklist (ACTION_DROP)
    bool add_to_blacklist(uint32_t src_ip);
    
    // Remove IP from blacklist
    bool remove_from_blacklist(uint32_t src_ip);
    
    // Process verdict and update maps if needed
    void process_verdict(const Verdict& verdict);
    
    // Get metrics
    uint64_t blacklist_updates() const { return blacklist_updates_; }
    uint64_t blacklist_failures() const { return blacklist_failures_; }
    
    bool is_enabled() const { return enabled_; }
    bool is_initialized() const { return initialized_; }
    
private:
    Config config_;
    int map_fd_ = -1;
    bool enabled_ = false;
    bool initialized_ = false;
    
    uint64_t blacklist_updates_ = 0;
    uint64_t blacklist_failures_ = 0;
    
    // Rate limiting
    std::chrono::steady_clock::time_point rate_limit_window_start_;
    int updates_in_current_window_ = 0;
    
    // Track which IPs we've already blacklisted (avoid duplicate updates)
    std::unordered_set<uint32_t> blacklisted_ips_;
    
    bool check_rate_limit();
};

} // namespace ml_engine
