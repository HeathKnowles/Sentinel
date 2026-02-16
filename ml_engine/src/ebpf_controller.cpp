#include <ml_engine/ebpf_controller.hpp>
#include <iostream>
#include <cstring>

#ifdef HAVE_LIBBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace ml_engine {

// BPF map structures (matching proxy/xdp_flood_filter.h)
#define ACTION_PASS 0
#define ACTION_DROP 1

struct ip_rule {
    uint32_t ip_addr;
    uint32_t action;
    uint64_t hits;
    uint64_t last_seen;
} __attribute__((packed));

EBPFController::EBPFController(const Config& config) 
    : config_(config), enabled_(config.enable_ebpf) {
    rate_limit_window_start_ = std::chrono::steady_clock::now();
}

EBPFController::~EBPFController() {
#ifdef HAVE_LIBBPF
    if (map_fd_ >= 0) {
        close(map_fd_);
    }
#endif
}

bool EBPFController::initialize() {
    if (!enabled_) {
        std::cout << "eBPF integration disabled in config" << std::endl;
        return true;
    }
    
#ifdef HAVE_LIBBPF
    // Try to open the BPF map
    map_fd_ = bpf_obj_get(config_.bpf_map_path.c_str());
    
    if (map_fd_ < 0) {
        std::cerr << "Warning: Could not open BPF map: " << config_.bpf_map_path << std::endl;
        std::cerr << "         Error: " << strerror(errno) << std::endl;
        std::cerr << "         eBPF integration will be disabled (log-only mode)" << std::endl;
        std::cerr << "         Make sure proxy/XDP filter is loaded first" << std::endl;
        enabled_ = false;
        initialized_ = true;  // Still mark as initialized (graceful degradation)
        return true;
    }
    
    std::cout << "eBPF controller initialized" << std::endl;
    std::cout << "  Map: " << config_.bpf_map_path << std::endl;
    std::cout << "  Rate limit: " << config_.max_blacklist_updates_per_sec << " updates/sec" << std::endl;
    initialized_ = true;
    return true;
#else
    std::cerr << "Warning: libbpf not available. eBPF integration disabled." << std::endl;
    std::cerr << "         Running in log-only mode." << std::endl;
    enabled_ = false;
    initialized_ = true;
    return true;
#endif
}

bool EBPFController::check_rate_limit() {
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - rate_limit_window_start_).count();
    
    if (elapsed >= 1) {
        // Reset window
        rate_limit_window_start_ = now;
        updates_in_current_window_ = 0;
    }
    
    if (updates_in_current_window_ >= config_.max_blacklist_updates_per_sec) {
        return false;  // Rate limit exceeded
    }
    
    updates_in_current_window_++;
    return true;
}

bool EBPFController::add_to_blacklist(uint32_t src_ip) {
    if (!enabled_ || map_fd_ < 0) {
        return false;
    }
    
    // Check if already blacklisted (avoid duplicate updates)
    if (blacklisted_ips_.count(src_ip) > 0) {
        return true;  // Already in blacklist
    }
    
    // Check rate limit
    if (!check_rate_limit()) {
        blacklist_failures_++;
        if (blacklist_failures_ % 100 == 1) {  // Log every 100th failure
            std::cerr << "Warning: Blacklist update rate limit exceeded" << std::endl;
        }
        return false;
    }
    
#ifdef HAVE_LIBBPF
    ip_rule rule;
    rule.ip_addr = src_ip;
    rule.action = ACTION_DROP;
    rule.hits = 0;
    auto now = std::chrono::system_clock::now();
    rule.last_seen = std::chrono::duration_cast<std::chrono::nanoseconds>(
        now.time_since_epoch()).count();
    
    uint32_t key = src_ip;  // Map key is the IP address
    int ret = bpf_map_update_elem(map_fd_, &key, &rule, BPF_ANY);
    
    if (ret != 0) {
        std::cerr << "Failed to update BPF map for IP: " << strerror(errno) << std::endl;
        blacklist_failures_++;
        return false;
    }
    
    blacklisted_ips_.insert(src_ip);
    blacklist_updates_++;
    return true;
#else
    (void)src_ip;
    return false;
#endif
}

bool EBPFController::remove_from_blacklist(uint32_t src_ip) {
    if (!enabled_ || map_fd_ < 0) {
        return false;
    }
    
#ifdef HAVE_LIBBPF
    uint32_t key = src_ip;
    int ret = bpf_map_delete_elem(map_fd_, &key);
    
    if (ret != 0 && errno != ENOENT) {  // ENOENT is OK (already removed)
        std::cerr << "Failed to remove from BPF map: " << strerror(errno) << std::endl;
        return false;
    }
    
    blacklisted_ips_.erase(src_ip);
    return true;
#else
    (void)src_ip;
    return false;
#endif
}

void EBPFController::process_verdict(const Verdict& verdict) {
    if (verdict.is_malicious && verdict.confidence >= config_.confidence_threshold) {
        if (enabled_) {
            bool success = add_to_blacklist(verdict.src_ip);
            if (success && config_.log_level >= 1) {
                std::cout << "[BLACKLIST] Added " << verdict.src_ip_str() 
                          << " (confidence: " << verdict.confidence << ")" << std::endl;
            }
        }
    }
}

} // namespace ml_engine
