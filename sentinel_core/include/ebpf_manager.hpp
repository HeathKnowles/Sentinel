#pragma once

#include <cstdint>
#include <string>
#include <memory>
#include <mutex>
#include <unordered_set>

namespace sentinel {

/**
 * EBPFManager - Manages XDP/eBPF programs and maps
 * 
 * Responsibilities:
 * - Load and attach XDP program to network interface
 * - Manage eBPF maps (blacklist, whitelist, rate limits)
 * - Update rules from ML verdicts
 * - Collect XDP statistics
 */
class EBPFManager {
public:
    struct Config {
        std::string interface;
        uint32_t syn_flood_threshold;
        uint32_t udp_flood_threshold;
        uint32_t icmp_flood_threshold;
    };
    
    struct Statistics {
        uint64_t total_dropped = 0;
        uint64_t syn_dropped = 0;
        uint64_t udp_dropped = 0;
        uint64_t icmp_dropped = 0;
    };
    
    explicit EBPFManager(const Config& config);
    ~EBPFManager();
    
    // Lifecycle
    bool load_and_attach();
    bool detach_and_unload();
    
    // Rule management
    bool add_to_blacklist(uint32_t ip_addr);
    bool remove_from_blacklist(uint32_t ip_addr);
    bool update_rate_limits();
    
    // Statistics
    Statistics get_statistics() const;
    size_t get_blacklist_size() const;
    
    bool is_loaded() const { return xdp_fd_ >= 0; }
    
private:
    Config config_;
    int xdp_fd_;
    int blacklist_fd_;
    int stats_fd_;
    
    mutable std::mutex blacklist_mutex_;
    std::unordered_set<uint32_t> blacklist_;
    
    bool open_pinned_maps();
};

} // namespace sentinel
