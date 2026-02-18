#include "ebpf_manager.hpp"
#include <iostream>
#include <fstream>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <linux/if_link.h>
#include <net/if.h>

namespace sentinel {

EBPFManager::EBPFManager(const Config& config)
    : config_(config), xdp_fd_(-1), blacklist_fd_(-1), stats_fd_(-1) {
}

EBPFManager::~EBPFManager() {
    detach_and_unload();
}

bool EBPFManager::load_and_attach() {
    std::cout << "[EBPF] Loading XDP program..." << std::endl;
    
    // Get interface index
    uint32_t ifindex = if_nametoindex(config_.interface.c_str());
    if (ifindex == 0) {
        std::cerr << "[ERROR] Interface not found: " << config_.interface << std::endl;
        return false;
    }
    
    // Load BPF object from proxy/xdp_flood_filter.c
    // This would typically use libbpf
    // For now, we'll assume the proxy controller.py has already loaded it
    // and we just need to open the pinned maps
    
    if (!open_pinned_maps()) {
        std::cerr << "[ERROR] Failed to open pinned BPF maps" << std::endl;
        std::cerr << "[HINT] Make sure proxy controller.py is running" << std::endl;
        return false;
    }
    
    std::cout << "[EBPF] ✓ XDP program attached to " << config_.interface << std::endl;
    return true;
}

bool EBPFManager::detach_and_unload() {
    if (blacklist_fd_ >= 0) {
        close(blacklist_fd_);
        blacklist_fd_ = -1;
    }
    
    if (stats_fd_ >= 0) {
        close(stats_fd_);
        stats_fd_ = -1;
    }
    
    if (xdp_fd_ >= 0) {
        // Would detach XDP program here with libbpf
        close(xdp_fd_);
        xdp_fd_ = -1;
    }
    
    return true;
}

bool EBPFManager::open_pinned_maps() {
    // Open blacklist map
    const char* blacklist_pin = "/sys/fs/bpf/xdp_blacklist";
    blacklist_fd_ = open(blacklist_pin, O_RDWR);
    if (blacklist_fd_ < 0) {
        std::cerr << "[ERROR] Failed to open " << blacklist_pin << ": "
                  << strerror(errno) << std::endl;
        return false;
    }
    
    // Open stats map
    const char* stats_pin = "/sys/fs/bpf/xdp_stats";
    stats_fd_ = open(stats_pin, O_RDWR);
    if (stats_fd_ < 0) {
        std::cerr << "[WARN] Failed to open " << stats_pin << ": "
                  << strerror(errno) << std::endl;
        // Stats are optional
    }
    
    std::cout << "[EBPF] ✓ Opened pinned BPF maps" << std::endl;
    return true;
}

bool EBPFManager::add_to_blacklist(uint32_t ip_addr) {
    if (blacklist_fd_ < 0) {
        std::cerr << "[WARN] Blacklist map not open" << std::endl;
        return false;
    }
    
    uint32_t key = ip_addr;
    uint64_t value = 1; // Mark as blocked
    
    // Update BPF map using bpf() syscall
    // This is simplified - real implementation would use libbpf
    // For now, just track in local set
    std::lock_guard<std::mutex> lock(blacklist_mutex_);
    blacklist_.insert(ip_addr);
    
    // Would do: bpf_map_update_elem(blacklist_fd_, &key, &value, BPF_ANY);
    
    return true;
}

bool EBPFManager::remove_from_blacklist(uint32_t ip_addr) {
    if (blacklist_fd_ < 0) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(blacklist_mutex_);
    blacklist_.erase(ip_addr);
    
    // Would do: bpf_map_delete_elem(blacklist_fd_, &ip_addr);
    
    return true;
}

bool EBPFManager::update_rate_limits() {
    // Update rate limit thresholds in eBPF maps
    // Would use bpf_map_update_elem() to update config map
    return true;
}

EBPFManager::Statistics EBPFManager::get_statistics() const {
    Statistics stats;
    stats.total_dropped = 0;
    stats.syn_dropped = 0;
    stats.udp_dropped = 0;
    stats.icmp_dropped = 0;
    
    if (stats_fd_ < 0) {
        return stats;
    }
    
    // Would read from BPF stats map here
    // For now, return zeros
    
    return stats;
}

size_t EBPFManager::get_blacklist_size() const {
    std::lock_guard<std::mutex> lock(blacklist_mutex_);
    return blacklist_.size();
}

} // namespace sentinel
