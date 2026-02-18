#pragma once

#include <sdn_control/types.hpp>
#include <map>
#include <unordered_map>
#include <vector>
#include <chrono>
#include <mutex>

namespace sdn_control {

// Cache entry for active mitigations
struct CacheEntry {
    MitigationDecision decision;
    std::chrono::steady_clock::time_point expires_at;
    uint32_t repeat_count;
    bool active;
    std::string flow_id;
};

// Cache for tracking active mitigation rules
class MitigationCache {
public:
    explicit MitigationCache(const Config& config);
    ~MitigationCache();
    
    // Check if flow is already mitigated
    bool is_mitigated(const FlowKey& key) const;
    
    // Add mitigation to cache
    void add(const FlowKey& key, const MitigationDecision& decision, 
             const std::string& flow_id);
    
    // Remove mitigation from cache
    void remove(const FlowKey& key);
    
    // Get mitigation entry
    bool get(const FlowKey& key, CacheEntry& entry) const;
    
    // Update repeat count
    void increment_repeat_count(const FlowKey& key);
    
    // Cleanup expired entries
    uint32_t cleanup_expired();
    
    // Get active count
    size_t active_count() const;
    
    // Get all expired entries
    std::vector<FlowKey> get_expired_entries();
    
    // Statistics
    uint64_t hits() const { return cache_hits_; }
    uint64_t misses() const { return cache_misses_; }
    
private:
    Config config_;
    mutable std::mutex mutex_;
    std::map<FlowKey, CacheEntry> cache_;
    
    uint64_t cache_hits_;
    uint64_t cache_misses_;
    
    bool is_expired(const CacheEntry& entry) const;
};

} // namespace sdn_control
