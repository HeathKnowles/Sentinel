#include <sdn_control/mitigation_cache.hpp>
#include <algorithm>
#include <vector>

namespace sdn_control {

MitigationCache::MitigationCache(const Config& config)
    : config_(config)
    , cache_hits_(0)
    , cache_misses_(0) {
}

MitigationCache::~MitigationCache() = default;

bool MitigationCache::is_expired(const CacheEntry& entry) const {
    auto now = std::chrono::steady_clock::now();
    return now >= entry.expires_at;
}

bool MitigationCache::is_mitigated(const FlowKey& key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto it = cache_.find(key);
    if (it == cache_.end()) {
        return false;
    }
    
    // Check if expired
    if (is_expired(it->second)) {
        return false;
    }
    
    return it->second.active;
}

void MitigationCache::add(const FlowKey& key, const MitigationDecision& decision,
                           const std::string& flow_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // Check cache size limit
    if (cache_.size() >= config_.max_cache_entries) {
        // Remove oldest expired entry
        cleanup_expired();
    }
    
    CacheEntry entry;
    entry.decision = decision;
    entry.expires_at = std::chrono::steady_clock::now() + 
                       std::chrono::seconds(decision.timeout_seconds);
    entry.repeat_count = 1;
    entry.active = true;
    entry.flow_id = flow_id;
    
    cache_[key] = entry;
}

void MitigationCache::remove(const FlowKey& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    cache_.erase(key);
}

bool MitigationCache::get(const FlowKey& key, CacheEntry& entry) const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto it = cache_.find(key);
    if (it == cache_.end()) {
        return false;
    }
    
    entry = it->second;
    return true;
}

void MitigationCache::increment_repeat_count(const FlowKey& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto it = cache_.find(key);
    if (it != cache_.end()) {
        it->second.repeat_count++;
    }
}

uint32_t MitigationCache::cleanup_expired() {
    // Note: Caller should hold mutex lock
    uint32_t removed = 0;
    
    auto it = cache_.begin();
    while (it != cache_.end()) {
        if (is_expired(it->second)) {
            it = cache_.erase(it);
            removed++;
        } else {
            ++it;
        }
    }
    
    return removed;
}

size_t MitigationCache::active_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    size_t count = 0;
    for (const auto& pair : cache_) {
        if (pair.second.active && !is_expired(pair.second)) {
            count++;
        }
    }
    return count;
}

std::vector<FlowKey> MitigationCache::get_expired_entries() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::vector<FlowKey> expired;
    for (const auto& pair : cache_) {
        if (is_expired(pair.second) && pair.second.active) {
            expired.push_back(pair.first);
        }
    }
    
    return expired;
}

} // namespace sdn_control
