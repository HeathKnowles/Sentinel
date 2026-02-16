#pragma once

#include <sdn_control/types.hpp>
#include <map>
#include <chrono>

namespace sdn_control {

// Attack history for adaptive timeout calculation
struct AttackHistory {
    uint32_t attack_count;
    std::chrono::steady_clock::time_point last_attack;
    std::chrono::steady_clock::time_point first_attack;
    uint32_t current_timeout_sec;
    float avg_confidence;
};

// Adaptive timeout calculator based on attack patterns
class AdaptiveTimeout {
public:
    explicit AdaptiveTimeout(const Config& config);
    ~AdaptiveTimeout();
    
    // Calculate timeout for a flow based on history
    uint32_t calculate_timeout(const FlowKey& key, const Verdict& verdict);
    
    // Record attack for flow
    void record_attack(const FlowKey& key, float confidence);
    
    // Record false positive (decrease timeout for this source)
    void record_false_positive(uint32_t src_ip);
    
    // Get attack history
    bool get_history(const FlowKey& key, AttackHistory& history) const;
    
    // Cleanup old history entries
    void cleanup_old_entries();
    
private:
    Config config_;
    std::map<FlowKey, AttackHistory> flow_history_;
    std::map<uint32_t, float> ip_false_positive_rate_;  // src_ip -> FP rate
    
    bool is_repeat_attack(const FlowKey& key) const;
    uint32_t calculate_base_timeout(float confidence) const;
    float get_ip_multiplier(uint32_t src_ip) const;
};

} // namespace sdn_control
