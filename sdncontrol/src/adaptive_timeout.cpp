#include <sdn_control/adaptive_timeout.hpp>
#include <algorithm>

namespace sdn_control {

AdaptiveTimeout::AdaptiveTimeout(const Config& config)
    : config_(config) {
}

AdaptiveTimeout::~AdaptiveTimeout() = default;

bool AdaptiveTimeout::is_repeat_attack(const FlowKey& key) const {
    auto it = flow_history_.find(key);
    if (it == flow_history_.end()) {
        return false;
    }
    
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - it->second.last_attack).count();
    
    return elapsed <= config_.repeat_attack_window_sec;
}

uint32_t AdaptiveTimeout::calculate_base_timeout(float confidence) const {
    // Higher confidence = longer timeout
    float normalized = (confidence - 0.5f) / 0.5f;  // Map [0.5, 1.0] to [0, 1]
    normalized = std::max(0.0f, std::min(1.0f, normalized));
    
    uint32_t range = config_.max_timeout_sec - config_.min_timeout_sec;
    uint32_t timeout = config_.min_timeout_sec + 
                       static_cast<uint32_t>(normalized * range);
    
    return timeout;
}

float AdaptiveTimeout::get_ip_multiplier(uint32_t src_ip) const {
    auto it = ip_false_positive_rate_.find(src_ip);
    if (it == ip_false_positive_rate_.end()) {
        return 1.0f;
    }
    
    // High FP rate = shorter timeout (multiply by less than 1)
    float fp_rate = it->second;
    return std::max(0.5f, 1.0f - fp_rate);
}

uint32_t AdaptiveTimeout::calculate_timeout(const FlowKey& key, const Verdict& verdict) {
    uint32_t base_timeout = calculate_base_timeout(verdict.confidence);
    
    // Check if repeat attack
    bool is_repeat = is_repeat_attack(key);
    
    float multiplier = 1.0f;
    
    if (is_repeat) {
        // Increase timeout for repeat attacks
        auto it = flow_history_.find(key);
        if (it != flow_history_.end()) {
            multiplier = config_.timeout_increase_factor;
            
            // Additional increase for multiple repeats
            if (it->second.attack_count > 1) {
                multiplier *= (1.0f + (it->second.attack_count - 1) * 0.1f);
            }
        }
    }
    
    // Apply IP-based multiplier (false positive rate)
    multiplier *= get_ip_multiplier(key.src_ip);
    
    // Calculate final timeout
    uint32_t timeout = static_cast<uint32_t>(base_timeout * multiplier);
    
    // Clamp to min/max
    timeout = std::max(config_.min_timeout_sec, 
                       std::min(config_.max_timeout_sec, timeout));
    
    return timeout;
}

void AdaptiveTimeout::record_attack(const FlowKey& key, float confidence) {
    auto it = flow_history_.find(key);
    auto now = std::chrono::steady_clock::now();
    
    if (it == flow_history_.end()) {
        // New attack
        AttackHistory history;
        history.attack_count = 1;
        history.last_attack = now;
        history.first_attack = now;
        history.current_timeout_sec = config_.default_timeout_sec;
        history.avg_confidence = confidence;
        
        flow_history_[key] = history;
    } else {
        // Update existing history
        AttackHistory& history = it->second;
        history.attack_count++;
        history.last_attack = now;
        
        // Update average confidence
        history.avg_confidence = (history.avg_confidence * (history.attack_count - 1) + 
                                  confidence) / history.attack_count;
    }
}

void AdaptiveTimeout::record_false_positive(uint32_t src_ip) {
    auto it = ip_false_positive_rate_.find(src_ip);
    
    if (it == ip_false_positive_rate_.end()) {
        ip_false_positive_rate_[src_ip] = 0.1f;  // Initial FP rate
    } else {
        // Exponential moving average
        float alpha = 0.3f;
        it->second = alpha * 1.0f + (1.0f - alpha) * it->second;
        it->second = std::min(0.9f, it->second);  // Cap at 90%
    }
}

bool AdaptiveTimeout::get_history(const FlowKey& key, AttackHistory& history) const {
    auto it = flow_history_.find(key);
    if (it == flow_history_.end()) {
        return false;
    }
    
    history = it->second;
    return true;
}

void AdaptiveTimeout::cleanup_old_entries() {
    auto now = std::chrono::steady_clock::now();
    auto max_age = std::chrono::seconds(config_.repeat_attack_window_sec * 2);
    
    auto it = flow_history_.begin();
    while (it != flow_history_.end()) {
        auto age = std::chrono::duration_cast<std::chrono::seconds>(
            now - it->second.last_attack);
        
        if (age > max_age) {
            it = flow_history_.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace sdn_control
