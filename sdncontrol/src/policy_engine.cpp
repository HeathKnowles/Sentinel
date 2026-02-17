#include <sdn_control/policy_engine.hpp>
#include <iostream>
#include <algorithm>

namespace sdn_control {

PolicyEngine::PolicyEngine(const Config& config)
    : config_(config) {
    cache_ = std::make_unique<MitigationCache>(config);
    timeout_calculator_ = std::make_unique<AdaptiveTimeout>(config);
}

PolicyEngine::~PolicyEngine() = default;

MitigationAction PolicyEngine::determine_action(const Verdict& verdict) {
    // Benign traffic - no action
    if (!verdict.is_malicious) {
        return MitigationAction::NONE;
    }
    
    // High confidence - block the flow or source IP
    if (verdict.confidence >= config_.block_threshold) {
        // Check if this source IP has too many malicious flows
        uint32_t flow_count = flows_per_ip_[verdict.src_ip];
        if (flow_count >= config_.max_flows_per_ip) {
            return MitigationAction::BLOCK_SOURCE_IP;
        }
        return MitigationAction::BLOCK_FLOW;
    }
    
    // Medium confidence - rate limit
    if (verdict.confidence >= config_.rate_limit_threshold) {
        return MitigationAction::RATE_LIMIT;
    }
    
    // Low confidence - no action (avoid false positives)
    return MitigationAction::NONE;
}

uint32_t PolicyEngine::calculate_priority(const Verdict& verdict, MitigationAction action) {
    // Higher priority for higher confidence and more severe actions
    uint32_t base_priority = 1000;
    
    // Confidence-based priority (0-500)
    uint32_t confidence_priority = static_cast<uint32_t>(verdict.confidence * 500.0f);
    
    // Action-based priority
    uint32_t action_priority = 0;
    switch (action) {
        case MitigationAction::BLOCK_SOURCE_IP:
            action_priority = 500;  // Highest
            break;
        case MitigationAction::BLOCK_FLOW:
            action_priority = 300;
            break;
        case MitigationAction::RATE_LIMIT:
            action_priority = 100;
            break;
        default:
            action_priority = 0;
            break;
    }
    
    return base_priority + confidence_priority + action_priority;
}

uint32_t PolicyEngine::calculate_timeout(const Verdict& verdict, [[maybe_unused]] MitigationAction action) {
    FlowKey key = FlowKey::from_verdict(verdict);
    return timeout_calculator_->calculate_timeout(key, verdict);
}

MitigationDecision PolicyEngine::evaluate(const Verdict& verdict) {
    stats_.total_verdicts++;
    
    if (verdict.is_malicious) {
        stats_.malicious_verdicts++;
    } else {
        stats_.benign_verdicts++;
    }
    
    FlowKey key = FlowKey::from_verdict(verdict);
    
    // Check if already mitigated
    if (cache_->is_mitigated(key)) {
        stats_.cache_hits++;
        cache_->increment_repeat_count(key);
        timeout_calculator_->record_attack(key, verdict.confidence);
        
        // Return empty decision (already handled)
        MitigationDecision decision;
        decision.action = MitigationAction::NONE;
        return decision;
    }
    
    stats_.cache_misses++;
    
    // Determine mitigation action
    MitigationAction action = determine_action(verdict);
    
    // Create decision
    MitigationDecision decision;
    decision.flow_key = key;
    decision.action = action;
    decision.priority = calculate_priority(verdict, action);
    decision.timeout_seconds = calculate_timeout(verdict, action);
    decision.rate_limit_kbps = config_.rate_limit_default_kbps;
    decision.confidence = verdict.confidence;
    decision.created_at = std::chrono::steady_clock::now();
    
    // Track flows per IP for BLOCK_SOURCE_IP decision
    if (action != MitigationAction::NONE) {
        flows_per_ip_[verdict.src_ip]++;
        timeout_calculator_->record_attack(key, verdict.confidence);
    }
    
    return decision;
}

void PolicyEngine::report_false_positive(const FlowKey& key) {
    timeout_calculator_->record_false_positive(key.src_ip);
    cache_->remove(key);
}

void PolicyEngine::report_repeat_attack(const FlowKey& key) {
    cache_->increment_repeat_count(key);
}

} // namespace sdn_control
