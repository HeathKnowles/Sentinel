#pragma once

#include <sdn_control/types.hpp>
#include <sdn_control/mitigation_cache.hpp>
#include <sdn_control/adaptive_timeout.hpp>
#include <map>
#include <memory>

namespace sdn_control {

// Policy engine decides mitigation actions based on verdicts
class PolicyEngine {
public:
    explicit PolicyEngine(const Config& config);
    ~PolicyEngine();
    
    // Evaluate verdict and decide mitigation action
    MitigationDecision evaluate(const Verdict& verdict);
    
    // Update policy based on feedback
    void report_false_positive(const FlowKey& key);
    void report_repeat_attack(const FlowKey& key);
    
    // Get current statistics
    const Statistics& statistics() const { return stats_; }
    
private:
    Config config_;
    Statistics stats_;
    std::unique_ptr<MitigationCache> cache_;
    std::unique_ptr<AdaptiveTimeout> timeout_calculator_;
    
    // Track flows per source IP
    std::map<uint32_t, uint32_t> flows_per_ip_;
    
    MitigationAction determine_action(const Verdict& verdict);
    uint32_t calculate_priority(const Verdict& verdict, MitigationAction action);
    uint32_t calculate_timeout(const Verdict& verdict, MitigationAction action);
};

} // namespace sdn_control
