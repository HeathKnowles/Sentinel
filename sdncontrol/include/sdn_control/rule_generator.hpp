#pragma once

#include <sdn_control/types.hpp>
#include <string>

namespace sdn_control {

// Generates OpenFlow rules in OpenDaylight REST API format
class RuleGenerator {
public:
    explicit RuleGenerator(const Config& config);
    ~RuleGenerator();
    
    // Generate JSON payload for flow rule installation
    std::string generate_flow_rule(const MitigationDecision& decision);
    
    // Generate JSON payload for flow rule deletion
    std::string generate_delete_rule(const FlowKey& key);
    
    // Generate flow ID from flow key
    std::string generate_flow_id(const FlowKey& key) const;
    
private:
    Config config_;
    
    std::string generate_match(const FlowKey& key);
    std::string generate_actions(const MitigationDecision& decision);
    std::string ip_to_cidr(uint32_t ip) const;
};

} // namespace sdn_control
