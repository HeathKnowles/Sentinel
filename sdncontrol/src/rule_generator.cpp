#include <sdn_control/rule_generator.hpp>
#include <sstream>
#include <iomanip>
#include <arpa/inet.h>

namespace sdn_control {

RuleGenerator::RuleGenerator(const Config& config)
    : config_(config) {
}

RuleGenerator::~RuleGenerator() = default;

std::string RuleGenerator::ip_to_cidr(uint32_t ip) const {
    struct in_addr addr;
    addr.s_addr = htonl(ip);
    return std::string(inet_ntoa(addr)) + "/32";
}

std::string RuleGenerator::generate_flow_id(const FlowKey& key) const {
    std::ostringstream oss;
    oss << "sentinel-" 
        << std::hex << key.src_ip << "-" << key.dst_ip << "-"
        << std::dec << key.src_port << "-" << key.dst_port << "-"
        << static_cast<int>(key.protocol);
    return oss.str();
}

std::string RuleGenerator::generate_match(const FlowKey& key) {
    std::ostringstream match;
    
    match << "\"match\": {";
    match << "\"ethernet-match\": {\"ethernet-type\": {\"type\": 2048}},";  // IPv4
    
    // IP match
    match << "\"ipv4-source\": \"" << ip_to_cidr(key.src_ip) << "\",";
    match << "\"ipv4-destination\": \"" << ip_to_cidr(key.dst_ip) << "\",";
    
    // Protocol match
    match << "\"ip-match\": {\"ip-protocol\": " << static_cast<int>(key.protocol) << "}";
    
    // TCP/UDP port match
    if (key.protocol == 6) {  // TCP
        match << ",\"tcp-source-port\": " << key.src_port;
        match << ",\"tcp-destination-port\": " << key.dst_port;
    } else if (key.protocol == 17) {  // UDP
        match << ",\"udp-source-port\": " << key.src_port;
        match << ",\"udp-destination-port\": " << key.dst_port;
    }
    
    match << "}";
    
    return match.str();
}

std::string RuleGenerator::generate_actions(const MitigationDecision& decision) {
    std::ostringstream actions;
    
    actions << "\"instructions\": {\"instruction\": [";
    
    switch (decision.action) {
        case MitigationAction::BLOCK_FLOW:
        case MitigationAction::BLOCK_SOURCE_IP:
            // Drop action
            actions << "{\"order\": 0, \"apply-actions\": {\"action\": ["
                   << "{\"order\": 0, \"drop-action\": {}}"
                   << "]}}";
            break;
            
        case MitigationAction::RATE_LIMIT:
            // Meter-based rate limiting
            actions << "{\"order\": 0, \"meter\": {\"meter-id\": " 
                   << (decision.priority % 10000) << "}},";
            actions << "{\"order\": 1, \"apply-actions\": {\"action\": ["
                   << "{\"order\": 0, \"output-action\": {\"output-node-connector\": \"NORMAL\"}}"
                   << "]}}";
            break;
            
        case MitigationAction::REDIRECT:
            // Redirect to controller or specific port
            actions << "{\"order\": 0, \"apply-actions\": {\"action\": ["
                   << "{\"order\": 0, \"output-action\": {\"output-node-connector\": \"CONTROLLER\"}}"
                   << "]}}";
            break;
            
        default:
            // Default forward
            actions << "{\"order\": 0, \"apply-actions\": {\"action\": ["
                   << "{\"order\": 0, \"output-action\": {\"output-node-connector\": \"NORMAL\"}}"
                   << "]}}";
            break;
    }
    
    actions << "]}";
    
    return actions.str();
}

std::string RuleGenerator::generate_flow_rule(const MitigationDecision& decision) {
    std::ostringstream json;
    
    json << "{\"flow\": [{"
         << "\"id\": \"" << generate_flow_id(decision.flow_key) << "\",";
    
    json << "\"table_id\": 0,";
    json << "\"priority\": " << decision.priority << ",";
    json << "\"idle-timeout\": " << decision.timeout_seconds << ",";
    json << "\"hard-timeout\": " << (decision.timeout_seconds * 2) << ",";
    
    json << generate_match(decision.flow_key) << ",";
    json << generate_actions(decision);
    
    json << "}]}";
    
    return json.str();
}

std::string RuleGenerator::generate_delete_rule(const FlowKey& key) {
    // For deletion, just return the flow ID
    return generate_flow_id(key);
}

} // namespace sdn_control
