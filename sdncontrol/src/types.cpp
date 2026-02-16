#include <sdn_control/types.hpp>
#include <arpa/inet.h>
#include <sstream>
#include <iomanip>

namespace sdn_control {

std::string Verdict::src_ip_str() const {
    struct in_addr addr;
    addr.s_addr = htonl(src_ip);
    return inet_ntoa(addr);
}

std::string Verdict::dst_ip_str() const {
    struct in_addr addr;
    addr.s_addr = htonl(dst_ip);
    return inet_ntoa(addr);
}

std::string Verdict::protocol_str() const {
    switch (protocol) {
        case 1: return "ICMP";
        case 6: return "TCP";
        case 17: return "UDP";
        default: return "PROTO" + std::to_string(protocol);
    }
}

bool FlowKey::operator==(const FlowKey& other) const {
    return src_ip == other.src_ip &&
           dst_ip == other.dst_ip &&
           src_port == other.src_port &&
           dst_port == other.dst_port &&
           protocol == other.protocol;
}

bool FlowKey::operator<(const FlowKey& other) const {
    if (src_ip != other.src_ip) return src_ip < other.src_ip;
    if (dst_ip != other.dst_ip) return dst_ip < other.dst_ip;
    if (src_port != other.src_port) return src_port < other.src_port;
    if (dst_port != other.dst_port) return dst_port < other.dst_port;
    return protocol < other.protocol;
}

std::string FlowKey::to_string() const {
    struct in_addr src_addr, dst_addr;
    src_addr.s_addr = htonl(src_ip);
    dst_addr.s_addr = htonl(dst_ip);
    
    std::ostringstream oss;
    oss << inet_ntoa(src_addr) << ":" << src_port << " -> "
        << inet_ntoa(dst_addr) << ":" << dst_port;
    
    switch (protocol) {
        case 1: oss << " (ICMP)"; break;
        case 6: oss << " (TCP)"; break;
        case 17: oss << " (UDP)"; break;
        default: oss << " (PROTO" << static_cast<int>(protocol) << ")"; break;
    }
    
    return oss.str();
}

FlowKey FlowKey::from_verdict(const Verdict& v) {
    FlowKey key;
    key.src_ip = v.src_ip;
    key.dst_ip = v.dst_ip;
    key.src_port = v.src_port;
    key.dst_port = v.dst_port;
    key.protocol = v.protocol;
    return key;
}

std::string to_string(MitigationAction action) {
    switch (action) {
        case MitigationAction::NONE: return "NONE";
        case MitigationAction::RATE_LIMIT: return "RATE_LIMIT";
        case MitigationAction::BLOCK_FLOW: return "BLOCK_FLOW";
        case MitigationAction::BLOCK_SOURCE_IP: return "BLOCK_SOURCE_IP";
        case MitigationAction::REDIRECT: return "REDIRECT";
        default: return "UNKNOWN";
    }
}

} // namespace sdn_control
