#include <ml_engine/types.hpp>
#include <arpa/inet.h>
#include <sstream>
#include <iomanip>

namespace ml_engine {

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

void Normalizer::normalize(float* features) const {
    for (std::size_t i = 0; i < NUM_FEATURES; ++i) {
        if (range[i] > 0.0f) {
            features[i] = (features[i] - min[i]) / range[i];
        } else {
            features[i] = 0.0f;  // Avoid division by zero
        }
        
        // Clamp to [0, 1] range to handle edge cases
        if (features[i] < 0.0f) features[i] = 0.0f;
        if (features[i] > 1.0f) features[i] = 1.0f;
    }
}

} // namespace ml_engine
