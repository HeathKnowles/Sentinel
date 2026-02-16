#pragma once

#include <cstdint>
#include <string>
#include <array>

namespace ml_engine {

constexpr std::size_t NUM_FEATURES = 20;

// L1 feature vector order (index 0..19). Unidirectional: backward/down_up/bwd_pps = 0.
// 0: flow_packets_per_s, 1: flow_bytes_per_s, 2: flow_duration, 3: avg_packet_size,
// 4: packet_length_variance, 5: flow_iat_mean, 6: flow_iat_std,
// 7: syn_flag_count, 8: ack_flag_count, 9: rst_flag_count, 10: fin_flag_count,
// 11: active_mean, 12: active_std, 13: idle_mean, 14: idle_std,
// 15: total_fwd_packets, 16: total_backward_packets, 17: down_up_ratio,
// 18: fwd_packets_per_s, 19: bwd_packets_per_s.

// L1Output binary format from l1_native daemon (93 bytes total)
// Header: network byte order, Features: host byte order
#pragma pack(push, 1)
struct L1Output {
    uint32_t src_ip;      // Network Byte Order
    uint32_t dst_ip;      // Network Byte Order
    uint16_t src_port;    // Network Byte Order
    uint16_t dst_port;    // Network Byte Order
    uint8_t  protocol;    // 6=TCP, 17=UDP, 1=ICMP
    float    features[NUM_FEATURES];  // Host byte order (x86_64 little-endian)
};
#pragma pack(pop)

static_assert(sizeof(L1Output) == 93, "L1Output must be exactly 93 bytes to match l1_native format");

// Classification verdict
struct Verdict {
    uint32_t src_ip;           // Host byte order
    uint32_t dst_ip;           // Host byte order
    uint16_t src_port;         // Host byte order
    uint16_t dst_port;         // Host byte order
    uint8_t  protocol;
    bool     is_malicious;     // true = attack, false = benign
    float    confidence;       // 0.0-1.0 probability
    int64_t  timestamp_us;     // Microseconds since epoch
    int64_t  inference_latency_us;  // Inference time in microseconds
    
    std::string src_ip_str() const;
    std::string dst_ip_str() const;
};

// Configuration for ML engine
struct Config {
    std::string model_path = "ml_engine/models/model.onnx";
    std::string normalizer_path = "ml_engine/models/normalizer.json";
    std::string feature_order_path = "ml_engine/feature_order.json";
    std::string log_path = "ml_engine/logs/verdicts.jsonl";
    std::string bpf_map_path = "/sys/fs/bpf/xdp/globals/ip_rules_map";
    
    float confidence_threshold = 0.8f;    // Threshold for blacklist action
    int batch_size = 64;                  // Max flows per batch
    int batch_timeout_ms = 10;            // Max wait time for batch
    int max_blacklist_updates_per_sec = 1000;  // Rate limit for eBPF updates
    int onnx_threads = 1;                 // ONNX inference threads per session
    bool enable_ebpf = true;              // Enable eBPF map updates
    bool enable_logging = true;           // Enable verdict logging
    int log_level = 1;                    // 0=error, 1=info, 2=debug
};

// Normalization parameters loaded from normalizer.json
struct Normalizer {
    std::array<float, NUM_FEATURES> min;
    std::array<float, NUM_FEATURES> range;
    
    void normalize(float* features) const;
    static Normalizer load_from_file(const std::string& path);
};

// Performance metrics
struct Metrics {
    uint64_t total_flows = 0;
    uint64_t malicious_flows = 0;
    uint64_t benign_flows = 0;
    uint64_t ebpf_updates = 0;
    uint64_t ebpf_failures = 0;
    int64_t total_inference_time_us = 0;
    int64_t total_ebpf_update_time_us = 0;
    
    double avg_inference_latency_us() const {
        return total_flows > 0 ? static_cast<double>(total_inference_time_us) / static_cast<double>(total_flows) : 0.0;
    }
    
    double detection_rate() const {
        return total_flows > 0 ? static_cast<double>(malicious_flows) / static_cast<double>(total_flows) : 0.0;
    }
};

} // namespace ml_engine
