#pragma once

#include "ebpf_manager.hpp"
#include "packet_processor.hpp"
#include "ml_pipeline.hpp"
#include "sdn_controller.hpp"
#include "metrics_collector.hpp"
#include "websocket_server.hpp"

#include <atomic>
#include <memory>
#include <string>

namespace sentinel {

/**
 * Sentinel Core - Integrated DDoS Detection System
 * 
 * This is the main integration hub that coordinates:
 * - L0: XDP/eBPF proxy for flood filtering
 * - L1: Feature extraction from network flows
 * - L2: ML inference for attack detection
 * - L3: SDN controller for dynamic rule deployment
 */
class SentinelCore {
public:
    struct Config {
        // Network
        std::string interface = "eth0";
        
        // XDP Proxy (L0)
        bool enable_xdp = true;
        uint32_t syn_flood_threshold = 1000;
        uint32_t udp_flood_threshold = 5000;
        uint32_t icmp_flood_threshold = 100;
        
        // Feature Extraction (L1)
        size_t max_flows = 5'000'000;
        double idle_evict_sec = 30.0;
        unsigned int num_threads = 0; // 0 = auto
        bool use_huge_pages = false;
        
        // ML Inference (L2)
        std::string model_path = "ml_engine/models/model.onnx";
        std::string normalizer_path = "ml_engine/models/normalizer.json";
        float confidence_threshold = 0.8f;
        int batch_size = 64;
        int batch_timeout_ms = 10;
        
        // SDN Control (L3)
        bool enable_sdn = true;
        std::string odl_host = "localhost";
        uint16_t odl_port = 8181;
        std::string odl_username = "admin";
        std::string odl_password = "admin";
        float block_threshold = 0.9f;
        float rate_limit_threshold = 0.75f;
        
        // Logging
        bool enable_logging = true;
        std::string log_path = "logs/sentinel_core.log";
        int log_level = 1; // 0=error, 1=info, 2=debug
        
        static Config load_from_file(const std::string& path);
    };
    
    explicit SentinelCore(const Config& config);
    ~SentinelCore();
    
    // Lifecycle
    bool initialize();
    bool start();
    void stop();
    bool is_running() const { return running_.load(); }
    
    // Statistics
    struct Statistics {
        uint64_t packets_received = 0;
        uint64_t packets_dropped_xdp = 0;
        uint64_t flows_active = 0;
        uint64_t flows_evicted = 0;
        uint64_t ml_inferences = 0;
        uint64_t attacks_detected = 0;
        uint64_t sdn_rules_installed = 0;
        double avg_latency_ms = 0.0;
    };
    
    Statistics get_statistics() const;
    void print_statistics() const;
    
private:
    Config config_;
    std::atomic<bool> running_{false};
    std::atomic<bool> initialized_{false};
    
    // Component managers
    std::unique_ptr<EBPFManager> ebpf_manager_;
    std::unique_ptr<PacketProcessor> packet_processor_;
    std::unique_ptr<MLPipeline> ml_pipeline_;
    std::unique_ptr<SDNController> sdn_controller_;
    std::unique_ptr<MetricsCollector> metrics_;
    std::unique_ptr<WebSocketServer> websocket_server_;
    
    // Internal processing
    void processing_loop();
    void handle_flow_update(const FlowRecord& flow);
    void handle_ml_verdict(const MLVerdict& verdict);
    void update_websocket_metrics();
};

} // namespace sentinel
