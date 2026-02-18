#include "sentinel_core.hpp"
#include <iostream>
#include <fstream>
#include <thread>
#include <arpa/inet.h>
#include <sstream>
#include <regex>

namespace sentinel {

// Simple JSON value extractor
static std::string extract_json_string(const std::string& json, const std::string& key) {
    std::regex pattern("\"" + key + "\"\\s*:\\s*\"([^\"]+)\"");
    std::smatch match;
    if (std::regex_search(json, match, pattern) && match.size() > 1) {
        return match[1].str();
    }
    return "";
}

static int extract_json_int(const std::string& json, const std::string& key, int default_val = 0) {
    std::regex pattern("\"" + key + "\"\\s*:\\s*([0-9]+)");
    std::smatch match;
    if (std::regex_search(json, match, pattern) && match.size() > 1) {
        return std::stoi(match[1].str());
    }
    return default_val;
}

static double extract_json_double(const std::string& json, const std::string& key, double default_val = 0.0) {
    std::regex pattern("\"" + key + "\"\\s*:\\s*([0-9.]+)");
    std::smatch match;
    if (std::regex_search(json, match, pattern) && match.size() > 1) {
        return std::stod(match[1].str());
    }
    return default_val;
}

static bool extract_json_bool(const std::string& json, const std::string& key, bool default_val = false) {
    std::regex pattern("\"" + key + "\"\\s*:\\s*(true|false)");
    std::smatch match;
    if (std::regex_search(json, match, pattern) && match.size() > 1) {
        return match[1].str() == "true";
    }
    return default_val;
}

SentinelCore::Config SentinelCore::Config::load_from_file(const std::string& path) {
    Config config;
    
    std::ifstream file(path);
    if (!file.is_open()) {
        throw std::runtime_error("Cannot open config file: " + path);
    }
    
    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string json = buffer.str();
    
    // Parse top-level fields
    auto interface = extract_json_string(json, "interface");
    if (!interface.empty()) config.interface = interface;
    
    config.enable_xdp = extract_json_bool(json, "enable_xdp", config.enable_xdp);
    config.enable_sdn = extract_json_bool(json, "enable_sdn", config.enable_sdn);
    
    // Parse nested l0_xdp section
    config.syn_flood_threshold = extract_json_int(json, "syn_flood_threshold", config.syn_flood_threshold);
    config.udp_flood_threshold = extract_json_int(json, "udp_flood_threshold", config.udp_flood_threshold);
    config.icmp_flood_threshold = extract_json_int(json, "icmp_flood_threshold", config.icmp_flood_threshold);
    
    // Parse nested l1_features section
    config.max_flows = extract_json_int(json, "max_flows", config.max_flows);
    config.idle_evict_sec = extract_json_double(json, "idle_evict_sec", config.idle_evict_sec);
    config.num_threads = extract_json_int(json, "num_threads", config.num_threads);
    config.use_huge_pages = extract_json_bool(json, "use_huge_pages", config.use_huge_pages);
    
    // Parse nested l2_ml section
    auto model_path = extract_json_string(json, "model_path");
    if (!model_path.empty()) config.model_path = model_path;
    
    auto normalizer_path = extract_json_string(json, "normalizer_path");
    if (!normalizer_path.empty()) config.normalizer_path = normalizer_path;
    
    config.confidence_threshold = extract_json_double(json, "confidence_threshold", config.confidence_threshold);
    config.batch_size = extract_json_int(json, "batch_size", config.batch_size);
    config.batch_timeout_ms = extract_json_int(json, "batch_timeout_ms", config.batch_timeout_ms);
    
    // Parse nested l3_sdn section
    auto odl_host = extract_json_string(json, "odl_host");
    if (!odl_host.empty()) config.odl_host = odl_host;
    
    config.odl_port = extract_json_int(json, "odl_port", config.odl_port);
    
    auto odl_username = extract_json_string(json, "odl_username");
    if (!odl_username.empty()) config.odl_username = odl_username;
    
    auto odl_password = extract_json_string(json, "odl_password");
    if (!odl_password.empty()) config.odl_password = odl_password;
    
    config.block_threshold = extract_json_double(json, "block_threshold", config.block_threshold);
    config.rate_limit_threshold = extract_json_double(json, "rate_limit_threshold", config.rate_limit_threshold);
    
    return config;
}

SentinelCore::SentinelCore(const Config& config)
    : config_(config) {
}

SentinelCore::~SentinelCore() {
    stop();
}

bool SentinelCore::initialize() {
    if (initialized_.load()) {
        std::cerr << "[WARN] Already initialized" << std::endl;
        return true;
    }
    
    std::cout << "[INIT] Initializing components..." << std::endl;
    
    // 1. Initialize metrics collector
    metrics_ = std::make_unique<MetricsCollector>();
    std::cout << "[INIT] ✓ Metrics collector initialized" << std::endl;
    
    // 2. Initialize eBPF manager (L0)
    if (config_.enable_xdp) {
        EBPFManager::Config ebpf_config;
        ebpf_config.interface = config_.interface;
        ebpf_config.syn_flood_threshold = config_.syn_flood_threshold;
        ebpf_config.udp_flood_threshold = config_.udp_flood_threshold;
        ebpf_config.icmp_flood_threshold = config_.icmp_flood_threshold;
        
        ebpf_manager_ = std::make_unique<EBPFManager>(ebpf_config);
        if (!ebpf_manager_->load_and_attach()) {
            std::cerr << "[ERROR] Failed to load XDP program" << std::endl;
            return false;
        }
        std::cout << "[INIT] ✓ XDP/eBPF proxy loaded" << std::endl;
    }
    
    // 3. Initialize packet processor (L1)
    PacketProcessor::Config proc_config;
    proc_config.interface = config_.interface;
    proc_config.max_flows = config_.max_flows;
    proc_config.idle_evict_sec = config_.idle_evict_sec;
    proc_config.num_threads = config_.num_threads;
    proc_config.use_huge_pages = config_.use_huge_pages;
    
    packet_processor_ = std::make_unique<PacketProcessor>(proc_config);
    
    // Set flow callback
    packet_processor_->set_flow_callback(
        [this](const FlowRecord& flow) {
            this->handle_flow_update(flow);
        }
    );
    std::cout << "[INIT] ✓ Packet processor initialized" << std::endl;
    
    // 4. Initialize ML pipeline (L2)
    MLPipeline::Config ml_config;
    ml_config.model_path = config_.model_path;
    ml_config.normalizer_path = config_.normalizer_path;
    ml_config.confidence_threshold = config_.confidence_threshold;
    ml_config.batch_size = config_.batch_size;
    ml_config.batch_timeout_ms = config_.batch_timeout_ms;
    
    ml_pipeline_ = std::make_unique<MLPipeline>(ml_config);
    if (!ml_pipeline_->initialize()) {
        std::cerr << "[ERROR] Failed to initialize ML pipeline" << std::endl;
        return false;
    }
    
    // Set verdict callback
    ml_pipeline_->set_verdict_callback(
        [this](const MLVerdict& verdict) {
            this->handle_ml_verdict(verdict);
        }
    );
    std::cout << "[INIT] ✓ ML pipeline initialized" << std::endl;
    
    // 5. Initialize WebSocket server for real-time monitoring
    websocket_server_ = std::make_unique<WebSocketServer>(9001);
    std::cout << "[INIT] ✓ WebSocket server initialized on port 9001" << std::endl;
    
    // 6. Initialize SDN controller (L3)
    if (config_.enable_sdn) {
        SDNController::Config sdn_config;
        sdn_config.enabled = config_.enable_sdn;
        sdn_config.odl_host = config_.odl_host;
        sdn_config.odl_port = config_.odl_port;
        sdn_config.odl_username = config_.odl_username;
        sdn_config.odl_password = config_.odl_password;
        sdn_config.block_threshold = config_.block_threshold;
        sdn_config.rate_limit_threshold = config_.rate_limit_threshold;
        
        sdn_controller_ = std::make_unique<SDNController>(sdn_config);
        if (!sdn_controller_->initialize()) {
            std::cerr << "[WARN] Failed to initialize SDN controller" << std::endl;
            std::cerr << "[WARN] Continuing without SDN integration" << std::endl;
            sdn_controller_.reset();
        } else {
            std::cout << "[INIT] ✓ SDN controller initialized" << std::endl;
        }
    }
    
    initialized_.store(true);
    return true;
}

bool SentinelCore::start() {
    if (!initialized_.load()) {
        std::cerr << "[ERROR] Not initialized" << std::endl;
        return false;
    }
    
    if (running_.load()) {
        std::cerr << "[WARN] Already running" << std::endl;
        return true;
    }
    
    std::cout << "[START] Starting components..." << std::endl;
    
    // Start WebSocket server first for monitoring
    if (websocket_server_) {
        if (!websocket_server_->start()) {
            std::cerr << "[WARN] Failed to start WebSocket server" << std::endl;
        } else {
            std::cout << "[START] ✓ WebSocket server started" << std::endl;
        }
    }
    
    // Start ML pipeline (it needs to be ready for verdicts)
    if (!ml_pipeline_->start()) {
        std::cerr << "[ERROR] Failed to start ML pipeline" << std::endl;
        return false;
    }
    std::cout << "[START] ✓ ML pipeline started" << std::endl;
    
    // Start SDN controller
    if (sdn_controller_ && !sdn_controller_->start()) {
        std::cerr << "[WARN] Failed to start SDN controller" << std::endl;
    } else if (sdn_controller_) {
        std::cout << "[START] ✓ SDN controller started" << std::endl;
    }
    
    // Start packet processor last (starts generating flows)
    if (!packet_processor_->start()) {
        std::cerr << "[ERROR] Failed to start packet processor" << std::endl;
        return false;
    }
    std::cout << "[START] ✓ Packet processor started" << std::endl;
    
    running_.store(true);
    std::cout << "[START] ✓ All components operational" << std::endl;
    
    return true;
}

void SentinelCore::stop() {
    if (!running_.load()) {
        return;
    }
    
    running_.store(false);
    
    std::cout << "[STOP] Stopping components..." << std::endl;
    
    // Stop WebSocket server first
    if (websocket_server_) {
        websocket_server_->stop();
        std::cout << "[STOP] ✓ WebSocket server stopped" << std::endl;
    }
    
    // Stop in reverse order
    if (packet_processor_) {
        packet_processor_->stop();
        std::cout << "[STOP] ✓ Packet processor stopped" << std::endl;
    }
    
    if (sdn_controller_) {
        sdn_controller_->stop();
        std::cout << "[STOP] ✓ SDN controller stopped" << std::endl;
    }
    
    if (ml_pipeline_) {
        ml_pipeline_->stop();
        std::cout << "[STOP] ✓ ML pipeline stopped" << std::endl;
    }
    
    if (ebpf_manager_) {
        ebpf_manager_->detach_and_unload();
        std::cout << "[STOP] ✓ XDP/eBPF detached" << std::endl;
    }
}

void SentinelCore::handle_flow_update(const FlowRecord& flow) {
    // Flow extracted from packet processor
    // Send to ML pipeline for inference
    metrics_->record_flow_created();
    
    static int flow_count = 0;
    if (++flow_count <= 5) {
        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &flow.src_ip, src_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &flow.dst_ip, dst_ip, INET_ADDRSTRLEN);
        std::cout << "[FLOW] Sending to ML: " << src_ip << ":" << flow.src_port 
                  << " -> " << dst_ip << ":" << flow.dst_port << std::endl;
    }
    
    if (ml_pipeline_) {
        ml_pipeline_->process_flow(flow);
    }
}

void SentinelCore::handle_ml_verdict(const MLVerdict& verdict) {
    // ML verdict received
    metrics_->record_ml_inference(verdict.inference_latency_us);
    
    static int verdict_count = 0;
    if (++verdict_count <= 5) {
        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &verdict.src_ip, src_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &verdict.dst_ip, dst_ip, INET_ADDRSTRLEN);
        std::cout << "[VERDICT] " << src_ip << " -> " << dst_ip 
                  << ": malicious=" << verdict.is_malicious 
                  << ", confidence=" << verdict.confidence << std::endl;
    }
    
    if (verdict.is_malicious) {
        metrics_->record_attack_detected();
        
        // Log attack
        char src_ip_str[INET_ADDRSTRLEN];
        char dst_ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &verdict.src_ip, src_ip_str, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &verdict.dst_ip, dst_ip_str, INET_ADDRSTRLEN);
        
        std::cout << "[DETECT] Attack: " << src_ip_str << " -> " << dst_ip_str
                  << " (confidence: " << verdict.confidence << ")" << std::endl;
        
        // Update eBPF blacklist (fast path)
        if (ebpf_manager_) {
            ebpf_manager_->add_to_blacklist(verdict.src_ip);
        }
        
        // Deploy SDN rules (network-wide mitigation)
        if (sdn_controller_) {
            sdn_controller_->process_verdict(verdict);
        }
        
        // Update WebSocket with blocked IP
        if (websocket_server_) {
            std::string reason = "ML detected attack (confidence: " + 
                                std::to_string(verdict.confidence) + ")";
            websocket_server_->add_blocked_ip(verdict.src_ip, reason);
        }
    }
}

void SentinelCore::update_websocket_metrics() {
    if (!websocket_server_ || !running_.load()) {
        return;
    }
    
    auto stats = get_statistics();
    
    MetricsSnapshot snapshot;
    snapshot.packets_per_second = 0; // TODO: Calculate rate
    snapshot.bytes_per_second = 0; // TODO: Calculate rate
    snapshot.total_packets = stats.packets_received;
    snapshot.total_bytes = stats.packets_received * 1000; // Approximate
    
    snapshot.active_flows = stats.flows_active;
    snapshot.flows_created = 0; // TODO: Track
    snapshot.flows_evicted = stats.flows_evicted;
    
    // Protocol distribution (TODO: implement proper counting)
    snapshot.tcp_count = 0;
    snapshot.udp_count = 0;
    snapshot.icmp_count = 0;
    snapshot.other_count = 0;
    
    // ML stats
    snapshot.ml_inferences = stats.ml_inferences;
    snapshot.attacks_detected = stats.attacks_detected;
    snapshot.avg_inference_latency_ms = stats.avg_latency_ms;
    
    // Mitigation counts
    snapshot.blocked_ips = stats.attacks_detected;
    snapshot.rate_limited_ips = 0;
    snapshot.monitored_ips = 0;
    snapshot.whitelisted_ips = 0;
    
    // System stats
    static auto start_time = std::chrono::steady_clock::now();
    auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start_time
    ).count();
    snapshot.uptime_seconds = uptime;
    snapshot.cpu_usage_percent = 0.0; // TODO: Calculate
    snapshot.memory_usage_mb = 0; // TODO: Calculate
    
    websocket_server_->update_metrics(snapshot);
}

SentinelCore::Statistics SentinelCore::get_statistics() const {
    Statistics stats;
    
    if (packet_processor_) {
        auto proc_stats = packet_processor_->get_statistics();
        stats.flows_active = proc_stats.flows_active;
        stats.flows_evicted = proc_stats.flows_evicted;
        stats.packets_received = proc_stats.packets_captured;
    }
    
    if (ebpf_manager_) {
        auto ebpf_stats = ebpf_manager_->get_statistics();
        stats.packets_dropped_xdp = ebpf_stats.total_dropped;
    }
    
    if (ml_pipeline_) {
        auto ml_stats = ml_pipeline_->get_statistics();
        stats.ml_inferences = ml_stats.flows_processed;
        stats.attacks_detected = ml_stats.malicious_detected;
        stats.avg_latency_ms = ml_stats.avg_inference_us / 1000.0;
    }
    
    if (sdn_controller_) {
        auto sdn_stats = sdn_controller_->get_statistics();
        stats.sdn_rules_installed = sdn_stats.rules_installed;
    }
    
    return stats;
}

void SentinelCore::print_statistics() const {
    auto stats = get_statistics();
    
    std::cout << "════════════════ Statistics ════════════════" << std::endl;
    std::cout << "Packets received:     " << stats.packets_received << std::endl;
    std::cout << "  Dropped by XDP:     " << stats.packets_dropped_xdp << std::endl;
    std::cout << "Flows active:         " << stats.flows_active << std::endl;
    std::cout << "  Evicted:            " << stats.flows_evicted << std::endl;
    std::cout << "ML inferences:        " << stats.ml_inferences << std::endl;
    std::cout << "  Attacks detected:   " << stats.attacks_detected << std::endl;
    std::cout << "  Avg latency:        " << stats.avg_latency_ms << " ms" << std::endl;
    std::cout << "SDN rules installed:  " << stats.sdn_rules_installed << std::endl;
    std::cout << "════════════════════════════════════════════" << std::endl;
    
    // Update WebSocket metrics periodically
    const_cast<SentinelCore*>(this)->update_websocket_metrics();
}

} // namespace sentinel
