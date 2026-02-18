#include <ml_engine/types.hpp>
#include <ml_engine/classifier.hpp>
#include <ml_engine/l1_stream_reader.hpp>
#include <ml_engine/ebpf_controller.hpp>
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <csignal>
#include <cstring>
#include <array>
#include <vector>
#include <sys/stat.h>
#include <sys/types.h>
#include <chrono>
#include <atomic>

using namespace ml_engine;

static std::atomic<bool> g_running{true};
static std::atomic<bool> g_reload_model{false};

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        std::cout << "\nReceived termination signal, shutting down..." << std::endl;
        g_running = false;
    } else if (sig == SIGHUP) {
        std::cout << "\nReceived SIGHUP, will reload model..." << std::endl;
        g_reload_model = true;
    }
}

// Load configuration from JSON file
Config load_config(const std::string& config_path) {
    Config config;  // Use defaults
    
    std::ifstream file(config_path);
    if (!file.is_open()) {
        std::cerr << "Warning: Could not open config file: " << config_path << std::endl;
        std::cerr << "         Using default configuration" << std::endl;
        return config;
    }
    
    // Simple JSON parsing (manually extract values)
    std::string line;
    while (std::getline(file, line)) {
        if (line.find("\"model_path\"") != std::string::npos) {
            std::size_t start = line.find(": \"") + 3;
            std::size_t end = line.find_last_of("\"");
            if (start != std::string::npos && end != std::string::npos && end > start) {
                config.model_path = line.substr(start, end - start);
            }
        } else if (line.find("\"normalizer_path\"") != std::string::npos) {
            std::size_t start = line.find(": \"") + 3;
            std::size_t end = line.find_last_of("\"");
            if (start != std::string::npos && end != std::string::npos && end > start) {
                config.normalizer_path = line.substr(start, end - start);
            }
        } else if (line.find("\"feature_order_path\"") != std::string::npos) {
            std::size_t start = line.find(": \"") + 3;
            std::size_t end = line.find_last_of("\"");
            if (start != std::string::npos && end != std::string::npos && end > start) {
                config.feature_order_path = line.substr(start, end - start);
            }
        } else if (line.find("\"log_path\"") != std::string::npos) {
            std::size_t start = line.find(": \"") + 3;
            std::size_t end = line.find_last_of("\"");
            if (start != std::string::npos && end != std::string::npos && end > start) {
                config.log_path = line.substr(start, end - start);
            }
        } else if (line.find("\"bpf_map_path\"") != std::string::npos) {
            std::size_t start = line.find(": \"") + 3;
            std::size_t end = line.find_last_of("\"");
            if (start != std::string::npos && end != std::string::npos && end > start) {
                config.bpf_map_path = line.substr(start, end - start);
            }
        } else if (line.find("\"confidence_threshold\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            std::string value_str = line.substr(start);
            config.confidence_threshold = std::stof(value_str);
        } else if (line.find("\"batch_size\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.batch_size = std::stoi(line.substr(start));
        } else if (line.find("\"batch_timeout_ms\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.batch_timeout_ms = std::stoi(line.substr(start));
        } else if (line.find("\"max_blacklist_updates_per_sec\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.max_blacklist_updates_per_sec = std::stoi(line.substr(start));
        } else if (line.find("\"onnx_threads\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.onnx_threads = std::stoi(line.substr(start));
        } else if (line.find("\"enable_ebpf\"") != std::string::npos) {
            config.enable_ebpf = (line.find("true") != std::string::npos);
        } else if (line.find("\"enable_logging\"") != std::string::npos) {
            config.enable_logging = (line.find("true") != std::string::npos);
        } else if (line.find("\"log_level\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.log_level = std::stoi(line.substr(start));
        }
    }
    
    return config;
}

// Create directory for log file if it doesn't exist
void ensure_log_dir(const std::string& log_path) {
    std::size_t last_slash = log_path.find_last_of('/');
    if (last_slash != std::string::npos) {
        std::string dir = log_path.substr(0, last_slash);
        mkdir(dir.c_str(), 0755);  // Ignore errors if already exists
    }
}

// Validate feature order from feature_order.json
bool validate_feature_order(const std::string& feature_order_path) {
    // Expected feature order (must match L1Output comment in types.hpp)
    const std::array<std::string, NUM_FEATURES> expected_features = {{
        "flow_packets_per_s", "flow_bytes_per_s", "flow_duration", "avg_packet_size",
        "packet_length_variance", "flow_iat_mean", "flow_iat_std",
        "syn_flag_count", "ack_flag_count", "rst_flag_count", "fin_flag_count",
        "active_mean", "active_std", "idle_mean", "idle_std",
        "total_fwd_packets", "total_backward_packets", "down_up_ratio",
        "fwd_packets_per_s", "bwd_packets_per_s"
    }};
    
    std::ifstream file(feature_order_path);
    if (!file.is_open()) {
        std::cerr << "Warning: Could not open feature order file: " << feature_order_path << std::endl;
        std::cerr << "         Assuming feature order is correct" << std::endl;
        return true;  // Non-fatal, assume correct
    }
    
    // Simple JSON array parser
    std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    
    // Extract feature names from JSON array
    std::vector<std::string> features;
    std::size_t start = content.find('[');
    std::size_t end = content.find(']');
    
    if (start == std::string::npos || end == std::string::npos) {
        std::cerr << "Error: Invalid JSON format in " << feature_order_path << std::endl;
        return false;
    }
    
    std::string array_content = content.substr(start + 1, end - start - 1);
    std::size_t pos = 0;
    
    while (pos < array_content.size()) {
        std::size_t quote1 = array_content.find('\"', pos);
        if (quote1 == std::string::npos) break;
        
        std::size_t quote2 = array_content.find('\"', quote1 + 1);
        if (quote2 == std::string::npos) break;
        
        std::string feature = array_content.substr(quote1 + 1, quote2 - quote1 - 1);
        features.push_back(feature);
        pos = quote2 + 1;
    }
    
    // Validate feature count
    if (features.size() != NUM_FEATURES) {
        std::cerr << "Error: Feature count mismatch. Expected " << NUM_FEATURES 
                  << ", got " << features.size() << std::endl;
        return false;
    }
    
    // Validate feature order
    bool order_correct = true;
    for (std::size_t i = 0; i < NUM_FEATURES; ++i) {
        if (features[i] != expected_features[i]) {
            std::cerr << "Error: Feature order mismatch at index " << i << std::endl;
            std::cerr << "  Expected: " << expected_features[i] << std::endl;
            std::cerr << "  Got:      " << features[i] << std::endl;
            order_correct = false;
        }
    }
    
    if (!order_correct) {
        std::cerr << "\nExpected feature order:" << std::endl;
        for (std::size_t i = 0; i < NUM_FEATURES; ++i) {
            std::cerr << "  [" << i << "] " << expected_features[i] << std::endl;
        }
        std::cerr << "\nActual feature order:" << std::endl;
        for (std::size_t i = 0; i < NUM_FEATURES; ++i) {
            std::cerr << "  [" << i << "] " << features[i] << std::endl;
        }
        return false;
    }
    
    std::cout << "Feature order validated: " << feature_order_path << std::endl;
    return true;
}

// Logger class
class VerdictLogger {
public:
    explicit VerdictLogger(const Config& config) : config_(config) {
        if (config_.enable_logging) {
            ensure_log_dir(config_.log_path);
            log_file_.open(config_.log_path, std::ios::app);
            if (!log_file_.is_open()) {
                std::cerr << "Warning: Could not open log file: " << config_.log_path << std::endl;
            } else {
                std::cout << "Verdict logging enabled: " << config_.log_path << std::endl;
            }
        }
    }
    
    void log_verdict(const Verdict& v) {
        if (!config_.enable_logging || !log_file_.is_open()) {
            return;
        }
        
        // JSON line format
        log_file_ << "{"
                  << "\"timestamp_us\":" << v.timestamp_us << ","
                  << "\"src_ip\":\"" << v.src_ip_str() << "\","
                  << "\"dst_ip\":\"" << v.dst_ip_str() << "\","
                  << "\"src_port\":" << v.src_port << ","
                  << "\"dst_port\":" << v.dst_port << ","
                  << "\"protocol\":" << static_cast<int>(v.protocol) << ","
                  << "\"verdict\":\"" << (v.is_malicious ? "malicious" : "benign") << "\","
                  << "\"confidence\":" << std::fixed << std::setprecision(4) << v.confidence << ","
                  << "\"inference_latency_us\":" << v.inference_latency_us
                  << "}\n";
        
        log_file_.flush();
    }
    
private:
    Config config_;
    std::ofstream log_file_;
};

// Print statistics
void print_stats(const Classifier& classifier, const EBPFController& ebpf) {
    const auto& metrics = classifier.metrics();
    
    std::cout << "\n==========  ML Engine Statistics  ==========" << std::endl;
    std::cout << "Total flows:       " << metrics.total_flows << std::endl;
    std::cout << "  Malicious:       " << metrics.malicious_flows 
              << " (" << std::fixed << std::setprecision(1) 
              << (metrics.detection_rate() * 100.0) << "%)" << std::endl;
    std::cout << "  Benign:          " << metrics.benign_flows << std::endl;
    std::cout << "Avg inference:     " << std::fixed << std::setprecision(2)
              << (metrics.avg_inference_latency_us() / 1000.0) << " ms" << std::endl;
    
    if (ebpf.is_enabled()) {
        std::cout << "eBPF updates:      " << ebpf.blacklist_updates() << std::endl;
        std::cout << "eBPF failures:     " << ebpf.blacklist_failures() << std::endl;
    } else {
        std::cout << "eBPF:              disabled (log-only mode)" << std::endl;
    }
    std::cout << "============================================\n" << std::endl;
}

int main(int argc, char** argv) {
    // Parse command line arguments
    std::string config_path = "ml_engine/config.json";
    bool output_verdicts = false;  // Pipeline mode for SDN control
    
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_path = argv[++i];
        } else if (std::strcmp(argv[i], "--output-verdicts") == 0) {
            output_verdicts = true;
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::cout << "Usage: " << argv[0] << " [OPTIONS]" << std::endl;
            std::cout << "Options:" << std::endl;
            std::cout << "  --config PATH         Configuration file (default: ml_engine/config.json)" << std::endl;
            std::cout << "  --output-verdicts     Write binary Verdict structs to stdout (for SDN pipeline)" << std::endl;
            std::cout << "  --help, -h            Show this help message" << std::endl;
            std::cout << "\nReads L1Output binary stream (93 bytes) from stdin." << std::endl;
            std::cout << "Example (standalone):  l1_daemon -i eth0 | ml_engine --config config.json" << std::endl;
            std::cout << "Example (with SDN):    l1_daemon -i eth0 | ml_engine --output-verdicts | sdn_control" << std::endl;
            return 0;
        }
    }
    
    // Set up signal handlers
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
    std::signal(SIGHUP, signal_handler);
    
    // Load configuration
    Config config = load_config(config_path);
    std::cout << "ML Engine starting..." << std::endl;
    std::cout << "Configuration loaded from: " << config_path << std::endl;
    std::cout << "  Model: " << config.model_path << std::endl;
    std::cout << "  Normalizer: " << config.normalizer_path << std::endl;
    std::cout << "  Confidence threshold: " << config.confidence_threshold << std::endl;
    
    // Validate feature order
    if (!validate_feature_order(config.feature_order_path)) {
        std::cerr << "Feature order validation failed" << std::endl;
        return 1;
    }
    
    // Initialize classifier
    Classifier classifier;
    if (!classifier.initialize(config)) {
        std::cerr << "Failed to initialize classifier" << std::endl;
        return 1;
    }
    
    // Initialize eBPF controller
    EBPFController ebpf(config);
    if (!ebpf.initialize()) {
        std::cerr << "Failed to initialize eBPF controller" << std::endl;
        return 1;
    }
    
    // Initialize logger
    VerdictLogger logger(config);
    
    // Create stream reader
    L1StreamReader reader(classifier, config);
    
    // Verdict callback
    auto verdict_callback = [&](const Verdict& verdict) {
        // Log verdict
        logger.log_verdict(verdict);
        
        // Process with eBPF controller (only if not in pipeline mode)
        if (!output_verdicts) {
            ebpf.process_verdict(verdict);
        }
        
        // Output verdict to stdout for SDN pipeline (binary format)
        if (output_verdicts) {
            std::fwrite(&verdict, sizeof(Verdict), 1, stdout);
            std::fflush(stdout);
        }
        
        // Console output for malicious flows (to stderr in pipeline mode)
        if (verdict.is_malicious && config.log_level >= 1) {
            std::ostream& out = output_verdicts ? std::cerr : std::cout;
            out << "[DETECT] " << verdict.src_ip_str() 
                << " -> " << verdict.dst_ip_str()
                << " (confidence: " << std::fixed << std::setprecision(3) << verdict.confidence << ")"
                << std::endl;
        }
        
        // Periodic stats (to stderr in pipeline mode)
        const auto& metrics = classifier.metrics();
        if (metrics.total_flows % 1000 == 0 && metrics.total_flows > 0) {
            if (output_verdicts) {
                // In pipeline mode, only print to stderr
                std::cerr << "[Stats] Flows: " << metrics.total_flows 
                         << " | Malicious: " << metrics.malicious_flows << std::endl;
            } else {
                print_stats(classifier, ebpf);
            }
        }
    };
    
    std::cout << "\n=== Ready to process flows ===" << std::endl;
    if (output_verdicts) {
        std::cout << "Pipeline mode: Writing binary verdicts to stdout for SDN control" << std::endl;
        std::cout << "eBPF updates: DISABLED (SDN control handles blocking)" << std::endl;
    } else {
        std::cout << "Standalone mode: eBPF blocking " << (ebpf.is_enabled() ? "ENABLED" : "DISABLED") << std::endl;
    }
    std::cout << "Reading from stdin (pipe from l1_daemon)..." << std::endl;
    std::cout << "Press Ctrl+C to stop\n" << std::endl;
    
    // Run stream reader
    reader.run(verdict_callback);
    
    // Final statistics
    std::cout << "\n=== Final Statistics ===" << std::endl;
    print_stats(classifier, ebpf);
    
    std::cout << "ML Engine shutdown complete" << std::endl;
    return 0;
}
