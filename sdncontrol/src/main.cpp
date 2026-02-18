#include <sdn_control/verdict_reader.hpp>
#include <sdn_control/policy_engine.hpp>
#include <sdn_control/rule_generator.hpp>
#include <sdn_control/odl_client.hpp>
#include <sdn_control/mitigation_cache.hpp>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <csignal>
#include <cstring>
#include <thread>
#include <chrono>
#include <atomic>
#include <sys/stat.h>

using namespace sdn_control;

static std::atomic<bool> g_running{true};

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        std::cout << "\nReceived termination signal, shutting down..." << std::endl;
        g_running = false;
    }
}

// Load configuration from JSON file (simplified parser)
Config load_config(const std::string& config_path) {
    Config config;  // Use defaults
    
    std::ifstream file(config_path);
    if (!file.is_open()) {
        std::cerr << "Warning: Could not open config file: " << config_path << std::endl;
        std::cerr << "         Using default configuration" << std::endl;
        return config;
    }
    
    std::string line;
    while (std::getline(file, line)) {
        if (line.find("\"odl_host\"") != std::string::npos) {
            std::size_t start = line.find(": \"") + 3;
            std::size_t end = line.find_last_of("\"");
            if (start != std::string::npos && end != std::string::npos && end > start) {
                config.odl_host = line.substr(start, end - start);
            }
        } else if (line.find("\"odl_port\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.odl_port = std::stoi(line.substr(start));
        } else if (line.find("\"block_threshold\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.block_threshold = std::stof(line.substr(start));
        } else if (line.find("\"rate_limit_threshold\"") != std::string::npos) {
            std::size_t start = line.find(": ") + 2;
            config.rate_limit_threshold = std::stof(line.substr(start));
        }
    }
    
    return config;
}

// Verdict logger
class VerdictLogger {
public:
    explicit VerdictLogger(const Config& config) : config_(config) {
        if (config_.enable_logging) {
            // Create log directory if needed
            std::size_t last_slash = config_.log_path.find_last_of('/');
            if (last_slash != std::string::npos) {
                std::string dir = config_.log_path.substr(0, last_slash);
                mkdir(dir.c_str(), 0755);
            }
            
            log_file_.open(config_.log_path, std::ios::app);
            if (!log_file_.is_open()) {
                std::cerr << "Warning: Could not open log file: " << config_.log_path << std::endl;
            } else {
                std::cout << "Decision logging enabled: " << config_.log_path << std::endl;
            }
        }
    }
    
    void log_decision(const Verdict& verdict, const MitigationDecision& decision, 
                      bool rule_installed) {
        if (!config_.enable_logging || !log_file_.is_open()) {
            return;
        }
        
        log_file_ << "{"
                  << "\"timestamp_us\":" << verdict.timestamp_us << ","
                  << "\"flow\":\"" << decision.flow_key.to_string() << "\","
                  << "\"verdict\":\"" << (verdict.is_malicious ? "malicious" : "benign") << "\","
                  << "\"confidence\":" << std::fixed << std::setprecision(4) << verdict.confidence << ","
                  << "\"action\":\"" << to_string(decision.action) << "\","
                  << "\"priority\":" << decision.priority << ","
                  << "\"timeout_sec\":" << decision.timeout_seconds << ","
                  << "\"rule_installed\":" << (rule_installed ? "true" : "false")
                  << "}\n";
        
        log_file_.flush();
    }
    
private:
    Config config_;
    std::ofstream log_file_;
};

// Background thread for cache cleanup and expired rule deletion
void cleanup_thread(ODLClient& odl_client, MitigationCache& cache, 
                    RuleGenerator& rule_gen, const Config& config) {
    while (g_running) {
        std::this_thread::sleep_for(std::chrono::seconds(config.cache_cleanup_interval_sec));
        
        if (!g_running) break;
        
        // Get expired entries
        auto expired = cache.get_expired_entries();
        
        if (config.log_level >= 2 && !expired.empty()) {
            std::cout << "Cleaning up " << expired.size() << " expired rules..." << std::endl;
        }
        
        // Delete expired flow rules from ODL
        for (const auto& key : expired) {
            std::string flow_id = rule_gen.generate_flow_id(key);
            odl_client.delete_flow(flow_id);
            cache.remove(key);
        }
        
        // Cleanup old entries from cache
        cache.cleanup_expired();
    }
}

// Print statistics
void print_stats(const PolicyEngine& policy_engine, const ODLClient& odl_client,
                 const MitigationCache& cache) {
    const auto& stats = policy_engine.statistics();
    
    std::cout << "\n========== SDN Control Statistics ==========" << std::endl;
    std::cout << "Total verdicts:      " << stats.total_verdicts << std::endl;
    std::cout << "  Malicious:         " << stats.malicious_verdicts 
              << " (" << std::fixed << std::setprecision(1) 
              << (stats.malicious_rate() * 100.0) << "%)" << std::endl;
    std::cout << "  Benign:            " << stats.benign_verdicts << std::endl;
    std::cout << "Rules installed:     " << stats.rules_installed << std::endl;
    std::cout << "Rules failed:        " << stats.rules_failed << std::endl;
    std::cout << "Active rules:        " << cache.active_count() << std::endl;
    std::cout << "Cache hits:          " << stats.cache_hits << std::endl;
    std::cout << "Cache misses:        " << stats.cache_misses << std::endl;
    std::cout << "ODL requests:        " << odl_client.requests_sent() << std::endl;
    std::cout << "ODL failures:        " << odl_client.requests_failed() << std::endl;
    std::cout << "Avg ODL latency:     " << std::fixed << std::setprecision(2)
              << stats.avg_odl_latency_ms() << " ms" << std::endl;
    std::cout << "Success rate:        " << std::fixed << std::setprecision(1)
              << (stats.success_rate() * 100.0) << "%" << std::endl;
    std::cout << "============================================\n" << std::endl;
}

int main(int argc, char** argv) {
    // Parse command line arguments
    std::string config_path = "sdncontrol/config.json";
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_path = argv[++i];
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::cout << "Usage: " << argv[0] << " [OPTIONS]" << std::endl;
            std::cout << "Options:" << std::endl;
            std::cout << "  --config PATH    Configuration file (default: sdncontrol/config.json)" << std::endl;
            std::cout << "  --help, -h       Show this help message" << std::endl;
            std::cout << "\nReads Verdict binary stream from stdin (piped from ml_engine)." << std::endl;
            std::cout << "Example: l1_daemon -i eth0 | ml_engine | sdn_control" << std::endl;
            return 0;
        }
    }
    
    // Set up signal handlers
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
    
    // Load configuration
    Config config = load_config(config_path);
    std::cout << "SDN Control starting..." << std::endl;
    std::cout << "Configuration loaded from: " << config_path << std::endl;
    std::cout << "  OpenDaylight: " << config.odl_host << ":" << config.odl_port << std::endl;
    std::cout << "  Block threshold: " << config.block_threshold << std::endl;
    std::cout << "  Rate limit threshold: " << config.rate_limit_threshold << std::endl;
    
    // Initialize components
    PolicyEngine policy_engine(config);
    RuleGenerator rule_generator(config);
    ODLClient odl_client(config);
    MitigationCache mitigation_cache(config);
    VerdictLogger logger(config);
    
    if (!odl_client.initialize()) {
        std::cerr << "Failed to initialize OpenDaylight client" << std::endl;
        std::cerr << "Error: " << odl_client.last_error() << std::endl;
        std::cerr << "Continuing in dry-run mode (no rules will be installed)" << std::endl;
    }
    
    // Start cleanup thread
    std::thread cleanup(cleanup_thread, std::ref(odl_client), std::ref(mitigation_cache),
                        std::ref(rule_generator), std::cref(config));
    
    // Create verdict reader
    VerdictReader reader;
    
    // Verdict processing callback
    auto verdict_callback = [&](const Verdict& verdict) {
        // Evaluate with policy engine
        MitigationDecision decision = policy_engine.evaluate(verdict);
        
        // Log decision
        bool rule_installed = false;
        
        // Install rule if action is needed
        if (decision.action != MitigationAction::NONE) {
            // Generate flow rule
            std::string json_rule = rule_generator.generate_flow_rule(decision);
            std::string flow_id = rule_generator.generate_flow_id(decision.flow_key);
            
            // Install in OpenDaylight
            auto start = std::chrono::steady_clock::now();
            bool success = odl_client.install_flow(flow_id, json_rule);
            auto end = std::chrono::steady_clock::now();
            
            auto latency_us = std::chrono::duration_cast<std::chrono::microseconds>(
                end - start).count();
            
            if (success) {
                // Add to cache
                mitigation_cache.add(decision.flow_key, decision, flow_id);
                rule_installed = true;
                
                // Update stats (const_cast for demonstration - better design would pass stats ref)
                auto& stats = const_cast<Statistics&>(policy_engine.statistics());
                stats.rules_installed++;
                stats.total_odl_latency_us += latency_us;
                stats.rules_active++;
                
                // Console output
                if (config.log_level >= 1) {
                    std::cout << "[MITIGATE] " << to_string(decision.action) << " - "
                              << decision.flow_key.to_string()
                              << " (confidence: " << std::fixed << std::setprecision(3) 
                              << verdict.confidence
                              << ", timeout: " << decision.timeout_seconds << "s)"
                              << std::endl;
                }
            } else {
                auto& stats = const_cast<Statistics&>(policy_engine.statistics());
                stats.rules_failed++;
                
                if (config.log_level >= 0) {
                    std::cerr << "[ERROR] Failed to install rule for " 
                             << decision.flow_key.to_string()
                             << ": " << odl_client.last_error() << std::endl;
                }
            }
        }
        
        // Log decision
        logger.log_decision(verdict, decision, rule_installed);
        
        // Periodic stats
        const auto& stats = policy_engine.statistics();
        if (stats.total_verdicts % 1000 == 0 && stats.total_verdicts > 0) {
            print_stats(policy_engine, odl_client, mitigation_cache);
        }
    };
    
    std::cout << "\n=== Ready to process verdicts ===" << std::endl;
    std::cout << "Reading from stdin (pipe from ml_engine)..." << std::endl;
    std::cout << "Press Ctrl+C to stop\n" << std::endl;
    
    // Run verdict reader
    reader.run(verdict_callback);
    
    // Shutdown
    g_running = false;
    cleanup.join();
    
    // Final statistics
    std::cout << "\n=== Final Statistics ===" << std::endl;
    print_stats(policy_engine, odl_client, mitigation_cache);
    
    std::cout << "SDN Control shutdown complete" << std::endl;
    return 0;
}
