#include "sentinel_core.hpp"
#include <iostream>
#include <fstream>
#include <csignal>
#include <thread>
#include <chrono>

namespace sentinel {

// Global pointer for signal handling
static SentinelCore* g_sentinel_instance = nullptr;

static void signal_handler(int sig) {
    if (g_sentinel_instance && (sig == SIGINT || sig == SIGTERM)) {
        std::cerr << "\nReceived signal " << sig << ", shutting down..." << std::endl;
        g_sentinel_instance->stop();
    }
}

} // namespace sentinel

int main(int argc, char** argv) {
    using namespace sentinel;
    
    std::cout << "╔════════════════════════════════════════════════════════╗" << std::endl;
    std::cout << "║     Sentinel Core - Integrated DDoS Detection         ║" << std::endl;
    std::cout << "╚════════════════════════════════════════════════════════╝" << std::endl;
    std::cout << std::endl;
    
    // Parse arguments
    std::string config_path = "sentinel_config.json";
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (std::string(argv[i]) == "--help" || std::string(argv[i]) == "-h") {
            std::cout << "Usage: " << argv[0] << " [OPTIONS]" << std::endl;
            std::cout << std::endl;
            std::cout << "Options:" << std::endl;
            std::cout << "  --config PATH    Configuration file (default: sentinel_config.json)" << std::endl;
            std::cout << "  --help, -h       Show this help" << std::endl;
            std::cout << std::endl;
            std::cout << "Integrated Components:" << std::endl;
            std::cout << "  L0: XDP/eBPF Proxy    - Kernel-space flood filtering" << std::endl;
            std::cout << "  L1: Packet Processor  - Feature extraction (20 features)" << std::endl;
            std::cout << "  L2: ML Pipeline       - ONNX inference engine" << std::endl;
            std::cout << "  L3: SDN Controller    - OpenDaylight integration" << std::endl;
            std::cout << std::endl;
            return 0;
        }
    }
    
    // Load configuration
    std::cout << "[INFO] Loading configuration: " << config_path << std::endl;
    SentinelCore::Config config;
    try {
        config = SentinelCore::Config::load_from_file(config_path);
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] Failed to load configuration: " << e.what() << std::endl;
        std::cerr << "[INFO] Using default configuration" << std::endl;
    }
    
    std::cout << "[INFO] Interface: " << config.interface << std::endl;
    std::cout << "[INFO] XDP Proxy: " << (config.enable_xdp ? "enabled" : "disabled") << std::endl;
    std::cout << "[INFO] SDN Control: " << (config.enable_sdn ? "enabled" : "disabled") << std::endl;
    std::cout << std::endl;
    
    // Create Sentinel Core
    SentinelCore sentinel(config);
    g_sentinel_instance = &sentinel;
    
    // Setup signal handlers
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
    
    // Initialize
    std::cout << "[INIT] Initializing Sentinel Core..." << std::endl;
    if (!sentinel.initialize()) {
        std::cerr << "[ERROR] Failed to initialize Sentinel Core" << std::endl;
        return 1;
    }
    std::cout << "[INIT] ✓ Initialization complete" << std::endl;
    std::cout << std::endl;
    
    // Start
    std::cout << "[START] Starting Sentinel Core..." << std::endl;
    if (!sentinel.start()) {
        std::cerr << "[ERROR] Failed to start Sentinel Core" << std::endl;
        return 1;
    }
    
    std::cout << std::endl;
    std::cout << "╔════════════════════════════════════════════════════════╗" << std::endl;
    std::cout << "║            Sentinel Core OPERATIONAL                   ║" << std::endl;
    std::cout << "╚════════════════════════════════════════════════════════╝" << std::endl;
    std::cout << std::endl;
    std::cout << "[INFO] System is running. Press Ctrl+C to stop." << std::endl;
    std::cout << std::endl;
    
    // Main loop - print statistics periodically
    while (sentinel.is_running()) {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        
        if (sentinel.is_running()) {
            sentinel.print_statistics();
        }
    }
    
    std::cout << std::endl;
    std::cout << "[SHUTDOWN] Stopping Sentinel Core..." << std::endl;
    sentinel.stop();
    
    // Final statistics
    std::cout << std::endl;
    std::cout << "╔════════════════════════════════════════════════════════╗" << std::endl;
    std::cout << "║             Final Statistics                           ║" << std::endl;
    std::cout << "╚════════════════════════════════════════════════════════╝" << std::endl;
    sentinel.print_statistics();
    
    std::cout << std::endl;
    std::cout << "[INFO] Sentinel Core shutdown complete" << std::endl;
    
    return 0;
}
