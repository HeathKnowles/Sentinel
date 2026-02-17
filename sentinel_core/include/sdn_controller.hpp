#pragma once

#include "ml_pipeline.hpp"
#include <memory>
#include <atomic>
#include <queue>
#include <thread>
#include <mutex>
#include <condition_variable>

// Forward declare sdn_control types
namespace sdn_control {
    class PolicyEngine;
    class ODLClient;
}

namespace sentinel {

/**
 * SDNController - OpenDaylight SDN integration
 * 
 * Responsibilities:
 * - Receive ML verdicts
 * - Make policy decisions (block, rate-limit, pass)
 * - Generate OpenFlow rules
 * - Deploy rules to OpenDaylight controller
 * - Manage rule lifecycle (timeouts, cleanup)
 */
class SDNController {
public:
    struct Config {
        bool enabled;
        std::string odl_host;
        uint16_t odl_port;
        std::string odl_username;
        std::string odl_password;
        float block_threshold;
        float rate_limit_threshold;
    };
    
    struct Statistics {
        uint64_t verdicts_processed = 0;
        uint64_t rules_installed = 0;
        uint64_t rules_failed = 0;
        uint64_t rules_blocked = 0;
        uint64_t rules_rate_limited = 0;
    };
    
    explicit SDNController(const Config& config);
    ~SDNController();
    
    // Process verdict and deploy rules
    void process_verdict(const MLVerdict& verdict);
    
    // Lifecycle
    bool initialize();
    bool start();
    void stop();
    bool is_running() const { return running_.load(); }
    
    // Statistics
    Statistics get_statistics() const;
    
private:
    Config config_;
    std::atomic<bool> running_{false};
    
    // Actual SDN components
    sdn_control::PolicyEngine* policy_engine_;
    sdn_control::ODLClient* odl_client_;
    
    mutable std::mutex stats_mutex_;
    Statistics stats_;
    
    // Rule deployment queue
    std::queue<MLVerdict> verdict_queue_;
    std::mutex queue_mutex_;
    std::condition_variable rule_cv_;
    std::thread rule_thread_;
    
    void rule_management_loop();
    bool deploy_rule(const MLVerdict& verdict);
};

} // namespace sentinel
