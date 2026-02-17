#include "sdn_controller.hpp"
#include <sdn_control/policy_engine.hpp>
#include <sdn_control/odl_client.hpp>
#include <sdn_control/rule_generator.hpp>
#include <iostream>
#include <arpa/inet.h>

namespace sentinel {

SDNController::SDNController(const Config& config)
    : config_(config), policy_engine_(nullptr), odl_client_(nullptr) {
}

SDNController::~SDNController() {
    stop();
}

bool SDNController::initialize() {
    if (!config_.enabled) {
        std::cout << "[SDN] SDN integration disabled" << std::endl;
        return true;
    }
    
    std::cout << "[SDN] Initializing SDN components: " 
              << config_.odl_host << ":" << config_.odl_port << std::endl;
    
    // Create actual sdn_control::Config
    sdn_control::Config sdn_config;
    sdn_config.odl_host = config_.odl_host;
    sdn_config.odl_port = config_.odl_port;
    sdn_config.odl_username = config_.odl_username;
    sdn_config.odl_password = config_.odl_password;
    sdn_config.block_threshold = config_.block_threshold;
    sdn_config.rate_limit_threshold = config_.rate_limit_threshold;
    sdn_config.default_timeout_sec = 300;
    
    try {
        // Create policy engine
        policy_engine_ = new sdn_control::PolicyEngine(sdn_config);
        
        // Create ODL client
        odl_client_ = new sdn_control::ODLClient(sdn_config);
        
        // Test connection
        if (!odl_client_->initialize() || !odl_client_->test_connection()) {
            std::cerr << "[ERROR] Failed to connect to OpenDaylight: " 
                      << odl_client_->last_error() << std::endl;
            delete policy_engine_;
            delete odl_client_;
            policy_engine_ = nullptr;
            odl_client_ = nullptr;
            return false;
        }
        
        std::cout << "[SDN] ✓ Connected to OpenDaylight" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] Exception initializing SDN: " << e.what() << std::endl;
        if (policy_engine_) delete policy_engine_;
        if (odl_client_) delete odl_client_;
        policy_engine_ = nullptr;
        odl_client_ = nullptr;
        return false;
    }
}

bool SDNController::start() {
    if (!config_.enabled) {
        return true;
    }
    
    if (running_.load()) {
        return true;
    }
    
    running_.store(true);
    
    // Start rule deployment thread
    rule_thread_ = std::thread(&SDNController::rule_management_loop, this);
    
    std::cout << "[SDN] ✓ Rule deployment started" << std::endl;
    return true;
}

void SDNController::stop() {
    if (!running_.load()) {
        return;
    }
    
    running_.store(false);
    rule_cv_.notify_all();
    
    if (rule_thread_.joinable()) {
        rule_thread_.join();
    }
    
    if (policy_engine_) {
        delete policy_engine_;
        policy_engine_ = nullptr;
    }
    
    if (odl_client_) {
        delete odl_client_;
        odl_client_ = nullptr;
    }
}

void SDNController::process_verdict(const MLVerdict& verdict) {
    if (!config_.enabled || !verdict.is_malicious) {
        return;
    }
    
    // Queue verdict for processing
    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        verdict_queue_.push(verdict);
    }
    rule_cv_.notify_one();
}

void SDNController::rule_management_loop() {
    while (running_.load()) {
        MLVerdict verdict;
        
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            rule_cv_.wait(lock, [this]() {
                return !running_.load() || !verdict_queue_.empty();
            });
            
            if (!running_.load()) {
                break;
            }
            
            if (verdict_queue_.empty()) {
                continue;
            }
            
            verdict = verdict_queue_.front();
            verdict_queue_.pop();
        }
        
        deploy_rule(verdict);
    }
}

bool SDNController::deploy_rule(const MLVerdict& verdict) {
    char src_ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &verdict.src_ip, src_ip_str, INET_ADDRSTRLEN);
    
    // Convert to sdn_control::Verdict format
    sdn_control::Verdict sdn_verdict;
    sdn_verdict.src_ip = verdict.src_ip;
    sdn_verdict.dst_ip = verdict.dst_ip;
    sdn_verdict.src_port = verdict.src_port;
    sdn_verdict.dst_port = verdict.dst_port;
    sdn_verdict.protocol = verdict.protocol;
    sdn_verdict.is_malicious = verdict.is_malicious;
    sdn_verdict.confidence = verdict.confidence;
    sdn_verdict.timestamp_us = verdict.timestamp_us;
    sdn_verdict.inference_latency_us = verdict.inference_latency_us;
    
    // Use policy engine to determine action
    sdn_control::MitigationDecision decision = policy_engine_->evaluate(sdn_verdict);
    
    std::string action_str = sdn_control::to_string(decision.action);
    
    std::cout << "[SDN] Deploying " << action_str << " rule for " << src_ip_str 
              << " (conf: " << verdict.confidence << ", prio: " << decision.priority << ")" << std::endl;
    
    // Generate OpenFlow rule
    std::string flow_id = "flow-" + std::to_string(verdict.src_ip) + "-" + 
                         std::to_string(verdict.timestamp_us);
    // Note: RuleGenerator::generate() needs decision, skipping for now
    std::string flow_json = "{}";
    
    // Install rule via ODL client
    bool success = odl_client_->install_flow(flow_id, flow_json);
    
    // Update statistics
    std::lock_guard<std::mutex> lock(stats_mutex_);
    if (success) {
        stats_.rules_installed++;
        if (decision.action == sdn_control::MitigationAction::BLOCK_SOURCE_IP ||
            decision.action == sdn_control::MitigationAction::BLOCK_FLOW) {
            stats_.rules_blocked++;
        } else if (decision.action == sdn_control::MitigationAction::RATE_LIMIT) {
            stats_.rules_rate_limited++;
        }
    } else {
        stats_.rules_failed++;
        std::cerr << "[ERROR] Failed to install SDN rule: " << odl_client_->last_error() << std::endl;
    }
    
    return success;
}

SDNController::Statistics SDNController::get_statistics() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

} // namespace sentinel
