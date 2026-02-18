#include "ml_pipeline.hpp"
#include <ml_engine/classifier.hpp>
#include <iostream>
#include <fstream>
#include <chrono>
#include <arpa/inet.h>
#include <cstring>

namespace sentinel {

MLPipeline::MLPipeline(const Config& config)
    : config_(config), classifier_(nullptr) {
}

MLPipeline::~MLPipeline() {
    stop();
    if (classifier_) {
        delete classifier_;
        classifier_ = nullptr;
    }
}

bool MLPipeline::initialize() {
    std::cout << "[ML] Initializing C++ ML engine" << std::endl;
    
    // Create ml_engine configuration
    ml_engine::Config ml_config;
    ml_config.model_path = config_.model_path;
    ml_config.normalizer_path = config_.normalizer_path;
    ml_config.confidence_threshold = config_.confidence_threshold;
    ml_config.batch_size = config_.batch_size;
    ml_config.batch_timeout_ms = config_.batch_timeout_ms;
    ml_config.enable_ebpf = false; // We handle eBPF separately
    ml_config.enable_logging = false;
    
    try {
        classifier_ = new ml_engine::Classifier();
        
        if (!classifier_->initialize(ml_config)) {
            std::cerr << "[ERROR] Failed to initialize ML classifier" << std::endl;
            delete classifier_;
            classifier_ = nullptr;
            return false;
        }
        
        std::cout << "[ML] ✓ C++ ML engine initialized" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] Exception initializing ML: " << e.what() << std::endl;
        if (classifier_) {
            delete classifier_;
            classifier_ = nullptr;
        }
        return false;
    }
}

bool MLPipeline::start() {
    if (running_.load()) {
        return true;
    }
    
    if (!classifier_) {
        std::cerr << "[ERROR] Classifier not initialized" << std::endl;
        return false;
    }
    
    running_.store(true);
    
    // Start batch processing thread
    batch_thread_ = std::thread(&MLPipeline::batch_processing_loop, this);
    
    std::cout << "[ML] ✓ Batch inference started" << std::endl;
    return true;
}

void MLPipeline::stop() {
    if (!running_.load()) {
        return;
    }
    
    running_.store(false);
    batch_cv_.notify_all();
    
    if (batch_thread_.joinable()) {
        batch_thread_.join();
    }
}

void MLPipeline::set_verdict_callback(VerdictCallback callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    verdict_callback_ = std::move(callback);
}

void MLPipeline::process_flow(const FlowRecord& flow) {
    // Add to batch queue
    {
        std::lock_guard<std::mutex> lock(batch_mutex_);
        batch_queue_.push_back(flow);
    }
    batch_cv_.notify_one();
}

void MLPipeline::batch_processing_loop() {
    while (running_.load()) {
        std::vector<FlowRecord> batch;
        
        {
            std::unique_lock<std::mutex> lock(batch_mutex_);
            
            // Wait for batch to fill or timeout
            batch_cv_.wait_for(lock, std::chrono::milliseconds(config_.batch_timeout_ms),
                [this]() {
                    return !running_.load() || 
                           batch_queue_.size() >= config_.batch_size;
                });
            
            if (!running_.load()) {
                break;
            }
            
            // Take batch
            size_t batch_size = std::min(batch_queue_.size(), config_.batch_size);
            if (batch_size > 0) {
                batch.insert(batch.end(),
                            batch_queue_.begin(),
                            batch_queue_.begin() + batch_size);
                batch_queue_.erase(batch_queue_.begin(),
                                  batch_queue_.begin() + batch_size);
            }
        }
        
        if (!batch.empty()) {
            process_batch(batch);
        }
    }
}

void MLPipeline::process_batch(const std::vector<FlowRecord>& batch) {
    if (!classifier_) {
        return;
    }
    
    // Convert FlowRecords to ml_engine::L1Output format
    std::vector<ml_engine::L1Output> inputs;
    inputs.reserve(batch.size());
    
    for (const auto& flow : batch) {
        ml_engine::L1Output input;
        
        // Convert to network byte order for header
        input.src_ip = htonl(flow.src_ip);
        input.dst_ip = htonl(flow.dst_ip);
        input.src_port = htons(flow.src_port);
        input.dst_port = htons(flow.dst_port);
        input.protocol = flow.protocol;
        
        // Copy features (already in host byte order)
        std::memcpy(input.features, flow.features, 20 * sizeof(float));
        
        inputs.push_back(input);
    }
    
    // Run batch classification
    std::vector<ml_engine::Verdict> verdicts(inputs.size());
    classifier_->classify_batch(inputs.data(), inputs.size(), verdicts.data());
    
    // Convert verdicts to our format and call callbacks
    for (size_t i = 0; i < verdicts.size(); ++i) {
        const auto& ml_verdict = verdicts[i];
        
        MLVerdict verdict;
        verdict.src_ip = ml_verdict.src_ip;
        verdict.dst_ip = ml_verdict.dst_ip;
        verdict.src_port = ml_verdict.src_port;
        verdict.dst_port = ml_verdict.dst_port;
        verdict.protocol = ml_verdict.protocol;
        verdict.is_malicious = ml_verdict.is_malicious;
        verdict.confidence = ml_verdict.confidence;
        verdict.timestamp_us = ml_verdict.timestamp_us;
        verdict.inference_latency_us = ml_verdict.inference_latency_us;
        
        // Update stats
        stats_.flows_processed++;
        stats_.total_inference_us += verdict.inference_latency_us;
        stats_.avg_inference_us = static_cast<double>(stats_.total_inference_us) / 
                                  static_cast<double>(stats_.flows_processed);
        
        if (verdict.is_malicious) {
            stats_.malicious_detected++;
        } else {
            stats_.benign_detected++;
        }
        
        // Call verdict callback
        std::lock_guard<std::mutex> lock(callback_mutex_);
        if (verdict_callback_) {
            verdict_callback_(verdict);
        }
    }
}

MLPipeline::Statistics MLPipeline::get_statistics() const {
    Statistics stats = stats_;
    return stats;
}

} // namespace sentinel
