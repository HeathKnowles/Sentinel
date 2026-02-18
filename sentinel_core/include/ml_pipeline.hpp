#pragma once

#include "packet_processor.hpp"
#include <functional>
#include <memory>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <atomic>

// Forward declare ml_engine types
namespace ml_engine {
    class Classifier;
}

namespace sentinel {

/**
 * MLVerdict - ML classification result
 */
struct MLVerdict {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    bool is_malicious;
    float confidence;
    uint64_t timestamp_us;
    int64_t inference_latency_us;
};

using VerdictCallback = std::function<void(const MLVerdict&)>;

/**
 * MLPipeline - Machine learning inference pipeline
 * 
 * Responsibilities:
 * - Batch flow records for efficient inference
 * - Normalize features using trained parameters
 * - Run ONNX model inference
 * - Call callback with verdicts
 */
class MLPipeline {
public:
    struct Config {
        std::string model_path;
        std::string normalizer_path;
        float confidence_threshold;
        size_t batch_size;
        int batch_timeout_ms;
    };
    
    struct Statistics {
        uint64_t flows_processed = 0;
        uint64_t malicious_detected = 0;
        uint64_t benign_detected = 0;
        uint64_t total_inference_us = 0;
        double avg_inference_us = 0.0;
    };
    
    explicit MLPipeline(const Config& config);
    ~MLPipeline();
    
    // Set callback for verdicts
    void set_verdict_callback(VerdictCallback callback);
    
    // Process flow (adds to batch queue)
    void process_flow(const FlowRecord& flow);
    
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
    VerdictCallback verdict_callback_;
    std::mutex callback_mutex_;
    
    // Actual ML classifier
    ml_engine::Classifier* classifier_;
    
    // Batch processing
    std::vector<FlowRecord> batch_queue_;
    std::mutex batch_mutex_;
    std::condition_variable batch_cv_;
    std::thread batch_thread_;
    
    void batch_processing_loop();
    void process_batch(const std::vector<FlowRecord>& flows);
    
    Statistics stats_;
};

} // namespace sentinel
