#pragma once

#include <ml_engine/types.hpp>
#include <ml_engine/onnx_inference.hpp>
#include <memory>

namespace ml_engine {

class Classifier {
public:
    Classifier();
    ~Classifier();
    
    // Initialize with model and normalizer
    bool initialize(const Config& config);
    
    // Classify single flow from L1Output
    Verdict classify(const L1Output& input);
    
    // Batch classification (more efficient)
    void classify_batch(const L1Output* inputs, std::size_t count, Verdict* verdicts);
    
    // Get current metrics
    const Metrics& metrics() const { return metrics_; }
    
    bool is_initialized() const { return initialized_; }
    
private:
    Config config_;
    Normalizer normalizer_;
    ONNXInference inference_;
    Metrics metrics_;
    bool initialized_ = false;
    
    // Convert L1Output to Verdict with inference result
    Verdict make_verdict(const L1Output& input, float confidence, int64_t infer_latency_us);
};

} // namespace ml_engine
