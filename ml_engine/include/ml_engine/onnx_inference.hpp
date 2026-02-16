#pragma once

#include <ml_engine/types.hpp>
#include <memory>
#include <string>

namespace ml_engine {

class ONNXInference {
public:
    ONNXInference();
    ~ONNXInference();
    
    // Load model from ONNX file
    bool load_model(const std::string& model_path, int num_threads = 1);
    
    // Run inference on normalized features
    // Returns probability of being malicious (0.0-1.0)
    float predict(const float* features);
    
    // Batch inference (more efficient)
    void predict_batch(const float* features_batch, std::size_t batch_size, float* predictions);
    
    // Check if model is loaded
    bool is_loaded() const { return loaded_; }
    
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool loaded_ = false;
};

} // namespace ml_engine
