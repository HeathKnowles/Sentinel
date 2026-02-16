#include <ml_engine/classifier.hpp>
#include <chrono>
#include <iostream>
#include <cstring>
#include <arpa/inet.h>

namespace ml_engine {

Classifier::Classifier() = default;
Classifier::~Classifier() = default;

bool Classifier::initialize(const Config& config) {
    config_ = config;
    
    try {
        // Load normalizer
        normalizer_ = Normalizer::load_from_file(config_.normalizer_path);
        std::cout << "Normalizer loaded from: " << config_.normalizer_path << std::endl;
        
        // Load ONNX model
        if (!inference_.load_model(config_.model_path, config_.onnx_threads)) {
            std::cerr << "Failed to load ONNX model: " << config_.model_path << std::endl;
            return false;
        }
        
        initialized_ = true;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Initialization error: " << e.what() << std::endl;
        initialized_ = false;
        return false;
    }
}

Verdict Classifier::make_verdict(const L1Output& input, float confidence, int64_t infer_latency_us) {
    Verdict v;
    
    // Convert network byte order to host byte order
    v.src_ip = ntohl(input.src_ip);
    v.dst_ip = ntohl(input.dst_ip);
    v.src_port = ntohs(input.src_port);
    v.dst_port = ntohs(input.dst_port);
    v.protocol = input.protocol;
    
    // Apply confidence threshold
    v.is_malicious = (confidence >= config_.confidence_threshold);
    v.confidence = confidence;
    
    // Timestamp
    auto now = std::chrono::system_clock::now();
    v.timestamp_us = std::chrono::duration_cast<std::chrono::microseconds>(
        now.time_since_epoch()).count();
    v.inference_latency_us = infer_latency_us;
    
    return v;
}

Verdict Classifier::classify(const L1Output& input) {
    Verdict verdict;
    classify_batch(&input, 1, &verdict);
    return verdict;
}

void Classifier::classify_batch(const L1Output* inputs, std::size_t count, Verdict* verdicts) {
    if (!initialized_) {
        std::cerr << "Classifier not initialized" << std::endl;
        std::memset(verdicts, 0, count * sizeof(Verdict));
        return;
    }
    
    auto start = std::chrono::high_resolution_clock::now();
    
    // Normalize features for all inputs
    std::vector<float> normalized_features(count * NUM_FEATURES);
    for (std::size_t i = 0; i < count; ++i) {
        // Copy features from input
        std::memcpy(&normalized_features[i * NUM_FEATURES], 
                    inputs[i].features, 
                    NUM_FEATURES * sizeof(float));
        
        // Normalize in-place
        normalizer_.normalize(&normalized_features[i * NUM_FEATURES]);
    }
    
    // Run batch inference
    std::vector<float> predictions(count);
    inference_.predict_batch(normalized_features.data(), count, predictions.data());
    
    auto end = std::chrono::high_resolution_clock::now();
    int64_t infer_latency_us = std::chrono::duration_cast<std::chrono::microseconds>(
        end - start).count();
    
    // Create verdicts
    for (std::size_t i = 0; i < count; ++i) {
        verdicts[i] = make_verdict(inputs[i], predictions[i], infer_latency_us / count);
        
        // Update metrics
        metrics_.total_flows++;
        if (verdicts[i].is_malicious) {
            metrics_.malicious_flows++;
        } else {
            metrics_.benign_flows++;
        }
        metrics_.total_inference_time_us += infer_latency_us / count;
    }
}

} // namespace ml_engine
