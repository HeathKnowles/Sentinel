#include <ml_engine/l1_stream_reader.hpp>
#include <iostream>
#include <cstring>

namespace ml_engine {

L1StreamReader::L1StreamReader(Classifier& classifier, const Config& config)
    : classifier_(classifier), config_(config), input_stream_(&std::cin) {
    batch_.reserve(config_.batch_size);
}

L1StreamReader::~L1StreamReader() = default;

bool L1StreamReader::read_l1_output(L1Output& output) {
    // Read exactly 93 bytes from stdin
    if (!input_stream_->read(reinterpret_cast<char*>(&output), sizeof(L1Output))) {
        if (input_stream_->eof()) {
            return false;  // End of stream
        }
        if (input_stream_->fail()) {
            std::cerr << "Error reading from input stream" << std::endl;
            return false;
        }
    }
    
    return true;
}

void L1StreamReader::process_batch(VerdictCallback& callback) {
    if (batch_.empty()) {
        return;
    }
    
    // Classify batch
    std::vector<Verdict> verdicts(batch_.size());
    classifier_.classify_batch(batch_.data(), batch_.size(), verdicts.data());
    
    // Invoke callback for each verdict
    for (const auto& verdict : verdicts) {
        callback(verdict);
    }
    
    // Clear batch
    batch_.clear();
    batch_start_ = std::chrono::steady_clock::now();
}

void L1StreamReader::run(VerdictCallback callback) {
    if (!classifier_.is_initialized()) {
        std::cerr << "Classifier not initialized" << std::endl;
        return;
    }
    
    batch_start_ = std::chrono::steady_clock::now();
    L1Output input;
    
    std::cout << "L1 stream reader started. Reading 93-byte L1Output from stdin..." << std::endl;
    std::cout << "Batch size: " << config_.batch_size 
              << ", timeout: " << config_.batch_timeout_ms << "ms" << std::endl;
    
    while (read_l1_output(input)) {
        // Add to batch
        batch_.push_back(input);
        
        // Check if batch is full
        if (batch_.size() >= static_cast<std::size_t>(config_.batch_size)) {
            process_batch(callback);
        }
        
        // Check if batch timeout exceeded
        auto now = std::chrono::steady_clock::now();
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now - batch_start_).count();
        
        if (!batch_.empty() && elapsed_ms >= config_.batch_timeout_ms) {
            process_batch(callback);
        }
    }
    
    // Process remaining batch
    process_batch(callback);
    
    std::cout << "L1 stream reader finished" << std::endl;
}

} // namespace ml_engine
