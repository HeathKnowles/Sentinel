#pragma once

#include <ml_engine/types.hpp>
#include <ml_engine/classifier.hpp>
#include <vector>
#include <chrono>
#include <functional>

namespace ml_engine {

using VerdictCallback = std::function<void(const Verdict&)>;

class L1StreamReader {
public:
    explicit L1StreamReader(Classifier& classifier, const Config& config);
    ~L1StreamReader();
    
    // Read from stdin and process
    void run(VerdictCallback callback);
    
    // Set custom input stream (for testing)
    void set_input_stream(std::istream* stream) { input_stream_ = stream; }
    
private:
    Classifier& classifier_;
    Config config_;
    std::istream* input_stream_;
    
    std::vector<L1Output> batch_;
    std::chrono::steady_clock::time_point batch_start_;
    
    void process_batch(VerdictCallback& callback);
    bool read_l1_output(L1Output& output);
};

} // namespace ml_engine
