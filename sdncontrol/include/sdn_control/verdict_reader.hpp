#pragma once

#include <sdn_control/types.hpp>
#include <iostream>
#include <functional>

namespace sdn_control {

using VerdictCallback = std::function<void(const Verdict&)>;

// Reads verdicts from ML engine via stdin
class VerdictReader {
public:
    VerdictReader();
    ~VerdictReader();
    
    // Read verdicts and invoke callback for each
    void run(VerdictCallback callback);
    
    // For testing: set custom input stream
    void set_input_stream(std::istream* stream) { input_stream_ = stream; }
    
private:
    std::istream* input_stream_;
    
    bool read_verdict(Verdict& verdict);
};

} // namespace sdn_control
