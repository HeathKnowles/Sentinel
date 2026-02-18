#include <sdn_control/verdict_reader.hpp>
#include <iostream>
#include <cstring>

namespace sdn_control {

VerdictReader::VerdictReader() 
    : input_stream_(&std::cin) {
}

VerdictReader::~VerdictReader() = default;

bool VerdictReader::read_verdict(Verdict& verdict) {
    // Read exactly sizeof(Verdict) bytes from stdin
    // Verdict structure from ML engine (same binary format)
    if (!input_stream_->read(reinterpret_cast<char*>(&verdict), sizeof(Verdict))) {
        if (input_stream_->eof()) {
            return false;  // End of stream
        }
        if (input_stream_->fail()) {
            std::cerr << "Error reading verdict from input stream" << std::endl;
            return false;
        }
    }
    
    return true;
}

void VerdictReader::run(VerdictCallback callback) {
    std::cout << "Verdict reader started. Reading from stdin..." << std::endl;
    std::cout << "Expecting binary Verdict structures from ML engine" << std::endl;
    
    Verdict verdict;
    while (read_verdict(verdict)) {
        callback(verdict);
    }
    
    std::cout << "Verdict reader finished (stream closed)" << std::endl;
}

} // namespace sdn_control
