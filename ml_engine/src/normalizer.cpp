#include <ml_engine/types.hpp>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <iostream>
#include <cstring>
#include <cmath>

namespace ml_engine {

// Simple JSON parser for normalizer.json (minimal dependencies)
// Format: {"min": [v1, v2, ...], "range": [v1, v2, ...]}
Normalizer Normalizer::load_from_file(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        throw std::runtime_error("Failed to open normalizer file: " + path);
    }
    
    std::string content((std::istreambuf_iterator<char>(file)),
                        std::istreambuf_iterator<char>());
    file.close();
    
    Normalizer norm;
    
    // Find "min" array
    std::size_t min_pos = content.find("\"min\"");
    if (min_pos == std::string::npos) {
        throw std::runtime_error("Missing 'min' field in normalizer JSON");
    }
    
    std::size_t min_bracket = content.find('[', min_pos);
    std::size_t min_end = content.find(']', min_bracket);
    if (min_bracket == std::string::npos || min_end == std::string::npos) {
        throw std::runtime_error("Invalid 'min' array format in normalizer JSON");
    }
    
    std::string min_values = content.substr(min_bracket + 1, min_end - min_bracket - 1);
    std::istringstream min_stream(min_values);
    std::string value;
    std::size_t idx = 0;
    
    while (std::getline(min_stream, value, ',') && idx < NUM_FEATURES) {
        norm.min[idx++] = std::stof(value);
    }
    
    if (idx != NUM_FEATURES) {
        throw std::runtime_error("Expected " + std::to_string(NUM_FEATURES) + 
                                 " values in 'min' array, got " + std::to_string(idx));
    }
    
    // Find "range" array
    std::size_t range_pos = content.find("\"range\"");
    if (range_pos == std::string::npos) {
        throw std::runtime_error("Missing 'range' field in normalizer JSON");
    }
    
    std::size_t range_bracket = content.find('[', range_pos);
    std::size_t range_end = content.find(']', range_bracket);
    if (range_bracket == std::string::npos || range_end == std::string::npos) {
        throw std::runtime_error("Invalid 'range' array format in normalizer JSON");
    }
    
    std::string range_values = content.substr(range_bracket + 1, range_end - range_bracket - 1);
    std::istringstream range_stream(range_values);
    idx = 0;
    
    while (std::getline(range_stream, value, ',') && idx < NUM_FEATURES) {
        norm.range[idx++] = std::stof(value);
    }
    
    if (idx != NUM_FEATURES) {
        throw std::runtime_error("Expected " + std::to_string(NUM_FEATURES) + 
                                 " values in 'range' array, got " + std::to_string(idx));
    }
    
    // Verify no NaN/Inf values
    for (std::size_t i = 0; i < NUM_FEATURES; ++i) {
        if (!std::isfinite(norm.min[i]) || !std::isfinite(norm.range[i])) {
            throw std::runtime_error("Non-finite value in normalizer at index " + std::to_string(i));
        }
    }
    
    return norm;
}

} // namespace ml_engine
