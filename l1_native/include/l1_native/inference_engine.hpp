#pragma once

#include <l1_native/feature_compute.hpp>
#include <cstddef>

namespace l1_native {

class NativeInferenceEngine {
public:
    NativeInferenceEngine() = default;
    ~NativeInferenceEngine() = default;
    NativeInferenceEngine(const NativeInferenceEngine&) = delete;
    NativeInferenceEngine& operator=(const NativeInferenceEngine&) = delete;

    bool load_model(const char* path);
    float predict(const float features[NUM_FEATURES]);
};

} // namespace l1_native
