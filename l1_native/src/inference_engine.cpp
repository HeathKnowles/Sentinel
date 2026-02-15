#include <l1_native/inference_engine.hpp>

namespace l1_native {

bool NativeInferenceEngine::load_model(const char* path) {
    (void)path;
#if defined(ENABLE_ONNX)
    return false;
#else
    return false;
#endif
}

float NativeInferenceEngine::predict(const float features[NUM_FEATURES]) {
    (void)features;
#if defined(ENABLE_ONNX)
    return 0.0f;
#else
    return 0.0f;
#endif
}

} // namespace l1_native
