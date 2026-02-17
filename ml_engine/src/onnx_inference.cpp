#include <ml_engine/onnx_inference.hpp>
#include <iostream>
#include <stdexcept>
#include <cstring>

#ifdef HAVE_ONNXRUNTIME
#include <onnxruntime_cxx_api.h>
#endif

namespace ml_engine {

#ifdef HAVE_ONNXRUNTIME

struct ONNXInference::Impl {
    Ort::Env env;
    Ort::SessionOptions session_options;
    std::unique_ptr<Ort::Session> session;
    Ort::AllocatorWithDefaultOptions allocator;
    
    // Store actual strings to keep them alive
    std::vector<std::string> input_name_strings;
    std::vector<std::string> output_name_strings;
    // Then store pointers to those strings
    std::vector<const char*> input_names;
    std::vector<const char*> output_names;
    std::vector<int64_t> input_shape;
    
    Impl() : env(ORT_LOGGING_LEVEL_WARNING, "ml_engine") {
        session_options.SetIntraOpNumThreads(1);
        session_options.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_EXTENDED);
    }
};

ONNXInference::ONNXInference() : impl_(std::make_unique<Impl>()) {}

ONNXInference::~ONNXInference() = default;

bool ONNXInference::load_model(const std::string& model_path, int num_threads) {
    try {
        impl_->session_options.SetIntraOpNumThreads(num_threads);
        impl_->session = std::make_unique<Ort::Session>(impl_->env, model_path.c_str(), impl_->session_options);
        
        // Get input info
        std::size_t num_input_nodes = impl_->session->GetInputCount();
        if (num_input_nodes != 1) {
            std::cerr << "Error: Expected 1 input, got " << num_input_nodes << std::endl;
            return false;
        }
        
        Ort::AllocatedStringPtr input_name = impl_->session->GetInputNameAllocated(0, impl_->allocator);
        impl_->input_name_strings.push_back(std::string(input_name.get()));
        impl_->input_names.push_back(impl_->input_name_strings.back().c_str());
        
        Ort::TypeInfo type_info = impl_->session->GetInputTypeInfo(0);
        auto tensor_info = type_info.GetTensorTypeAndShapeInfo();
        impl_->input_shape = tensor_info.GetShape();
        
        // Verify input shape matches expected: [batch, NUM_FEATURES]
        if (impl_->input_shape.size() != 2 || impl_->input_shape[1] != static_cast<int64_t>(NUM_FEATURES)) {
            std::cerr << "Error: Expected input shape [batch, " << NUM_FEATURES << "], got [";
            for (size_t i = 0; i < impl_->input_shape.size(); ++i) {
                std::cerr << impl_->input_shape[i];
                if (i < impl_->input_shape.size() - 1) std::cerr << ", ";
            }
            std::cerr << "]" << std::endl;
            return false;
        }
        
        // Get output info
        std::size_t num_output_nodes = impl_->session->GetOutputCount();
        if (num_output_nodes < 1) {
            std::cerr << "Error: Expected at least 1 output" << std::endl;
            return false;
        }
        
        Ort::AllocatedStringPtr output_name = impl_->session->GetOutputNameAllocated(0, impl_->allocator);
        impl_->output_name_strings.push_back(std::string(output_name.get()));
        impl_->output_names.push_back(impl_->output_name_strings.back().c_str());
        
        loaded_ = true;
        std::cout << "ONNX model loaded successfully: " << model_path << std::endl;
        std::cout << "  Input: " << impl_->input_names[0] << " [batch, " << NUM_FEATURES << "]" << std::endl;
        std::cout << "  Output: " << impl_->output_names[0] << std::endl;
        
        return true;
    } catch (const Ort::Exception& e) {
        std::cerr << "ONNX Error: " << e.what() << std::endl;
        loaded_ = false;
        return false;
    } catch (const std::exception& e) {
        std::cerr << "Error loading model: " << e.what() << std::endl;
        loaded_ = false;
        return false;
    }
}

float ONNXInference::predict(const float* features) {
    float prediction = 0.0f;
    predict_batch(features, 1, &prediction);
    return prediction;
}

void ONNXInference::predict_batch(const float* features_batch, std::size_t batch_size, float* predictions) {
    if (!loaded_) {
        std::cerr << "Error: Model not loaded" << std::endl;
        std::memset(predictions, 0, batch_size * sizeof(float));
        return;
    }
    
    try {
        // Create input tensor
        std::vector<int64_t> input_shape = {static_cast<int64_t>(batch_size), NUM_FEATURES};
        std::size_t input_tensor_size = batch_size * NUM_FEATURES;
        
        auto memory_info = Ort::MemoryInfo::CreateCpu(OrtArenaAllocator, OrtMemTypeDefault);
        Ort::Value input_tensor = Ort::Value::CreateTensor<float>(
            memory_info, 
            const_cast<float*>(features_batch), 
            input_tensor_size,
            input_shape.data(), 
            input_shape.size()
        );
        
        // Run inference
        auto output_tensors = impl_->session->Run(
            Ort::RunOptions{nullptr},
            impl_->input_names.data(),
            &input_tensor,
            1,
            impl_->output_names.data(),
            1
        );
        
        // Extract predictions
        float* output_data = output_tensors[0].GetTensorMutableData<float>();
        auto output_shape = output_tensors[0].GetTensorTypeAndShapeInfo().GetShape();
        
        // Handle different output formats (sklearn RandomForest can output probabilities or single values)
        if (output_shape.size() == 2 && output_shape[1] == 2) {
            // Binary classification probabilities [batch, 2]: extract class 1 probability
            for (std::size_t i = 0; i < batch_size; ++i) {
                predictions[i] = output_data[i * 2 + 1];  // Probability of malicious class
            }
        } else if (output_shape.size() == 2 && output_shape[1] == 1) {
            // Single probability output [batch, 1]
            for (std::size_t i = 0; i < batch_size; ++i) {
                predictions[i] = output_data[i];
            }
        } else if (output_shape.size() == 1) {
            // Flat array [batch]
            std::memcpy(predictions, output_data, batch_size * sizeof(float));
        } else {
            std::cerr << "Warning: Unexpected output shape, using first value" << std::endl;
            for (std::size_t i = 0; i < batch_size; ++i) {
                predictions[i] = output_data[0];
            }
        }
        
    } catch (const Ort::Exception& e) {
        std::cerr << "ONNX inference error: " << e.what() << std::endl;
        std::memset(predictions, 0, batch_size * sizeof(float));
    }
}

#else  // Stub implementation when ONNX Runtime is not available

struct ONNXInference::Impl {};

ONNXInference::ONNXInference() : impl_(std::make_unique<Impl>()) {}

ONNXInference::~ONNXInference() = default;

bool ONNXInference::load_model(const std::string& model_path, int num_threads) {
    (void)num_threads;
    std::cerr << "Error: ONNX Runtime not available. Cannot load model: " << model_path << std::endl;
    std::cerr << "Please install ONNX Runtime and rebuild." << std::endl;
    loaded_ = false;
    return false;
}

float ONNXInference::predict(const float* features) {
    (void)features;
    return 0.0f;
}

void ONNXInference::predict_batch(const float* features_batch, std::size_t batch_size, float* predictions) {
    (void)features_batch;
    std::memset(predictions, 0, batch_size * sizeof(float));
}

#endif  // HAVE_ONNXRUNTIME

} // namespace ml_engine
