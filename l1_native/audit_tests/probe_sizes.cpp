#include <iostream>
#include <l1_native/flow_table.hpp>
#include <l1_native/feature_compute.hpp>
#include <cstddef>

using namespace l1_native;

int main() {
    std::cout << "sizeof(HotState): " << sizeof(HotState) << "\n";
    std::cout << "sizeof(FlowHot): " << sizeof(FlowHot) << "\n";
    std::cout << "offsetof(FlowHot, hot_state): " << offsetof(FlowHot, hot_state) << "\n";
    std::cout << "NUM_FEATURES: " << NUM_FEATURES << "\n";
    
    if (sizeof(HotState) != 64) {
        std::cerr << "FAIL: sizeof(HotState) != 64\n";
        return 1;
    }
    if (sizeof(FlowHot) != 128) {
        std::cerr << "FAIL: sizeof(FlowHot) != 128\n";
        return 1;
    }
    if (NUM_FEATURES != 20) {
        std::cerr << "FAIL: NUM_FEATURES != 20\n";
        return 1;
    }
    std::cout << "PASS: Static assertions verified runtime.\n";
    return 0;
}
