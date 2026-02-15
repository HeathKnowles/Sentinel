#include <l1_native/feature_compute.hpp>
#include <iostream>
#include <vector>
#include <cmath>

using namespace l1_native;

void check_features() {
    FlowState fs;
    flow_state_init(&fs);
    
    // Simulate SYN only flow
    PacketInfo p;
    p.ts = 100.0;
    p.size = 64;
    p.protocol = 6; // TCP
    p.tcp_flags = 2; // SYN
    p.src_ip = 0x01020304;
    p.dst_ip = 0x05060708;
    p.src_port = 1234;
    p.dst_port = 80;
    
    flow_state_update(&fs, &p);
    p.ts += 0.001;
    flow_state_update(&fs, &p); // 2 SYN packets
    
    float features[NUM_FEATURES];
    flow_state_compute_features(&fs, features);
    
    // Index 4: tcp_ratio, 8: syn_ratio
    float tcp_ratio = features[4];
    float syn_ratio = features[8];
    
    std::cout << "TCP Ratio: " << tcp_ratio << "\n";
    std::cout << "SYN Ratio: " << syn_ratio << "\n";
    
    if (std::abs(tcp_ratio - 1.0f) > 0.0001) std::cerr << "FAIL: TCP ratio should be 1.0\n";
    if (std::abs(syn_ratio - 1.0f) > 0.0001) std::cerr << "FAIL: SYN ratio should be 1.0\n";
    
    if (syn_ratio > tcp_ratio + 0.00001) std::cerr << "FAIL: SYN ratio > TCP ratio\n";
    else std::cout << "PASS: Invariants hold.\n";
}

int main() {
    check_features();
    return 0;
}
