#include <l1_native/flow_table.hpp>
#include <thread>
#include <vector>
#include <iostream>
#include <atomic>
#include <chrono>

using namespace l1_native;

// Hack to access private members for testing
// This relies on FlowTable layout not changing, which is brittle but fine for audit
// We will just instantiate the table and verify public behavior primarily,
// but to check internals we might need to inspect memory.

void stress_test() {
    // Capacity 1M
    FlowTable ft(1024 * 1024);
    
    std::atomic<bool> running{true};
    std::atomic<long> ops{0};
    
    auto worker = [&](int id) {
        while (running) {
            // Simulate acquire/release cycle
            double ts = 1000.0 + id;
            bool created = false;
            FlowKey key;
            key.src_ip = 10;
            key.dst_ip = 20;
            key.src_port = 100 + id; // Distinct keys per thread to avoid collision logic noise
            key.dst_port = 80;
            key.protocol = 6;
            
            // We can't directly call acquire_slot as it is private, 
            // but find_or_create calls it.
            // To stress the allocator, we need to create then release.
            // Release is only via eviction or manual release_state_index (public).
            
            FlowHot* flow = ft.find_or_create(key, ts, &created);
            if (flow) {
                // Simulate some work
                flow->hot_state.n++;
                 // Force immediate release to stress stack
                 // We need the state index.
                 // FlowHot has state_index.
                 uint32_t idx = flow->state_index;
                 // We must manually evict/release.
                 // release_state_index is public.
                 ft.release_state_index(idx);
                 ops++;
            }
        }
    };

    std::vector<std::thread> threads;
    for(int i=0; i<4; ++i) threads.emplace_back(worker, i);
    
    std::this_thread::sleep_for(std::chrono::seconds(5));
    running = false;
    for(auto& t : threads) t.join();
    
    std::cout << "Total ops: " << ops << "\n";
    std::cout << "Free count: " << ft.free_state_count() << "\n";
    std::cout << "State capacity: " << ft.state_capacity() << "\n";
    
    if (ft.free_state_count() != ft.state_capacity()) {
        std::cerr << "FAIL: Leak detected or corruption. Free=" << ft.free_state_count() << " Cap=" << ft.state_capacity() << "\n";
    } else {
        std::cout << "PASS: No leaks detected.\n";
    }
}

int main() {
    stress_test();
    return 0;
}
