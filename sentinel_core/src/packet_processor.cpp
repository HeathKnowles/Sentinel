#include "packet_processor.hpp"
#include <l1_native/daemon.hpp>
#include <l1_native/flow_key.hpp>
#include <iostream>
#include <cstring>
#include <arpa/inet.h>

namespace sentinel {

PacketProcessor::PacketProcessor(const Config& config)
    : config_(config), daemon_(nullptr) {
}

PacketProcessor::~PacketProcessor() {
    stop();
}

bool PacketProcessor::start() {
    if (running_.load()) {
        return true;
    }
    
    std::cout << "[L1] Starting l1_native daemon on " << config_.interface << std::endl;
    
    // Create actual l1_native daemon configuration
    l1_native::DaemonConfig daemon_config;
    daemon_config.iface = config_.interface.c_str();
    daemon_config.max_flows = config_.max_flows;
    daemon_config.idle_evict_sec = config_.idle_evict_sec;
    // Use valid TPACKET_V3 sizes: block_size must be page-aligned and power of 2
    daemon_config.block_size_kb = 256;  // 256KB blocks
    daemon_config.block_nr = 32;         // 32 blocks = 8MB total
    daemon_config.batch_timeout_ms = 100;
    daemon_config.num_threads = config_.num_threads;
    daemon_config.inference_queue_capacity = 10000;
    daemon_config.use_huge_pages = config_.use_huge_pages;
    daemon_config.capture_mode = l1_native::CaptureMode::af_packet;
    
    try {
        daemon_ = new l1_native::Daemon(daemon_config);
        
        // Set inference callback to convert to our FlowRecord format
        daemon_->set_inference_callback(
            [this](const l1_native::FlowKey* key, const float* features) {
                this->handle_inference(key, features);
            }
        );
        
        if (!daemon_->start()) {
            std::cerr << "[ERROR] Failed to start l1_native daemon" << std::endl;
            delete daemon_;
            daemon_ = nullptr;
            return false;
        }
        
        running_.store(true);
        
        // Start daemon run loop in background thread
        capture_thread_ = std::thread([this]() {
            if (daemon_) {
                daemon_->run();
            }
        });
        
        std::cout << "[L1] ✓ l1_native daemon started" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] Exception starting daemon: " << e.what() << std::endl;
        if (daemon_) {
            delete daemon_;
            daemon_ = nullptr;
        }
        return false;
    }
}

void PacketProcessor::stop() {
    if (!running_.load()) {
        return;
    }
    
    running_.store(false);
    
    if (daemon_) {
        daemon_->stop();
    }
    
    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }
    
    if (daemon_) {
        delete daemon_;
        daemon_ = nullptr;
    }
}

void PacketProcessor::set_flow_callback(FlowCallback callback) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    flow_callback_ = std::move(callback);
}

void PacketProcessor::handle_inference(const l1_native::FlowKey* key, const float* features) {
    // Convert l1_native format to our FlowRecord format
    FlowRecord flow;
    flow.src_ip = key->src_ip;
    flow.dst_ip = key->dst_ip;
    flow.src_port = key->src_port;
    flow.dst_port = key->dst_port;
    flow.protocol = key->proto;
    
    // Copy 20 features
    std::memcpy(flow.features, features, 20 * sizeof(float));
    
    flow.timestamp_us = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    // Update stats
    stats_.flows_total++;
    stats_.packets_captured++; // Approximate
    
    // Call user callback
    std::lock_guard<std::mutex> lock(callback_mutex_);
    if (flow_callback_) {
        flow_callback_(flow);
    }
}

PacketProcessor::Statistics PacketProcessor::get_statistics() const {
    Statistics stats = stats_;
    if (daemon_) {
        stats.flows_active = daemon_->flow_count();
        
        // Get actual packet counts from all workers
        uint64_t total_packets = 0;
        for (const auto& worker : daemon_->workers()) {
            auto* metrics = worker->metrics();
            if (metrics) {
                total_packets += metrics->packets_processed.load(std::memory_order_relaxed);
            }
        }
        stats.packets_captured = total_packets;
    }
    return stats;
}

} // namespace sentinel
