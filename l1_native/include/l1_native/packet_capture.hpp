#pragma once

#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/packet_parse.hpp>
#include <l1_native/metrics.hpp>
#include <cstddef>
#include <functional>
#include <vector>

namespace l1_native {

struct PacketBatch {
    static constexpr std::size_t MAX_BATCH = 256;
    FlowKey keys[MAX_BATCH];
    PacketInfo infos[MAX_BATCH];
    std::size_t count;
};

using PacketCallback = std::function<void(const FlowKey* key, const PacketInfo* info)>;

class PacketCapture {
public:
    PacketCapture();
    ~PacketCapture();
    PacketCapture(const PacketCapture&) = delete;
    PacketCapture& operator=(const PacketCapture&) = delete;

    bool init(const char* iface, unsigned int block_size_kb = 4096,
              unsigned int block_nr = 256, unsigned int frame_size = 2048,
              uint16_t fanout_id = 0);
    void stop();
    int run_batch(PacketBatch* batch, int timeout_ms);
    int process_ring(int timeout_ms, void (*on_packet)(void* ctx, const FlowKey* k, const PacketInfo* info), void* ctx);
    void set_metrics(CaptureMetrics* m) noexcept { metrics_ = m; }
    bool is_open() const noexcept { return fd_ >= 0; }

private:
    int fd_;
    void* ring_;
    std::size_t ring_len_;
    unsigned int block_size_;
    unsigned int block_nr_;
    CaptureMetrics* metrics_;
};

} // namespace l1_native
