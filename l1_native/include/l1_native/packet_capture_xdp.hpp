#pragma once

#include <l1_native/flow_key.hpp>
#include <l1_native/feature_compute.hpp>
#include <l1_native/packet_parse.hpp>
#include <l1_native/metrics.hpp>
#include <cstddef>

namespace l1_native {

class PacketCaptureXdp {
public:
    PacketCaptureXdp();
    ~PacketCaptureXdp();
    PacketCaptureXdp(const PacketCaptureXdp&) = delete;
    PacketCaptureXdp& operator=(const PacketCaptureXdp&) = delete;

    bool init(const char* iface, unsigned int rx_queue_id, unsigned int frame_size = 2048,
              std::size_t num_frames = 4096);
    void stop();
    int process_ring(int timeout_ms, void (*on_packet)(void* ctx, const FlowKey* k, const PacketInfo* info), void* ctx);
    void set_metrics(CaptureMetrics* m) noexcept { metrics_ = m; }
    bool is_open() const noexcept { return xsk_ != nullptr; }

private:
    void* xsk_;
    void* umem_;
    void* umem_region_;
    std::size_t umem_size_;
    unsigned int frame_size_;
    CaptureMetrics* metrics_;
};

} // namespace l1_native
