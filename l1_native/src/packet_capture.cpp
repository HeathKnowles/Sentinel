#include <l1_native/packet_capture.hpp>

#if defined(__linux__)
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#endif

namespace l1_native {

#if !defined(__linux__)
PacketCapture::PacketCapture() : fd_(-1), metrics_(nullptr), ring_(nullptr), ring_len_(0), block_size_(0), block_nr_(0) {}
PacketCapture::~PacketCapture() {}
void PacketCapture::stop() {}
bool PacketCapture::init(const char*, unsigned int, unsigned int, unsigned int, uint16_t) { return false; }
int PacketCapture::run_batch(PacketBatch* batch, int) {
    if (batch) batch->count = 0;
    return 0;
}
int PacketCapture::process_ring(int, void (*)(void*, const FlowKey*, const PacketInfo*), void*) { return 0; }
#else
#ifndef PACKET_FANOUT
#define PACKET_FANOUT 18
#endif
#ifndef PACKET_FANOUT_CPU
#define PACKET_FANOUT_CPU 2
#endif
#ifndef TPACKET_ALIGNMENT
#define TPACKET_ALIGNMENT 16
#endif
#ifndef TPACKET_ALIGN
#define TPACKET_ALIGN(x) (((x) + TPACKET_ALIGNMENT - 1) & ~(TPACKET_ALIGNMENT - 1))
#endif
#ifndef TPACKET3_HDRLEN
#define TPACKET3_HDRLEN (TPACKET_ALIGN(sizeof(struct tpacket3_hdr)) + sizeof(struct sockaddr_ll))
#endif

PacketCapture::PacketCapture()
    : fd_(-1), ring_(nullptr), ring_len_(0), block_size_(0), block_nr_(0), metrics_(nullptr) {}

PacketCapture::~PacketCapture() {
    stop();
}

void PacketCapture::stop() {
    if (ring_ && ring_len_) {
        munmap(ring_, ring_len_);
        ring_ = nullptr;
        ring_len_ = 0;
    }
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
}

bool PacketCapture::init(const char* iface, unsigned int block_size_kb,
                         unsigned int block_nr, unsigned int frame_size,
                         uint16_t fanout_id) {
    if (fd_ >= 0) return false;
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        std::fprintf(stderr, "[L1 ERROR] Failed to create AF_PACKET socket: %s\n", strerror(errno));
        return false;
    }
    int v = TPACKET_V3;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &v, sizeof(v)) != 0) {
        std::fprintf(stderr, "[L1 ERROR] Failed to set PACKET_VERSION: %s\n", strerror(errno));
        close(fd);
        return false;
    }
    unsigned int block_size = block_size_kb * 1024;
    struct tpacket_req3 req;
    std::memset(&req, 0, sizeof(req));
    req.tp_block_size = block_size;
    req.tp_block_nr = block_nr;
    req.tp_frame_size = frame_size;
    req.tp_frame_nr = (block_size * block_nr) / frame_size;
    req.tp_retire_blk_tov = 10;  // Reduced to 10ms for faster packet delivery
    
    std::fprintf(stderr, "[L1 DEBUG] TPACKET_V3 config: block_size=%u, block_nr=%u, frame_size=%u, frame_nr=%u, timeout=%ums\n",
                 block_size, block_nr, frame_size, req.tp_frame_nr, req.tp_retire_blk_tov);
    if (setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) != 0) {
        std::fprintf(stderr, "[L1 ERROR] Failed to set PACKET_RX_RING: %s\n", strerror(errno));
        close(fd);
        return false;
    }
    std::size_t ring_len = static_cast<std::size_t>(block_size) * block_nr;
    void* ring = mmap(nullptr, ring_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) {
        std::fprintf(stderr, "[L1 ERROR] Failed to mmap RX ring: %s\n", strerror(errno));
        close(fd);
        return false;
    }
    if (fanout_id != 0) {
        std::fprintf(stderr, "Configuring PACKET_FANOUT: id=%u\n", fanout_id);
        struct fanout_args fa;
        std::memset(&fa, 0, sizeof(fa));
        fa.type_flags = PACKET_FANOUT_CPU;
        fa.id = fanout_id;
        fa.max_num_members = 256;
        if (setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &fa, sizeof(fa)) != 0) {
            std::fprintf(stderr, "[L1 ERROR] Failed to set PACKET_FANOUT: %s\n", strerror(errno));
            munmap(ring, ring_len);
            close(fd);
            return false;
        }
    } else {
        std::fprintf(stderr, "PACKET_FANOUT disabled (single thread mode)\n");
    }
    
    // Enable promiscuous mode
    struct packet_mreq mr;
    std::memset(&mr, 0, sizeof(mr));
    mr.mr_ifindex = if_nametoindex(iface);
    mr.mr_type = PACKET_MR_PROMISC;
    if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) != 0) {
        std::fprintf(stderr, "[L1 WARN] Failed to enable promiscuous mode: %s\n", strerror(errno));
        // Continue anyway - might work without it
    } else {
        std::fprintf(stderr, "Promiscuous mode enabled\n");
    }
    
    struct sockaddr_ll sll;
    std::memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = if_nametoindex(iface);
    sll.sll_protocol = htons(ETH_P_ALL);
    if (sll.sll_ifindex == 0) {
        std::fprintf(stderr, "[L1 ERROR] Interface '%s' not found\n", iface);
        munmap(ring, ring_len);
        close(fd);
        return false;
    }
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) != 0) {
        std::fprintf(stderr, "[L1 ERROR] Failed to bind to interface '%s': %s\n", iface, strerror(errno));
        munmap(ring, ring_len);
        close(fd);
        return false;
    }
    
    std::fprintf(stderr, "[L1 DEBUG] AF_PACKET socket bound successfully to %s (ifindex=%d)\n", iface, sll.sll_ifindex);
    
    fd_ = fd;
    ring_ = ring;
    ring_len_ = ring_len;
    block_size_ = block_size;
    block_nr_ = block_nr;
    return true;
}

int PacketCapture::run_batch(PacketBatch* batch, int timeout_ms) {
    if (!batch || fd_ < 0 || !ring_) {
        if (batch) batch->count = 0;
        return 0;
    }
    batch->count = 0;
    struct pollfd pfd;
    pfd.fd = fd_;
    pfd.events = POLLIN;
    int r = poll(&pfd, 1, timeout_ms);
    if (r < 0) {
        static int err_count = 0;
        if (++err_count < 5) {
            std::fprintf(stderr, "[L1 DEBUG] poll() error: %s\n", strerror(errno));
        }
        return r;
    }
    if (r == 0) {
        static int timeout_count = 0;
        if (++timeout_count == 100) {
            std::fprintf(stderr, "[L1 DEBUG] 100 poll timeouts - no packets arriving\n");
            timeout_count = 0;
        }
        return 0;
    }
    
    // Poll returned packets available
    static bool first_packet = true;
    static int poll_success_count = 0;
    if (first_packet) {
        std::fprintf(stderr, "[L1 DEBUG] First packet batch available (poll returned >0)!\n");
        first_packet = false;
    }
    
    ++poll_success_count;
    
    unsigned int total_in_blocks = 0;
    unsigned int blocks_with_data = 0;
    for (unsigned int b = 0; b < block_nr_ && batch->count < PacketBatch::MAX_BATCH; ++b) {
        char* block_start = static_cast<char*>(ring_) + static_cast<std::size_t>(b) * block_size_;
        struct tpacket_block_desc* bd = reinterpret_cast<struct tpacket_block_desc*>(block_start);
        if ((bd->hdr.bh1.block_status & TP_STATUS_USER) == 0) continue;
        ++blocks_with_data;
        unsigned int num_pkts = bd->hdr.bh1.num_pkts;
        total_in_blocks += num_pkts;
        
        if (poll_success_count < 5) {
            std::fprintf(stderr, "[L1 DEBUG] Block %u: status=0x%x, num_pkts=%u\n", 
                        b, bd->hdr.bh1.block_status, num_pkts);
        }
        total_in_blocks += num_pkts;
        unsigned int offset = bd->hdr.bh1.offset_to_first_pkt;
        for (unsigned int i = 0; i < num_pkts && batch->count < PacketBatch::MAX_BATCH; ++i) {
            struct tpacket3_hdr* hdr = reinterpret_cast<struct tpacket3_hdr*>(block_start + offset);
            unsigned int len = hdr->tp_snaplen;
            // Use tp_mac offset to get actual packet data (Ethernet header start)
            char* data = block_start + offset + hdr->tp_mac;
            double ts = hdr->tp_sec + hdr->tp_nsec * 1e-9;
            FlowKey key;
            PacketInfo info;
            if (parse_packet(reinterpret_cast<const unsigned char*>(data), len, ts, &key, &info)) {
                batch->keys[batch->count] = key;
                batch->infos[batch->count] = info;
                batch->count++;
            }
            offset += hdr->tp_next_offset;
        }
        __sync_synchronize();
        bd->hdr.bh1.block_status = 0;
    }
    if (metrics_) {
        metrics_->ring_packets_total.fetch_add(total_in_blocks, std::memory_order_relaxed);
        metrics_->ring_packets_processed.fetch_add(static_cast<unsigned>(batch->count), std::memory_order_relaxed);
    }
#if defined(__linux__)
    if (metrics_ && fd_ >= 0) {
        struct tpacket_stats_v3 st;
        socklen_t slen = sizeof(st);
        if (getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &st, &slen) == 0)
            metrics_->ring_packets_dropped.store(st.tp_drops, std::memory_order_relaxed);
    }
#endif
    return static_cast<int>(batch->count);
}

int PacketCapture::process_ring(int timeout_ms, void (*on_packet)(void* ctx, const FlowKey* k, const PacketInfo* info), void* ctx) {
    if (!on_packet || !ctx || fd_ < 0 || !ring_) return 0;
    struct pollfd pfd;
    pfd.fd = fd_;
    pfd.events = POLLIN;
    
    int r = poll(&pfd, 1, timeout_ms);
    if (r < 0) {
        static int err_count = 0;
        if (++err_count < 5) {
            std::fprintf(stderr, "[L1 DEBUG process_ring] poll() error: %s\n", strerror(errno));
        }
        return 0;
    }
    if (r == 0) {
        static int timeout_count = 0;
        if (++timeout_count == 100) {
            std::fprintf(stderr, "[L1 DEBUG process_ring] 100 poll timeouts - no packets arriving\n");
            timeout_count = 0;
        }
        return 0;
    }
    
    // Poll returned packets available
    static bool first_packet = true;
    if (first_packet) {
        std::fprintf(stderr, "[L1 DEBUG process_ring] First packet batch available (poll returned >0)!\n");
        first_packet = false;
    }
    
    int processed = 0;
    unsigned int total_in_blocks = 0;
    static int poll_success_count = 0;
    ++poll_success_count;
    
    for (unsigned int b = 0; b < block_nr_; ++b) {
        char* block_start = static_cast<char*>(ring_) + static_cast<std::size_t>(b) * block_size_;
        struct tpacket_block_desc* bd = reinterpret_cast<struct tpacket_block_desc*>(block_start);
        if ((bd->hdr.bh1.block_status & TP_STATUS_USER) == 0) continue;
        unsigned int num_pkts = bd->hdr.bh1.num_pkts;
        total_in_blocks += num_pkts;
        
        if (poll_success_count < 5) {
            std::fprintf(stderr, "[L1 DEBUG process_ring] Block %u: status=0x%x, num_pkts=%u\n", 
                        b, bd->hdr.bh1.block_status, num_pkts);
        }
        
        unsigned int offset = bd->hdr.bh1.offset_to_first_pkt;
        for (unsigned int i = 0; i < num_pkts; ++i) {
            struct tpacket3_hdr* hdr = reinterpret_cast<struct tpacket3_hdr*>(block_start + offset);
            unsigned int len = hdr->tp_snaplen;
            // Use tp_mac offset to get actual packet data (Ethernet header start)
            const unsigned char* data = reinterpret_cast<const unsigned char*>(block_start + offset + hdr->tp_mac);
            double ts = hdr->tp_sec + hdr->tp_nsec * 1e-9;
            FlowKey key;
            PacketInfo pinfo;
            if (parse_packet(data, len, ts, &key, &pinfo)) {
                on_packet(ctx, &key, &pinfo);
                processed++;
            }
            offset += hdr->tp_next_offset;
        }
        __sync_synchronize();
        bd->hdr.bh1.block_status = 0;
    }
    
    if (poll_success_count < 5 && (processed > 0 || total_in_blocks > 0)) {
        std::fprintf(stderr, "[L1 DEBUG process_ring] Processed %d packets (parsed OK), total in blocks: %u\n", 
                    processed, total_in_blocks);
    }
    
    if (metrics_) {
        metrics_->ring_packets_total.fetch_add(total_in_blocks, std::memory_order_relaxed);
        metrics_->ring_packets_processed.fetch_add(static_cast<unsigned>(processed), std::memory_order_relaxed);
    }
    if (fd_ >= 0 && metrics_) {
        struct tpacket_stats_v3 st;
        socklen_t slen = sizeof(st);
        if (getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &st, &slen) == 0)
            metrics_->ring_packets_dropped.store(st.tp_drops, std::memory_order_relaxed);
    }
    return processed;
}
#endif

} // namespace l1_native
