#include <l1_native/packet_capture_xdp.hpp>
#include <l1_native/packet_parse.hpp>
#include <cstddef>
#include <cstring>

#if defined(__linux__)
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_xdp.h>
#include <linux/bpf.h>
#ifndef SOL_XDP
#define SOL_XDP 274
#endif
#include <sys/syscall.h>
#include <sys/ioctl.h>
#endif

namespace l1_native {

#if !defined(__linux__)
PacketCaptureXdp::PacketCaptureXdp()
    : xsk_(nullptr), umem_(nullptr), umem_region_(nullptr), umem_size_(0), frame_size_(0), metrics_(nullptr) {}
PacketCaptureXdp::~PacketCaptureXdp() { stop(); }
void PacketCaptureXdp::stop() {}
bool PacketCaptureXdp::init(const char*, unsigned int, unsigned int, std::size_t) { return false; }
int PacketCaptureXdp::process_ring(int, void (*)(void*, const FlowKey*, const PacketInfo*), void*) { return 0; }
#else

namespace {

#ifndef AF_XDP
#define AF_XDP 44
#endif

static int bpf_syscall(int cmd, union bpf_attr* attr) {
    return static_cast<int>(syscall(SYS_bpf, cmd, attr, sizeof(*attr)));
}

[[maybe_unused]]
static int bpf_obj_get(const char* path) {
    union bpf_attr attr;
    std::memset(&attr, 0, sizeof(attr));
    attr.pathname = reinterpret_cast<__u64>(path);
    return bpf_syscall(BPF_OBJ_GET, &attr);
}

[[maybe_unused]]
static int bpf_map_update_elem(int fd, const void* key, const void* value, __u64 flags) {
    union bpf_attr attr;
    std::memset(&attr, 0, sizeof(attr));
    attr.map_fd = static_cast<__u32>(fd);
    attr.key = reinterpret_cast<__u64>(key);
    attr.value = reinterpret_cast<__u64>(value);
    attr.flags = flags;
    return bpf_syscall(BPF_MAP_UPDATE_ELEM, &attr);
}

} // namespace

struct XdpState {
    int fd{-1};
    void* umem_region{nullptr};
    std::size_t umem_size{0};
    std::size_t ring_size{0};
    void* rx_ring{nullptr};
    void* fill_ring{nullptr};
    void* comp_ring{nullptr};
    std::size_t frame_size{0};
    std::size_t num_frames{0};
    unsigned int fill_ring_mask{0};
    unsigned int rx_ring_mask{0};
    __u32* fill_producer{nullptr};
    __u32* fill_consumer{nullptr};
    __u64* fill_desc{nullptr};
    __u32* rx_producer{nullptr};
    __u32* rx_consumer{nullptr};
    struct xdp_desc* rx_desc{nullptr};
    __u32* comp_producer{nullptr};
    __u32* comp_consumer{nullptr};
    __u64* comp_desc{nullptr};
};

PacketCaptureXdp::PacketCaptureXdp()
    : xsk_(nullptr), umem_(nullptr), umem_region_(nullptr), umem_size_(0), frame_size_(0), metrics_(nullptr) {}

PacketCaptureXdp::~PacketCaptureXdp() {
    stop();
}

void PacketCaptureXdp::stop() {
    XdpState* s = static_cast<XdpState*>(xsk_);
    if (!s) return;
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    if (s->rx_ring && s->ring_size) munmap(s->rx_ring, s->ring_size);
    if (s->fill_ring && s->ring_size) munmap(s->fill_ring, s->ring_size);
    if (s->comp_ring && s->ring_size) munmap(s->comp_ring, s->ring_size);
    if (s->umem_region && s->umem_size) munmap(s->umem_region, s->umem_size);
    s->rx_ring = s->fill_ring = s->comp_ring = s->umem_region = nullptr;
    s->umem_size = s->ring_size = 0;
    delete s;
    xsk_ = nullptr;
    umem_ = nullptr;
    umem_region_ = nullptr;
    umem_size_ = 0;
}

bool PacketCaptureXdp::init(const char* iface, unsigned int rx_queue_id, unsigned int frame_size, std::size_t num_frames) {
    if (xsk_) return false;
    unsigned int ifindex = if_nametoindex(iface);
    if (ifindex == 0) return false;
    if (num_frames == 0 || (num_frames & (num_frames - 1)) != 0) num_frames = 4096;
    if (frame_size < 2048 || (frame_size & (frame_size - 1)) != 0) frame_size = 2048;

    std::size_t umem_size = num_frames * static_cast<std::size_t>(frame_size);
    std::size_t umem_align = 4096;
    if (umem_size % umem_align) umem_size = (umem_size + umem_align - 1) & ~(umem_align - 1);

    int fd = socket(AF_XDP, SOCK_RAW, 0);
    if (fd < 0) return false;

    void* umem_region = mmap(nullptr, umem_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (umem_region == MAP_FAILED) {
        close(fd);
        return false;
    }

    struct xdp_umem_reg umem_reg;
    std::memset(&umem_reg, 0, sizeof(umem_reg));
    umem_reg.addr = reinterpret_cast<__u64>(umem_region);
    umem_reg.len = umem_size;
    umem_reg.chunk_size = static_cast<__u32>(frame_size);
    umem_reg.headroom = 0;
    if (setsockopt(fd, SOL_XDP, XDP_UMEM_REG, &umem_reg, sizeof(umem_reg)) != 0) {
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }

    unsigned int rx_ring_sz = static_cast<unsigned int>(num_frames);
    unsigned int fill_sz = static_cast<unsigned int>(num_frames);
    unsigned int comp_sz = static_cast<unsigned int>(num_frames);

    if (setsockopt(fd, SOL_XDP, XDP_RX_RING, &rx_ring_sz, sizeof(rx_ring_sz)) != 0) {
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }
    if (setsockopt(fd, SOL_XDP, XDP_UMEM_FILL_RING, &fill_sz, sizeof(fill_sz)) != 0) {
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }
    if (setsockopt(fd, SOL_XDP, XDP_UMEM_COMPLETION_RING, &comp_sz, sizeof(comp_sz)) != 0) {
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }

    std::size_t page_size = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
    if (page_size == 0) page_size = 4096;

    void* rx_ring = mmap(nullptr, 3 * page_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, XDP_PGOFF_RX_RING);
    if (rx_ring == MAP_FAILED) {
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }
    void* fill_ring = mmap(nullptr, 3 * page_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, XDP_UMEM_PGOFF_FILL_RING);
    if (fill_ring == MAP_FAILED) {
        munmap(rx_ring, 3 * page_size);
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }
    void* comp_ring = mmap(nullptr, 3 * page_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, XDP_UMEM_PGOFF_COMPLETION_RING);
    if (comp_ring == MAP_FAILED) {
        munmap(fill_ring, 3 * page_size);
        munmap(rx_ring, 3 * page_size);
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }

    __u32* rx_prod = reinterpret_cast<__u32*>(rx_ring);
    __u32* rx_cons = reinterpret_cast<__u32*>(rx_ring) + 1;
    struct xdp_desc* rx_descs = reinterpret_cast<struct xdp_desc*>(reinterpret_cast<char*>(rx_ring) + 2 * page_size);
    __u32* fill_prod = reinterpret_cast<__u32*>(fill_ring);
    __u32* fill_cons = reinterpret_cast<__u32*>(fill_ring) + 1;
    __u64* fill_descs = reinterpret_cast<__u64*>(reinterpret_cast<char*>(fill_ring) + 2 * page_size);
    __u32* comp_prod = reinterpret_cast<__u32*>(comp_ring);
    __u32* comp_cons = reinterpret_cast<__u32*>(comp_ring) + 1;
    __u64* comp_descs = reinterpret_cast<__u64*>(reinterpret_cast<char*>(comp_ring) + 2 * page_size);

    for (unsigned int i = 0; i < fill_sz; ++i)
        fill_descs[i] = static_cast<__u64>(i) * static_cast<__u64>(frame_size);
    __atomic_store_n(fill_prod, fill_sz, __ATOMIC_RELEASE);

    struct sockaddr_xdp sxdp;
    std::memset(&sxdp, 0, sizeof(sxdp));
    sxdp.sxdp_family = AF_XDP;
    sxdp.sxdp_ifindex = ifindex;
    sxdp.sxdp_queue_id = static_cast<__u32>(rx_queue_id);
    sxdp.sxdp_flags = 0;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&sxdp), sizeof(sxdp)) != 0) {
        munmap(comp_ring, 3 * page_size);
        munmap(fill_ring, 3 * page_size);
        munmap(rx_ring, 3 * page_size);
        munmap(umem_region, umem_size);
        close(fd);
        return false;
    }

    std::size_t ring_sz = 3 * page_size;
    XdpState* s = new XdpState();
    s->fd = fd;
    s->umem_region = umem_region;
    s->umem_size = umem_size;
    s->ring_size = ring_sz;
    s->rx_ring = rx_ring;
    s->fill_ring = fill_ring;
    s->comp_ring = comp_ring;
    s->frame_size = frame_size;
    s->num_frames = num_frames;
    s->fill_ring_mask = fill_sz - 1;
    s->rx_ring_mask = rx_ring_sz - 1;
    s->fill_producer = fill_prod;
    s->fill_consumer = fill_cons;
    s->fill_desc = fill_descs;
    s->rx_producer = rx_prod;
    s->rx_consumer = rx_cons;
    s->rx_desc = rx_descs;
    s->comp_producer = comp_prod;
    s->comp_consumer = comp_cons;
    s->comp_desc = comp_descs;

    xsk_ = s;
    umem_ = umem_region;
    umem_region_ = umem_region;
    umem_size_ = umem_size;
    frame_size_ = frame_size;
    return true;
}

int PacketCaptureXdp::process_ring(int timeout_ms, void (*on_packet)(void* ctx, const FlowKey* k, const PacketInfo* info), void* ctx) {
    (void)timeout_ms;
    XdpState* s = static_cast<XdpState*>(xsk_);
    if (!s || s->fd < 0 || !on_packet || !ctx) return 0;
    /*
     * TRUE DEDICATED BUSY LOOP. Zero syscalls, zero dynamic allocation, ZERO scheduler interaction.
     * No poll(), no sched_yield(), no sleep(). Assume worker runs on isolated core (e.g. isolcpus).
     * Empty loop uses CPU pause to reduce power/contention; no yield to OS.
     */
    const unsigned int max_empty_spins = 65536;
    for (unsigned int spin = 0; spin < max_empty_spins; ++spin) {
        __u32 rx_prod = __atomic_load_n(s->rx_producer, __ATOMIC_ACQUIRE);
        __u32 rx_cons = __atomic_load_n(s->rx_consumer, __ATOMIC_ACQUIRE);
        unsigned int nb_rx = rx_prod - rx_cons;
        if (nb_rx == 0) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
            __builtin_ia32_pause();
#elif defined(__aarch64__)
            __asm__ __volatile__("yield" ::: "memory");
#else
            (void)0;
#endif
            continue;
        }

    double ts_base = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
    int processed = 0;
    unsigned int total = 0;
    char* umem_base = static_cast<char*>(s->umem_region);

    __u32 fill_prod = __atomic_load_n(s->fill_producer, __ATOMIC_ACQUIRE);
    for (unsigned int i = 0; i < nb_rx; ++i) {
        struct xdp_desc* d = &s->rx_desc[(rx_cons + i) & s->rx_ring_mask];
        __u64 addr = d->addr;
        __u32 len = d->len;
        if (len == 0 || addr + len > s->umem_size) continue;
        total++;
        const unsigned char* data = reinterpret_cast<const unsigned char*>(umem_base + addr);
        FlowKey key;
        PacketInfo pinfo;
        if (parse_packet(data, len, ts_base, &key, &pinfo)) {
            on_packet(ctx, &key, &pinfo);
            processed++;
        }
        s->fill_desc[(fill_prod + i) & s->fill_ring_mask] = addr;
    }

    __atomic_add_fetch(s->rx_consumer, nb_rx, __ATOMIC_RELEASE);
    __atomic_add_fetch(s->fill_producer, nb_rx, __ATOMIC_RELEASE);

    if (metrics_) {
        metrics_->ring_packets_total.fetch_add(total, std::memory_order_relaxed);
        metrics_->ring_packets_processed.fetch_add(static_cast<unsigned>(processed), std::memory_order_relaxed);
    }
    return processed;
    }
    return 0;
}

#endif

} // namespace l1_native
