#include <l1_native/daemon.hpp>
#include <l1_native/flow_key.hpp>
#include <l1_native/schema_verify.hpp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#if defined(_WIN32) || defined(__MINGW32__)
#include <windows.h>
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <chrono>
#include <thread>
#endif

#pragma pack(push, 1)
struct L1Output {
    uint32_t src_ip;    /* Network Byte Order */
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    float    features[20];
};
#pragma pack(pop)

static volatile int g_running = 1;

static void on_signal(int) {
    g_running = 0;
}

static void inference_cb(const l1_native::FlowKey* k, const float* feats) {
    if (!k || !feats) return;
    L1Output out;
    out.src_ip = htonl(k->src_ip);
    out.dst_ip = htonl(k->dst_ip);
    out.src_port = htons(k->src_port);
    out.dst_port = htons(k->dst_port);
    out.protocol = k->proto;
    std::memcpy(out.features, feats, sizeof(float) * 20);

    std::fwrite(&out, sizeof(L1Output), 1, stdout);
    /* std::fflush(stdout);  Uncomment if immediate latency is needed over throughput */
}

int main(int argc, char** argv) {
#ifdef L1_NATIVE_WINDOWS_NONPRODUCTION
    (void)argc;
    (void)argv;
    std::fprintf(stderr, "l1_native_daemon: Windows build is NON-PRODUCTION. Daemon disabled. Use Linux for production.\n");
    return 0;
#endif
    l1_native::verify_schema_hash_startup(true);
    const char* iface = "eth0";
    std::size_t max_flows = 5 * 1024 * 1024;
    double idle_sec = 30.0;
    unsigned int num_threads = 0;
    bool use_huge_pages = false;
    l1_native::CaptureMode capture_mode = l1_native::CaptureMode::af_packet;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "-i") == 0 && i + 1 < argc) { iface = argv[++i]; continue; }
        if (std::strcmp(argv[i], "-n") == 0 && i + 1 < argc) { max_flows = static_cast<std::size_t>(std::atoll(argv[++i])); continue; }
        if (std::strcmp(argv[i], "-t") == 0 && i + 1 < argc) { idle_sec = std::atof(argv[++i]); continue; }
        if (std::strcmp(argv[i], "--threads") == 0 && i + 1 < argc) { num_threads = static_cast<unsigned int>(std::atoi(argv[++i])); continue; }
        if (std::strcmp(argv[i], "--huge-pages") == 0) { use_huge_pages = true; continue; }
        if (std::strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            if (std::strcmp(argv[i + 1], "af_xdp") == 0) capture_mode = l1_native::CaptureMode::af_xdp;
            else if (std::strcmp(argv[i + 1], "af_packet") == 0) capture_mode = l1_native::CaptureMode::af_packet;
            ++i;
            continue;
        }
    }
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    l1_native::DaemonConfig config;
    config.iface = iface;
    config.max_flows = max_flows;
    config.idle_evict_sec = idle_sec;
    config.block_size_kb = 4096;
    config.block_nr = 256;
    config.batch_timeout_ms = 10;
    config.num_threads = num_threads;
    config.inference_queue_capacity = 8192;
    config.use_huge_pages = use_huge_pages;
    config.capture_mode = capture_mode;
    l1_native::Daemon daemon(config);
    daemon.set_inference_callback(inference_cb);
    if (!daemon.start()) {
        std::fprintf(stderr, "l1_native_daemon: failed to start workers on %s\n", iface);
        return 1;
    }
    while (g_running) {
#if defined(_WIN32) || defined(__MINGW32__)
        Sleep(100);
#else
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
#endif
    }
    daemon.stop();
    return 0;
}
