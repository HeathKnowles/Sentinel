#include <l1_native/daemon.hpp>
#include <l1_native/flow_key.hpp>
#include <l1_native/schema_verify.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#if defined(_WIN32) || defined(__MINGW32__)
#include <windows.h>
#else
#include <chrono>
#include <thread>
#endif

static volatile int g_running = 1;

static void on_signal(int) {
    g_running = 0;
}

static void inference_cb(const l1_native::FlowKey* k, const float* feats) {
    (void)k;
    std::fprintf(stdout, "%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f\n",
                 feats[0], feats[1], feats[2], feats[3], feats[4], feats[5], feats[6], feats[7],
                 feats[8], feats[9], feats[10], feats[11], feats[12], feats[13], feats[14], feats[15],
                 feats[16], feats[17], feats[18], feats[19]);
    std::fflush(stdout);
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
