# Sentinel DDoS Detection System

Multi-layered real-time DDoS detection and mitigation system combining XDP/eBPF, high-performance C feature extraction, ML inference, and SDN control.

## 🎯 System Architecture

```mermaid
graph TD
┌─────────────┐
│   Network   │
└──────┬──────┘
       │
       ▼
┌────────────────────────────────────────────┐
│  L0: XDP/eBPF Proxy (C)                    │  <1μs latency
│  • Drops obvious floods at NIC             │  Stateless
│  • Per-CPU lockless operation              │
└───────────────┬────────────────────────────┘
                │ Clean traffic
                ▼
┌────────────────────────────────────────────┐
│  L1: Feature Extraction (l1_native - C)    │  High perf
│  • AF_XDP packet capture                   │  Millions flows/sec
│  • 20 statistical features per flow        │
│  • Outputs 93-byte binary stream           │
└───────────────┬────────────────────────────┘
                │ Feature vectors (stdout)
                ▼
┌────────────────────────────────────────────┐
│  L2: ML Inference (ml_engine - C)          │  Real-time
│  • ONNX Random Forest model                │  Batch inference
│  • Confidence-based classification         │
│  • Outputs binary Verdict stream           │
└───────────────┬────────────────────────────┘
                │ Verdicts (stdout)
                ▼
┌────────────────────────────────────────────┐
│  L3: SDN Control (sdn_control - C)         │  Automated
│  • Policy engine with adaptive timeouts    │  Network-wide
│  • OpenDaylight REST API integration       │  mitigation
│  • Deploys mitigation rules to switches    │
└────────────────────────────────────────────┘
```

## 🚀 Quick Start

### 1. Build All Components

```bash
# Build l1_native (C feature extraction)
cd l1_native && mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo .. && cmake --build . -j
cd ../..

# Build ml_engine (C ML inference)
cd ml_engine && mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release .. && make -j$(nproc)
cd ../..

# Build sdn_control (C SDN integration)
cd sdncontrol && mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release .. && make -j$(nproc)
cd ../..
```

### 2. Validate Integration

```bash
./validate_integration.sh
```

### 3. Start Full Pipeline

```bash
# Configure your network interface and settings
vim sentinel_config.json

# Start the system (requires root for XDP/packet capture)
sudo ./start_sentinel.sh start
```

### 4. Monitor System

```bash
# Check status
sudo ./start_sentinel.sh status

# View live logs
./start_sentinel.sh logs

# View specific component
./start_sentinel.sh logs ml
```

## 📁 Project Structure

```
Sentinel/
├── proxy/                      # L0 - XDP/eBPF flood filter (C)
│   ├── xdp_flood_filter.c     # Kernel-space XDP program
│   ├── controller.py          # User-space controller
│   └── README.md
├── l1_native/                 # L1 - Feature extraction (C)
│   ├── src/                   # C implementation
│   ├── include/               # Public headers
│   ├── CMakeLists.txt
│   └── README.md
├── l1/                        # L1 - Python bridge (legacy)
│   ├── infer_service.py       # Python inference service
│   ├── feature_extractor.py   # Feature computation
│   └── README.md
├── ml_engine/                 # L2 - ML inference (C)
│   ├── src/                   # C implementation
│   ├── include/               # ML engine headers
│   ├── models/                # ONNX model & normalizer
│   └── README.md
├── sdncontrol/                # L3 - SDN control (C)
│   ├── src/                   # C implementation
│   ├── include/               # SDN control headers
│   └── README.md
├── start_sentinel.sh          # Main integration script
├── validate_integration.sh    # System validation
├── sentinel_config.json       # Unified configuration
├── INTEGRATION.md             # Detailed integration guide
├── README.md                  # This file
└── docs/                      # UI Integration Analysis
```

## 🔧 Configuration

### Unified Configuration: `sentinel_config.json`

```json
{
  "network": { "interface": "eth0" },
  "proxy": { "enabled": true, "mode": 2 },
  "l1_native": { "capture_mode": "af_xdp" },
  "ml_engine": { "confidence_threshold": 0.8 },
  "sdn_control": { "enabled": true, "odl_host": "localhost" }
}
```

See [INTEGRATION.md](INTEGRATION.md) for detailed configuration options.

## 📊 Features

### XDP/eBPF Proxy (L0)
- ✅ Sub-microsecond latency
- ✅ Stateless flood detection
- ✅ Per-CPU lockless maps
- ✅ SYN/UDP/ICMP flood protection
- ✅ Whitelist/Blacklist modes

### Feature Extraction (L1)
- ✅ AF_XDP zero-copy capture
- ✅ Robin Hood hash flow table
- ✅ 20 statistical features per flow
- ✅ Welford's algorithm for variance
- ✅ Multi-threaded with NUMA awareness
- ✅ Millions of flows per second

### ML Inference (L2)
- ✅ ONNX Random Forest model
- ✅ Batch inference optimization
- ✅ Min-max normalization
- ✅ Confidence-based classification
- ✅ Real-time verdict streaming
- ✅ eBPF map integration (optional)

### SDN Control (L3)
- ✅ OpenDaylight integration
- ✅ Adaptive timeout calculation
- ✅ Policy engine with thresholds
- ✅ Mitigation cache
- ✅ OpenFlow rule generation
- ✅ Network-wide enforcement

## 🎯 Operating Modes

### Mode 1: Full Pipeline (Recommended)
```bash
XDP → l1_native → ml_engine → sdn_control → OpenDaylight
```
Best for production SDN environments with network-wide mitigation.

### Mode 2: Standalone eBPF
```bash
XDP → l1_native → ml_engine (eBPF blocking)
```
Best for single-host protection without SDN controller.

### Mode 3: Detection Only
```bash
l1_native → ml_engine (log only)
```
Best for monitoring and model tuning.

## 📈 Performance

| Component   | Throughput           | Latency        | CPU Usage     |
|-------------|---------------------|----------------|---------------|
| XDP Filter  | 10+ Gbps            | <1μs           | <1% per core  |
| l1_native   | 5M+ flows/sec       | ~10μs/flow     | 1-2 cores     |
| ml_engine   | 100K+ inferences/s  | ~100μs/batch   | 1 core        |
| sdn_control | 10K+ rules/sec      | ~1ms/rule      | <1 core       |

## 🔍 Monitoring & Logs

### Real-Time Monitoring
```bash
./start_sentinel.sh logs        # All components
./start_sentinel.sh logs proxy  # XDP statistics
./start_sentinel.sh logs l1     # Feature extraction
./start_sentinel.sh logs ml     # ML inference
./start_sentinel.sh logs sdn    # SDN decisions
```

### Structured Logs
- `ml_engine/logs/verdicts.jsonl` - All ML verdicts
- `sdncontrol/logs/decisions.jsonl` - Mitigation decisions
- `logs/*.log` - Component runtime logs

## 🛠️ Dependencies

### System Requirements
- Linux kernel 5.x+ (for AF_XDP)
- Root access (for XDP and packet capture)
- 4+ CPU cores recommended
- 8+ GB RAM

### Build Dependencies
```bash
# Ubuntu/Debian
sudo apt-get install -y \
    build-essential cmake \
    python3 python3-pip \
    libcurl4-openssl-dev \
    libbpf-dev \
    python3-bpfcc \
    linux-headers-$(uname -r)

# ONNX Runtime
wget https://github.com/microsoft/onnxruntime/releases/download/v1.15.1/onnxruntime-linux-x64-1.15.1.tgz
tar -xzf onnxruntime-linux-x64-1.15.1.tgz
sudo cp -r onnxruntime-linux-x64-1.15.1/include/* /usr/local/include/
sudo cp -r onnxruntime-linux-x64-1.15.1/lib/* /usr/local/lib/
sudo ldconfig
```

## 📚 Documentation

- [INTEGRATION.md](INTEGRATION.md) - Complete integration guide
- [proxy/README.md](proxy/README.md) - XDP filter details
- [l1_native/README.md](l1_native/README.md) - Feature extraction
- [ml_engine/README.md](ml_engine/README.md) - ML inference
- [sdncontrol/README.md](sdncontrol/README.md) - SDN control

## 🐛 Troubleshooting

See [INTEGRATION.md](INTEGRATION.md#troubleshooting) for common issues and solutions.

Quick fixes:
- XDP fails: Check `sudo`, BCC installed, kernel 5.x+
- l1_native crashes: Use `capture_mode: af_packet` if AF_XDP unsupported
- ml_engine fails: Check model.onnx exists, onnxruntime installed
- sdn_control fails: Verify OpenDaylight running and accessible

## 🤝 Contributing

Each component is independently developed. See component-specific README files for development guidelines.

## 📄 License

See LICENSE file in repository root.

---

**Built for high-performance DDoS detection and mitigation** 🛡️
