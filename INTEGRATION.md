# Sentinel DDoS Detection System - Integration Guide

## Overview

Sentinel is a multi-layered DDoS detection and mitigation system that combines high-performance packet processing, machine learning, and SDN control for real-time threat defense.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     Network Traffic (eth0)                      │
└───────────────────────────┬─────────────────────────────────────┘
                            │
                            ▼
        ┌──────────────────────────────────────────┐
        │  L0: XDP/eBPF Proxy (xdp_flood_filter.c) │
        │  • Stateless flood detection              │
        │  • <1μs latency at NIC level              │
        │  • Drops obvious attacks immediately      │
        │  • Per-CPU lockless operation             │
        └───────────────────┬──────────────────────┘
                            │ Legitimate/Unknown Traffic
                            ▼
        ┌──────────────────────────────────────────┐
        │  L1: Feature Extraction (l1_native)       │
        │  • C++ high-performance daemon            │
        │  • AF_XDP / AF_PACKET capture             │
        │  • 5-tuple flow aggregation               │
        │  • Computes 20 statistical features       │
        │  • Outputs 93-byte binary records         │
        └───────────────────┬──────────────────────┘
                            │ Binary Stream (stdout)
                            ▼
        ┌──────────────────────────────────────────┐
        │  L2: ML Inference (ml_engine)             │
        │  • ONNX Random Forest model               │
        │  • Min-max normalization                  │
        │  • Batch processing (64 flows)            │
        │  • Outputs binary Verdicts                │
        └───────────────────┬──────────────────────┘
                            │ Verdict Stream (stdout)
                            ▼
        ┌──────────────────────────────────────────┐
        │  L3: SDN Control (sdn_control)            │
        │  • Reads verdicts from ml_engine          │
        │  • Policy engine with confidence thresh.  │
        │  • Adaptive timeout calculation           │
        │  • OpenDaylight REST API integration      │
        │  • Installs OpenFlow rules on switches    │
        └───────────────────┬──────────────────────┘
                            │ REST API
                            ▼
        ┌──────────────────────────────────────────┐
        │  OpenDaylight SDN Controller              │
        │  • Manages OpenFlow switches              │
        │  • Deploys mitigation rules               │
        │  • Flow table management                  │
        └───────────────────┬──────────────────────┘
                            │ OpenFlow
                            ▼
        ┌──────────────────────────────────────────┐
        │  SDN Switch / Virtual Switch (OVS)        │
        │  • Enforces drop/rate-limit rules         │
        │  • Network-wide mitigation                │
        └──────────────────────────────────────────┘
```

## Pipeline Data Flow

### 1. **L0 → L1: Packet Filtering**
- **Format**: Raw packets
- **Direction**: XDP passes packets → l1_native captures
- **Integration**: XDP filter drops floods; clean traffic reaches l1_native
- **Latency**: Sub-microsecond drop decisions

### 2. **L1 → L2: Feature Vectors**
- **Format**: Binary L1Output structs (93 bytes each)
  ```
  struct L1Output {
      uint32_t src_ip;      // Network byte order
      uint32_t dst_ip;
      uint16_t src_port;
      uint16_t dst_port;
      uint8_t  protocol;
      float    features[20]; // Host byte order
  };
  ```
- **Direction**: l1_native stdout → ml_engine stdin
- **Integration**: Unix pipe
- **Throughput**: Millions of flows/second

### 3. **L2 → L3: Verdicts**
- **Format**: Binary Verdict structs (41 bytes each)
  ```
  struct Verdict {
      uint32_t src_ip;
      uint32_t dst_ip;
      uint16_t src_port;
      uint16_t dst_port;
      uint8_t  protocol;
      bool     is_malicious;
      float    confidence;
      int64_t  timestamp_us;
      int64_t  inference_latency_us;
  };
  ```
- **Direction**: ml_engine stdout → sdn_control stdin
- **Integration**: Unix pipe (with `--output-verdicts` flag)
- **Processing**: Real-time streaming

### 4. **L3 → ODL: SDN Rules**
- **Format**: JSON (OpenDaylight REST API)
- **Direction**: sdn_control → OpenDaylight HTTP
- **Integration**: libcurl HTTP PUT/DELETE
- **Actions**: DROP, RATE_LIMIT, REDIRECT

## Feature Contract (L1 ↔ L2)

Both l1_native and ml_engine must agree on the 20-feature vector order:

| Index | Feature Name              | Description                           |
|-------|---------------------------|---------------------------------------|
| 0     | flow_packets_per_s        | Packet rate                           |
| 1     | flow_bytes_per_s          | Byte rate                             |
| 2     | flow_duration             | Flow lifetime in seconds              |
| 3     | avg_packet_size           | Mean packet size                      |
| 4     | packet_length_variance    | Welford's variance of packet sizes    |
| 5     | flow_iat_mean             | Mean inter-arrival time               |
| 6     | flow_iat_std              | Std dev of inter-arrival times        |
| 7     | syn_flag_count            | TCP SYN flags                         |
| 8     | ack_flag_count            | TCP ACK flags                         |
| 9     | rst_flag_count            | TCP RST flags                         |
| 10    | fin_flag_count            | TCP FIN flags                         |
| 11    | active_mean               | Mean active burst duration            |
| 12    | active_std                | Std dev of active bursts              |
| 13    | idle_mean                 | Mean idle gap duration                |
| 14    | idle_std                  | Std dev of idle gaps                  |
| 15    | total_fwd_packets         | Forward direction packet count        |
| 16    | total_backward_packets    | Backward packets (0 unidirectional)   |
| 17    | down_up_ratio             | Download/upload ratio                 |
| 18    | fwd_packets_per_s         | Forward packet rate                   |
| 19    | bwd_packets_per_s         | Backward packet rate                  |

**Hash**: `c11072cf` (first 8 chars of SHA256)

## Configuration

### Unified Configuration: `sentinel_config.json`

Single source of truth for all components:

```json
{
  "network": {
    "interface": "eth0"
  },
  "proxy": {
    "enabled": true,
    "mode": 2  // BLACKLIST
  },
  "l1_native": {
    "max_flows": 5242880,
    "capture_mode": "af_xdp"
  },
  "ml_engine": {
    "confidence_threshold": 0.8,
    "enable_ebpf": false  // Disabled in pipeline mode
  },
  "sdn_control": {
    "enabled": true,
    "block_threshold": 0.9
  }
}
```

### Component-Specific Configs

Each component also has detailed configs:
- `ml_engine/config.json` - ML model paths, batch settings
- `sdncontrol/config.json` - OpenDaylight credentials, timeouts

## Installation & Build

### 1. Prerequisites

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y \
    build-essential cmake \
    python3 python3-pip \
    libcurl4-openssl-dev \
    libbpf-dev \
    python3-bpfcc \
    linux-headers-$(uname -r)

# Install onnxruntime (ml_engine dependency)
wget https://github.com/microsoft/onnxruntime/releases/download/v1.15.1/onnxruntime-linux-x64-1.15.1.tgz
tar -xzf onnxruntime-linux-x64-1.15.1.tgz
sudo cp -r onnxruntime-linux-x64-1.15.1/include/* /usr/local/include/
sudo cp -r onnxruntime-linux-x64-1.15.1/lib/* /usr/local/lib/
sudo ldconfig
```

### 2. Build Components

```bash
cd /path/to/Sentinel

# Build l1_native
cd l1_native
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j
cd ../..

# Build ml_engine
cd ml_engine
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
cd ../..

# Build sdn_control
cd sdncontrol
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
cd ../..
```

### 3. Place ML Artifacts

```bash
# Ensure these files exist:
# - ml_engine/models/model.onnx         (trained Random Forest)
# - ml_engine/models/normalizer.json    (min-max parameters)
# - ml_engine/feature_order.json        (feature order validation)
```

### 4. Configure OpenDaylight

```bash
# Install OpenDaylight (or use existing SDN controller)
# Update sdncontrol/config.json with ODL endpoint:
{
  "odl_host": "192.168.1.100",
  "odl_port": 8181,
  "odl_username": "admin",
  "odl_password": "admin"
}
```

## Usage

### Validate Integration

```bash
./validate_integration.sh
```

### Start Full Pipeline

```bash
# Start all components
sudo ./start_sentinel.sh start

# Pipeline will run in foreground with live logs
# Press Ctrl+C to stop
```

### Check Status

```bash
sudo ./start_sentinel.sh status
```

### View Logs

```bash
# All logs
./start_sentinel.sh logs

# Component-specific
./start_sentinel.sh logs proxy   # XDP filter
./start_sentinel.sh logs l1      # l1_native
./start_sentinel.sh logs ml      # ml_engine
./start_sentinel.sh logs sdn     # sdn_control
```

### Stop System

```bash
sudo ./start_sentinel.sh stop
```

## Operating Modes

### Mode 1: Full Pipeline (Recommended)
```
XDP → l1_native → ml_engine → sdn_control → OpenDaylight
```
- XDP drops floods
- ML detects sophisticated attacks
- SDN deploys network-wide rules
- Best for production SDN environments

**Start**: Set `sdn_control.enabled: true` in `sentinel_config.json`

### Mode 2: Standalone eBPF
```
XDP → l1_native → ml_engine (eBPF blocking)
```
- XDP drops floods
- ML detects attacks and updates XDP blacklist
- No SDN controller needed
- Best for single-host protection

**Start**: Set `sdn_control.enabled: false` and `ml_engine.enable_ebpf: true`

### Mode 3: Detection Only
```
XDP (passive) → l1_native → ml_engine (log only)
```
- All components run but no blocking
- Logs all detections for analysis
- Best for initial deployment and tuning

**Start**: Set `proxy.enabled: false`, `ml_engine.enable_ebpf: false`, `sdn_control.enabled: false`

## Monitoring

### Real-Time Statistics

Components print periodic stats to stderr:
- **l1_native**: Flow table size, eviction rate, capture statistics
- **ml_engine**: Detection rate, inference latency, eBPF updates
- **sdn_control**: Rules installed, mitigation decisions, ODL status

### Log Files

All logs stored in `logs/`:
- `proxy.log` - XDP filter statistics
- `l1_native.log` - Packet capture and feature extraction
- `ml_engine.log` - ML inference and verdicts
- `sdn_control.log` - SDN rule installation

### Verdict Logs (JSONL)

Structured logs for analysis:
- `ml_engine/logs/verdicts.jsonl` - All verdicts with confidence scores
- `sdncontrol/logs/decisions.jsonl` - Mitigation decisions and outcomes

Example:
```json
{"timestamp_us":1708200000123,"src_ip":"203.0.113.45","verdict":"malicious","confidence":0.95}
```

## Performance Tuning

### XDP Filter (L0)
- **Thresholds**: Adjust in `sentinel_config.json`
  - `syn_flood_threshold`: SYN packets/sec per IP
  - `udp_flood_threshold`: UDP packets/sec per IP
- **Mode**: BLACKLIST (2) for best performance

### l1_native (L1)
- **Capture Mode**: `af_xdp` for best performance (requires XDP support)
- **Max Flows**: `max_flows: 5242880` (5M flows ≈ 400MB RAM)
- **Threads**: `num_threads: 0` (auto-detect CPUs)
- **Huge Pages**: `use_huge_pages: true` (requires kernel config)

### ml_engine (L2)
- **Batch Size**: `batch_size: 64` (higher = more throughput, higher latency)
- **Batch Timeout**: `batch_timeout_ms: 10` (lower = lower latency)
- **ONNX Threads**: `onnx_threads: 1` (single-threaded inference is usually faster)

### sdn_control (L3)
- **Thresholds**:
  - `block_threshold: 0.9` (high confidence = block)
  - `rate_limit_threshold: 0.75` (medium confidence = rate limit)
- **Timeouts**: Adaptive timeouts increase for repeat attackers

## Troubleshooting

### Issue: XDP fails to load
**Symptoms**: `Failed to load XDP program`

**Solutions**:
- Check interface exists: `ip link show eth0`
- Install BCC: `sudo apt install python3-bpfcc`
- Kernel too old: Upgrade to 5.x+ for AF_XDP support
- Run as root: `sudo ./start_sentinel.sh start`

### Issue: l1_native crashes
**Symptoms**: Pipeline stops immediately

**Solutions**:
- Check interface: `ip link show eth0`
- Permissions: Need CAP_NET_RAW or root
- AF_XDP not supported: Use `capture_mode: af_packet`
- Out of memory: Reduce `max_flows`

### Issue: ml_engine fails to load model
**Symptoms**: `Failed to initialize classifier`

**Solutions**:
- Check model exists: `ls ml_engine/models/model.onnx`
- Install onnxruntime: See installation section
- Check LD_LIBRARY_PATH: `export LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH`
- Feature order mismatch: Regenerate `feature_order.json`

### Issue: sdn_control cannot connect to ODL
**Symptoms**: `Failed to install rule`, `Connection refused`

**Solutions**:
- Check ODL is running: `curl http://localhost:8181/restconf`
- Update credentials in `sdncontrol/config.json`
- Check firewall: `sudo ufw allow 8181`
- Verify switch ID: Update `odl_topology` in config

### Issue: No detections
**Symptoms**: System runs but no alerts

**Solutions**:
- Check traffic is reaching l1_native: View `l1_native.log`
- Lower threshold: Set `confidence_threshold: 0.5` in ml_engine config
- Model not trained: Ensure model.onnx is properly trained
- Check normalization: Verify normalizer.json has correct ranges

## Security Considerations

1. **Run with minimum privileges**:
   - Only XDP and packet capture need root
   - Consider using capabilities: `CAP_NET_ADMIN`, `CAP_NET_RAW`

2. **Protect ML models**:
   - Store model.onnx with restricted permissions
   - Monitor for model tampering

3. **Rate limiting**:
   - XDP has per-IP rate limits to prevent resource exhaustion
   - ml_engine limits eBPF updates to prevent map flooding

4. **SDN security**:
   - Use HTTPS for OpenDaylight API
   - Strong credentials for ODL
   - Limit rule installation rate

## Support & Development

### File Structure
```
Sentinel/
├── start_sentinel.sh          # Main integration script
├── validate_integration.sh    # Validation tests
├── sentinel_config.json       # Unified configuration
├── proxy/                     # XDP flood filter (L0)
├── l1_native/                 # Feature extraction (L1)
├── ml_engine/                 # ML inference (L2)
├── sdncontrol/                # SDN control (L3)
└── logs/                      # System logs
```

### Adding Custom Features

To modify the feature set:
1. Update `l1_native/src/feature_compute.cpp`
2. Update `ml_engine/include/ml_engine/types.hpp`
3. Regenerate `l1/schema.json`
4. Retrain ML model with new features
5. Update `NUM_FEATURES` constant

### Contributing

See component-specific README files for development:
- `proxy/README.md`
- `l1_native/README.md`
- `ml_engine/README.md`
- `sdncontrol/README.md`

## License

See LICENSE file in repository root.
