# ML Engine - L2 DDoS Detection Service

Real-time DDoS detection using Random Forest ONNX model with eBPF integration.

## Overview

The ML Engine (L2) is a C service that:
- Consumes feature vectors from l1_native daemon (93-byte L1Output format)
- Runs ONNX inference with pre-trained Random Forest model
- Updates eBPF maps for real-time packet filtering
- Logs verdicts for audit and analysis

## Architecture

```
Packets → l1_native (L1) → stdout → ml_engine (L2) → eBPF map → XDP filter (L0)
                93-byte binary      ONNX inference    blacklist     drops packets
```

## Dependencies

### Required
- **C compiler** (gcc or clang)
- **CMake** ≥ 3.16
- **libbpf-dev** (e.g. `sudo apt install libbpf-dev`)
- **ONNX Runtime** (Must be installed in `/usr/local/lib` and `/usr/local/include`)

### Optional (but recommended)
- **onnxruntime** - For ML inference (without this, ml_engine will not work)
  ```bash
  # Download from: https://github.com/microsoft/onnxruntime/releases
  # Extract to /usr/local or /opt and ensure libraries are in LD_LIBRARY_PATH
  ```

- **libbpf** - For eBPF map updates (without this, runs in log-only mode)
  ```bash
  # Ubuntu/Debian
  sudo apt install libbpf-dev
  
  # Arch Linux
  sudo pacman -S libbpf
  
  # Fedora
  sudo dnf install libbpf-devel
  ```

## Build

```bash
cd ml_engine
mkdir build
cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
```

The binary will be at `build/ml_engine`.

## Configuration

Edit `ml_engine/config.json`:

```json
{
  "model_path": "ml_engine/models/model.onnx",
  "normalizer_path": "ml_engine/models/normalizer.json",
  "confidence_threshold": 0.8,
  "batch_size": 64,
  "batch_timeout_ms": 10,
  "enable_ebpf": true,
  "enable_logging": true
}
```

### Key Parameters

- **confidence_threshold** (0.0-1.0): Minimum confidence to blacklist IP (default: 0.8)
- **batch_size**: Max flows to batch before inference (default: 64)
- **batch_timeout_ms**: Max wait time for batch (default: 10ms)
- **enable_ebpf**: Enable eBPF map updates (default: true)
- **enable_logging**: Log verdicts to JSONL file (default: true)

## Usage

### Standalone (reading from l1_daemon)

```bash
# Terminal 1: Start XDP filter (L0)
cd proxy
sudo python3 controller.py -i eth0 -m 2  # MODE_BLACKLIST

# Terminal 2: Start l1_native daemon and pipe to ml_engine
cd /path/to/Sentinel
sudo l1_native/build/l1_daemon -i eth0 | ml_engine/build/ml_engine --config ml_engine/config.json
```

### Testing with PCAP

```bash
# Generate L1Output from PCAP
python3 l1/feature_extractor.py --test-mode traffic.pcap --out-json /tmp/features.jsonl

# Convert to binary L1Output format (requires custom script)
# Or use l1_native daemon in replay mode
```

## Output

### Console
```
ML Engine starting...
Configuration loaded from: ml_engine/config.json
  Model: ml_engine/models/model.onnx
  Normalizer: ml_engine/models/normalizer.json
ONNX model loaded successfully
eBPF controller initialized

[DETECT] 192.168.1.100 -> 10.0.0.5 (confidence: 0.923)
[BLACKLIST] Added 192.168.1.100 (confidence: 0.923)
```

### Verdict Log (verdicts.jsonl)
```json
{"timestamp_us":1708099200123456,"src_ip":"192.168.1.100","dst_ip":"10.0.0.5","src_port":12345,"dst_port":80,"protocol":6,"verdict":"malicious","confidence":0.9234,"inference_latency_us":127}
```

## Performance

- **Inference latency**: <0.5ms per flow (single), <0.1ms amortized (batch of 64)
- **Throughput**: >10K flows/sec on 8-core CPU
- **Memory**: ~200MB (model + runtime)
- **eBPF update latency**: <10μs per update

## Troubleshooting

### "onnxruntime not found"
Install onnxruntime or build will use stub (non-functional). Download from GitHub releases.

### "libbpf not found"
Install libbpf-dev or ml_engine will run in log-only mode (no eBPF updates).

### "Could not open BPF map"
Make sure proxy/XDP filter is loaded first:
```bash
cd proxy
sudo python3 controller.py -i eth0 -m 2
```

### No output from ml_engine
Check that l1_daemon is producing output:
```bash
sudo l1_daemon -i eth0 | hexdump -C | head
```

Should see 93-byte records.

## Build and Run

### Build
```bash
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
```

### Run (Full Pipeline)
```bash
# Start L1+L2 pipeline (requires XDP filter running in proxy/)
sudo l1_native/build/l1_daemon -i eth0 | ml_engine/build/ml_engine
```

## Performance Note
- **Inference latency:** <0.5ms per flow (p99)
- **Throughput:** >10K flows/sec on 8-core CPU
- **eBPF update:** <10ms per blacklist entry

## Integration with Main Pipeline

Add to `main.py` for orchestrated startup:

```python
import subprocess

# Start L0 XDP filter
xdp_proc = subprocess.Popen(["sudo", "python3", "proxy/controller.py", "-i", "eth0", "-m", "2"])

# Start L1 + L2 pipeline
l1_proc = subprocess.Popen(["sudo", "l1_native/build/l1_daemon", "-i", "eth0"], stdout=subprocess.PIPE)
l2_proc = subprocess.Popen(["ml_engine/build/ml_engine", "--config", "ml_engine/config.json"], stdin=l1_proc.stdout)

# Wait
l2_proc.wait()
```

## Files

```
ml_engine/
├── CMakeLists.txt           # Build configuration
├── config.json              # Runtime configuration
├── README.md                # This file
├── models/
│   ├── model.onnx           # Random Forest ONNX model
│   └── normalizer.json      # Feature normalization parameters
├── include/ml_engine/
│   ├── types.hpp            # Core data structures
│   ├── onnx_inference.hpp   # ONNX wrapper
│   ├── classifier.hpp       # Classification pipeline
│   ├── l1_stream_reader.hpp # L1Output stream consumer
│   └── ebpf_controller.hpp  # eBPF map integration
└── src/
    ├── types.cpp
    ├── normalizer.cpp
    ├── onnx_inference.cpp
    ├── classifier.cpp
    ├── l1_stream_reader.cpp
    ├── ebpf_controller.cpp
    └── main.cpp             # Entry point
```

## License

Part of Sentinel DDoS mitigation system.
