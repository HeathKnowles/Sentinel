# Sentinel Core - Unified C++ Integration Hub

**Proper C++ integration of all 4 defense layers**

## Architecture

`sentinel_core` is a single C++ application that coordinates all components:

```
┌──────────────────────────────────────────────────────┐
│              Sentinel Core (C++)                     │
│  ┌─────────────────────────────────────────────────┐ │
│  │         SentinelCore Orchestrator               │ │
│  └─────────────────────────────────────────────────┘ │
│                        │                             │
│    ┌───────────┬───────┼───────┬──────────────┐     │
│    ▼           ▼       ▼       ▼              ▼     │
│  ┌────┐    ┌────┐  ┌────┐  ┌────┐        ┌────┐    │
│  │EBPF│    │Pkt │  │ ML │  │SDN │        │Mtrc│    │
│  │Mgr │    │Proc│  │Pipe│  │Ctrl│        │Coll│    │
│  └────┘    └────┘  └────┘  └────┘        └────┘    │
│    │         │       │       │              │       │
└────┼─────────┼───────┼───────┼──────────────┼───────┘
     │         │       │       │              │
     │    ┌────┼───────┼───────┴─────┐        │
     ▼    ▼    ▼       ▼             ▼        ▼
  [XDP] [l1]  [ml]   [sdn]      [metrics] [console]
```

## Why sentinel_core?

**Before (start_sentinel.sh):**
- 4 separate processes
- Unix pipes for IPC
- No shared state
- Difficult error handling
- Race conditions

**After (sentinel_core):**
- Single C++ process
- Callback-based communication
- Shared memory/state
- Unified error handling
- Deterministic ordering

## Components

### EBPFManager (L0)
- Manages XDP/eBPF maps
- Updates blacklist from ML verdicts
- Fast path packet drops in kernel

### PacketProcessor (L1)
- Wraps l1_native::Daemon
- Captures packets via AF_PACKET/AF_XDP
- Extracts 20 statistical features
- Invokes callback for each flow

### MLPipeline (L2)
- Batches flows for efficiency
- Runs ONNX model inference
- Classifies as malicious/benign
- Invokes verdict callback

### SDNController (L3)
- Receives ML verdicts
- Generates OpenFlow rules
- Deploys to OpenDaylight
- Manages rule lifecycle

### MetricsCollector
- Aggregates statistics
- Tracks uptime
- Monitors performance

## Building

```bash
cd sentinel_core
mkdir build && cd build
cmake ..
make -j$(nproc)
```

**Note:** ml_engine requires onnxruntime which isn't installed. Build continues without it.

## Configuration

Edit `config.json`:

```json
{
  "interface": "eth0",
  "enable_xdp": true,
  "enable_sdn": true,
  
  "l0_xdp": {
    "syn_flood_threshold": 10000,
    "udp_flood_threshold": 50000,
    "icmp_flood_threshold": 1000
  },
  
  "l1_features": {
    "max_flows": 1000000,
    "idle_evict_sec": 120,
    "num_threads": 4
  },
  
  "l2_ml": {
    "model_path": "ml_engine/models/model.onnx",
    "confidence_threshold": 0.5,
    "batch_size": 32
  },
  
  "l3_sdn": {
    "odl_host": "localhost",
    "odl_port": 8181,
    "block_threshold": 0.9,
    "rate_limit_threshold": 0.7
  }
}
```

## Running

```bash
# Start as root (required for AF_PACKET/XDP)
sudo ./build/sentinel_core --config config.json

# Check help
./build/sentinel_core --help
```

## Integration Flow

1. **XDP Filter** drops known-bad IPs in kernel
2. **PacketProcessor** captures → aggregates → extracts features
3. **MLPipeline** receives flows → batches → classifies
4. **SDNController** receives verdicts → generates rules → deploys
5. **EBPFManager** updates blacklist → fast path blocks

**Callbacks connect everything:**
```cpp
PacketProcessor → [flow_callback] → MLPipeline  
MLPipeline      → [verdict_callback] → SDNController + EBPFManager
```

## Statistics

Press Ctrl+C for graceful shutdown with statistics:

```
════════════════ Statistics ════════════════
Packets received:     1235678
  Dropped by XDP:     45000
Flows active:         523
  Evicted:            12340
ML inferences:        12340
  Attacks detected:   45
  Avg latency:        1.2 ms
SDN rules installed:  45
════════════════════════════════════════════
```

## Advantages

✅ **Single process** - No IPC overhead  
✅ **Callbacks** - Direct function calls, not pipes  
✅ **Shared state** - Blacklist updates instant  
✅ **Type safety** - C++ compile-time checks  
✅ **Performance** - Zero-copy flow data  
✅ **Monitoring** - Unified metrics collection  
✅ **Control** - Coordinated lifecycle  

## Next Steps

1. **Build ml_engine**: Install `onnxruntime` from AUR
2. **Test with traffic**: Generate synthetic DDoS
3. **Tune thresholds**: Adjust confidence/rate limits
4. **Monitor performance**: Check inference latency
5. **Deploy to production**: Configure ODL controller

## Files

- `include/sentinel_core.hpp` - Main orchestrator
- `include/ebpf_manager.hpp` - XDP/eBPF wrapper
- `include/packet_processor.hpp` - l1_native wrapper
- `include/ml_pipeline.hpp` - ml_engine wrapper
- `include/sdn_controller.hpp` - sdncontrol wrapper
- `include/metrics_collector.hpp` - Metrics aggregation
- `src/*.cpp` - Implementation files
- `CMakeLists.txt` - Build configuration
- `config.json` - Runtime configuration
