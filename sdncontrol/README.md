# SDN Control System

OpenDaylight-based SDN controller integration for automated DDoS mitigation using ML verdicts from the Sentinel system.

## Overview

The SDN Control system receives ML verdicts from the ML Engine and automatically installs/removes OpenFlow rules on SDN switches via OpenDaylight REST API.

### Architecture

```
l1_daemon → ml_engine → sdn_control → OpenDaylight → SDN Switch
(packet   (ML         (policy       (flow rules)   (enforcement)
 capture)  inference)  decisions)
```

## Components

### 1. **Policy Engine** (`policy_engine.cpp`)
- Evaluates ML verdicts and decides mitigation actions
- Tracks flows per IP to detect distributed attacks
- Implements confidence-based thresholds:
  - **≥0.9**: BLOCK_FLOW or BLOCK_SOURCE_IP
  - **≥0.75**: RATE_LIMIT
  - **<0.75**: No action (avoid false positives)

### 2. **Rule Generator** (`rule_generator.cpp`)
- Generates OpenFlow rules in OpenDaylight REST API format
- Creates flow match conditions from 5-tuple (src_ip, dst_ip, src_port, dst_port, protocol)
- Supports actions: DROP, RATE_LIMIT (meter), REDIRECT

### 3. **OpenDaylight Client** (`odl_client.cpp`)
- REST API client for OpenDaylight controller
- Installs/deletes flow rules via HTTP PUT/DELETE
- Connection pooling and error handling
- Basic authentication support

### 4. **Mitigation Cache** (`mitigation_cache.cpp`)
- Tracks active mitigation rules
- Prevents duplicate rule installation
- Automatic expiration and cleanup
- Thread-safe concurrent access

### 5. **Adaptive Timeout** (`adaptive_timeout.cpp`)
- Calculates rule timeouts based on:
  - Attack confidence level
  - Repeat attack patterns
  - Historical false positive rates
- Increases timeout for persistent attackers
- Decreases timeout for sources with false positives

### 6. **Verdict Reader** (`verdict_reader.cpp`)
- Reads binary Verdict structures from stdin
- Pipes from ml_engine output
- Zero-copy streaming processing

## Building

```bash
cd sdncontrol
mkdir build && cd build
cmake ..
make -j$(nproc)
```

### Dependencies
- libcurl (for REST API calls)
- C++17 compiler
- CMake 3.16+

Install dependencies:
```bash
# Ubuntu/Debian
sudo apt-get install libcurl4-openssl-dev

# RHEL/CentOS
sudo yum install libcurl-devel
```

## Configuration

Edit `config.json`:

```json
{
  "odl_host": "localhost",          // OpenDaylight controller address
  "odl_port": 8181,                 // REST API port
  "odl_username": "admin",          // Authentication
  "odl_password": "admin",
  "odl_topology": "openflow:1",     // Target switch ID
  
  "block_threshold": 0.9,           // Confidence to block
  "rate_limit_threshold": 0.75,    // Confidence to rate limit
  "max_flows_per_ip": 100,         // Flows before blocking entire IP
  
  "min_timeout_sec": 60,            // Minimum rule timeout
  "max_timeout_sec": 3600,          // Maximum rule timeout
  "default_timeout_sec": 300,       // Default timeout
  
  "timeout_increase_factor": 1.5,   // Multiplier for repeat attacks
  "repeat_attack_window_sec": 600   // Window to detect repeats
}
```

## Usage

### Full Pipeline
```bash
# Start OpenDaylight controller first
cd $ODL_HOME
./bin/karaf

# Run the full pipeline
l1_daemon -i eth0 | ml_engine --config ml_engine/config.json | sdn_control --config sdncontrol/config.json
```

### Testing Mode (Dry-run)
```bash
# Without OpenDaylight (logs decisions only)
ml_engine < sample_data.bin | sdn_control
```

## Mitigation Actions

### BLOCK_FLOW
- Blocks specific 5-tuple flow
- Highest priority for confirmed attacks
- Used when confidence ≥ 0.9

### BLOCK_SOURCE_IP
- Blocks all traffic from source IP
- Applied when IP has > max_flows_per_ip malicious flows
- Broader mitigation for distributed attacks

### RATE_LIMIT
- Applies meter-based rate limiting
- Used for medium confidence (0.75-0.9)
- Allows legitimate traffic while throttling attack

### NONE
- No action taken
- For benign traffic or low confidence detections

## Adaptive Timeout Logic

Timeout calculation considers:

1. **Confidence Level**: Higher confidence → longer timeout
2. **Repeat Attacks**: Each repeat multiplies by `timeout_increase_factor`
3. **False Positive Rate**: High FP rate → shorter timeout
4. **Bounds**: Clamped to [min_timeout_sec, max_timeout_sec]

Example:
- First attack (confidence=0.92): 350s timeout
- Repeat attack (same flow): 525s timeout (1.5x)
- Third attack: 787s timeout (1.5x again)

## OpenFlow Rule Format

Generated rules follow OpenDaylight's flow programming format:

```json
{
  "flow": [{
    "id": "sentinel-<hash>",
    "table_id": 0,
    "priority": 1500,
    "idle-timeout": 300,
    "hard-timeout": 600,
    "match": {
      "ethernet-match": {"ethernet-type": {"type": 2048}},
      "ipv4-source": "192.168.1.100/32",
      "ipv4-destination": "10.0.0.1/32",
      "tcp-source-port": 54321,
      "tcp-destination-port": 80,
      "ip-match": {"ip-protocol": 6}
    },
    "instructions": {
      "instruction": [{
        "order": 0,
        "apply-actions": {
          "action": [{"order": 0, "drop-action": {}}]
        }
      }]
    }
  }]
}
```

## Monitoring

### Real-time Statistics
Printed every 1000 verdicts:
- Total verdicts processed
- Malicious detection rate
- Rules installed/failed/active
- Cache hit rate
- Average OpenDaylight API latency

### Decision Log
All mitigation decisions logged to `logs/decisions.jsonl`:
```json
{"timestamp_us":1708185600000000,"flow":"192.168.1.100:54321 -> 10.0.0.1:80 (TCP)","verdict":"malicious","confidence":0.9234,"action":"BLOCK_FLOW","priority":1800,"timeout_sec":350,"rule_installed":true}
```

## Performance

- **Throughput**: ~50K verdicts/sec (single-threaded)
- **Latency**: <1ms per verdict (excluding ODL API call)
- **ODL API**: ~5-20ms per rule installation
- **Memory**: ~100MB for 100K cached flows

## Integration with ML Engine

The ML Engine outputs binary `Verdict` structures:
```cpp
struct Verdict {
    uint32_t src_ip;        // Host byte order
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

SDN Control reads these via stdin pipe and processes each verdict through the policy engine.

## Troubleshooting

### Connection Refused
```
Failed to connect to OpenDaylight: CURL error: Connection refused
```
**Solution**: Ensure OpenDaylight is running and REST API is enabled.

### Authentication Failed
```
HTTP error: 401
```
**Solution**: Check `odl_username` and `odl_password` in config.json.

### High Rule Installation Failures
**Solution**: 
- Check OpenDaylight logs for errors
- Verify switch connection to controller
- Reduce flow installation rate

### Memory Growth
**Solution**: Decrease `max_cache_entries` or `cache_cleanup_interval_sec`.

## Security Considerations

1. **OpenDaylight Credentials**: Store securely, don't commit to git
2. **False Positives**: Monitor logs for benign traffic being blocked
3. **Resource Exhaustion**: Limit max_cache_entries to prevent DoS
4. **Timeout Values**: Balance security vs. legitimate traffic disruption

## Future Enhancements

- [ ] Multiple controller support (HA)
- [ ] ONOS REST API support
- [ ] P4Runtime integration
- [ ] Advanced metering/QoS policies
- [ ] Geo-blocking based on IP location
- [ ] Integration with external threat feeds
- [ ] Web dashboard for monitoring

## License

Part of the Sentinel DDoS detection and mitigation system.
