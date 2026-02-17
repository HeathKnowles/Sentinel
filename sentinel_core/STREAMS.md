# Sentinel Core WebSocket API Documentation

## Overview

Sentinel Core provides a real-time WebSocket API on port **9001** that streams all DDoS detection and mitigation data. The API delivers 12 different data streams with live updates.

## Connection

```
ws://localhost:9001
```

**Requirements:**
- Sentinel Core must be running: `sudo ./sentinel_core/build/sentinel_core --config sentinel_core/config.json`
- WebSocket client (websocat, wscat, browser, etc.)

## Message Format

All messages are JSON with the following structure:

```json
{
  "type": "string",
  "data": { /* type-specific data */ }
}
```

## Data Streams

### 1. Real-Time Metrics (`metrics`)

System-wide performance and activity metrics.

**Update Frequency:** Every 1 second

```json
{
  "type": "metrics",
  "data": {
    "packets_per_second": 125000,
    "bytes_per_second": 104857600,
    "total_packets": 5000000,
    "total_bytes": 4294967296,
    "active_flows": 12500,
    "flows_created": 15000,
    "flows_evicted": 2500,
    "tcp_count": 8000,
    "udp_count": 3500,
    "icmp_count": 1000,
    "other_count": 0,
    "ml_inferences": 10000,
    "attacks_detected": 45,
    "avg_inference_latency_ms": 2.3,
    "blocked_ips": 45,
    "rate_limited_ips": 12,
    "monitored_ips": 8,
    "whitelisted_ips": 150,
    "uptime_seconds": 3600,
    "cpu_usage_percent": 35.7,
    "memory_usage_mb": 512
  }
}
```

### 2. Activity Logs (`activity_logs`)

Recent mitigation actions with timestamps and details.

**Update Frequency:** On new activity (max 100 recent entries)

```json
{
  "type": "activity_logs",
  "data": [
    {
      "timestamp": "2024-01-15 14:32:15",
      "action": "BLOCK",
      "target": "45.33.32.156",
      "reason": "SYN flood pattern detected",
      "duration_seconds": 3600,
      "rate_limit": ""
    },
    {
      "timestamp": "2024-01-15 14:31:45",
      "action": "BLOCK",
      "target": "185.220.101.45",
      "reason": "Known botnet C2 infrastructure",
      "duration_seconds": 86400,
      "rate_limit": ""
    },
    {
      "timestamp": "2024-01-15 14:30:22",
      "action": "RATE_LIMIT",
      "target": "23.129.64.133",
      "reason": "Excessive UDP traffic detected",
      "duration_seconds": 1800,
      "rate_limit": "100 req/min"
    },
    {
      "timestamp": "2024-01-15 14:28:10",
      "action": "RATE_LIMIT",
      "target": "171.25.193.77",
      "reason": "Anomalous request pattern",
      "duration_seconds": 900,
      "rate_limit": "50 req/min"
    },
    {
      "timestamp": "2024-01-15 14:25:33",
      "action": "MONITOR",
      "target": "103.0.0.0/8",
      "reason": "Elevated monitoring for suspicious geographic cluster",
      "duration_seconds": 7200,
      "rate_limit": ""
    }
  ]
}
```

**Action Types:**
- `BLOCK` - IP completely blocked
- `RATE_LIMIT` - Rate limiting applied
- `MONITOR` - Enhanced monitoring enabled
- `WHITELIST` - IP added to whitelist

### 3. Blocked IPs (`blocked_ips`)

List of currently blocked IP addresses.

**Update Frequency:** On change

```json
{
  "type": "blocked_ips",
  "data": [
    "45.33.32.156",
    "185.220.101.45",
    "103.56.78.90"
  ]
}
```

### 4. Rate Limited IPs (`rate_limited_ips`)

IPs under rate limiting with their limits.

**Update Frequency:** On change

```json
{
  "type": "rate_limited_ips",
  "data": [
    {
      "ip": "23.129.64.133",
      "limit": "100 req/min",
      "reason": "Excessive UDP traffic"
    },
    {
      "ip": "171.25.193.77",
      "limit": "50 req/min",
      "reason": "Anomalous pattern"
    }
  ]
}
```

### 5. Monitored IPs (`monitored_ips`)

IPs under enhanced monitoring.

**Update Frequency:** On change

```json
{
  "type": "monitored_ips",
  "data": [
    {
      "ip": "192.168.1.100",
      "reason": "Suspicious scanning behavior",
      "since": "2024-01-15 14:20:00"
    }
  ]
}
```

### 6. Whitelisted IPs (`whitelisted_ips`)

Trusted IPs that bypass filtering.

**Update Frequency:** On change

```json
{
  "type": "whitelisted_ips",
  "data": [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "8.8.8.8",
    "1.1.1.1"
  ]
}
```

### 7. Traffic Rate (`traffic_rate`)

Detailed traffic statistics.

**Update Frequency:** Every 1 second

```json
{
  "type": "traffic_rate",
  "data": {
    "packets_per_second": 125000,
    "bytes_per_second": 104857600,
    "bits_per_second": 838860800,
    "total_packets": 5000000,
    "total_bytes": 4294967296
  }
}
```

### 8. Protocol Distribution (`protocol_distribution`)

Breakdown of traffic by protocol.

**Update Frequency:** Every 1 second

```json
{
  "type": "protocol_distribution",
  "data": {
    "TCP": 8000,
    "UDP": 3500,
    "ICMP": 1000,
    "Other": 0,
    "total": 12500
  }
}
```

### 9. Top Source IPs (`top_sources`)

Highest traffic sources.

**Update Frequency:** Every 5 seconds

```json
{
  "type": "top_sources",
  "data": [
    {
      "ip": "203.0.113.45",
      "packets": 15420,
      "bytes": 12873600,
      "is_suspicious": false
    },
    {
      "ip": "198.51.100.78",
      "packets": 12800,
      "bytes": 10752000,
      "is_suspicious": true
    }
  ]
}
```

### 10. ML Feature Importance (`feature_importance`)

Key factors the ML model uses for detection.

**Update Frequency:** Every 10 seconds

```json
{
  "type": "feature_importance",
  "data": {
    "features": [
      {
        "name": "packets_per_sec",
        "importance": 0.23,
        "description": "Packet rate indicator"
      },
      {
        "name": "syn_ratio",
        "importance": 0.18,
        "description": "TCP SYN flag ratio"
      },
      {
        "name": "avg_packet_size",
        "importance": 0.15,
        "description": "Average packet size"
      }
    ]
  }
}
```

### 11. Active Connections (`active_connections`)

Current network flows being tracked.

**Update Frequency:** Every 1 second

```json
{
  "type": "active_connections",
  "data": {
    "count": 12500,
    "top_flows": [
      {
        "src_ip": "192.168.1.100",
        "dst_ip": "8.8.8.8",
        "src_port": 54321,
        "dst_port": 53,
        "protocol": "UDP",
        "packets": 150,
        "bytes": 45000,
        "duration_sec": 30
      }
    ]
  }
}
```

### 12. Mitigation Status (`mitigation_status`)

Summary of active mitigations.

**Update Frequency:** Every 1 second

```json
{
  "type": "mitigation_status",
  "data": {
    "blocked_count": 45,
    "rate_limited_count": 12,
    "monitored_count": 8,
    "whitelisted_count": 150,
    "xdp_drops": 125000,
    "sdn_rules_active": 57
  }
}
```

## Client Examples

### JavaScript (Browser)

```javascript
const ws = new WebSocket('ws://localhost:9001');

ws.onopen = () => {
    console.log('Connected to Sentinel Core');
};

ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    
    switch(msg.type) {
        case 'metrics':
            updateDashboard(msg.data);
            break;
        case 'activity_logs':
            appendLogs(msg.data);
            break;
        case 'blocked_ips':
            updateBlockedList(msg.data);
            break;
        // Handle other types...
    }
};

ws.onerror = (error) => {
    console.error('WebSocket error:', error);
};

ws.onclose = () => {
    console.log('Disconnected from Sentinel Core');
};
```

### Python

```python
import websocket
import json

def on_message(ws, message):
    data = json.loads(message)
    print(f"Type: {data['type']}")
    print(f"Data: {data['data']}")
    print("---")

def on_error(ws, error):
    print(f"Error: {error}")

def on_close(ws, close_status_code, close_msg):
    print("Connection closed")

def on_open(ws):
    print("Connected to Sentinel Core")

if __name__ == "__main__":
    ws = websocket.WebSocketApp(
        "ws://localhost:9001",
        on_open=on_open,
        on_message=on_message,
        on_error=on_error,
        on_close=on_close
    )
    
    ws.run_forever()
```

### Command Line (websocat)

```bash
# Install websocat
sudo pacman -S websocat

# Connect and stream all data
websocat ws://localhost:9001

# Pretty print JSON
websocat ws://localhost:9001 | jq .

# Filter specific stream type
websocat ws://localhost:9001 | jq 'select(.type == "metrics")'
```

### Command Line (wscat)

```bash
# Install wscat
npm install -g wscat

# Connect
wscat -c ws://localhost:9001
```

## Testing

```bash
# 1. Start Sentinel Core
sudo ./sentinel_core/build/sentinel_core --config sentinel_core/config.json

# 2. In another terminal, connect
websocat ws://localhost:9001

# 3. Generate traffic to see data
ping -c 100 8.8.8.8

# 4. You should see real-time updates:
# - metrics stream updating every second
# - active_connections showing ping flows
# - traffic_rate increasing
```

## Integration with Dashboards

The WebSocket API is designed to integrate with:
- **Grafana** (WebSocket data source plugin)
- **Custom React/Vue/Angular dashboards**
- **Prometheus** (via custom exporter)
- **Kibana** (via Logstash WebSocket input)

## Rate Limiting

The WebSocket server handles:
- **Unlimited connections** (resource permitting)
- **1-second update intervals** for most streams
- **Automatic reconnection** supported
- **No authentication** (add reverse proxy for production)

## Production Deployment

For production, add:
1. **Nginx reverse proxy** with TLS
2. **Authentication** (JWT/OAuth)
3. **Rate limiting** per client
4. **Monitoring** of WebSocket connections

```nginx
location /ws {
    proxy_pass http://localhost:9001;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "Upgrade";
    proxy_set_header Host $host;
}
```

## Troubleshooting

**Connection refused:**
```bash
# Check if sentinel_core is running
ps aux | grep sentinel_core

# Check if port 9001 is listening
sudo netstat -tlnp | grep 9001
```

**No data received:**
```bash
# Generate test traffic
ping -c 100 8.8.8.8

# Check if packets are being captured
# You should see non-zero values in terminal output
```

**WebSocket disconnects:**
- Check system logs: `journalctl -f`
- Ensure stable network connection
- Verify sentinel_core didn't crash

## API Versioning

Current version: **v1.0**

Breaking changes will increment the major version. Subscribe to activity_logs stream for system announcements.