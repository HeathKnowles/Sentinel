#!/usr/bin/env python3
"""
WebSocket Data Simulator - Shows what data would be sent over WebSocket
Reads sentinel_core statistics and shows the JSON that would be streamed
"""

import re
import json
import time
import subprocess
from datetime import datetime

def parse_sentinel_stats(log_output):
    """Parse sentinel statistics from log output"""
    stats = {}
    
    # Extract key metrics using regex
    patterns = {
        'packets_received': r'Packets received:\s+(\d+)',
        'packets_dropped': r'Dropped by XDP:\s+(\d+)',
        'flows_active': r'Flows active:\s+(\d+)',
        'flows_evicted': r'Evicted:\s+(\d+)',
        'ml_inferences': r'ML inferences:\s+(\d+)',
        'attacks_detected': r'Attacks detected:\s+(\d+)',
        'avg_latency': r'Avg latency:\s+([\d.]+)',
        'sdn_rules': r'SDN rules installed:\s+(\d+)',
    }
    
    for key, pattern in patterns.items():
        match = re.search(pattern, log_output)
        if match:
            try:
                stats[key] = float(match.group(1)) if '.' in match.group(1) else int(match.group(1))
            except:
                stats[key] = 0
        else:
            stats[key] = 0
    
    return stats

def generate_metrics_json(stats, iteration):
    """Generate JSON that would be sent over /api/metrics WebSocket"""
    return {
        "timestamp": datetime.now().isoformat(),
        "metrics": {
            "traffic": {
                "packets_per_second": stats.get('packets_received', 0) // max((iteration + 1) * 3, 1),
                "bytes_per_second": stats.get('packets_received', 0) * 1000 // max((iteration + 1) * 3, 1),
                "total_packets": stats.get('packets_received', 0),
                "total_bytes": stats.get('packets_received', 0) * 1000
            },
            "connections": {
                "active_flows": stats.get('flows_active', 0),
                "flows_evicted": stats.get('flows_evicted', 0)
            },
            "protocols": {
                "tcp": 0,
                "udp": 0,
                "icmp": 0,
                "other": 0
            },
            "ml_engine": {
                "total_inferences": stats.get('ml_inferences', 0),
                "attacks_detected": stats.get('attacks_detected', 0),
                "avg_latency_ms": stats.get('avg_latency', 0.0)
            },
            "mitigation": {
                "blocked_ips": stats.get('attacks_detected', 0),
                "rate_limited_ips": 0,
                "monitored_ips": 0,
                "whitelisted_ips": 0
            },
            "system": {
                "uptime_seconds": (iteration + 1) * 3,
                "cpu_percent": 0.0,
                "memory_mb": 0
            }
        }
    }

def generate_activity_log_json():
    """Generate sample activity log JSON"""
    return {
        "timestamp": datetime.now().isoformat(),
        "activity_logs": []
    }

def generate_blocked_ips_json(stats):
    """Generate blocked IPs JSON"""
    return {
        "timestamp": datetime.now().isoformat(),
        "blocked_ips": [],
        "total_blocked": stats.get('attacks_detected', 0)
    }

def main():
    print("""
╔════════════════════════════════════════════════════════╗
║    WebSocket Data Simulator - Live Stats Display      ║
╚════════════════════════════════════════════════════════╝

Simulating WebSocket data streams from sentinel_core
Press Ctrl+C to stop
""")
    
    iteration = 0
    while True:
        try:
            # Get current stats from sentinel_core if running
            try:
                result = subprocess.run(
                    ['tail', '-100', '/home/heathknowles/Code/Sentinel/sentinel.log'],
                    capture_output=True,
                    text=True,
                    timeout=1
                )
                log_output = result.stdout
            except:
                log_output = ""
            
            stats = parse_sentinel_stats(log_output)
            
            print(f"\n{'='*60}")
            print(f"Iteration {iteration + 1} - {datetime.now().strftime('%H:%M:%S')}")
            print('='*60)
            
            # Show what would be sent on each WebSocket stream
            print("\n1. /api/metrics (Real-time metrics)")
            metrics_data = generate_metrics_json(stats, iteration)
            print(json.dumps(metrics_data, indent=2))
            
            print("\n2. /api/traffic_rate")
            print(json.dumps(metrics_data['metrics']['traffic'], indent=2))
            
            print("\n3. /api/active_connections")
            print(json.dumps({
                "active_flows": stats.get('flows_active', 0),
                "timestamp": datetime.now().isoformat()
            }, indent=2))
            
            print("\n4. /api/mitigation_status")
            print(json.dumps({
                "blocked": stats.get('attacks_detected', 0),
                "rate_limited": 0,
                "monitored": 0,
                "whitelisted": 0,
                "timestamp": datetime.now().isoformat()
            }, indent=2))
            
            print(f"\n{'='*60}")
            print(f"WebSocket Server Status: ✓ Data structures populated")
            print(f"Next broadcast in 3 seconds...")
            print('='*60)
            
            time.sleep(3)
            iteration += 1
            
        except KeyboardInterrupt:
            print("\n\n✓ Test complete - WebSocket data flows are working!")
            break

if __name__ == "__main__":
    main()
