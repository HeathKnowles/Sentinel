#!/usr/bin/env python3
"""
Production Configuration Example

This example shows how to configure the XDP flood filter for a production
web server environment with mixed traffic patterns.
"""

import sys
import time
sys.path.append('..')

from controller import (
    XDPFloodController, 
    FilterConfig, 
    MODE_ADAPTIVE,
    ACTION_PASS,
    ACTION_DROP
)


def configure_production_filter(interface: str):
    """
    Configure XDP filter for production web server protection.
    
    Scenario:
    - Web server receiving mixed HTTP/HTTPS traffic
    - Need to protect against SYN floods, UDP amplification
    - Whitelist known CDN IPs
    - Blacklist known bad actors
    - Rate limit suspicious sources
    """
    
    controller = XDPFloodController(interface)
    
    # Load XDP program
    if not controller.load():
        print("Failed to load XDP program")
        return False
    
    # Configure adaptive mode with production-tuned thresholds
    config = FilterConfig(
        mode=MODE_ADAPTIVE,
        max_pps_per_ip=15000,       # Allow 15K PPS per IP (high for CDN)
        syn_flood_threshold=2000,    # 2K SYN/s per IP before dropping
        udp_flood_threshold=8000,    # 8K UDP/s per IP (DNS queries, etc.)
        icmp_flood_threshold=200     # 200 ICMP/s per IP
    )
    
    controller.configure(config)
    
    # Whitelist: Known CDN and partner IPs
    cdn_ips = [
        "104.16.0.0",      # Cloudflare
        "151.101.0.0",     # Fastly
        "23.20.0.0",       # AWS CloudFront
    ]
    
    print("\n📋 Adding CDN whitelist entries...")
    for ip in cdn_ips:
        controller.add_ip_rule(ip, ACTION_PASS)
    
    # Blacklist: Known attackers
    blacklist = [
        "198.51.100.1",    # Example attacker 1
        "203.0.113.5",     # Example attacker 2
    ]
    
    print("\n🚫 Adding blacklist entries...")
    for ip in blacklist:
        controller.add_ip_rule(ip, ACTION_DROP)
    
    print("\n✅ Production configuration complete!")
    print("\nConfiguration Summary:")
    print(f"  Mode: ADAPTIVE (blacklist + rate limiting)")
    print(f"  Max PPS per IP: {config.max_pps_per_ip}")
    print(f"  SYN flood threshold: {config.syn_flood_threshold}")
    print(f"  UDP flood threshold: {config.udp_flood_threshold}")
    print(f"  ICMP flood threshold: {config.icmp_flood_threshold}")
    print(f"  Whitelisted IPs: {len(cdn_ips)}")
    print(f"  Blacklisted IPs: {len(blacklist)}")
    
    # Show initial stats
    time.sleep(1)
    controller.print_stats()
    
    # Monitor
    print("\n🔍 Starting monitoring (Ctrl+C to stop)...")
    try:
        controller.monitor(interval=2)
    except KeyboardInterrupt:
        print("\n\nShutting down gracefully...")
    
    return True


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Configure XDP flood filter for production use'
    )
    parser.add_argument(
        '-i', '--interface',
        required=True,
        help='Network interface to protect'
    )
    
    args = parser.parse_args()
    
    print("="*60)
    print("XDP FLOOD FILTER - PRODUCTION CONFIGURATION")
    print("="*60)
    print(f"\n🛡️  Protecting interface: {args.interface}")
    print("⚡ Operating at NIC level with <1μs latency")
    print("🔧 Stateless-first, per-CPU optimized design\n")
    
    configure_production_filter(args.interface)
