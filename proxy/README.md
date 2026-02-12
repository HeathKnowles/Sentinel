# XDP Flood Filter - High-Performance DDoS Protection

A state-of-the-art eBPF/XDP-based flood protection system designed for **sub-microsecond latency** packet filtering at the NIC level.

## 🚀 Key Features

### Architecture Principles
- **Stateless-First**: Minimal state tracking, primarily map lookups
- **Map-Controlled**: All configuration via eBPF maps, no recompilation needed
- **Multi-Mode**: Whitelist, blacklist, rate limiting, and adaptive modes
- **Per-CPU Optimized**: Lockless operation using per-CPU maps
- **Controller-Driven**: Python-based control plane for easy management

### Performance Characteristics
- **<1μs latency**: Processing at NIC level via XDP
- **Zero-copy**: Packets processed before SKB allocation
- **Lock-free**: Per-CPU data structures eliminate contention
- **Line-rate**: Can process millions of packets per second

## 📋 System Requirements

### Dependencies
```bash
# Ubuntu/Debian
sudo apt-get install -y \
    clang llvm \
    libbpf-dev \
    linux-headers-$(uname -r) \
    python3-bpfcc \
    bpftool

# Fedora/RHEL
sudo dnf install -y \
    clang llvm \
    libbpf-devel \
    kernel-devel \
    python3-bcc \
    bpftool
```

### Kernel Requirements
- Linux kernel >= 4.18 (5.x+ recommended)
- XDP support enabled
- BPF JIT compiler enabled

Verify kernel support:
```bash
# Check XDP support
sudo ethtool -i <interface> | grep -i xdp

# Check BPF JIT
sysctl net.core.bpf_jit_enable
```

## 🔧 Build & Installation

### Compile XDP Program
```bash
cd proxy/
make all
```

This compiles `xdp_flood_filter.c` with optimizations for:
- Maximum inlining
- Branch prediction hints
- Minimal memory access
- Optimal instruction ordering

## 🎮 Usage

### Quick Start

1. **Load with default rate limiting**:
```bash
sudo make load IFACE=eth0
```

2. **Monitor real-time statistics**:
```bash
sudo make monitor IFACE=eth0
```

3. **Unload when done**:
```bash
sudo make unload IFACE=eth0
```

### Operating Modes

#### Mode 0: Disabled
```bash
sudo python3 controller.py -i eth0 -m 0
```
XDP program loaded but all traffic passes through.

#### Mode 1: Whitelist
```bash
# Set whitelist mode
sudo python3 controller.py -i eth0 -m 1

# Add allowed IPs
sudo python3 controller.py -i eth0 --add-whitelist 10.0.0.5
sudo python3 controller.py -i eth0 --add-whitelist 192.168.1.100
```
Only whitelisted IPs can pass. Everything else is dropped.

#### Mode 2: Blacklist
```bash
# Set blacklist mode
sudo python3 controller.py -i eth0 -m 2

# Add blocked IPs
sudo python3 controller.py -i eth0 --add-blacklist 1.2.3.4
sudo python3 controller.py -i eth0 --add-blacklist 5.6.7.8
```
Blacklisted IPs are dropped. Everything else passes.

#### Mode 3: Rate Limiting (Default)
```bash
sudo python3 controller.py -i eth0 -m 3
```
Protocol-specific rate limiting:
- **SYN packets**: 1,000 PPS per IP (anti-SYN flood)
- **UDP packets**: 5,000 PPS per IP (anti-UDP flood)
- **ICMP packets**: 100 PPS per IP (anti-ping flood)
- **General**: 10,000 PPS per IP

#### Mode 4: Adaptive
```bash
sudo python3 controller.py -i eth0 -m 4
```
Combines blacklist with dynamic rate limiting. Best for production use.

### Advanced Configuration

#### Custom Thresholds
Create a custom configuration script:

```python
from controller import XDPFloodController, FilterConfig, MODE_RATE_LIMIT

controller = XDPFloodController("eth0")
controller.load()

# Custom thresholds
config = FilterConfig(
    mode=MODE_RATE_LIMIT,
    max_pps_per_ip=20000,      # Higher general limit
    syn_flood_threshold=500,    # More strict SYN limit
    udp_flood_threshold=10000,  # Higher UDP limit
    icmp_flood_threshold=50     # Stricter ICMP limit
)

controller.configure(config)
controller.monitor()
```

#### Bulk IP Management
```python
# Bulk whitelist
whitelist = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
for ip in whitelist:
    controller.add_ip_rule(ip, ACTION_PASS)

# Bulk blacklist from file
with open("bad_ips.txt") as f:
    for line in f:
        ip = line.strip()
        controller.add_ip_rule(ip, ACTION_DROP)
```

## 📊 Monitoring & Statistics

### Real-time Monitoring
```bash
sudo python3 controller.py -i eth0 --monitor
```

Output:
```
============================================================
XDP FLOOD FILTER STATISTICS (Per-CPU Aggregated)
============================================================
Total Packets:                   15,234,567
Total Dropped:                    1,234,567 (8.10%)
SYN Flood Drops:                    123,456
UDP Flood Drops:                    456,789
ICMP Flood Drops:                    12,345
Rate Limit Drops:                   641,977
Blacklist Drops:                          0
Whitelist Pass:                           0
============================================================
```

### List Active Rules
```bash
sudo python3 controller.py -i eth0 --list-rules
```

### Performance Metrics
Check XDP statistics:
```bash
sudo bpftool prog show
sudo bpftool map show
```

Check per-CPU distribution:
```bash
watch -n 1 'cat /proc/softirqs | grep NET_RX'
```

## 🏗️ Architecture Details

### Data Flow

```
NIC → XDP Hook (Kernel) → Filter Logic → [DROP|PASS] → Network Stack
         ↑
         |
    eBPF Maps ← Python Controller
```

### Memory Layout

```
┌─────────────────────────────────────┐
│         config_map (ARRAY)          │  ← Global configuration
│         1 entry, shared             │
└─────────────────────────────────────┘

┌─────────────────────────────────────┐
│      ip_rules_map (HASH)            │  ← Whitelist/Blacklist
│      1M entries, map-controlled     │
└─────────────────────────────────────┘

┌─────────────────────────────────────┐
│    rate_limit_map (PERCPU_HASH)     │  ← Per-CPU rate state
│    1M entries, lockless             │
└─────────────────────────────────────┘

┌─────────────────────────────────────┐
│     stats_map (PERCPU_ARRAY)        │  ← Per-CPU statistics
│     1 entry per CPU, lockless       │
└─────────────────────────────────────┘
```

### Stateless Design

The filter is **primarily stateless** with minimal state:
- Configuration is read-only per packet (no updates)
- IP rules are static lookups (O(1) hash map)
- Rate limiting uses **windowed counters** that reset periodically
- No connection tracking or complex state machines

### Per-CPU Optimization

Uses `BPF_MAP_TYPE_PERCPU_*` maps to:
- Eliminate lock contention
- Enable true parallel processing
- Scale linearly with CPU cores
- Reduce cache coherency traffic

## 🧪 Testing

### Local Testing with Network Namespaces

```bash
# Create test namespace
sudo ip netns add test_ns
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth1 netns test_ns

sudo ip addr add 10.0.0.1/24 dev veth0
sudo ip netns exec test_ns ip addr add 10.0.0.2/24 dev veth1
sudo ip link set veth0 up
sudo ip netns exec test_ns ip link set veth1 up

# Load XDP on veth0
sudo python3 controller.py -i veth0 -m 3

# Generate test traffic
sudo ip netns exec test_ns ping -f 10.0.0.1
```

### Flood Simulation

```bash
# SYN flood test
sudo hping3 -S -p 80 --flood <target>

# UDP flood test
sudo hping3 --udp -p 53 --flood <target>

# Monitor drops
sudo python3 controller.py -i eth0 --monitor
```

### Performance Benchmarking

```bash
# Install pktgen-dpdk or use kernel pktgen
# Expected: >10M PPS with <1μs latency per packet
```

## 🔒 Security Considerations

1. **Root privileges required**: XDP requires CAP_NET_ADMIN and CAP_BPF
2. **Kernel bypass**: XDP drops happen before netfilter/iptables
3. **Resource limits**: Map sizes are pre-allocated (adjust max_entries)
4. **DDoS protection**: Effective against volumetric attacks
5. **False positives**: Tune thresholds based on legitimate traffic patterns

## 🐛 Troubleshooting

### XDP Program Won't Load
```bash
# Check kernel config
zgrep XDP /proc/config.gz

# Check driver support
ethtool -i eth0 | grep driver
```

### No Packets Being Filtered
```bash
# Verify attachment
sudo bpftool net show

# Check mode
sudo python3 controller.py -i eth0
```

### Performance Issues
```bash
# Check CPU usage
mpstat -P ALL 1

# Check IRQ distribution
cat /proc/interrupts | grep eth0

# Enable IRQ affinity
sudo ethtool -L eth0 combined 4
```

### Map Full Errors
Increase map sizes in `xdp_flood_filter.c`:
```c
__uint(max_entries, 10000000);  // 10M entries
```

## 📈 Performance Tuning

### NIC Offloads
```bash
# Enable hardware XDP offload (if supported)
sudo ethtool -K eth0 hw-tc-offload on
```

### CPU Pinning
```bash
# Pin XDP to specific CPUs
sudo taskset -c 0-3 python3 controller.py -i eth0 --monitor
```

### Huge Pages
```bash
# Enable huge pages for better TLB performance
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

## 📚 References

- [XDP Tutorial](https://github.com/xdp-project/xdp-tutorial)
- [BPF and XDP Reference Guide](https://docs.cilium.io/en/latest/bpf/)
- [Linux XDP Documentation](https://www.kernel.org/doc/html/latest/networking/af_xdp.html)

## 📄 License

GPL v2 (required for eBPF programs)

## 🤝 Contributing

This is a production-grade DDoS protection system. Test thoroughly before deploying to critical infrastructure.

---

**Built for speed. Optimized for scale. Designed for protection.**
