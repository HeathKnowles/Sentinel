#!/usr/bin/env python3
"""
L1 Feature Extractor: flow aggregation and 20-feature computation.

Flow aggregation uses a strict 5-tuple key: (src_ip, dst_ip, src_port, dst_port, protocol).
Captures live traffic (or reads pcap), aggregates by 5-tuple, computes features
per flow window. Evicts flows idle for 3 * window_ms.

Feature vector order (fixed for L2 interface; index 0..19):
  0: pps, 1: bps, 2: avg_pkt_size, 3: flow_duration,
  4: tcp_ratio, 5: udp_ratio, 6: icmp_ratio, 7: protocol_entropy,
  8: syn_ratio, 9: ack_ratio, 10: rst_ratio, 11: fin_ratio,
  12: tcp_flags_entropy, 13: unique_src_ips, 14: src_ip_entropy,
  15: src_port_entropy, 16: dst_port_entropy,
  17: inter_arrival_mean, 18: inter_arrival_variance, 19: packet_count_variance.
All values are finite floats (NaN/Inf sanitized to 0.0 before output).
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import logging
import math
import os
import queue
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
import bisect
import heapq
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

EVICTION_BATCH_SIZE = 1000

# Add repo root for imports
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Feature names (20 total); order is fixed for L2 contract.
FEATURE_NAMES = [
    "pps",
    "bps",
    "avg_pkt_size",
    "flow_duration",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "protocol_entropy",
    "syn_ratio",
    "ack_ratio",
    "rst_ratio",
    "fin_ratio",
    "tcp_flags_entropy",
    "unique_src_ips",
    "src_ip_entropy",
    "src_port_entropy",
    "dst_port_entropy",
    "inter_arrival_mean",
    "inter_arrival_variance",
    "packet_count_variance",
]

FEATURE_SCHEMA_VERSION = 1
FEATURE_SCHEMA_HASH = hashlib.sha256(",".join(FEATURE_NAMES).encode()).hexdigest()[:8]


def _validate_schema() -> None:
    """Fail at import if schema is invalid."""
    if len(FEATURE_NAMES) != 20:
        raise RuntimeError(f"FEATURE_NAMES length must be 20, got {len(FEATURE_NAMES)}")
    if len(FEATURE_NAMES) != len(set(FEATURE_NAMES)):
        raise RuntimeError("FEATURE_NAMES contains duplicates")


_validate_schema()


def _write_schema_json() -> None:
    """Write l1/schema.json with version, hash, and ordered features."""
    path = os.path.join(os.path.dirname(__file__), "schema.json")
    data = {"version": FEATURE_SCHEMA_VERSION, "hash": FEATURE_SCHEMA_HASH, "features": list(FEATURE_NAMES)}
    try:
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
    except OSError:
        pass  # read-only env; schema still available via module constants


_write_schema_json()


@dataclass
class FlowKey:
    """5-tuple flow key."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # 6=TCP, 17=UDP, 1=ICMP

    def __hash__(self) -> int:
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FlowKey):
            return False
        return (
            self.src_ip == other.src_ip
            and self.dst_ip == other.dst_ip
            and self.src_port == other.src_port
            and self.dst_port == other.dst_port
            and self.protocol == other.protocol
        )


@dataclass
class PacketRecord:
    """Minimal packet info for feature computation."""
    ts: float
    size: int
    protocol: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_flags: int  # SYN=2, ACK=16, RST=4, FIN=1


@dataclass
class FlowWindow:
    """Aggregated flow with computed features and metadata."""
    flow_key: FlowKey
    features: Dict[str, float]
    packet_count: int
    byte_count: int
    first_ts: float
    last_ts: float
    timestamp: float = field(default_factory=time.time)
    _cached_vector: Optional[List[float]] = field(default=None, repr=False)

    def to_feature_vector(self) -> List[float]:
        """Ordered feature vector for model/L2: same order as FEATURE_NAMES, no NaN/Inf. Cached after first call."""
        if self._cached_vector is not None:
            return list(self._cached_vector)
        out: List[float] = [0.0] * 20
        for i, name in enumerate(FEATURE_NAMES):
            out[i] = _sanitize_feature_value(self.features.get(name, 0.0))
        self._cached_vector = out
        return list(out)


def _entropy(counts: Dict[Any, int], total: int) -> float:
    """Shannon entropy; 0 if total is 0."""
    if total <= 0:
        return 0.0
    e = 0.0
    for c in counts.values():
        if c > 0:
            p = c / total
            e -= p * math.log2(p)
    return e


def _ratio(count: int, total: int) -> float:
    if total == 0:
        return 0.0
    return count / total


def _sanitize_feature_value(v: float) -> float:
    """Ensure strict Python float, no NaN/Inf passed to L2."""
    if not math.isfinite(v):
        return 0.0
    return float(v)


def _sanitize_features(features: Dict[str, float]) -> Dict[str, float]:
    """Return a copy with all values finite (NaN/Inf -> 0.0)."""
    return {k: _sanitize_feature_value(v) for k, v in features.items()}


def compute_features(
    records: List[PacketRecord],
    window_ms: float,
    window_context: Optional[List[Tuple[float, str, int, int]]] = None,
) -> Dict[str, float]:
    """
    Compute 20 features from a list of packet records in a flow window.
    window_context: optional list of (ts, src_ip, src_port, dst_port) over sliding window for context-aware entropy.
    """
    n = len(records)
    if n == 0:
        return {name: 0.0 for name in FEATURE_NAMES}
    use_context = window_context is not None and len(window_context) > 0

    total_bytes = sum(r.size for r in records)
    t_min = min(r.ts for r in records)
    t_max = max(r.ts for r in records)
    flow_duration_sec = max(t_max - t_min, 1e-9)

    # 1. PPS, 2. BPS, 3. avg pkt size, 4. flow duration
    pps = n / flow_duration_sec
    bps = total_bytes / flow_duration_sec
    avg_pkt_size = total_bytes / n
    flow_duration = flow_duration_sec * 1000.0  # ms

    # 5–7. Protocol ratios, 8. protocol entropy
    proto_counts: Dict[int, int] = collections.defaultdict(int)
    for r in records:
        proto_counts[r.protocol] += 1
    tcp_ratio = _ratio(proto_counts.get(6, 0), n)
    udp_ratio = _ratio(proto_counts.get(17, 0), n)
    icmp_ratio = _ratio(proto_counts.get(1, 0), n)
    protocol_entropy = _entropy(dict(proto_counts), n)

    # 9–12. TCP flag ratios, 13. TCP flags entropy
    syn = ack = rst = fin = 0
    flag_counts: Dict[int, int] = collections.defaultdict(int)
    for r in records:
        if r.protocol == 6:
            flag_counts[r.tcp_flags] += 1
            if r.tcp_flags & 2:
                syn += 1
            if r.tcp_flags & 16:
                ack += 1
            if r.tcp_flags & 4:
                rst += 1
            if r.tcp_flags & 1:
                fin += 1
    tcp_count = sum(c for f, c in flag_counts.items() if f != 0) or proto_counts.get(6, 0)
    if tcp_count == 0:
        tcp_count = 1
    syn_ratio = _ratio(syn, n)
    ack_ratio = _ratio(ack, n)
    rst_ratio = _ratio(rst, n)
    fin_ratio = _ratio(fin, n)
    tcp_flags_entropy = _entropy(dict(flag_counts), sum(flag_counts.values()) or 1)

    # 14–17. Unique src IPs and entropies: over sliding window context if provided, else per-flow
    if use_context:
        ctx_n = len(window_context)
        unique_src_ips = len(set(e[1] for e in window_context))
        src_ip_counts = collections.defaultdict(int)
        src_port_counts = collections.defaultdict(int)
        dst_port_counts = collections.defaultdict(int)
        for _, src_ip, src_port, dst_port in window_context:
            src_ip_counts[src_ip] += 1
            src_port_counts[src_port] += 1
            dst_port_counts[dst_port] += 1
        src_ip_entropy = _entropy(dict(src_ip_counts), ctx_n)
        src_port_entropy = _entropy(dict(src_port_counts), ctx_n)
        dst_port_entropy = _entropy(dict(dst_port_counts), ctx_n)
    else:
        unique_src_ips = len(set(r.src_ip for r in records))
        src_ip_counts = collections.defaultdict(int)
        for r in records:
            src_ip_counts[r.src_ip] += 1
        src_ip_entropy = _entropy(dict(src_ip_counts), n)
        src_port_counts = collections.defaultdict(int)
        dst_port_counts = collections.defaultdict(int)
        for r in records:
            src_port_counts[r.src_port] += 1
            dst_port_counts[r.dst_port] += 1
        src_port_entropy = _entropy(dict(src_port_counts), n)
        dst_port_entropy = _entropy(dict(dst_port_counts), n)

    # 18. Inter-arrival mean, 19. Inter-arrival variance (vectorized when numpy available)
    if n >= 2:
        sorted_ts = sorted(r.ts for r in records)
        inter_arrivals = [sorted_ts[i + 1] - sorted_ts[i] for i in range(len(sorted_ts) - 1)]
        try:
            import numpy as _np
            _arr = _np.array(inter_arrivals, dtype=_np.float64)
            mean_ia = float(_np.mean(_arr))
            var_ia = float(_np.var(_arr))
        except Exception:
            mean_ia = sum(inter_arrivals) / len(inter_arrivals)
            var_ia = sum((x - mean_ia) ** 2 for x in inter_arrivals) / len(inter_arrivals)
    else:
        mean_ia = 0.0
        var_ia = 0.0
    inter_arrival_mean = mean_ia * 1000.0  # ms
    inter_arrival_variance = var_ia * 1e6  # scale for stability

    # 20. Packet count variance
    num_buckets = min(10, max(1, n))
    if n > 0:
        duration = t_max - t_min
        bucket_size = (duration / num_buckets) if duration > 0 else 1e-9
        counts_per_bucket = [0] * num_buckets
        for r in records:
            idx = min(int((r.ts - t_min) / bucket_size), num_buckets - 1) if bucket_size > 0 else 0
            idx = max(0, idx)
            counts_per_bucket[idx] += 1
        try:
            import numpy as _np
            _c = _np.array(counts_per_bucket, dtype=_np.float64)
            packet_count_variance = float(_np.var(_c))
        except Exception:
            mean_c = sum(counts_per_bucket) / num_buckets
            packet_count_variance = sum((c - mean_c) ** 2 for c in counts_per_bucket) / num_buckets
    else:
        packet_count_variance = 0.0

    raw = {
        "pps": pps,
        "bps": bps,
        "avg_pkt_size": avg_pkt_size,
        "flow_duration": flow_duration,
        "tcp_ratio": tcp_ratio,
        "udp_ratio": udp_ratio,
        "icmp_ratio": icmp_ratio,
        "protocol_entropy": protocol_entropy,
        "syn_ratio": syn_ratio,
        "ack_ratio": ack_ratio,
        "rst_ratio": rst_ratio,
        "fin_ratio": fin_ratio,
        "tcp_flags_entropy": tcp_flags_entropy,
        "unique_src_ips": float(unique_src_ips),
        "src_ip_entropy": src_ip_entropy,
        "src_port_entropy": src_port_entropy,
        "dst_port_entropy": dst_port_entropy,
        "inter_arrival_mean": inter_arrival_mean,
        "inter_arrival_variance": inter_arrival_variance,
        "packet_count_variance": packet_count_variance,
    }
    return _sanitize_features(raw)


def parse_packet_from_raw(ts: float, raw: bytes | memoryview) -> Optional[PacketRecord]:
    """Parse Ethernet + IPv4 (optional VLAN) into PacketRecord. Zero-copy: uses unpack_from only."""
    n = len(raw)
    if n < 14:
        return None
    eth_type = struct.unpack_from("!H", raw, 12)[0]
    off = 14
    if eth_type == 0x8100 and n >= 18:
        off = 18
        if off + 2 <= n:
            eth_type = struct.unpack_from("!H", raw, 16)[0]
    if eth_type != 0x0800 or n < off + 20:
        return None
    ihl = (struct.unpack_from("B", raw, off)[0] & 0x0F) * 4
    if n < off + ihl:
        return None
    protocol = struct.unpack_from("B", raw, off + 9)[0]
    src_b = struct.unpack_from("BBBB", raw, off + 12)
    dst_b = struct.unpack_from("BBBB", raw, off + 16)
    src_ip = "%d.%d.%d.%d" % (src_b[0], src_b[1], src_b[2], src_b[3])
    dst_ip = "%d.%d.%d.%d" % (dst_b[0], dst_b[1], dst_b[2], dst_b[3])
    src_port = 0
    dst_port = 0
    tcp_flags = 0
    if protocol == 6 and n >= off + ihl + 20:
        tcp = off + ihl
        src_port = struct.unpack_from("!H", raw, tcp)[0]
        dst_port = struct.unpack_from("!H", raw, tcp + 2)[0]
        tcp_flags = struct.unpack_from("B", raw, tcp + 13)[0]
    elif protocol == 17 and n >= off + ihl + 8:
        udp = off + ihl
        src_port = struct.unpack_from("!H", raw, udp)[0]
        dst_port = struct.unpack_from("!H", raw, udp + 2)[0]
    return PacketRecord(
        ts=ts,
        size=n,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
    )


def is_window_sorted(window_entries: List[Tuple[float, str, int, int]]) -> bool:
    """Unit-testable: assert window is ordered by timestamp (ts is first element)."""
    if len(window_entries) <= 1:
        return True
    for i in range(len(window_entries) - 1):
        if window_entries[i][0] > window_entries[i + 1][0]:
            return False
    return True


class FlowAggregator:
    """
    Aggregates packets into flows by 5-tuple, emits flow windows when
    flows are evicted (idle for 3 * window_ms) or when flush is requested.
    Eviction uses a heap (no O(n) scan per packet). Single-threaded by design.
    """

    # Aggregator is single-threaded by design.
    # Multiple capture threads must be externally synchronized.

    def __init__(
        self,
        window_ms: float = 100.0,
        idle_multiplier: float = 3.0,
        out_queue: Optional[queue.Queue] = None,
    ):
        self.window_ms = window_ms
        self.idle_threshold_ms = window_ms * idle_multiplier
        self.out_queue = out_queue or queue.Queue()
        self._flows: Dict[FlowKey, List[PacketRecord]] = {}
        self._window_context: List[Tuple[float, str, int, int]] = []
        self._window_ts: List[float] = []
        self._window_sec = window_ms / 1000.0
        self._last_seen: Dict[FlowKey, float] = {}
        self._eviction_heap: List[Tuple[float, int, FlowKey]] = []
        self._packet_count = 0
        self._heap_seq = 0

    def _flow_key(self, r: PacketRecord) -> FlowKey:
        return FlowKey(
            src_ip=r.src_ip,
            dst_ip=r.dst_ip,
            src_port=r.src_port,
            dst_port=r.dst_port,
            protocol=r.protocol,
        )

    def evict_old(self, now_ts: float) -> None:
        """Remove window entries with ts < now_ts - window_sec. O(log n) lookup, O(k) slice."""
        cutoff = now_ts - self._window_sec
        idx = bisect.bisect_left(self._window_ts, cutoff)
        if idx > 0:
            self._window_ts[:] = self._window_ts[idx:]
            self._window_context[:] = self._window_context[idx:]

    def evict_idle_flows(self, now_ts: float) -> None:
        """Pop heap until oldest is above idle threshold. No full-dict scan."""
        cutoff_sec = now_ts - (self.idle_threshold_ms / 1000.0)
        while self._eviction_heap and self._eviction_heap[0][0] < cutoff_sec:
            ts, _seq, key = heapq.heappop(self._eviction_heap)
            if key not in self._flows:
                continue
            if self._last_seen.get(key) != ts:
                continue
            recs = self._flows.pop(key, [])
            self._last_seen.pop(key, None)
            if recs:
                self._emit_flow(key, recs)

    def add_packet(self, record: PacketRecord, now_ts: Optional[float] = None) -> None:
        now = now_ts if now_ts is not None else record.ts
        key = self._flow_key(record)
        entry = (record.ts, record.src_ip, record.src_port, record.dst_port)
        pos = bisect.bisect_left(self._window_ts, record.ts)
        self._window_ts.insert(pos, record.ts)
        self._window_context.insert(pos, entry)
        self.evict_old(now)
        if key not in self._flows:
            self._flows[key] = []
        self._flows[key].append(record)
        self._last_seen[key] = record.ts
        self._heap_seq += 1
        heapq.heappush(self._eviction_heap, (record.ts, self._heap_seq, key))
        self._packet_count += 1
        if self._packet_count % EVICTION_BATCH_SIZE == 0:
            self.evict_idle_flows(now)

    def _emit_flow(self, key: FlowKey, records: List[PacketRecord]) -> None:
        self.evict_old(max(r.ts for r in records))
        ctx = list(self._window_context)
        features = compute_features(records, self.window_ms, window_context=ctx)
        fw = FlowWindow(
            flow_key=key,
            features=features,
            packet_count=len(records),
            byte_count=sum(r.size for r in records),
            first_ts=min(r.ts for r in records),
            last_ts=max(r.ts for r in records),
            timestamp=time.time(),
        )
        if self.out_queue is not None:
            try:
                self.out_queue.put_nowait(fw)
            except queue.Full:
                # Bounded queue full: drop oldest (get), then put newest. Rate-limited warning.
                self.out_queue.get_nowait()
                self.out_queue.put_nowait(fw)
                if not hasattr(self, "_last_queue_full_log") or (time.time() - self._last_queue_full_log) >= 5.0:
                    self._last_queue_full_log = time.time()
                    logger.warning("Inference queue full; dropped oldest flow window (backpressure)")

    def flush(self, now_ts: Optional[float] = None) -> None:
        """Emit all current flows."""
        self.evict_idle_flows(now_ts or time.time())
        for key in list(self._flows.keys()):
            recs = self._flows.pop(key, [])
            self._last_seen.pop(key, None)
            if recs:
                self._emit_flow(key, recs)

    def periodic_evict(self, now_ts: float) -> None:
        """Call periodically to evict idle flows."""
        self.evict_idle_flows(now_ts)


def iter_pcap_packets(pcap_path: str) -> Iterator[Tuple[float, bytes]]:
    """Yield (timestamp, raw_packet_bytes) from pcap file. No Scapy."""
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        endian = ">" if gh[0:4] == b"\xa1\xb2\xc3\xd4" else "<"
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_usec, caplen, _ = struct.unpack(f"{endian}IIII", ph)
            ts = float(ts_sec) + float(ts_usec) * 1e-6
            raw = f.read(caplen)
            if len(raw) < caplen:
                break
            yield ts, raw


def run_live_capture(
    interface: str,
    aggregator: FlowAggregator,
    stop_event: Optional[threading.Event] = None,
    packet_callback: Optional[Callable[[Any], None]] = None,
) -> None:
    """Zero-copy AF_PACKET TPACKET_V3 capture. Runs in current thread. No fallback."""
    from l1.af_packet_capture import run_live_capture_af_packet
    run_live_capture_af_packet(interface, aggregator, stop_event=stop_event)


def run_pcap_feed(
    pcap_path: str,
    aggregator: FlowAggregator,
    realtime: bool = False,
) -> None:
    """Read pcap and feed packets to aggregator (optionally in real-time by ts)."""
    last_ts: Optional[float] = None
    for ts, raw in iter_pcap_packets(pcap_path):
        record = parse_packet_from_raw(ts, raw)
        if record is not None:
            aggregator.add_packet(record, now_ts=ts)
        if realtime and last_ts is not None and ts > last_ts:
            time.sleep(ts - last_ts)
        last_ts = ts
    aggregator.flush(now_ts=last_ts or time.time())


def main() -> None:
    parser = argparse.ArgumentParser(description="L1 Feature Extractor")
    parser.add_argument("--iface", default=None, help="Network interface for live capture")
    parser.add_argument(
        "--test-mode", dest="pcap", metavar="PCAP", default=None, help="Read from pcap file instead of live"
    )
    parser.add_argument("--window-ms", type=float, default=100.0, help="Flow window size (ms)")
    parser.add_argument("--out-json", default=None, help="Write flow windows as JSON lines to file")
    parser.add_argument("--max-packets", type=int, default=0, help="Stop after N packets (0=unlimited)")
    args = parser.parse_args()

    out_queue: queue.Queue = queue.Queue()
    agg = FlowAggregator(window_ms=args.window_ms, out_queue=out_queue)

    if args.pcap:
        logger.info("Reading pcap %s", args.pcap)
        run_pcap_feed(args.pcap, agg, realtime=False)
        # Drain queue and write
        if args.out_json:
            os.makedirs(os.path.dirname(os.path.abspath(args.out_json)) or ".", exist_ok=True)
            with open(args.out_json, "w") as f:
                while True:
                    try:
                        fw = out_queue.get_nowait()
                    except queue.Empty:
                        break
                    fk = fw.flow_key
                    obj = {
                        "flow_key": (fk.src_ip, fk.dst_ip, fk.src_port, fk.dst_port, fk.protocol),
                        "features": fw.features,
                        "packet_count": fw.packet_count,
                        "timestamp": fw.timestamp,
                    }
                    f.write(json.dumps(obj) + "\n")
            logger.info("Wrote %s", args.out_json)
    elif args.iface:
        stop = threading.Event()

        def run() -> None:
            try:
                run_live_capture(args.iface, agg, stop_event=stop)
            except Exception as e:
                logger.exception("Capture error: %s", e)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        try:
            while True:
                fw = out_queue.get()
                logger.info("Flow window: %s pkts=%d bytes=%d", fw.flow_key.src_ip, fw.packet_count, fw.byte_count)
                if args.out_json:
                    with open(args.out_json, "a") as f:
                        fk = fw.flow_key
                        obj = {
                            "flow_key": (fk.src_ip, fk.dst_ip, fk.src_port, fk.dst_port, fk.protocol),
                            "features": fw.features,
                            "packet_count": fw.packet_count,
                            "timestamp": fw.timestamp,
                        }
                        f.write(json.dumps(obj) + "\n")
        except KeyboardInterrupt:
            stop.set()
        agg.flush()
    else:
        logger.error("Provide --iface or --test-mode <pcap>")
        sys.exit(1)


if __name__ == "__main__":
    main()
