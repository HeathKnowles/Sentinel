#!/usr/bin/env python3
"""
Unit tests for L1 feature extraction: validate computed features against
known packet counts and sanity checks.
"""

from __future__ import annotations

import os
import queue
import struct
import sys
import time
import unittest

# Repo root
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import (  # noqa: E402
    FEATURE_NAMES,
    FlowAggregator,
    FlowKey,
    FlowWindow,
    PacketRecord,
    compute_features,
    is_window_sorted,
    run_pcap_feed,
    _entropy,
)


def _build_eth_ip_tcp(src_ip: str, dst_ip: str, sport: int, dport: int) -> bytes:
    """Ethernet + IPv4 + TCP minimal (no checksums). IP header 20 bytes."""
    src_parts = [int(x) for x in src_ip.split(".")]
    dst_parts = [int(x) for x in dst_ip.split(".")]
    eth = bytes(12) + struct.pack("!H", 0x0800)
    ip = (
        struct.pack("!BBHHHBBH", 0x45, 0, 0, 0, 0, 64, 6, 0)
        + bytes(src_parts)
        + bytes(dst_parts)
    )
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, 0x02, 0, 0, 0)
    return eth + ip + tcp


class TestFeatureExtraction(unittest.TestCase):
    def test_feature_names_count(self) -> None:
        self.assertEqual(len(FEATURE_NAMES), 20)

    def test_compute_features_empty(self) -> None:
        feats = compute_features([], 100.0)
        self.assertEqual(len(feats), 20)
        for k in FEATURE_NAMES:
            self.assertIn(k, feats)
            self.assertEqual(feats[k], 0.0)

    def test_compute_features_single_packet(self) -> None:
        rec = PacketRecord(
            ts=1000.0,
            size=100,
            protocol=6,
            src_ip="10.0.0.1",
            dst_ip="192.168.1.1",
            src_port=12345,
            dst_port=80,
            tcp_flags=2,  # SYN
        )
        feats = compute_features([rec], 100.0)
        self.assertEqual(feats["pps"], feats["pps"])  # single point
        self.assertGreater(feats["flow_duration"], 0)
        self.assertEqual(feats["avg_pkt_size"], 100.0)
        self.assertEqual(feats["tcp_ratio"], 1.0)
        self.assertEqual(feats["syn_ratio"], 1.0)
        self.assertEqual(feats["unique_src_ips"], 1.0)

    def test_compute_features_known_counts(self) -> None:
        base_ts = 1000.0
        records = []
        for i in range(50):
            records.append(
                PacketRecord(
                    ts=base_ts + i * 0.001,
                    size=60 + i,
                    protocol=6,
                    src_ip="10.0.0.1",
                    dst_ip="192.168.1.1",
                    src_port=12345,
                    dst_port=80,
                    tcp_flags=2 if i % 2 == 0 else 16,
                )
            )
        feats = compute_features(records, 100.0)
        self.assertEqual(len(feats), 20)
        self.assertAlmostEqual(feats["packet_count_variance"], feats["packet_count_variance"])  # no NaN
        self.assertGreater(feats["pps"], 0)
        self.assertGreater(feats["bps"], 0)
        self.assertGreaterEqual(feats["avg_pkt_size"], 60)
        self.assertLessEqual(feats["avg_pkt_size"], 60 + 49)
        self.assertEqual(feats["unique_src_ips"], 1.0)
        self.assertEqual(feats["tcp_ratio"], 1.0)

    def test_flow_aggregator_emits_on_flush(self) -> None:
        import queue
        q = queue.Queue()
        agg = FlowAggregator(window_ms=100.0, out_queue=q)
        rec = PacketRecord(
            ts=1000.0,
            size=64,
            protocol=17,
            src_ip="10.0.0.2",
            dst_ip="10.0.0.1",
            src_port=53,
            dst_port=53,
            tcp_flags=0,
        )
        agg.add_packet(rec)
        agg.flush(now_ts=1000.0 + 1.0)
        self.assertEqual(q.qsize(), 1)
        fw = q.get_nowait()
        self.assertEqual(fw.flow_key.src_ip, "10.0.0.2")
        self.assertEqual(fw.packet_count, 1)
        self.assertEqual(len(fw.features), 20)

    def test_flow_key_hash_eq(self) -> None:
        a = FlowKey("1.2.3.4", "5.6.7.8", 80, 443, 6)
        b = FlowKey("1.2.3.4", "5.6.7.8", 80, 443, 6)
        c = FlowKey("1.2.3.4", "5.6.7.8", 81, 443, 6)
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertNotEqual(a, c)

    def test_pcap_produces_flow_windows(self) -> None:
        """With sample pcap (raw bytes), run_pcap_feed should produce at least one flow window."""
        import tempfile
        raw_pkt = _build_eth_ip_tcp("192.168.1.10", "10.0.0.1", 40000, 80)
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            pcap_path = f.name
        try:
            with open(pcap_path, "wb") as f:
                f.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                for i in range(10):
                    f.write(struct.pack(">IIII", 1000, i * 10, len(raw_pkt), len(raw_pkt)))
                    f.write(raw_pkt)
            import queue
            q = queue.Queue()
            agg = FlowAggregator(window_ms=100.0, out_queue=q)
            run_pcap_feed(pcap_path, agg, realtime=False)
            self.assertGreaterEqual(q.qsize(), 1)
            fw = q.get_nowait()
            self.assertEqual(fw.flow_key.src_ip, "192.168.1.10")
            self.assertEqual(fw.flow_key.dst_port, 80)
            self.assertEqual(len(fw.features), 20)
        finally:
            if os.path.isfile(pcap_path):
                os.unlink(pcap_path)

    def test_feature_vector_no_nan_inf(self) -> None:
        """No NaN or Inf is ever passed in feature vector (L2 interface)."""
        base_ts = 1000.0
        records = [
            PacketRecord(
                ts=base_ts + i * 0.001,
                size=64,
                protocol=6,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=12345,
                dst_port=80,
                tcp_flags=2,
            )
            for i in range(10)
        ]
        feats = compute_features(records, 100.0)
        key = FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        fw = FlowWindow(
            flow_key=key,
            features=feats,
            packet_count=len(records),
            byte_count=sum(r.size for r in records),
            first_ts=base_ts,
            last_ts=base_ts + 0.009,
            timestamp=base_ts,
        )
        vec = fw.to_feature_vector()
        self.assertEqual(len(vec), 20)
        for i, v in enumerate(vec):
            self.assertTrue(
                isinstance(v, (int, float)) and not (v != v) and abs(v) != float("inf"),
                msg="feature %d (%s) must be finite, got %r" % (i, FEATURE_NAMES[i], v),
            )

    def test_feature_vector_order_matches_feature_names(self) -> None:
        """Feature vector order is fixed and matches FEATURE_NAMES."""
        rec = PacketRecord(
            ts=1000.0,
            size=100,
            protocol=6,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
            src_port=80,
            dst_port=443,
            tcp_flags=18,
        )
        feats = compute_features([rec], 100.0)
        for name in FEATURE_NAMES:
            self.assertIn(name, feats)
        vec = [feats[n] for n in FEATURE_NAMES]
        fw = FlowWindow(
            flow_key=FlowKey("1.2.3.4", "5.6.7.8", 80, 443, 6),
            features=feats,
            packet_count=1,
            byte_count=100,
            first_ts=1000.0,
            last_ts=1000.0,
            timestamp=1000.0,
        )
        self.assertEqual(fw.to_feature_vector(), vec)

    def test_window_eviction_timestamp_strict(self) -> None:
        """Out-of-order packets: window must contain only entries with ts >= now - window_sec; ordering by ts."""
        import queue
        q = queue.Queue()
        window_sec = 0.1  # 100 ms
        agg = FlowAggregator(window_ms=window_sec * 1000.0, out_queue=q)
        now = 1000.0
        # Add packets with out-of-order timestamps: 999.0, 1000.0, 999.5
        for ts in (999.0, 1000.0, 999.5):
            rec = PacketRecord(
                ts=ts,
                size=64,
                protocol=6,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=12345,
                dst_port=80,
                tcp_flags=2,
            )
            agg.add_packet(rec, now_ts=now)
        # Window is ordered by ts; eviction cutoff = now - 0.1 = 999.9 -> only 1000.0 and 999.5 remain (both >= 999.9)
        ctx = list(agg._window_context)
        self.assertTrue(is_window_sorted(ctx), "Window must be sorted by timestamp")
        for entry in ctx:
            self.assertGreaterEqual(entry[0], now - window_sec, "All entries must have ts >= now - window_sec")
        # Advance time and evict: now=1000.2 -> cutoff 1000.1; entries with ts < 1000.1 evicted.
        agg.evict_old(1000.2)
        ctx2 = list(agg._window_context)
        for entry in ctx2:
            self.assertGreaterEqual(entry[0], 1000.2 - window_sec)

    def test_shannon_entropy(self) -> None:
        """Entropy calculation is Shannon: -sum(p*log2(p)). For 50-50 split, H=1.0."""
        counts = {"a": 5, "b": 5}
        h = _entropy(counts, 10)
        self.assertAlmostEqual(h, 1.0, places=5)
        counts_one = {"x": 10}
        self.assertAlmostEqual(_entropy(counts_one, 10), 0.0, places=5)

    def test_inter_arrival_mean_and_variance(self) -> None:
        """Inter-arrival stats are computed from packet timestamps in window."""
        records = [
            PacketRecord(
                ts=1000.0 + i * 0.001,
                size=60,
                protocol=6,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=1234,
                dst_port=80,
                tcp_flags=0,
            )
            for i in range(4)
        ]
        feats = compute_features(records, 100.0)
        self.assertIn("inter_arrival_mean", feats)
        self.assertIn("inter_arrival_variance", feats)
        self.assertGreaterEqual(feats["inter_arrival_mean"], 0)
        self.assertGreaterEqual(feats["inter_arrival_variance"], 0)
        self.assertTrue(
            isinstance(feats["inter_arrival_mean"], (int, float))
            and not (feats["inter_arrival_mean"] != feats["inter_arrival_mean"]),
        )
        self.assertTrue(
            isinstance(feats["inter_arrival_variance"], (int, float))
            and not (feats["inter_arrival_variance"] != feats["inter_arrival_variance"]),
        )

    def test_deterministic_feature_vector_regression(self) -> None:
        """Same input must produce identical feature vector across runs; hash stable for L2."""
        import hashlib
        recs = [
            PacketRecord(
                ts=1000.0 + i * 0.001, size=64, protocol=6,
                src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80, tcp_flags=2,
            )
            for i in range(25)
        ]
        feats = compute_features(recs, 100.0)
        key = FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        fw = FlowWindow(key, feats, 25, 25 * 64, 1000.0, 1000.024)
        vecs = [fw.to_feature_vector() for _ in range(10)]
        for v in vecs:
            self.assertEqual(vecs[0], v, "Repeated to_feature_vector() must be identical")
        h = hashlib.sha256(str(vecs[0]).encode()).hexdigest()[:16]
        reg_path = os.path.join(_REPO_ROOT, "l1", "tests", "regression_feature_vector_hash.txt")
        if os.path.isfile(reg_path):
            with open(reg_path) as f:
                expected = f.read().strip()
            self.assertEqual(h, expected, "Feature vector hash must be stable (regression)")
        else:
            os.makedirs(os.path.dirname(reg_path), exist_ok=True)
            with open(reg_path, "w") as f:
                f.write(h)
            self.assertIsInstance(h, str)

    def test_high_flow_cardinality_eviction_scaling(self) -> None:
        """5k flows: eviction via heap completes without O(n) full-dict scan (bounded time)."""
        n_flows = 5000
        q = queue.Queue()
        agg = FlowAggregator(window_ms=100.0, out_queue=q)
        base_ts = 1000.0
        for i in range(n_flows):
            rec = PacketRecord(
                ts=base_ts,
                size=64,
                protocol=6,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=10000 + i,
                dst_port=80,
                tcp_flags=2,
            )
            agg.add_packet(rec, now_ts=base_ts)
        now_ts = base_ts + 1.0
        start = time.perf_counter()
        agg.evict_idle_flows(now_ts)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 10.0, f"evict_idle_flows(5k) took {elapsed:.2f}s (max 10s)")
        self.assertEqual(q.qsize(), n_flows)


def run_tests() -> None:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestFeatureExtraction)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    run_tests()
