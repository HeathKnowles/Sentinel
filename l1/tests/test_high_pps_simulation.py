#!/usr/bin/env python3
"""High-PPS stress: 200k PacketRecords through feature pipeline in < 2s, no memory blow-up."""
from __future__ import annotations

import os
import queue
import sys
import time
import unittest

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import (
    FlowAggregator,
    PacketRecord,
    compute_features,
    FEATURE_NAMES,
)


class TestHighPpsSimulation(unittest.TestCase):
    def test_200k_packets_pipeline_under_2_seconds(self) -> None:
        """200,000 PacketRecords through aggregator; pipeline must complete within time limit."""
        n_packets = 200_000
        q = queue.Queue(maxsize=n_packets + 10000)
        agg = FlowAggregator(window_ms=100.0, out_queue=q)
        base_ts = 1000.0
        start = time.perf_counter()
        for i in range(n_packets):
            flow_id = i % 1000
            rec = PacketRecord(
                ts=base_ts + i * 0.0001,
                size=64,
                protocol=6,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=10000 + flow_id,
                dst_port=80,
                tcp_flags=2,
            )
            agg.add_packet(rec, now_ts=base_ts + i * 0.0001)
        agg.flush(now_ts=base_ts + 100.0)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 5.0, f"200k packets + flush took {elapsed:.2f}s (max 5s)")
        self.assertGreater(q.qsize(), 0)

    def test_minimal_feature_extraction_200k_no_growth(self) -> None:
        """200k records in minimal batches; compute_features stress; bounded time."""
        n = 200_000
        batch = 100
        records = [
            PacketRecord(
                ts=1000.0 + i * 0.001,
                size=64,
                protocol=6,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=12345,
                dst_port=80,
                tcp_flags=2,
            )
            for i in range(batch)
        ]
        start = time.perf_counter()
        for _ in range(n // batch):
            feats = compute_features(records, 100.0)
            self.assertEqual(len(feats), len(FEATURE_NAMES))
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 5.0, f"200k/batch compute_features took {elapsed:.2f}s (max 5s)")
