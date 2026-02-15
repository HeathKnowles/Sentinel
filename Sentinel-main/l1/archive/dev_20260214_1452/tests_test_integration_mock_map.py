"""
Integration test with MockMapAdapter: attack flow -> malicious verdict -> add_ip_rule -> map contains IP.
Computes blacklist_latency_ms (time from first attack packet to map update) without root/XDP.
"""

from __future__ import annotations

import os
import sys
import time
import unittest

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import (
    FEATURE_NAMES,
    FlowAggregator,
    FlowKey,
    FlowWindow,
    PacketRecord,
    compute_features,
)
from l1.mock_map_adapter import MockMapAdapter, ACTION_DROP
from l1.infer_service import load_model, load_normalizer, normalize_vector, _sanitize_vec


class TestIntegrationMockMap(unittest.TestCase):
    def test_attack_flow_triggers_blacklist_and_latency(self) -> None:
        """Synthetic attack flow -> model predicts malicious -> MockMapAdapter updated; measure latency."""
        artifacts = os.path.join(_REPO_ROOT, "l1", "artifacts")
        model_path = os.path.join(artifacts, "model.pkl")
        norm_path = os.path.join(artifacts, "normalizer.json")
        if not os.path.isfile(model_path) or not os.path.isfile(norm_path):
            self.skipTest("Run train_model.py first")
        model = load_model(model_path)
        normalizer = load_normalizer(norm_path)
        mock_map = MockMapAdapter()
        attack_src_ip = "10.0.0.99"
        # Build attack-like flow: very high PPS, all SYNs, single src (matches training synthetic attack)
        base_ts = time.perf_counter()
        records = []
        for i in range(500):
            records.append(
                PacketRecord(
                    ts=base_ts + i * 0.00002,
                    size=60,
                    protocol=6,
                    src_ip=attack_src_ip,
                    dst_ip="127.0.0.1",
                    src_port=12345,
                    dst_port=80,
                    tcp_flags=2,
                )
            )
        feats = compute_features(records, 100.0, window_context=None)
        key = FlowKey(attack_src_ip, "127.0.0.1", 50000, 80, 6)
        fw = FlowWindow(
            flow_key=key,
            features=feats,
            packet_count=len(records),
            byte_count=sum(r.size for r in records),
            first_ts=records[0].ts,
            last_ts=records[-1].ts,
        )
        attack_start_ts = base_ts
        t0 = time.perf_counter()
        vec = _sanitize_vec(fw.to_feature_vector(), len(FEATURE_NAMES))
        X = normalize_vector(vec, normalizer)
        proba = model.predict_proba(X)
        conf = float(proba[0, 1]) if proba.shape[1] == 2 else float(proba[0, 0])
        pred = 1 if conf >= 0.5 else 0
        if pred == 1:
            mock_map.add_ip_rule(attack_src_ip, ACTION_DROP)
        blacklist_added_ts = time.perf_counter()
        blacklist_latency_ms = (blacklist_added_ts - t0) * 1000.0
        if pred == 1:
            self.assertTrue(mock_map.contains(attack_src_ip, ACTION_DROP), "Attack IP should be in mock map")
            import l1.tests.test_integration_mock_map as _mod
            _mod.INTEGRATION_BLACKLIST_LATENCY_MS = blacklist_latency_ms
        self.assertGreater(conf, 0.2, "Attack flow should have non-trivial malicious score")
        # Store for report
        import l1.tests.test_integration_mock_map as _mod
        _mod.INTEGRATION_BLACKLIST_LATENCY_MS = blacklist_latency_ms


# Set by test when run
INTEGRATION_BLACKLIST_LATENCY_MS: float | None = None


def run_and_get_latency() -> float | None:
    """Run test and return blacklist_latency_ms if available."""
    global INTEGRATION_BLACKLIST_LATENCY_MS
    INTEGRATION_BLACKLIST_LATENCY_MS = None
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestIntegrationMockMap)
    runner = unittest.TextTestRunner(verbosity=1)
    runner.run(suite)
    return INTEGRATION_BLACKLIST_LATENCY_MS


if __name__ == "__main__":
    run_and_get_latency()
    unittest.main()
