#!/usr/bin/env python3
"""Sustained throughput smoke test: 10k FlowWindows, real ONNX, < 3s, no memory explosion."""
from __future__ import annotations

import os
import queue
import sys
import time
import unittest

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import FEATURE_NAMES, FlowKey, FlowWindow  # noqa: E402
from l1.af_packet_capture import CAPTURE_BACKEND  # noqa: E402


class TestSustainedThroughput(unittest.TestCase):
    def test_capture_backend_is_af_packet_v3(self) -> None:
        self.assertEqual(CAPTURE_BACKEND, "af_packet_v3")

    def test_10000_flow_windows_processed_under_3_seconds(self) -> None:
        """Generate 10k FlowWindows, push to queue, process with real ONNX. All processed, < 3s."""
        from l1.infer_service import (
            load_onnx_predictor,
            load_normalizer,
            normalize_vector,
            _sanitize_vec,
            MODEL_ONNX_PATH,
            NORMALIZER_PATH,
        )

        if not os.path.isfile(MODEL_ONNX_PATH) or not os.path.isfile(NORMALIZER_PATH):
            if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
                self.fail("CI requires l1/artifacts/model.onnx and l1/artifacts/normalizer.json")
            self.skipTest("artifacts/model.onnx and normalizer.json required")

        predictor = load_onnx_predictor(MODEL_ONNX_PATH)
        normalizer = load_normalizer(NORMALIZER_PATH)

        # 10k synthetic FlowWindows (minimal valid feature dict)
        key = FlowKey("10.0.0.1", "192.168.1.1", 12345, 80, 6)
        features = {n: 0.0 for n in FEATURE_NAMES}
        features["pps"] = 100.0
        features["bps"] = 6000.0
        windows = [
            FlowWindow(key, features, 10, 600, 0.0, 0.1)
            for _ in range(10000)
        ]

        q = queue.Queue(maxsize=10000)
        for fw in windows:
            q.put(fw)

        start = time.perf_counter()
        count = 0
        while not q.empty():
            fw = q.get_nowait()
            vec = _sanitize_vec(fw.to_feature_vector(), len(FEATURE_NAMES))
            X = normalize_vector(vec, normalizer)
            predictor.predict_proba(X)
            count += 1
        elapsed = time.perf_counter() - start

        self.assertEqual(count, 10000)
        self.assertLess(elapsed, 3.0, f"Processing 10k windows took {elapsed:.2f}s (max 3s)")
