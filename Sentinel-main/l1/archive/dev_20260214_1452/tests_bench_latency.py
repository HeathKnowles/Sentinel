#!/usr/bin/env python3
"""
Benchmark per-window inference latency: p50, p95, p99.
"""

from __future__ import annotations

import json
import os
import sys
import time

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import FEATURE_NAMES, FlowWindow, FlowKey
from l1.infer_service import load_model, load_normalizer, normalize_vector


def main() -> None:
    artifacts = os.path.join(_REPO_ROOT, "l1", "artifacts")
    model_path = os.path.join(artifacts, "model.pkl")
    norm_path = os.path.join(artifacts, "normalizer.json")
    if not os.path.isfile(model_path) or not os.path.isfile(norm_path):
        print("Run train_model.py first.", file=sys.stderr)
        sys.exit(1)
    model = load_model(model_path)
    normalizer = load_normalizer(norm_path)
    key = FlowKey("10.0.0.1", "192.168.1.1", 12345, 80, 6)
    features = {n: 0.0 for n in FEATURE_NAMES}
    features["pps"] = 1000.0
    features["bps"] = 60000.0
    fw = FlowWindow(flow_key=key, features=features, packet_count=100, byte_count=6000, first_ts=0, last_ts=0.1)
    vec = fw.to_feature_vector()
    X = normalize_vector(vec, normalizer)
    n_iter = 500
    latencies_ms = []
    for _ in range(n_iter):
        t0 = time.perf_counter()
        model.predict_proba(X)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    latencies_ms.sort()
    p50 = latencies_ms[int(n_iter * 0.50)]
    p95 = latencies_ms[int(n_iter * 0.95)]
    p99 = latencies_ms[int(n_iter * 0.99)]
    print("Inference latency (ms):")
    print(f"  p50: {p50:.3f}")
    print(f"  p95: {p95:.3f}")
    print(f"  p99: {p99:.3f}")
    report = {"p50_ms": p50, "p95_ms": p95, "p99_ms": p99, "n_iter": n_iter}
    out_path = os.path.join(artifacts, "latency_report.json")
    os.makedirs(artifacts, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
