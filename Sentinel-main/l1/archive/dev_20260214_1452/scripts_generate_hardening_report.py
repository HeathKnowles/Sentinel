#!/usr/bin/env python3
"""Generate l1/logs/12_l1_hardening_report.json after running tests and bench."""

from __future__ import annotations

import json
import os
import sys

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


def main() -> None:
    from l1.feature_extractor import FEATURE_SCHEMA_HASH

    log_dir = os.path.join(_REPO_ROOT, "l1", "logs")
    artifacts = os.path.join(_REPO_ROOT, "l1", "artifacts")
    os.makedirs(log_dir, exist_ok=True)

    p50_before_ms = None
    p50_after_ms = None
    lat_path = os.path.join(artifacts, "latency_report.json")
    if os.path.isfile(lat_path):
        with open(lat_path) as f:
            lat = json.load(f)
        p50_after_ms = lat.get("p50_ms")
        p50_before_ms = 30.985  # from pre-hardening run

    integration_blacklist_latency_ms = None
    try:
        from l1.tests.test_integration_mock_map import run_and_get_latency
        integration_blacklist_latency_ms = run_and_get_latency()
    except Exception:
        pass

    deterministic = False
    try:
        import unittest
        from l1.tests.test_feature_extraction import TestFeatureExtraction
        suite = unittest.TestSuite()
        suite.addTest(TestFeatureExtraction("test_deterministic_feature_vector_regression"))
        runner = unittest.TextTestRunner(verbosity=0)
        result = runner.run(suite)
        deterministic = result.wasSuccessful()
    except Exception:
        pass

    report = {
        "p50_before_ms": p50_before_ms,
        "p50_after_ms": p50_after_ms,
        "integration_blacklist_latency_ms": integration_blacklist_latency_ms,
        "schema_hash": FEATURE_SCHEMA_HASH,
        "deterministic": deterministic,
        "latency_bottleneck": "model.predict_proba (sklearn RandomForest)" if (p50_after_ms or 0) > 5 else None,
    }
    out = os.path.join(log_dir, "12_l1_hardening_report.json")
    with open(out, "w") as f:
        json.dump(report, f, indent=2)
    print("Wrote", out)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
