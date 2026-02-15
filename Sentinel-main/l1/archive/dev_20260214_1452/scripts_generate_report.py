#!/usr/bin/env python3
"""Generate l1/artifacts/report.json from train_report, latency_report, and file list."""

from __future__ import annotations

import json
import os

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ARTIFACTS = os.path.join(_REPO_ROOT, "l1", "artifacts")


def main() -> None:
    report = {
        "test_accuracy": None,
        "latency_p50_ms": None,
        "latency_p95_ms": None,
        "latency_p99_ms": None,
        "blacklists_added_during_test": None,
        "files_created": [],
    }
    train_path = os.path.join(ARTIFACTS, "train_report.json")
    if os.path.isfile(train_path):
        with open(train_path) as f:
            tr = json.load(f)
        report["test_accuracy"] = tr.get("test_accuracy")
    lat_path = os.path.join(ARTIFACTS, "latency_report.json")
    if os.path.isfile(lat_path):
        with open(lat_path) as f:
            lr = json.load(f)
        report["latency_p50_ms"] = lr.get("p50_ms")
        report["latency_p95_ms"] = lr.get("p95_ms")
        report["latency_p99_ms"] = lr.get("p99_ms")
    for name in ["model.pkl", "model.onnx", "normalizer.json", "train_report.json", "latency_report.json", "report.json"]:
        p = os.path.join(ARTIFACTS, name)
        if os.path.isfile(p):
            report["files_created"].append(f"l1/artifacts/{name}")
    os.makedirs(ARTIFACTS, exist_ok=True)
    out = os.path.join(ARTIFACTS, "report.json")
    with open(out, "w") as f:
        json.dump(report, f, indent=2)
    print("Wrote", out)


if __name__ == "__main__":
    main()
