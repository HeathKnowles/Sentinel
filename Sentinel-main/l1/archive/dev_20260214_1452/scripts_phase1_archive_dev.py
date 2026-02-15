#!/usr/bin/env python3
"""Phase 1: Move non-production code to l1/archive/dev_<timestamp>. Do not delete."""
from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
L1 = os.path.join(_REPO_ROOT, "l1")

# (relative path from L1, reason)
TO_ARCHIVE = [
    ("scripts/forensic_audit.py", "forensic script"),
    ("scripts/archive_and_release.py", "release helper"),
    ("scripts/run_onnx_release_patch.py", "ONNX conversion/surrogate script"),
    ("scripts/generate_hardening_report.py", "debug/hardening report"),
    ("scripts/generate_report.py", "debug report"),
    ("scripts/phase1_archive_dev.py", "archive script"),
    ("mock_map_adapter.py", "mock for tests only"),
    ("train_model.py", "training; not production inference"),
    ("run_verification.py", "verification runner"),
    ("artifacts/synthetic_data_seed42.py", "surrogate data generator"),
    ("artifacts/latency_report.json", "dev artifact"),
    ("artifacts/report.json", "dev artifact"),
    ("artifacts/train_report.json", "dev artifact"),
    ("DOCS.md", "consolidated into README.md"),
    ("README_NEXT_STEPS.md", "consolidated into README.md"),
    ("REFINEMENT_DIFF.md", "dev doc"),
    ("CLEANUP_MANIFEST.txt", "previous cleanup manifest"),
    ("tests/test_integration_mock_map.py", "uses mock_map_adapter"),
    ("tests/bench_latency.py", "benchmark script"),
    ("tests/generate_attack.py", "test helper"),
    ("tests/make_sample_pcap.py", "test helper"),
    ("tests/verify_l1.py", "verification script"),
]

def main():
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    archive_dir = os.path.join(L1, "archive", f"dev_{ts}")
    os.makedirs(archive_dir, exist_ok=True)
    archived = []
    for rel, reason in TO_ARCHIVE:
        src = os.path.join(L1, rel)
        if not os.path.isfile(src):
            continue
        dest = os.path.join(archive_dir, rel.replace("/", "_"))
        shutil.move(src, dest)
        archived.append({"path": rel, "reason": reason})
    # Archive logs (all)
    log_dir = os.path.join(L1, "logs")
    if os.path.isdir(log_dir):
        log_archive = os.path.join(archive_dir, "logs")
        os.makedirs(log_archive, exist_ok=True)
        for f in os.listdir(log_dir):
            src = os.path.join(log_dir, f)
            if os.path.isfile(src):
                shutil.move(src, os.path.join(log_archive, f))
                archived.append({"path": f"logs/{f}", "reason": "log file"})
    # Keep list
    kept = [
        "feature_extractor.py",
        "infer_service.py",
        "l2_contract_check.py",
        "schema.json",
        "l2_expected_schema.json",
        "artifacts/model.onnx",
        "artifacts/normalizer.json",
        "requirements.txt",
        "README.md",
        "tests/test_feature_extraction.py",
        "tests/test_contract_schema.py",
        "tests/__init__.py",
        "tests/regression_feature_vector_hash.txt",
        "__init__.py",
    ]
    manifest = {
        "files_kept": kept,
        "files_archived": archived,
        "archive_path": f"l1/archive/dev_{ts}",
        "reasons": {a["path"]: a["reason"] for a in archived},
    }
    manifest_path = os.path.join(L1, "PRODUCTION_MANIFEST.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
    os.makedirs(log_dir, exist_ok=True)
    return manifest

if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
