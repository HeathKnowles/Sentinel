#!/usr/bin/env python3
"""
Archive redundant files to l1/archive/<timestamp>/ and create release zip.
Do not delete; move to archive. Produce ARCHIVE_MANIFEST.txt and CLEANUP_MANIFEST.txt.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import zipfile
from datetime import datetime, timezone

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
L1_DIR = os.path.join(_REPO_ROOT, "l1")
LOG_DIR = os.path.join(L1_DIR, "logs")
ARTIFACTS = os.path.join(L1_DIR, "artifacts")

# Logs to KEEP in place (do not archive)
KEEP_LOGS = {
    "17_forensic_audit_report.json",
    "19_onnx_latency.log",
    "21_patch_summary.json",
    "22_patch_error.log",
    "22_install_logs.txt",
    "23_model_conversion.log",
    "24_uncertainty_test.log",
    "25_pytest_after_cleanup.log",
}

# Files to archive (relative to L1_DIR or full path)
ARCHIVE_CANDIDATES = [
    "patch_diff_summary.txt",
    "logs/00_env_checks.log",
    "logs/01_static_checks.log",
    "logs/02_pytest_unit.log",
    "logs/03_math_checks.log",
    "logs/04_placeholder_checks.log",
    "logs/05_integration.log",
    "logs/06_decision_log_check.log",
    "logs/07_interface_report.json",
    "logs/08_latency.log",
    "logs/09_repro.log",
    "logs/10_sanitization.log",
    "logs/11_final_report.txt",
    "logs/11_final_report.json",
    "logs/12_l1_hardening_report.json",
    "logs/13_window_audit.log",
    "logs/14_feature_sensitivity.log",
    "logs/15_inference_profile.log",
    "logs/15_section5_blacklist_timestamps.log",
    "logs/16_l2_memory_contract.log",
    "logs/17_forensic_audit_summary.txt",
    "logs/20_action_plan.txt",
    "logs/decisions.log",
    "logs/features.jsonl",
    "logs/antigravity_fail_05_integration.log",
]
# Add any .log in logs/ not in KEEP_LOGS
for f in os.listdir(LOG_DIR):
    if f.endswith(".log") or f.endswith(".txt") or f.endswith(".json"):
        rel = "logs/" + f
        if f not in KEEP_LOGS and rel not in ARCHIVE_CANDIDATES:
            ARCHIVE_CANDIDATES.append(rel)

RELEASE_FILES = [
    "feature_extractor.py",
    "infer_service.py",
    "schema.json",
    "artifacts/model.onnx",
    "artifacts/normalizer.json",
    "l2_contract_check.py",
    "mock_map_adapter.py",
    "README_NEXT_STEPS.md",
    "requirements.txt",
    "DOCS.md",
    "l2_expected_schema.json",
]
# tests/ entire dir
for root, _, files in os.walk(os.path.join(L1_DIR, "tests")):
    for f in files:
        rel = os.path.relpath(os.path.join(root, f), L1_DIR)
        if rel not in RELEASE_FILES:
            RELEASE_FILES.append(rel)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> dict:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    archive_dir = os.path.join(L1_DIR, "archive", ts)
    os.makedirs(archive_dir, exist_ok=True)
    manifest_lines = []
    moved = []

    for rel in ARCHIVE_CANDIDATES:
        src = os.path.join(L1_DIR, rel)
        if not os.path.isfile(src):
            continue
        size = os.path.getsize(src)
        try:
            sha = sha256_file(src)
        except Exception:
            sha = ""
        basename = os.path.basename(rel)
        dest = os.path.join(archive_dir, basename)
        if os.path.isfile(dest):
            dest = os.path.join(archive_dir, rel.replace("/", "_"))
        shutil.move(src, dest)
        moved.append((rel, size, sha))
        manifest_lines.append(f"{rel}\t{size}\t{sha}")

    with open(os.path.join(archive_dir, "ARCHIVE_MANIFEST.txt"), "w", encoding="utf-8") as f:
        f.write("ARCHIVE_MANIFEST\npath\tsize\tsha256\n")
        f.write("\n".join(manifest_lines))

    # DOCS.md
    docs_path = os.path.join(L1_DIR, "DOCS.md")
    with open(docs_path, "w", encoding="utf-8") as f:
        f.write("# L1 module – documentation\n\n")
        f.write("## Purpose\n\n")
        f.write("L1 captures traffic (live or pcap), aggregates flows by 5-tuple, computes 20 features per window, ")
        f.write("runs ONNX/sklearn inference, and updates the XDP proxy blacklist on high-confidence malicious verdicts. ")
        f.write("Uncertainty routing: confidence < 0.70 → verdict uncertain, action rate_limit, no DROP.\n\n")
        f.write("## Runtime files for release\n\n")
        f.write("- feature_extractor.py, infer_service.py, l2_contract_check.py, mock_map_adapter.py\n")
        f.write("- schema.json, l2_expected_schema.json\n")
        f.write("- artifacts/model.onnx, artifacts/normalizer.json\n")
        f.write("- requirements.txt, tests/\n\n")
        f.write("## How to run\n\n")
        f.write("Production (requires root for XDP):\n")
        f.write("  python -m l1.infer_service --iface eth0 --threshold 0.8 --window-ms 100\n\n")
        f.write("Test mode (no controller):\n")
        f.write("  python -m l1.infer_service --test-mode sample.pcap --no-controller --uncertainty-threshold 0.70\n\n")
        f.write("## Schema hash contract\n\n")
        f.write("L2 provides l2_expected_schema.json with {\"schema_hash\": \"<hash>\", \"schema_version\": 1}. ")
        f.write("Start with --enforce-schema to exit on mismatch. See README_NEXT_STEPS.md (archived content merged here).\n\n")
        f.write("## Rebuild ONNX from sklearn\n\n")
        f.write("  skl2onnx with FloatTensorType([None, 20]); save to l1/artifacts/model.onnx.\n\n")
        f.write("## Release files list\n\n")
        for x in sorted(RELEASE_FILES):
            f.write("- " + x + "\n")

    # Release zip
    release_dir = os.path.join(L1_DIR, "release")
    os.makedirs(release_dir, exist_ok=True)
    yyyymmdd = datetime.now(timezone.utc).strftime("%Y%m%d")
    zip_path = os.path.join(release_dir, f"sentinel-l1-{yyyymmdd}.zip")
    sig_lines = []
    seen = set()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in sorted(RELEASE_FILES):
            if rel in seen:
                continue
            seen.add(rel)
            full = os.path.join(L1_DIR, rel)
            if os.path.isfile(full):
                zf.write(full, rel)
                sig_lines.append(sha256_file(full) + "  " + rel)
        if "DOCS.md" not in seen and os.path.isfile(docs_path):
            zf.write(docs_path, "DOCS.md")
            sig_lines.append(sha256_file(docs_path) + "  DOCS.md")
    with open(os.path.join(release_dir, "SIGNATURE.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(sig_lines))
    zip_sha = sha256_file(zip_path)

    # CLEANUP_MANIFEST.txt
    cleanup_path = os.path.join(L1_DIR, "CLEANUP_MANIFEST.txt")
    with open(cleanup_path, "w", encoding="utf-8") as f:
        f.write("CLEANUP_MANIFEST\n")
        f.write("Files moved to archive:\n")
        for rel, size, sha in moved:
            f.write(f"  {rel}\tsize={size}\tsha256={sha}\n")
        f.write("Files added to release zip:\n")
        for r in sorted(RELEASE_FILES):
            full = os.path.join(L1_DIR, r)
            if os.path.isfile(full):
                f.write(f"  {r}\n")
        f.write("Files deleted: none (archive-only).\n")
        f.write(f"Archive path: l1/archive/{ts}/\n")
        f.write(f"Release zip: {zip_path}\n")
        f.write(f"Release zip SHA256: {zip_sha}\n")

    return {
        "archive_path": os.path.join(L1_DIR, "archive", ts),
        "release_zip": zip_path,
        "release_zip_sha256": zip_sha,
        "moved_count": len(moved),
    }


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
