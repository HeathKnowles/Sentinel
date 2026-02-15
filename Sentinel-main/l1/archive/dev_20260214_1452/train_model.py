#!/usr/bin/env python3
"""
L1 Training pipeline: CIC-DDoS2019 (or similar) or synthetic labeled flows.
Trains RandomForest, saves model.pkl, model.onnx, and normalizer.json.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import urllib.request
import zipfile
from pathlib import Path

import numpy as np

# Repo root for imports
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from l1.feature_extractor import FEATURE_NAMES, compute_features, PacketRecord

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def ensure_artifacts_dir(out_dir: str) -> str:
    d = os.path.join(out_dir, "artifacts") if not out_dir.endswith("artifacts") else out_dir
    os.makedirs(d, exist_ok=True)
    return d


def try_download_cic_ddos(data_dir: str) -> str | None:
    """
    Attempt to download CIC-DDoS2019 or a small sample. Returns path to CSV/dir or None.
    CIC-DDoS2019 is large and often requires Kaggle login. We try a known mirror or skip.
    """
    # Option 1: Try UNB/CIC dataset listing (often requires manual download)
    # Option 2: Use a small sample URL if any public one exists
    urls = [
        "https://www.unb.ca/cic/datasets/ddos-2019.html",  # info only
    ]
    # No direct CSV URL without auth; we'll log and fall back
    logger.info("CIC-DDoS2019 typically requires manual download from https://www.unb.ca/cic/datasets/ddos-2019.html or Kaggle.")
    path = os.path.join(data_dir, "cic-ddos")
    os.makedirs(path, exist_ok=True)
    # Check for existing CSV in data_dir
    for name in os.listdir(data_dir):
        if name.endswith(".csv") and "ddos" in name.lower():
            return os.path.join(data_dir, name)
    for root, _, files in os.walk(data_dir):
        for f in files:
            if f.endswith(".csv") and ("ddos" in f.lower() or "DoS" in f.lower()):
                return os.path.join(root, f)
    return None


def generate_synthetic_flows(
    n_benign: int = 2000,
    n_attack: int = 2000,
    window_ms: float = 100.0,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate synthetic labeled flow features that mimic DDoS vs benign.
    Benign: lower PPS/BPS, more varied ports, higher inter-arrival variance.
    Attack: high PPS/BPS, many SYNs, low inter-arrival variance, single src.
    """
    rng = np.random.default_rng(seed)
    X_list = []
    y_list = []

    def make_records(
        n_packets: int,
        pps_scale: float,
        syn_ratio: float,
        port_entropy_scale: float,
        inter_arrival_scale: float,
        src_ip_count: int,
    ) -> list[PacketRecord]:
        base_ts = 1000.0
        records = []
        src_ips = [f"10.0.0.{i % 255}" for i in range(src_ip_count)]
        for i in range(n_packets):
            dt = (1.0 / (pps_scale * 100)) * (0.5 + rng.random())
            base_ts += dt * inter_arrival_scale
            # Mix TCP/UDP
            proto = 6 if rng.random() < 0.7 else 17
            flags = 0
            if proto == 6 and rng.random() < syn_ratio:
                flags = 2  # SYN
            elif proto == 6:
                flags = 16 if rng.random() < 0.5 else 0  # ACK
            src_ip = rng.choice(src_ips)
            src_port = int(rng.integers(1024, 65535)) if port_entropy_scale > 0.5 else 12345
            dst_port = int(rng.integers(1, 65535)) if port_entropy_scale > 0.5 else 80
            size = int(40 + rng.exponential(200))
            records.append(
                PacketRecord(
                    ts=base_ts,
                    size=size,
                    protocol=proto,
                    src_ip=src_ip,
                    dst_ip="192.168.1.1",
                    src_port=src_port,
                    dst_port=dst_port,
                    tcp_flags=flags,
                )
            )
        return records

    # Benign flows
    for _ in range(n_benign):
        n_pkts = int(rng.integers(5, 80))
        recs = make_records(
            n_pkts,
            pps_scale=50.0,
            syn_ratio=0.1,
            port_entropy_scale=rng.uniform(0.6, 1.0),
            inter_arrival_scale=rng.uniform(0.8, 2.0),
            src_ip_count=int(rng.integers(2, 20)),
        )
        feats = compute_features(recs, window_ms)
        X_list.append([feats[n] for n in FEATURE_NAMES])
        y_list.append(0)

    # Attack flows (DDoS-like: high rate, many SYNs, single source)
    for _ in range(n_attack):
        n_pkts = int(rng.integers(100, 2000))
        recs = make_records(
            n_pkts,
            pps_scale=5000.0,
            syn_ratio=0.85,
            port_entropy_scale=rng.uniform(0.0, 0.3),
            inter_arrival_scale=0.05,
            src_ip_count=1,
        )
        feats = compute_features(recs, window_ms)
        X_list.append([feats[n] for n in FEATURE_NAMES])
        y_list.append(1)

    X = np.array(X_list, dtype=np.float32)
    y = np.array(y_list, dtype=np.int64)
    # Shuffle
    idx = rng.permutation(len(y))
    X = X[idx]
    y = y[idx]
    return X, y


def load_csv_dataset(csv_path: str) -> tuple[np.ndarray, np.ndarray] | None:
    """
    Load CIC-style CSV if columns match. Expect columns like flow features or we map.
    Returns (X, y) or None if format not supported.
    """
    try:
        import pandas as pd
    except ImportError:
        logger.warning("pandas not installed; cannot load CSV dataset")
        return None
    df = pd.read_csv(csv_path, nrows=50000)
    # Look for label column
    label_col = None
    for c in ["Label", "label", "Attack", "attack"]:
        if c in df.columns:
            label_col = c
            break
    if label_col is None:
        logger.warning("No label column found in CSV")
        return None
    # Map to binary: benign=0, malicious=1
    labels = df[label_col].astype(str).str.lower()
    y = np.where(labels.str.contains("benign|normal", na=False), 0, 1)
    # Feature columns: use FEATURE_NAMES if present, else numeric columns except label
    feat_cols = [c for c in df.columns if c != label_col and df[c].dtype in ("int64", "float64")]
    if len(feat_cols) < 10:
        logger.warning("CSV has too few numeric feature columns")
        return None
    X = df[feat_cols].values.astype(np.float32)
    # Align to 20 features: pad or truncate
    if X.shape[1] != len(FEATURE_NAMES):
        if X.shape[1] > len(FEATURE_NAMES):
            X = X[:, : len(FEATURE_NAMES)]
        else:
            pad = np.zeros((X.shape[0], len(FEATURE_NAMES) - X.shape[1]), dtype=np.float32)
            X = np.hstack([X, pad])
    return X, y


def train_random_forest(X: np.ndarray, y: np.ndarray) -> tuple[any, dict]:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=16,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)
    acc = clf.score(X_test, y_test)
    metrics = {"test_accuracy": float(acc), "n_train": len(y_train), "n_test": len(y_test)}
    return clf, metrics


def build_normalizer(X: np.ndarray) -> dict:
    """Min/max per feature; avoid div by zero."""
    min_ = np.min(X, axis=0)
    max_ = np.max(X, axis=0)
    range_ = max_ - min_
    range_[range_ == 0] = 1.0
    return {"min": min_.tolist(), "max": max_.tolist(), "range": range_.tolist()}


def normalize(X: np.ndarray, norm: dict) -> np.ndarray:
    min_ = np.array(norm["min"], dtype=np.float32)
    range_ = np.array(norm["range"], dtype=np.float32)
    return ((X - min_) / range_).astype(np.float32)


def save_model_pkl(clf: any, path: str) -> None:
    import pickle
    with open(path, "wb") as f:
        pickle.dump(clf, f)
    logger.info("Saved model to %s", path)


def save_model_onnx(clf: any, path: str, feature_names: list[str]) -> bool:
    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        n_features = len(feature_names)
        initial_type = [("float_input", FloatTensorType([None, n_features]))]
        onnx_model = convert_sklearn(clf, initial_types=initial_type, target_opset=12)
        with open(path, "wb") as f:
            f.write(onnx_model.SerializeToString())
        logger.info("Saved ONNX model to %s", path)
        return True
    except Exception as e:
        logger.warning("Could not export ONNX (skl2onnx): %s. Skipping ONNX.", e)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="L1 Train RandomForest for DDoS detection")
    parser.add_argument("--data", dest="data_dir", default=None, help="Directory or CSV path (e.g. cic-dos-dir)")
    parser.add_argument("--out", default="l1/artifacts", help="Output directory for model and normalizer")
    parser.add_argument("--synthetic", type=int, default=0, help="Force synthetic data size per class (0=auto)")
    args = parser.parse_args()

    artifacts_dir = ensure_artifacts_dir(args.out)
    model_pkl_path = os.path.join(artifacts_dir, "model.pkl")
    model_onnx_path = os.path.join(artifacts_dir, "model.onnx")
    normalizer_path = os.path.join(artifacts_dir, "normalizer.json")

    X = None
    y = None
    data_source = "synthetic"

    if args.data_dir and os.path.isfile(args.data_dir) and args.data_dir.endswith(".csv"):
        logger.info("Loading CSV dataset: %s", args.data_dir)
        result = load_csv_dataset(args.data_dir)
        if result is not None:
            X, y = result
            data_source = "csv"
    elif args.data_dir and os.path.isdir(args.data_dir):
        csv_path = try_download_cic_ddos(args.data_dir)
        if csv_path and os.path.isfile(csv_path):
            result = load_csv_dataset(csv_path)
            if result is not None:
                X, y = result
                data_source = "cic"
        if X is None:
            logger.info("No CIC CSV found in %s; falling back to synthetic data.", args.data_dir)
    elif args.synthetic > 0:
        logger.info("Forcing synthetic data (n=%d per class)", args.synthetic)
        X, y = generate_synthetic_flows(n_benign=args.synthetic, n_attack=args.synthetic)
    else:
        logger.info("No --data provided; using synthetic labeled flows.")
        X, y = generate_synthetic_flows(n_benign=2000, n_attack=2000)

    if X is None or y is None:
        X, y = generate_synthetic_flows(n_benign=2000, n_attack=2000)
        data_source = "synthetic"

    logger.info("Dataset: %s, X.shape=%s, y sum(attack)=%d", data_source, X.shape, int(y.sum()))

    # Normalize
    normalizer = build_normalizer(X)
    X_norm = normalize(X, normalizer)
    with open(normalizer_path, "w") as f:
        json.dump(normalizer, f, indent=2)
    logger.info("Saved normalizer to %s", normalizer_path)

    # Train
    clf, metrics = train_random_forest(X_norm, y)
    logger.info("Test accuracy: %.4f", metrics["test_accuracy"])

    save_model_pkl(clf, model_pkl_path)
    save_model_onnx(clf, model_onnx_path, FEATURE_NAMES)

    report = {
        "data_source": data_source,
        "test_accuracy": metrics["test_accuracy"],
        "n_train": metrics["n_train"],
        "n_test": metrics["n_test"],
        "model_pkl": model_pkl_path,
        "model_onnx": model_onnx_path if os.path.isfile(model_onnx_path) else None,
        "normalizer": normalizer_path,
    }
    report_path = os.path.join(artifacts_dir, "train_report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("Training complete. Report: %s", report_path)


if __name__ == "__main__":
    main()
