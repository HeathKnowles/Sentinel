#!/usr/bin/env python3
"""
L1 Inference daemon: consumes binary L1Output stream from stdin (C++ daemon stdout).
Runs ONNX inference only. Requires model.onnx and normalizer.json.
Validates schema hash against l2_expected_schema.json on startup.
Uncertainty routing: confidence < threshold -> verdict uncertain, action rate_limit, no DROP.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import struct
import sys
import time
from typing import Optional

import numpy as np

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

_PROXY_DIR = os.path.join(_REPO_ROOT, "proxy")
if _PROXY_DIR not in sys.path:
    sys.path.insert(0, _PROXY_DIR)

from l1.feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_HASH  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger(__name__)

LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
MODEL_ONNX_PATH = os.path.join(ARTIFACTS_DIR, "model.onnx")
NORMALIZER_PATH = os.path.join(ARTIFACTS_DIR, "normalizer.json")

# C++ L1Output: 4+4+2+2+1 + 20*4 = 93 bytes (headers big-endian, floats native/LE from memcpy)
L1_OUTPUT_SIZE = 93
L1_HEADER_FMT = "!IIHHB"   # src_ip, dst_ip, src_port, dst_port, protocol (network byte order)
L1_FEATURES_FMT = "20f"    # host/native byte order (matches C++ memcpy on x86_64)


def load_normalizer(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def normalize_vector(features: list[float], norm: dict) -> np.ndarray:
    """Production-safe: avoid division by zero; no Inf/NaN to ONNX. Hard fail if result invalid."""
    min_ = np.array(norm["min"], dtype=np.float32)
    range_ = np.array(norm["range"], dtype=np.float32)
    range_safe = np.where(range_ == 0.0, 1.0, range_)
    X = np.array([features], dtype=np.float32)
    out = ((X - min_) / range_safe).astype(np.float32)
    if not np.all(np.isfinite(out)):
        raise ValueError("Normalization produced non-finite values (Inf/NaN); cannot feed ONNX")
    return out


def load_onnx_predictor(path: str):
    """Load model.onnx. Exit with clear error if missing or onnxruntime unavailable."""
    if not os.path.isfile(path):
        logger.error(
            "L1 FATAL: model.onnx not found at %s. "
            "Provide a production ONNX model; L1 does not generate or convert models.",
            path,
        )
        sys.exit(1)
    try:
        import onnxruntime as ort
    except ImportError:
        logger.error("L1 FATAL: onnxruntime not installed. pip install onnxruntime")
        sys.exit(1)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    opts.enable_profiling = False
    session = ort.InferenceSession(path, opts, providers=["CPUExecutionProvider"])
    inp_name = session.get_inputs()[0].name

    class ONNXPredictor:
        def predict_proba(self, X: np.ndarray) -> np.ndarray:
            out = np.asarray(session.run(None, {inp_name: X.astype(np.float32)})[0])
            if out.ndim == 1:
                p1 = out.astype(np.float64).reshape(-1, 1)
                return np.column_stack([1.0 - p1, p1])
            if out.shape[-1] == 1:
                p1 = out.reshape(-1, 1).astype(np.float64)
                return np.column_stack([1.0 - p1, p1])
            return out.astype(np.float64)

    return ONNXPredictor()


def ensure_log_dir() -> str:
    os.makedirs(LOG_DIR, exist_ok=True)
    return LOG_DIR


def _sanitize_vec(vec: list, length: int) -> list:
    """Strict: length 20, Python float, no NaN/Inf."""
    import math
    out = []
    for i in range(length):
        v = vec[i] if i < len(vec) else 0.0
        out.append(0.0 if not math.isfinite(v) else float(v))
    return out


def log_decision(ts: float, src_ip: str, verdict: str, confidence: float, action: str, schema_hash: str) -> None:
    """Production log: one JSON line per decision (ts, src_ip, verdict, confidence, action, schema_hash)."""
    ensure_log_dir()
    log_path = os.path.join(LOG_DIR, "decisions.log")
    rec = {
        "ts": ts,
        "src_ip": src_ip,
        "verdict": verdict,
        "confidence": float(confidence),
        "action": action,
        "schema_hash": schema_hash,
    }
    with open(log_path, "a") as f:
        f.write(json.dumps(rec) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="L1 Inference daemon: read binary L1Output from stdin (pipe from C++ l1_daemon)"
    )
    parser.add_argument("--normalizer", default=None, help="Path to normalizer.json")
    parser.add_argument("--threshold", type=float, default=0.8, help="Confidence threshold for blacklist")
    parser.add_argument(
        "--uncertainty-threshold",
        type=float,
        default=0.70,
        help="Below: verdict=uncertain, action=rate_limit",
    )
    parser.add_argument("--no-controller", action="store_true", help="Do not load XDP controller")
    parser.add_argument("--controller-iface", default=None, help="Interface for XDP controller (when blocking)")
    args = parser.parse_args()

    from l1.l2_contract_check import enforce_schema_lock
    enforce_schema_lock()

    normalizer_path = args.normalizer or NORMALIZER_PATH
    if not os.path.isfile(normalizer_path):
        logger.error("Normalizer not found: %s", normalizer_path)
        sys.exit(1)

    predictor = load_onnx_predictor(MODEL_ONNX_PATH)
    normalizer = load_normalizer(normalizer_path)
    ensure_log_dir()

    controller = None
    if not args.no_controller and args.controller_iface:
        bpf_path = os.path.join(_REPO_ROOT, "proxy", "xdp_flood_filter.c")
        try:
            from controller import XDPFloodController, FilterConfig, MODE_BLACKLIST, ACTION_DROP
            controller = XDPFloodController(interface=args.controller_iface, bpf_file=bpf_path)
            if controller.load():
                controller.configure(FilterConfig(mode=MODE_BLACKLIST))
            else:
                controller = None
        except Exception as e:
            logger.warning("Controller not loaded: %s", e)
            controller = None

    stdin_stream = sys.stdin.buffer
    logger.info("Reading L1Output binary stream (93 bytes per record) from stdin")

    while True:
        raw = stdin_stream.read(L1_OUTPUT_SIZE)
        if not raw or len(raw) < L1_OUTPUT_SIZE:
            break

        # Parse headers (network byte order)
        hdr = struct.unpack(L1_HEADER_FMT, raw[:13])
        src_ip_int, dst_ip_int, src_port, dst_port, proto = hdr

        # Parse features (host/native byte order, matches C++ memcpy)
        features = struct.unpack(L1_FEATURES_FMT, raw[13:])
        vec = _sanitize_vec(list(features), len(FEATURE_NAMES))

        src_ip_str = socket.inet_ntoa(struct.pack("!I", src_ip_int))
        ts = time.time()

        try:
            X = normalize_vector(vec, normalizer)
        except ValueError as e:
            logger.error("Normalization failed: %s", e)
            log_decision(ts, src_ip_str, "uncertain", 0.0, "rate_limit", FEATURE_SCHEMA_HASH)
            continue

        try:
            proba = predictor.predict_proba(X)
            conf = float(proba[0, 1]) if proba.shape[1] == 2 else float(proba[0, 0])
            pred = 1 if conf >= args.threshold else 0
        except Exception as e:
            logger.exception("Inference error: %s", e)
            log_decision(ts, src_ip_str, "uncertain", 0.0, "rate_limit", FEATURE_SCHEMA_HASH)
            continue

        if pred == 1 and conf < args.uncertainty_threshold:
            verdict = "uncertain"
            action = "rate_limit"
        else:
            verdict = "malicious" if pred == 1 else "benign"
            action = "none"

        if verdict == "malicious" and conf >= args.uncertainty_threshold and controller is not None:
            try:
                from controller import ACTION_DROP as CTRL_ACTION_DROP
                ok = controller.add_ip_rule(src_ip_str, CTRL_ACTION_DROP)
                action = "blacklist_added" if ok else "blacklist_failed"
            except Exception as e:
                logger.exception("Controller add_ip_rule failed: %s", e)
                action = "blacklist_error"

        log_decision(ts, src_ip_str, verdict, conf, action, FEATURE_SCHEMA_HASH)


if __name__ == "__main__":
    main()
