#!/usr/bin/env python3
"""
L1 Inference daemon: consumes flow windows, runs ONNX inference only.
Requires model.onnx and normalizer.json. Validates schema hash against l2_expected_schema.json on startup.
Uncertainty routing: confidence < threshold -> verdict uncertain, action rate_limit, no DROP.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import sys
import threading
import time
from typing import Optional

import numpy as np

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

_PROXY_DIR = os.path.join(_REPO_ROOT, "proxy")
if _PROXY_DIR not in sys.path:
    sys.path.insert(0, _PROXY_DIR)

from l1.feature_extractor import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SCHEMA_HASH,
    FlowAggregator,
    run_live_capture,
    run_pcap_feed,
)

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger(__name__)

LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
MODEL_ONNX_PATH = os.path.join(ARTIFACTS_DIR, "model.onnx")
NORMALIZER_PATH = os.path.join(ARTIFACTS_DIR, "normalizer.json")


def load_normalizer(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def normalize_vector(features: list[float], norm: dict) -> np.ndarray:
    """Production-safe: avoid division by zero; no Inf/NaN to ONNX. Hard fail if result invalid."""
    min_ = np.array(norm["min"], dtype=np.float32)
    range_ = np.array(norm["range"], dtype=np.float32)
    # Where range is 0, use 1.0 to avoid division by zero and silent Inf/NaN.
    range_safe = np.where(range_ == 0.0, 1.0, range_)
    X = np.array([features], dtype=np.float32)
    out = ((X - min_) / range_safe).astype(np.float32)
    if not np.all(np.isfinite(out)):
        raise ValueError("Normalization produced non-finite values (Inf/NaN); cannot feed ONNX")
    return out


def load_onnx_predictor(path: str):
    """Load model.onnx. Exit with clear error if missing or onnxruntime unavailable."""
    if not os.path.isfile(path):
        print(
            f"L1 FATAL: model.onnx not found at {path}. "
            "Provide a production ONNX model; L1 does not generate or convert models.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        import onnxruntime as ort
    except ImportError:
        print("L1 FATAL: onnxruntime not installed. pip install onnxruntime", file=sys.stderr)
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


def run_infer_loop(
    predictor,
    normalizer: dict,
    in_queue,
    threshold: float,
    controller=None,
    stop_event: Optional[threading.Event] = None,
    uncertainty_threshold: float = 0.70,
) -> None:
    while True:
        if stop_event and stop_event.is_set():
            break
        try:
            fw = in_queue.get(timeout=0.5)
        except Exception:
            continue
        vec = fw.to_feature_vector()
        vec = _sanitize_vec(vec, len(FEATURE_NAMES))
        try:
            X = normalize_vector(vec, normalizer)
        except ValueError as e:
            logger.error("Normalization failed: %s", e)
            log_decision(time.time(), fw.flow_key.src_ip, "uncertain", 0.0, "rate_limit", FEATURE_SCHEMA_HASH)
            continue
        try:
            proba = predictor.predict_proba(X)
            conf = float(proba[0, 1]) if proba.shape[1] == 2 else float(proba[0, 0])
            pred = 1 if conf >= threshold else 0
        except Exception as e:
            logger.exception("Inference error: %s", e)
            # Fail conservatively: do not classify as benign; treat as uncertain, rate_limit.
            log_decision(time.time(), fw.flow_key.src_ip, "uncertain", 0.0, "rate_limit", FEATURE_SCHEMA_HASH)
            continue
        if pred == 1 and conf < uncertainty_threshold:
            verdict = "uncertain"
            action = "rate_limit"
        else:
            verdict = "malicious" if pred == 1 else "benign"
            action = "none"
        if verdict == "malicious" and conf >= uncertainty_threshold and controller is not None:
            try:
                from controller import ACTION_DROP
                ok = controller.add_ip_rule(fw.flow_key.src_ip, ACTION_DROP)
                action = "blacklist_added" if ok else "blacklist_failed"
            except Exception as e:
                logger.exception("Controller add_ip_rule failed: %s", e)
                action = "blacklist_error"
        log_decision(time.time(), fw.flow_key.src_ip, verdict, conf, action, FEATURE_SCHEMA_HASH)


def main() -> None:
    parser = argparse.ArgumentParser(description="L1 Inference daemon (ONNX only)")
    parser.add_argument("--iface", default=None, help="Network interface for live capture")
    parser.add_argument("--test-mode", dest="pcap", metavar="PCAP", default=None, help="Read from pcap file")
    parser.add_argument("--normalizer", default=None, help="Path to normalizer.json")
    parser.add_argument("--threshold", type=float, default=0.8, help="Confidence threshold for blacklist")
    parser.add_argument(
        "--uncertainty-threshold", type=float, default=0.70,
        help="Below: verdict=uncertain, action=rate_limit",
    )
    parser.add_argument("--window-ms", type=float, default=100.0, help="Flow window size (ms)")
    parser.add_argument("--no-controller", action="store_true", help="Do not load XDP controller")
    parser.add_argument("--controller-iface", default=None, help="Interface for controller")
    args = parser.parse_args()

    # Hard schema lock: always validate on startup
    from l1.l2_contract_check import enforce_schema_lock
    enforce_schema_lock()

    normalizer_path = args.normalizer or NORMALIZER_PATH
    if not os.path.isfile(normalizer_path):
        logger.error("Normalizer not found: %s", normalizer_path)
        sys.exit(1)

    predictor = load_onnx_predictor(MODEL_ONNX_PATH)
    normalizer = load_normalizer(normalizer_path)
    ensure_log_dir()

    # Bounded queue for backpressure under burst; drop oldest when full (see FlowAggregator._emit_flow).
    in_queue = queue.Queue(maxsize=5000)
    aggregator = FlowAggregator(window_ms=args.window_ms, out_queue=in_queue)

    controller = None
    if not args.no_controller and (args.iface or args.controller_iface):
        iface = args.controller_iface or args.iface
        bpf_path = os.path.join(_REPO_ROOT, "proxy", "xdp_flood_filter.c")
        try:
            from controller import XDPFloodController, FilterConfig, MODE_BLACKLIST
            controller = XDPFloodController(interface=iface, bpf_file=bpf_path)
            if controller.load():
                controller.configure(FilterConfig(mode=MODE_BLACKLIST))
            else:
                controller = None
        except Exception as e:
            logger.warning("Controller not loaded: %s", e)
            controller = None

    stop_event = threading.Event()
    infer_thread = threading.Thread(
        target=run_infer_loop,
        args=(predictor, normalizer, in_queue, args.threshold, controller),
        kwargs={"stop_event": stop_event, "uncertainty_threshold": args.uncertainty_threshold},
        daemon=True,
    )
    infer_thread.start()

    if args.pcap:
        run_pcap_feed(args.pcap, aggregator, realtime=False)
        stop_event.set()
        infer_thread.join(timeout=5.0)
        return

    if not args.iface:
        logger.error("Provide --iface or --test-mode <pcap>")
        sys.exit(1)

    from l1.af_packet_capture import CAPTURE_BACKEND, get_ring_config
    block_size, frame_size, ring_size = get_ring_config()
    logger.info(
        "capture_backend = %s block_size = %s frame_size = %s ring_size = %s",
        CAPTURE_BACKEND, block_size, frame_size, ring_size,
    )
    logger.info("L1_PERF_MODE = optimized_zero_copy_v2")

    def capture_thread_fn() -> None:
        try:
            run_live_capture(args.iface, aggregator, stop_event=stop_event)
        except Exception as e:
            logger.exception("Capture error: %s", e)
        finally:
            aggregator.flush()

    capture_thread = threading.Thread(target=capture_thread_fn, daemon=True)
    capture_thread.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        aggregator.flush()
    infer_thread.join(timeout=5.0)
    capture_thread.join(timeout=2.0)


if __name__ == "__main__":
    main()
