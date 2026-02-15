#!/usr/bin/env python3
"""
ONNX release patch: ensure model.onnx exists (production / converted_from_pkl / surrogate),
benchmark latency, sanity check, write logs. Call from repo root.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

L1_DIR = os.path.join(_REPO_ROOT, "l1")
ARTIFACTS = os.path.join(L1_DIR, "artifacts")
LOG_DIR = os.path.join(L1_DIR, "logs")
MODEL_ONNX = os.path.join(ARTIFACTS, "model.onnx")
MODEL_PKL = os.path.join(ARTIFACTS, "model.pkl")
NORMALIZER_JSON = os.path.join(ARTIFACTS, "normalizer.json")
SURROGATE_README = os.path.join(ARTIFACTS, "SURROGATE_MODEL_README.txt")
CONVERSION_LOG = os.path.join(LOG_DIR, "23_model_conversion.log")
LATENCY_LOG = os.path.join(LOG_DIR, "19_onnx_latency.log")
PATCH_ERROR_LOG = os.path.join(LOG_DIR, "22_patch_error.log")

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(ARTIFACTS, exist_ok=True)


def log_conversion(msg: str) -> None:
    with open(CONVERSION_LOG, "a", encoding="utf-8") as f:
        f.write(msg + "\n")


def ensure_onnx_model() -> str:
    """Returns: 'production' | 'converted_from_pkl' | 'surrogate'. Logs to 23_model_conversion.log."""
    with open(CONVERSION_LOG, "w", encoding="utf-8") as f:
        f.write("ONNX model conversion log " + datetime.now(timezone.utc).isoformat() + "\n")

    if os.path.isfile(MODEL_ONNX):
        log_conversion("model.onnx already exists; using as production.")
        return "production"

    if os.path.isfile(MODEL_PKL):
        try:
            from skl2onnx import convert_sklearn
            from skl2onnx.common.data_types import FloatTensorType
            import pickle
            with open(MODEL_PKL, "rb") as f:
                model = pickle.load(f)
            initial_type = [("float_input", FloatTensorType([None, 20]))]
            onnx_model = convert_sklearn(model, initial_types=initial_type)
            with open(MODEL_ONNX, "wb") as f:
                f.write(onnx_model.SerializeToString())
            log_conversion("Converted model.pkl -> model.onnx (FloatTensorType([None, 20])). SUCCESS.")
            return "converted_from_pkl"
        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            log_conversion("pkl->onnx conversion FAILED: " + str(e) + "\n" + tb)
            with open(PATCH_ERROR_LOG, "a", encoding="utf-8") as err:
                err.write("pkl->onnx failed:\n" + tb + "\n")
            # fall through to surrogate
    else:
        log_conversion("No model.pkl found; creating surrogate.")

    # Surrogate: deterministic RF, 200 rows, 20 features, seed 42
    try:
        sys.path.insert(0, ARTIFACTS)
        from synthetic_data_seed42 import generate_synthetic_data
        X, y = generate_synthetic_data(200, 20, 42)
        from sklearn.ensemble import RandomForestClassifier
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        model = RandomForestClassifier(n_estimators=20, max_depth=6, random_state=42)
        model.fit(X, y)
        initial_type = [("float_input", FloatTensorType([None, 20]))]
        onnx_model = convert_sklearn(model, initial_types=initial_type)
        with open(MODEL_ONNX, "wb") as f:
            f.write(onnx_model.SerializeToString())
        with open(SURROGATE_README, "w", encoding="utf-8") as f:
            f.write("SURROGATE — NOT FOR PRODUCTION\n")
            f.write("Created at: " + datetime.now(timezone.utc).isoformat() + "\n")
            f.write("Reason: no production model found or skl2onnx conversion failed.\n")
            f.write("Use only for latency tests; replace with production model.onnx before deployment.\n")
        log_conversion("Surrogate model created and saved to model.onnx. SURROGATE_MODEL_README.txt written.")
        return "surrogate"
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        log_conversion("Surrogate creation FAILED: " + str(e) + "\n" + tb)
        with open(PATCH_ERROR_LOG, "a", encoding="utf-8") as err:
            err.write("Surrogate failed:\n" + tb + "\n")
        raise


def run_onnx_benchmark() -> dict | None:
    """Run 50 warmup + 1000 inferences, compute p50/p95/p99, mean, stddev. Write 19_onnx_latency.log. Return dict with p50_onx_ms, p95_onx_ms, p99_onx_ms."""
    try:
        import onnxruntime as ort
    except ImportError:
        with open(LATENCY_LOG, "w", encoding="utf-8") as f:
            f.write("ONNX path unavailable: onnxruntime import failed. Using sklearn fallback; skip measurement.\n")
        return None

    if not os.path.isfile(MODEL_ONNX):
        with open(LATENCY_LOG, "w", encoding="utf-8") as f:
            f.write("model.onnx missing. Fallback to sklearn; skip ONNX measurement.\n")
        return None

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    opts.enable_profiling = False
    session = ort.InferenceSession(MODEL_ONNX, opts, providers=["CPUExecutionProvider"])
    inp_name = session.get_inputs()[0].name
    rng = __import__("numpy").random.default_rng(42)
    dummy = rng.standard_normal((1, 20)).astype("float32")

    # Warm up
    for _ in range(50):
        session.run(None, {inp_name: dummy})

    # Measure 1000
    latencies_ms = []
    for _ in range(1000):
        t0 = time.perf_counter()
        session.run(None, {inp_name: dummy})
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    import numpy as np
    arr = np.array(latencies_ms)
    s = np.sort(arr)
    n = len(s)
    p50 = float(s[int(0.50 * (n - 1))])
    p95 = float(s[int(0.95 * (n - 1))])
    p99 = float(s[int(0.99 * (n - 1))])
    mean = float(np.mean(arr))
    std = float(np.std(arr))

    # Histogram (10 bins)
    hist, bin_edges = np.histogram(arr, bins=10)
    lines = [
        "ONNX inference latency (ms)",
        "onnx_backend_details: onnxruntime " + getattr(ort, "__version__", "?") + ", provider=CPUExecutionProvider, intra_op_num_threads=1, inter_op_num_threads=1",
        "n=1000 (after 50 warmup), input shape (1, 20), seed 42",
        "p50=" + f"{p50:.4f}",
        "p95=" + f"{p95:.4f}",
        "p99=" + f"{p99:.4f}",
        "mean=" + f"{mean:.4f}",
        "stddev=" + f"{std:.4f}",
        "histogram (10 bins):",
    ]
    for i in range(len(hist)):
        lines.append(f"  [{bin_edges[i]:.4f}, {bin_edges[i+1]:.4f}): {int(hist[i])}")
    with open(LATENCY_LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return {"p50_onx_ms": p50, "p95_onx_ms": p95, "p99_onx_ms": p99}


def sanity_check_onnx_vs_sklearn() -> None:
    """Compare ONNX vs sklearn probabilities for same vector; warn in 23 if diff > 1e-2."""
    if not os.path.isfile(MODEL_PKL) or not os.path.isfile(MODEL_ONNX):
        return
    import numpy as np
    import pickle
    import onnxruntime as ort
    with open(MODEL_PKL, "rb") as f:
        sk_model = pickle.load(f)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    session = ort.InferenceSession(MODEL_ONNX, opts, providers=["CPUExecutionProvider"])
    inp_name = session.get_inputs()[0].name
    rng = np.random.default_rng(42)
    vec = rng.standard_normal((1, 20)).astype(np.float32)
    sk_proba = sk_model.predict_proba(vec)
    onnx_out = np.asarray(session.run(None, {inp_name: vec})[0])
    if onnx_out.ndim == 1:
        log_conversion("Sanity check skipped: ONNX output is 1D (label only).")
        return
    if onnx_out.shape[-1] == 1:
        onnx_proba = np.column_stack([1.0 - onnx_out.reshape(-1), onnx_out.reshape(-1)])
    else:
        onnx_proba = onnx_out.reshape(1, -1)
    diff = np.abs(sk_proba.astype(float) - onnx_proba.astype(float))
    if np.any(diff > 1e-2):
        log_conversion("WARNING: ONNX vs sklearn probability discrepancy > 1e-2: max_diff=" + str(float(np.max(diff))) + ", values sk=" + str(sk_proba.tolist()) + " onnx=" + str(onnx_proba.tolist()))
    else:
        log_conversion("Sanity check: ONNX vs sklearn probabilities within 1e-2. OK.")


def main() -> dict:
    onnx_used = ensure_onnx_model()
    sanity_check_onnx_vs_sklearn()
    stats = run_onnx_benchmark()
    result = {"onnx_used": onnx_used}
    if stats:
        result.update(stats)
    else:
        result["p50_onx_ms"] = result["p95_onx_ms"] = result["p99_onx_ms"] = None
    return result


if __name__ == "__main__":
    try:
        out = main()
        print(json.dumps(out))
    except Exception as e:
        import traceback
        with open(PATCH_ERROR_LOG, "a", encoding="utf-8") as f:
            f.write(traceback.format_exc())
        sys.exit(1)
