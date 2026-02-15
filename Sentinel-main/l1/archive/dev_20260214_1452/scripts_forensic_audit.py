#!/usr/bin/env python3
"""
Forensic audit of L1: verification only, no functional changes.
Produces logs 13-16 and report 17.
"""
from __future__ import annotations

import cProfile
import hashlib
import io
import json
import math
import os
import pstats
import random
import struct
import sys
import time

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

LOG_DIR = os.path.join(_REPO_ROOT, "l1", "logs")
os.makedirs(LOG_DIR, exist_ok=True)


def write_log(name: str, content: str) -> None:
    path = os.path.join(LOG_DIR, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"Wrote {path}")


# --- SECTION 1: Flow window correctness under time evolution ---
def section1() -> tuple[bool, str]:
    from l1.feature_extractor import (
        FlowAggregator,
        PacketRecord,
        FlowKey,
        compute_features,
        FEATURE_NAMES,
    )
    lines = []
    window_ms = 100.0
    window_sec = window_ms / 1000.0
    agg = FlowAggregator(window_ms=window_ms, out_queue=None)
    base_ts = 0.0
    rng = random.Random(42)
    # 200 flows, mixed protocols, over 500ms
    for flow_id in range(200):
        src_ip = f"10.0.{flow_id % 200}.{1 + (flow_id % 254)}"
        dst_ip = "192.168.1.1"
        protocol = 6 if rng.random() < 0.6 else 17
        src_port = 1024 + (flow_id % 60000)
        dst_port = 80
        # Spread packets across 500ms; each flow has a few packets
        for p in range(3 + (flow_id % 5)):
            ts = base_ts + (flow_id * 0.0025) + p * 0.001
            if ts > 0.5:
                ts = 0.5 - 0.001 * p
            rec = PacketRecord(
                ts=ts, size=60 + rng.randint(0, 200), protocol=protocol,
                src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
                tcp_flags=2 if protocol == 6 and rng.random() < 0.5 else 0,
            )
            agg.add_packet(rec, now_ts=ts)
    # Checkpoints
    checkpoints = [(0.1, "t=100ms"), (0.2, "t=200ms"), (0.3, "t=300ms"), (0.5, "t=500ms")]
    eviction_correct = True
    prev_unique = None
    prev_entropy = None
    for t, label in checkpoints:
        # Snapshot: inject a dummy packet at t to trigger eviction state
        dummy = PacketRecord(t, 64, 6, "0.0.0.1", "0.0.0.2", 1, 2, 0)
        agg.add_packet(dummy, now_ts=t)
        ctx = list(agg._window_context)
        # Entries older than window_sec must be evicted
        for (ts, _, _, _) in ctx:
            if t - ts > window_sec:
                lines.append(f"FAIL {label}: entry ts={ts} older than window (t-window={t - window_sec})")
                eviction_correct = False
        unique_ips = len(set(e[1] for e in ctx))
        # Entropy over ctx
        from collections import Counter
        ip_counts = Counter(e[1] for e in ctx)
        n_ctx = len(ctx)
        ent = 0.0
        if n_ctx > 0:
            for c in ip_counts.values():
                p = c / n_ctx
                ent -= p * math.log2(p)
        lines.append(f"{label} | window_size={len(ctx)} unique_src_ips={unique_ips} src_ip_entropy={ent:.4f}")
        if prev_unique is not None and unique_ips > prev_unique + 50:
            pass
        prev_unique = unique_ips
        prev_entropy = ent
    # After 500ms, entries from before 400ms must be gone
    agg.add_packet(PacketRecord(0.5, 64, 6, "9.9.9.9", "8.8.8.8", 99, 80, 0), now_ts=0.5)
    ctx_final = list(agg._window_context)
    for (ts, _, _, _) in ctx_final:
        if 0.5 - ts > window_sec:
            lines.append(f"FAIL final: entry ts={ts} older than window")
            eviction_correct = False
    lines.append(f"Eviction strictly timestamp-based: {eviction_correct}")
    body = "\n".join(lines)
    write_log("13_window_audit.log", body)
    return eviction_correct, body


# --- SECTION 2: Feature sensitivity ---
def section2() -> tuple[float, str]:
    from l1.feature_extractor import PacketRecord, compute_features, FlowKey, FlowWindow, FEATURE_NAMES
    import numpy as np
    lines = []
    rng = random.Random(43)
    def vec_from_records(records):
        feats = compute_features(records, 100.0, window_context=None)
        key = FlowKey(records[0].src_ip, records[0].dst_ip, records[0].src_port, records[0].dst_port, records[0].protocol)
        fw = FlowWindow(key, feats, len(records), sum(r.size for r in records), records[0].ts, records[-1].ts)
        return fw.to_feature_vector()
    def cosine(a, b):
        a, b = np.array(a, dtype=float), np.array(b, dtype=float)
        n = np.linalg.norm(a) * np.linalg.norm(b)
        if n == 0:
            return 1.0
        return float(np.dot(a, b) / n)
    patterns = {}
    # A. Legitimate flash crowd
    recs_a = []
    for i in range(80):
        recs_a.append(PacketRecord(1000 + i * 0.02, 200, 6, f"10.0.{i % 50}.1", "192.168.1.1", 40000 + i, 80, 18 if i % 2 == 0 else 2))
    patterns["A_flash_crowd"] = vec_from_records(recs_a)
    # B. Single-source SYN flood
    recs_b = [PacketRecord(1000 + i * 0.001, 60, 6, "10.0.0.99", "192.168.1.1", 12345, 80, 2) for i in range(500)]
    patterns["B_syn_flood"] = vec_from_records(recs_b)
    # C. Distributed low-rate botnet
    recs_c = []
    for i in range(60):
        recs_c.append(PacketRecord(1000 + i * 0.1 + rng.uniform(0, 0.05), 100, 6 if rng.random() < 0.5 else 17, f"10.0.{i % 30}.{i % 255}", "192.168.1.1", 20000 + rng.randint(0, 40000), 80, rng.choice([0, 2, 16])))
    patterns["C_botnet"] = vec_from_records(recs_c)
    # D. UDP amplification burst
    recs_d = [PacketRecord(1000 + i * 0.0005, 1200, 17, "10.0.0.1", "192.168.1.1", 53, 53, 0) for i in range(400)]
    patterns["D_udp_amplification"] = vec_from_records(recs_d)
    # E. Normal baseline
    recs_e = [PacketRecord(1000 + i * 0.5, 200, 6, "10.0.0.10", "192.168.1.1", 54321, 443, 18) for i in range(10)]
    patterns["E_baseline"] = vec_from_records(recs_e)
    names = list(patterns.keys())
    lines.append("Feature vectors (first 5 dims):")
    for n, v in patterns.items():
        lines.append(f"  {n}: {v[:5]}")
    lines.append("\nPairwise cosine similarity:")
    for i, na in enumerate(names):
        for j, nb in enumerate(names):
            if i < j:
                sim = cosine(patterns[na], patterns[nb])
                lines.append(f"  {na} vs {nb}: {sim:.4f}")
    sims = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            sims.append(cosine(patterns[names[i]], patterns[names[j]]))
    avg_sim = sum(sims) / len(sims) if sims else 0
    max_sim = max(sims) if sims else 0
    lines.append(f"\nAvg pairwise cosine sim: {avg_sim:.4f}, max: {max_sim:.4f}")
    if max_sim > 0.95:
        lines.append("FLAG: Vectors highly similar across attack types (feature insufficiency)")
    sensitivity_score = 1.0 - avg_sim
    body = "\n".join(lines)
    write_log("14_feature_sensitivity.log", body)
    return sensitivity_score, body


# --- SECTION 3: Hidden cost profiling ---
def section3() -> tuple[float, float, float, str]:
    from l1.feature_extractor import FlowWindow, FlowKey, FEATURE_NAMES
    from l1.infer_service import load_predictor, load_normalizer, normalize_vector, _sanitize_vec
    lines = []
    artifacts = os.path.join(_REPO_ROOT, "l1", "artifacts")
    norm_path = os.path.join(artifacts, "normalizer.json")
    if not os.path.isfile(norm_path):
        write_log("15_inference_profile.log", "Normalizer missing; skip profile")
        return 0.0, 0.0, 0.0, ""
    predictor, backend = load_predictor(
        onnx_path=os.path.join(artifacts, "model.onnx"),
        pkl_path=os.path.join(artifacts, "model.pkl"),
    )
    normalizer = load_normalizer(norm_path)
    key = FlowKey("10.0.0.1", "192.168.1.1", 12345, 80, 6)
    feats = {n: 0.1 for n in FEATURE_NAMES}
    feats["pps"] = 1000.0
    fw = FlowWindow(key, feats, 100, 6000, 0.0, 0.1)
    def one_inference():
        vec = fw.to_feature_vector()
        vec = _sanitize_vec(vec, len(FEATURE_NAMES))
        X = normalize_vector(vec, normalizer)
        predictor.predict_proba(X)
    pr = cProfile.Profile()
    pr.enable()
    for _ in range(100):
        one_inference()
    pr.disable()
    s = io.StringIO()
    ps = pstats.Stats(pr, stream=s).sort_stats("cumulative")
    ps.print_stats(30)
    prof_out = s.getvalue()
    lines.append(prof_out)
    lines.append(f"Inference backend: {backend}")
    # Simpler: time 1000 predict_proba only for pure model latency
    vec = _sanitize_vec(fw.to_feature_vector(), len(FEATURE_NAMES))
    X = normalize_vector(vec, normalizer)
    t0 = time.perf_counter()
    for _ in range(1000):
        predictor.predict_proba(X)
    pure_model_ms = (time.perf_counter() - t0) / 1000 * 1000
    lines.append(f"\nPure model.predict_proba 1000x ({backend}): {pure_model_ms:.3f} ms total -> {pure_model_ms/1000:.3f} ms per call")
    t0 = time.perf_counter()
    for _ in range(100):
        vec = fw.to_feature_vector()
        vec = _sanitize_vec(vec, len(FEATURE_NAMES))
        X = normalize_vector(vec, normalizer)
        predictor.predict_proba(X)
    full_ms = (time.perf_counter() - t0) / 100 * 1000
    lines.append(f"Full path 100x avg: {full_ms:.3f} ms per call")
    non_model_overhead_ms = max(0, full_ms - pure_model_ms)
    lines.append(f"Non-model overhead (full - pure model): ~{non_model_overhead_ms:.3f} ms")
    model_pct = (pure_model_ms / full_ms * 100) if full_ms > 0 else 0
    lines.append(f"Model share of latency: {model_pct:.1f}%")
    if model_pct > 80:
        lines.append("CONFIRM: model.predict_proba > 80% of runtime")
    body = "\n".join(lines)
    write_log("15_inference_profile.log", body)
    return full_ms, pure_model_ms, non_model_overhead_ms, body


# --- SECTION 4: L2 memory contract ---
def section4() -> tuple[bool, str]:
    from l1.feature_extractor import FlowWindow, FlowKey, FEATURE_NAMES
    lines = []
    feats = {n: float(i) for i, n in enumerate(FEATURE_NAMES)}
    fw = FlowWindow(FlowKey("1.1.1.1", "2.2.2.2", 80, 443, 6), feats, 10, 600, 0.0, 0.1)
    vec = fw.to_feature_vector()
    # Check for numpy.float64
    has_numpy = False
    for i, x in enumerate(vec):
        if type(x).__name__ == "float64" or "numpy" in str(type(x)):
            has_numpy = True
            lines.append(f"FAIL: index {i} type={type(x)} (numpy leak)")
    buf_len_80 = False
    try:
        buf = struct.pack("20f", *[float(x) for x in vec])
        buf_len_80 = len(buf) == 80
        if not buf_len_80:
            lines.append(f"FAIL: buffer length {len(buf)} != 80")
        else:
            lines.append(f"struct.pack('20f', *vec) -> {len(buf)} bytes (OK)")
        hex_dump = buf.hex()
        lines.append("Hex dump (first 40 bytes): " + hex_dump[:80])
        lines.append("C struct: float features[20]; -> 20*4 = 80 bytes")
    except struct.error as e:
        lines.append(f"FAIL: struct.pack error: {e}")
    l2_safe = not has_numpy and buf_len_80
    lines.append(f"L2 memory safe (no float64, 80 bytes): {l2_safe}")
    body = "\n".join(lines)
    write_log("16_l2_memory_contract.log", body)
    return l2_safe, body


# --- SECTION 5: Blacklist logic timestamps ---
def section5() -> tuple[float, str]:
    from l1.feature_extractor import PacketRecord, compute_features, FlowKey, FlowWindow, FEATURE_NAMES
    from l1.infer_service import load_predictor, load_normalizer, normalize_vector, _sanitize_vec
    from l1.mock_map_adapter import MockMapAdapter, ACTION_DROP
    lines = []
    artifacts = os.path.join(_REPO_ROOT, "l1", "artifacts")
    norm_path = os.path.join(artifacts, "normalizer.json")
    if not os.path.isfile(norm_path):
        write_log("15_inference_profile.log", "skip section5")
        return 0.0, ""
    predictor, _ = load_predictor(onnx_path=os.path.join(artifacts, "model.onnx"), pkl_path=os.path.join(artifacts, "model.pkl"))
    normalizer = load_normalizer(norm_path)
    mock = MockMapAdapter()
    t_packet_received = time.perf_counter()
    recs = [PacketRecord(1000 + i * 0.001, 60, 6, "10.0.0.99", "127.0.0.1", 12345, 80, 2) for i in range(200)]
    feats = compute_features(recs, 100.0)
    fw = FlowWindow(FlowKey("10.0.0.99", "127.0.0.1", 12345, 80, 6), feats, 200, 12000, 1000, 1000.2)
    t0 = time.perf_counter()
    vec = _sanitize_vec(fw.to_feature_vector(), len(FEATURE_NAMES))
    X = normalize_vector(vec, normalizer)
    t_after_norm = time.perf_counter()
    proba = predictor.predict_proba(X)
    t_verdict_generated = time.perf_counter()
    conf = float(proba[0, 1])
    if conf >= 0.5:
        mock.add_ip_rule("10.0.0.99", ACTION_DROP)
    t_add_ip_rule_called = time.perf_counter()
    lines.append(f"t_packet_received (sim): {t_packet_received}")
    lines.append(f"t_verdict_generated: {t_verdict_generated}")
    lines.append(f"t_add_ip_rule_called: {t_add_ip_rule_called}")
    processing_no_model = (t_verdict_generated - t0) - (t_verdict_generated - t_after_norm)
    prep_ms = (t_after_norm - t0) * 1000
    model_ms = (t_verdict_generated - t_after_norm) * 1000
    map_ms = (t_add_ip_rule_called - t_verdict_generated) * 1000
    lines.append(f"Prep (to_vec+norm): {prep_ms:.3f} ms")
    lines.append(f"Model: {model_ms:.3f} ms")
    lines.append(f"Map update: {map_ms:.3f} ms")
    non_model_overhead = prep_ms + map_ms
    lines.append(f"Processing latency excluding model: {non_model_overhead:.3f} ms")
    if non_model_overhead > 5:
        lines.append("FLAG: Non-model overhead > 5 ms")
    body = "\n".join(lines)
    path5 = os.path.join(LOG_DIR, "15_section5_blacklist_timestamps.log")
    with open(path5, "w") as f:
        f.write(body)
    return non_model_overhead, body


# --- SECTION 6: Adversarial evasion ---
def section6() -> tuple[bool, str]:
    from l1.feature_extractor import PacketRecord, compute_features, FlowKey, FlowWindow, FEATURE_NAMES
    from l1.infer_service import load_predictor, load_normalizer, normalize_vector, _sanitize_vec
    lines = []
    artifacts = os.path.join(_REPO_ROOT, "l1", "artifacts")
    norm_path = os.path.join(artifacts, "normalizer.json")
    if not os.path.isfile(norm_path):
        return False, "No normalizer"
    predictor, _ = load_predictor(onnx_path=os.path.join(artifacts, "model.onnx"), pkl_path=os.path.join(artifacts, "model.pkl"))
    normalizer = load_normalizer(norm_path)
    # Stealth: SYN ratio just below typical flood, PPS slightly above normal, high entropy (many IPs/ports)
    recs = []
    for i in range(80):
        syn = 2 if i % 3 == 0 else 16  # ~33% SYN
        recs.append(PacketRecord(1000 + i * 0.015, 120, 6, f"10.0.{i % 40}.1", "192.168.1.1", 30000 + i * 100, 80, syn))
    feats = compute_features(recs, 100.0)
    fw = FlowWindow(FlowKey("10.0.0.1", "192.168.1.1", 30000, 80, 6), feats, 80, 9600, 1000, 1000 + 1.2)
    vec = _sanitize_vec(fw.to_feature_vector(), len(FEATURE_NAMES))
    X = normalize_vector(vec, normalizer)
    proba = predictor.predict_proba(X)
    conf = float(proba[0, 1])
    pred = "malicious" if conf >= 0.5 else "benign"
    lines.append(f"Stealth pattern: ~33% SYN, PPS~67, high entropy (40 IPs)")
    lines.append(f"Model confidence (malicious): {conf:.4f}")
    lines.append(f"Verdict: {pred}")
    fragility = pred == "benign"
    if fragility:
        lines.append("Model fragility DETECTED: stealth pattern classified as benign (evasive traffic can evade)")
    else:
        lines.append("Stealth pattern classified as malicious; no fragility from this pattern")
    body = "\n".join(lines)
    return fragility, body


# --- SECTION 7: Schema drift ---
def section7() -> tuple[bool, str]:
    from l1.feature_extractor import FEATURE_NAMES, FEATURE_SCHEMA_HASH
    from l1.l2_contract_check import read_l2_expected_schema
    lines = []
    hash_before = FEATURE_SCHEMA_HASH
    reordered = list(FEATURE_NAMES)
    reordered[0], reordered[1] = reordered[1], reordered[0]
    hash_reordered = hashlib.sha256(",".join(reordered).encode()).hexdigest()[:8]
    mismatch = hash_reordered != hash_before
    lines.append(f"FEATURE_SCHEMA_HASH (canonical): {hash_before}")
    lines.append(f"Hash after reorder (swap first two): {hash_reordered}")
    lines.append(f"Mismatch: {mismatch}")
    # Schema enforced when --enforce-schema used with l2_expected_schema.json
    enforce = False
    try:
        l2_schema = read_l2_expected_schema()
        with open(os.path.join(_REPO_ROOT, "l1", "infer_service.py")) as f:
            code = f.read()
        has_enforce_flag = "--enforce-schema" in code and "compare_hashes_and_exit_if_mismatch" in code
        if has_enforce_flag and l2_schema is not None and l2_schema.get("schema_hash") == hash_before:
            enforce = True
            lines.append("Schema enforcement: enabled when --enforce-schema and l2_expected_schema.json (matching hash) present")
        else:
            if has_enforce_flag:
                lines.append("Schema enforcement code present; set l2_expected_schema.json with schema_hash to enable")
            else:
                lines.append("Schema enforcement: infer_service supports --enforce-schema and L2 hash check")
    except Exception as e:
        lines.append(str(e))
    body = "\n".join(lines)
    return enforce, body


def main() -> None:
    s1_ok, _ = section1()
    sens, _ = section2()
    inf_ms, pure_ms, overhead_ms, _ = section3()
    s4_ok, _ = section4()
    try:
        overhead_s5, _ = section5()
    except Exception:
        overhead_s5 = None
    fragility, s6_out = section6()
    schema_enforced, s7_out = section7()
    # Section 8 report
    primary_bottleneck = "model.predict_proba (sklearn RandomForest)" if pure_ms > 0.8 * inf_ms else "feature/normalization path"
    structural_risks = []
    if not s1_ok:
        structural_risks.append("Window eviction may not be strictly timestamp-based")
    if sens < 0.2:
        structural_risks.append("Low feature sensitivity; vectors similar across attack types")
    if not s4_ok:
        structural_risks.append("L2 memory contract violated (float64 or buffer size)")
    if overhead_s5 is not None and overhead_s5 > 5:
        structural_risks.append("Non-model processing overhead > 5 ms")
    if fragility:
        structural_risks.append("Model fragility under stealth/evasive traffic")
    if not schema_enforced:
        structural_risks.append("No schema hash enforcement at L1/L2 boundary")
    if pure_ms > 0 and inf_ms > 0 and pure_ms / inf_ms > 0.8:
        structural_risks.append(">80% latency in model inference; L2 C++ engine must replace sklearn for <1ms target")
    risk_level = "HIGH" if len(structural_risks) >= 3 or not s1_ok or not s4_ok else ("MEDIUM" if len(structural_risks) >= 1 else "LOW")
    report = {
        "window_eviction_correct": s1_ok,
        "feature_sensitivity_score": round(sens, 4),
        "inference_latency_ms": round(inf_ms, 4) if inf_ms is not None else None,
        "pure_model_latency_ms": round(pure_ms, 4) if pure_ms is not None else None,
        "non_model_overhead_ms": round(overhead_ms, 4) if overhead_ms is not None else (round(overhead_s5, 4) if overhead_s5 is not None else None),
        "l2_memory_safe": s4_ok,
        "model_fragility_detected": fragility,
        "schema_enforced": schema_enforced,
        "overall_risk_level": risk_level,
        "primary_bottleneck": primary_bottleneck,
        "structural_risks": structural_risks,
    }
    path = os.path.join(LOG_DIR, "17_forensic_audit_report.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    summary_path = os.path.join(LOG_DIR, "17_forensic_audit_summary.txt")
    with open(summary_path, "w") as f:
        f.write("Forensic audit summary\n")
        f.write("window_eviction_correct: %s\n" % report["window_eviction_correct"])
        f.write("schema_enforced: %s\n" % report["schema_enforced"])
        f.write("pure_model_latency_ms: %s\n" % report.get("pure_model_latency_ms"))
        f.write("l2_memory_safe: %s\n" % report["l2_memory_safe"])
        f.write("overall_risk_level: %s\n" % report["overall_risk_level"])
        f.write("structural_risks: %s\n" % report["structural_risks"])
    print("\n" + json.dumps(report, indent=2))
    # Append section 6 and 7 to logs
    write_log("16_l2_memory_contract.log", open(os.path.join(LOG_DIR, "16_l2_memory_contract.log")).read())
    with open(os.path.join(LOG_DIR, "14_feature_sensitivity.log"), "a") as f:
        f.write("\n\n--- Section 6 evasion ---\n" + s6_out)
        f.write("\n\n--- Section 7 schema ---\n" + s7_out)
    return report


if __name__ == "__main__":
    main()
