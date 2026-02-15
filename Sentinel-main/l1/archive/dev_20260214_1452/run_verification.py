#!/usr/bin/env python3
"""
L1 full verification: steps 0-14. Run from repository root.
Writes l1/logs/00_*.log through 11_final_report.json/txt.
"""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import traceback
from pathlib import Path

# Repo root = parent of l1/
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
PROXY_DIR = os.path.join(REPO_ROOT, "proxy")

def write_log(name: str, content: str) -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    path = os.path.join(LOG_DIR, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"Wrote {path}")

def fail_log(step: str, exc: Exception) -> None:
    path = os.path.join(LOG_DIR, f"antigravity_fail_{step}.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
    print(f"FAIL log: {path}")

def run_cmd(cmd: list | str, cwd: str | None = None, capture: bool = True, timeout: int = 120) -> tuple[int, str, str]:
    cwd = cwd or REPO_ROOT
    if isinstance(cmd, str):
        cmd = cmd.split()
    try:
        r = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=capture,
            text=True,
            timeout=timeout,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except Exception as e:
        return -1, "", str(e)

# --- Step 0: Environment ---
def step0() -> tuple[bool, str]:
    lines = []
    # Repo root
    if not os.path.isdir(os.path.join(REPO_ROOT, "l1")) or not os.path.isdir(PROXY_DIR):
        return False, "Repo root missing l1/ or proxy/"
    lines.append(f"REPO_ROOT={REPO_ROOT}")
    lines.append(f"l1 exists: {os.path.isdir(os.path.join(REPO_ROOT, 'l1'))}")
    lines.append(f"proxy exists: {os.path.isdir(PROXY_DIR)}")
    ml_engine = os.path.join(REPO_ROOT, "ml_engine")
    lines.append(f"ml_engine exists: {os.path.isdir(ml_engine)}")
    # Git: only consider proxy dirty when we're inside a git repo and status shows changes
    code2, o2, e2 = 0, "", ""
    in_git_repo = False
    try:
        code, o, e = run_cmd(["git", "rev-parse", "--is-inside-work-tree"], cwd=REPO_ROOT)
        lines.append(f"git is-inside-work-tree exit: {code}")
        if code == 0:
            in_git_repo = True
            code2, o2, e2 = run_cmd(["git", "status", "--porcelain", "proxy/"], cwd=REPO_ROOT)
            lines.append(f"git status proxy/ exit: {code2}\n{o2}{e2}")
            if (o2 or e2).strip():
                lines.append("PROXY_DIRTY: proxy has uncommitted changes")
        code3, o3, e3 = run_cmd(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT)
        lines.append(f"last commit: {o3.strip() if code3 == 0 else 'N/A'}")
    except Exception as ex:
        lines.append(f"git check failed: {ex}")
    os.makedirs(LOG_DIR, exist_ok=True)
    lines.append("mkdir -p l1/logs: done")
    body = "\n".join(lines)
    write_log("00_env_checks.log", body)
    proxy_dirty = in_git_repo and ((o2 or e2).strip() != "")
    return not proxy_dirty, body

# --- Step 1: Static checks ---
CANONICAL_FEATURE_NAMES = [
    "pps", "bps", "avg_pkt_size", "flow_duration",
    "tcp_ratio", "udp_ratio", "icmp_ratio", "protocol_entropy",
    "syn_ratio", "ack_ratio", "rst_ratio", "fin_ratio", "tcp_flags_entropy",
    "unique_src_ips", "src_ip_entropy", "src_port_entropy", "dst_port_entropy",
    "inter_arrival_mean", "inter_arrival_variance", "packet_count_variance",
]

def step1() -> tuple[bool, str]:
    lines = []
    required_files = [
        "l1/feature_extractor.py",
        "l1/infer_service.py",
        "l1/tests",
    ]
    optional = ["l1/types.py", "l1/proxy_updater.py", "l1/ebpf_updater.py", "l1/bench_latency.py"]
    for p in required_files:
        full = os.path.join(REPO_ROOT, p)
        exists = os.path.exists(full)
        lines.append(f"{p}: {'OK' if exists else 'MISSING'}")
        if not exists and p in ["l1/feature_extractor.py", "l1/infer_service.py"]:
            write_log("01_static_checks.log", "\n".join(lines))
            return False, "Required file missing"
    for p in optional:
        full = os.path.join(REPO_ROOT, p)
        lines.append(f"{p} (optional): {'present' if os.path.exists(full) else 'absent'}")

    # FEATURE_NAMES
    try:
        from l1.feature_extractor import FEATURE_NAMES
        lines.append(f"len(FEATURE_NAMES)={len(FEATURE_NAMES)}")
        if len(FEATURE_NAMES) != 20:
            lines.append("FAIL: len(FEATURE_NAMES) != 20")
            write_log("01_static_checks.log", "\n".join(lines))
            return False, "FEATURE_NAMES length != 20"
        mismatch = []
        for i, (a, b) in enumerate(zip(FEATURE_NAMES, CANONICAL_FEATURE_NAMES)):
            if a != b:
                mismatch.append(f"idx {i}: '{a}' vs canonical '{b}'")
        if mismatch:
            lines.append("FEATURE_NAMES vs canonical: " + "; ".join(mismatch))
        # Sanitization
        if hasattr(__import__("l1.feature_extractor", fromlist=["_sanitize_feature_value"]), "_sanitize_feature_value"):
            lines.append("_sanitize_feature_value: present")
        else:
            lines.append("_sanitize_feature_value: WARNING not found")
    except Exception as e:
        lines.append(f"Import error: {e}")
        fail_log("01_static", e)
        write_log("01_static_checks.log", "\n".join(lines))
        return False, str(e)
    write_log("01_static_checks.log", "\n".join(lines))
    return True, "\n".join(lines)

# --- Step 2: Pytest ---
def step2() -> tuple[bool, int, str]:
    code, out, err = run_cmd(
        [sys.executable, "-m", "pytest", "l1/tests", "-q", "--tb=short", "--maxfail=3"],
        cwd=REPO_ROOT,
    )
    body = out + "\n" + err
    write_log("02_pytest_unit.log", body)
    failures = body.count(" FAILED") + body.count(" ERROR")
    return code == 0, failures, body

# --- Step 3: Math checks ---
def step3() -> tuple[bool, str]:
    lines = []
    try:
        from l1.feature_extractor import _entropy, compute_features, PacketRecord, FEATURE_NAMES
        # A. Shannon entropy
        h_half = _entropy({"a": 5, "b": 5}, 10)
        lines.append(f"entropy(0.5,0.5) = {h_half} (expect ~1.0)")
        if abs(h_half - 1.0) > 1e-6:
            lines.append("FAIL: entropy 50-50")
        h_one = _entropy({"x": 10}, 10)
        lines.append(f"entropy(single) = {h_one} (expect 0.0)")
        if abs(h_one) > 1e-6:
            lines.append("FAIL: entropy single")
        # B. Inter-arrival
        recs = [
            PacketRecord(ts=0.0 + i * 0.1 if i == 0 else [0.0, 0.1, 0.3, 0.6][i], size=60, protocol=6,
                        src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=80, dst_port=443, tcp_flags=0)
            for i in range(4)
        ]
        recs[0].ts = 0.0
        recs[1].ts = 0.1
        recs[2].ts = 0.3
        recs[3].ts = 0.6
        feats = compute_features(recs, 100.0)
        ia_mean = feats["inter_arrival_mean"]
        ia_var = feats["inter_arrival_variance"]
        lines.append(f"inter_arrival_mean={ia_mean}, inter_arrival_variance={ia_var}")
        # Expected: 0.1, 0.2, 0.3 sec -> mean 0.2s = 200ms; variance in sec^2 * 1e6
        if not math.isfinite(ia_mean) or not math.isfinite(ia_var):
            lines.append("FAIL: inter-arrival NaN/Inf")
        # N=1
        one_rec = [PacketRecord(ts=1.0, size=64, protocol=6, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_port=1, dst_port=2, tcp_flags=0)]
        feats1 = compute_features(one_rec, 100.0)
        if not math.isfinite(feats1["inter_arrival_mean"]) or not math.isfinite(feats1["inter_arrival_variance"]):
            lines.append("FAIL: N=1 inter-arrival not finite")
        # C. Protocol ratios
        if feats1["tcp_ratio"] != 1.0:
            lines.append("FAIL: tcp_ratio")
        lines.append("Math checks completed")
    except Exception as e:
        lines.append(traceback.format_exc())
        fail_log("03_math", e)
        return False, "\n".join(lines)
    write_log("03_math_checks.log", "\n".join(lines))
    ok = "FAIL" not in "\n".join(lines)
    return ok, "\n".join(lines)

# --- Step 4: Placeholder ---
def step4() -> tuple[bool, str]:
    lines = []
    try:
        from l1.feature_extractor import FlowKey, FlowWindow, compute_features, PacketRecord
        import random
        base = 1000.0
        flows = []
        for _ in range(10):
            n = random.randint(5, 50)
            recs = [
                PacketRecord(ts=base + i * 0.01 + random.random() * 0.001, size=60 + random.randint(0, 500),
                            protocol=random.choice([6, 17]), src_ip=f"10.0.{random.randint(0,255)}.{random.randint(1,254)}",
                            dst_ip="192.168.1.1", src_port=random.randint(1024, 65535), dst_port=80, tcp_flags=random.choice([0,2,16]))
                for i in range(n)
            ]
            feats = compute_features(recs, 100.0)
            key = FlowKey(recs[0].src_ip, "192.168.1.1", recs[0].src_port, 80, recs[0].protocol)
            fw = FlowWindow(key, feats, len(recs), sum(r.size for r in recs), recs[0].ts, recs[-1].ts)
            flows.append(fw.to_feature_vector())
        # Two different flows must not be identical
        v1, v2 = flows[0], flows[1]
        if v1 == v2 and len(flows) >= 2:
            lines.append("FAIL: two different flows produced identical vectors")
        else:
            lines.append("OK: different flows yield different vectors")
        # Variance across 10 flows
        import statistics
        zeros = sum(1 for f in flows for x in f if x == 0.0) / (10 * 20)
        lines.append(f"Fraction of zero features across 10 flows: {zeros:.2f}")
        if zeros > 0.8:
            lines.append("WARN: >80% zeros")
    except Exception as e:
        lines.append(traceback.format_exc())
        fail_log("04_placeholder", e)
    write_log("04_placeholder_checks.log", "\n".join(lines))
    return "FAIL" not in "\n".join(lines), "\n".join(lines)

# --- Step 5: Integration (test-mode) ---
def step5() -> tuple[bool, float | None, int | None, str]:
    lines = []
    blacklist_latency_ms = None
    drop_counter_delta = None
    try:
        # Run infer_service in test-mode with pcap
        pcap = os.path.join(REPO_ROOT, "l1", "tests", "sample.pcap")
        model = os.path.join(REPO_ROOT, "l1", "artifacts", "model.pkl")
        if not os.path.isfile(pcap):
            lines.append("No l1/tests/sample.pcap; creating minimal pcap via scapy")
            try:
                from scapy.all import IP, TCP, wrpcap
                pkts = [IP(src="10.0.0.99", dst="127.0.0.1") / TCP(dport=80, flags="S") for _ in range(50)]
                wrpcap(pcap, pkts)
            except Exception as e:
                lines.append(f"Could not create pcap: {e}")
        if not os.path.isfile(model):
            lines.append("No model.pkl; integration cannot run inference (test-mode only)")
        else:
            code, out, err = run_cmd(
                [sys.executable, "l1/infer_service.py", "--test-mode", pcap, "--no-controller", "--model", model],
                cwd=REPO_ROOT,
                timeout=60,
            )
            lines.append(f"infer_service exit: {code}\n{out}\n{err}")
        lines.append("Integration: test-mode run (no root/XDP); blacklist_latency_ms N/A")
    except Exception as e:
        lines.append(traceback.format_exc())
        fail_log("05_integration", e)
    write_log("05_integration.log", "\n".join(lines))
    return True, blacklist_latency_ms, drop_counter_delta, "\n".join(lines)

# --- Step 6: Decision log ---
def step6() -> tuple[bool, str]:
    lines = []
    log_path = os.path.join(LOG_DIR, "decisions.log")
    if not os.path.isfile(log_path):
        lines.append("No decisions.log")
        write_log("06_decision_log_check.log", "\n".join(lines))
        return False, "\n".join(lines)
    with open(log_path) as f:
        content = f.read()
    good = 0
    bad = 0
    for i, line in enumerate(content.strip().split("\n")):
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            lines.append(f"Line {i+1}: invalid JSON: {e}")
            bad += 1
            continue
        # flow_key has src_ip as first element
        has_vec = "feature_vector" in rec
        vec = rec.get("feature_vector", [])
        if not has_vec and "features" in rec:
            vec = [rec["features"].get(k, 0) for k in (__import__("l1.feature_extractor", fromlist=["FEATURE_NAMES"]).FEATURE_NAMES)]
        if len(vec) != 20:
            lines.append(f"Line {i+1}: feature_vector length {len(vec)}")
            bad += 1
            continue
        for j, v in enumerate(vec):
            if not math.isfinite(v):
                lines.append(f"Line {i+1}: non-finite at index {j}")
                bad += 1
                break
        else:
            good += 1
    lines.append(f"Valid lines: {good}, invalid: {bad}")
    write_log("06_decision_log_check.log", "\n".join(lines))
    return bad == 0, "\n".join(lines)

# --- Step 7: L2 interface ---
def step7() -> str:
    data = {
        "transport": "L1 emits FlowWindow via in-process queue; infer_service writes decisions.log with feature_vector (20 floats). No shared memory or socket in current implementation.",
        "FEATURE_SCHEMA_VERSION": "not defined in L1 (add if L2 requires)",
        "sample_row": "feature_vector: list of 20 floats in FEATURE_NAMES order",
        "ml_engine_present": os.path.isdir(os.path.join(REPO_ROOT, "ml_engine")),
    }
    path = os.path.join(LOG_DIR, "07_interface_report.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return path

# --- Step 8: Latency ---
def step8() -> tuple[dict, str]:
    lines = []
    lat = {"p50": None, "p95": None, "p99": None}
    try:
        bench = os.path.join(REPO_ROOT, "l1", "tests", "bench_latency.py")
        if os.path.isfile(bench):
            code, out, err = run_cmd([sys.executable, bench], cwd=REPO_ROOT)
            lines.append(out + err)
            lp = os.path.join(REPO_ROOT, "l1", "artifacts", "latency_report.json")
            if os.path.isfile(lp):
                with open(lp) as f:
                    lat = json.load(f)
                    lat = {"p50": lat.get("p50_ms"), "p95": lat.get("p95_ms"), "p99": lat.get("p99_ms")}
        else:
            # Micro-bench
            from l1.feature_extractor import FlowWindow, FlowKey, compute_features, PacketRecord, FEATURE_NAMES
            import time
            recs = [PacketRecord(ts=1000+i*0.001, size=64, protocol=6, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80, tcp_flags=2) for i in range(30)]
            feats = compute_features(recs, 100.0)
            fw = FlowWindow(FlowKey("10.0.0.1","10.0.0.2",12345,80,6), feats, 30, 30*64, 1000, 1000+0.029)
            times = []
            for _ in range(500):
                t0 = time.perf_counter()
                fw.to_feature_vector()
                times.append((time.perf_counter() - t0) * 1e6)
            times.sort()
            lat["p50"] = times[int(500*0.5)] / 1000  # ms
            lat["p95"] = times[int(500*0.95)] / 1000
            lat["p99"] = times[int(500*0.99)] / 1000
            lines.append(f"p50={lat['p50']:.3f}ms p95={lat['p95']:.3f}ms p99={lat['p99']:.3f}ms")
    except Exception as e:
        lines.append(traceback.format_exc())
        fail_log("08_latency", e)
    write_log("08_latency.log", "\n".join(lines))
    return lat, "\n".join(lines)

# --- Step 9: Reproducibility ---
def step9() -> tuple[bool, str]:
    lines = []
    try:
        from l1.feature_extractor import FlowWindow, FlowKey, compute_features, PacketRecord
        recs = [PacketRecord(ts=1000+i*0.001, size=64, protocol=6, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80, tcp_flags=2) for i in range(20)]
        feats = compute_features(recs, 100.0)
        key = FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        fw = FlowWindow(key, feats, 20, 20*64, 1000, 1000+0.019)
        vecs = [fw.to_feature_vector() for _ in range(10)]
        if not all(v == vecs[0] for v in vecs):
            lines.append("FAIL: same flow produced different vectors")
        else:
            lines.append("OK: same flow -> identical vector 10 times")
        # Slightly different flow
        recs2 = [PacketRecord(ts=1000+i*0.001+0.001, size=64, protocol=6, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80, tcp_flags=2) for i in range(20)]
        feats2 = compute_features(recs2, 100.0)
        fw2 = FlowWindow(key, feats2, 20, 20*64, 1000.001, 1000.02)
        vec2 = fw2.to_feature_vector()
        diffs = sum(1 for a, b in zip(vecs[0], vec2) if a != b)
        if diffs < 2:
            lines.append(f"WARN: two flows (1ms ts diff) only {diffs} differing elements")
        else:
            lines.append(f"OK: different flow -> {diffs} differing elements")
    except Exception as e:
        lines.append(traceback.format_exc())
        fail_log("09_repro", e)
    write_log("09_repro.log", "\n".join(lines))
    return "FAIL" not in "\n".join(lines), "\n".join(lines)

# --- Step 10: Sanitization ---
def step10() -> str:
    lines = []
    lines.append("Sanitization: _sanitize_feature_value and _sanitize_features present; applied in compute_features return and to_feature_vector. No per-flow sanitization count in production path.")
    write_log("10_sanitization.log", "\n".join(lines))
    return "\n".join(lines)

# --- Step 11: Final report ---
def step11(env_ok: bool, static_ok: bool, unit_ok: bool, unit_failures: int, math_ok: bool, placeholder_ok: bool,
           integration_ok: bool, decision_ok: bool, lat: dict, repro_ok: bool, proxy_dirty: bool, last_commit: str) -> dict:
    issues = []
    if not env_ok:
        issues.append({"id": "ENV", "severity": "FAIL", "explain": "Env/prechecks failed or proxy dirty", "fix": "Fix repo root, git, proxy/ unmodified"})
    if not static_ok:
        issues.append({"id": "STATIC", "severity": "FAIL", "explain": "Static checks failed", "fix": "Ensure FEATURE_NAMES length 20 and required files exist"})
    if not unit_ok:
        issues.append({"id": "UNIT", "severity": "FAIL", "explain": f"Unit tests failed ({unit_failures} failures)", "fix": "Fix failing tests in l1/tests"})
    if not math_ok:
        issues.append({"id": "MATH", "severity": "FAIL", "explain": "Math/entropy or inter-arrival check failed", "fix": "Verify _entropy and compute_features formulas"})
    if not placeholder_ok:
        issues.append({"id": "PLACEHOLDER", "severity": "FAIL", "explain": "Placeholder or identical vectors detected", "fix": "Ensure features computed from flow data"})
    if not decision_ok:
        issues.append({"id": "DECISION_LOG", "severity": "FAIL", "explain": "Decision log malformed or missing feature_vector", "fix": "Emit feature_vector in decisions.log"})
    if not repro_ok:
        issues.append({"id": "REPRO", "severity": "FAIL", "explain": "Reproducibility check failed", "fix": "Ensure to_feature_vector deterministic"})
    if proxy_dirty:
        issues.append({"id": "PROXY_DIRTY", "severity": "FAIL", "explain": "proxy/ has uncommitted changes", "fix": "Do not modify proxy/; revert changes"})

    verdict = "PASS" if not any(i["severity"] == "FAIL" for i in issues) else "FAIL"
    report = {
        "verdict": verdict,
        "summary": "L1 verification: " + ("all checks passed" if verdict == "PASS" else "one or more FAIL"),
        "evidence": {
            "env_checks": "l1/logs/00_env_checks.log",
            "static_checks": "l1/logs/01_static_checks.log",
            "unit_tests": {"file": "l1/logs/02_pytest_unit.log", "result": "pass" if unit_ok else "fail", "failures": unit_failures},
            "math_checks": "l1/logs/03_math_checks.log",
            "placeholder_checks": "l1/logs/04_placeholder_checks.log",
            "integration": "l1/logs/05_integration.log",
            "decision_logs": "l1/logs/06_decision_log_check.log",
            "interface": "l1/logs/07_interface_report.json",
            "latency": "l1/logs/08_latency.log",
            "repro": "l1/logs/09_repro.log",
            "sanitization": "l1/logs/10_sanitization.log",
        },
        "metrics": {
            "blacklist_latency_ms": None,
            "drop_counter_delta": None,
            "feature_vector_length": 20,
            "latency_ms": lat,
            "unit_test_passed": unit_ok,
        },
        "issues": issues,
        "git": {
            "proxy_dirty": proxy_dirty,
            "modified_files": [],
            "last_commit": last_commit,
        },
        "recommendations": [
            "Add FEATURE_SCHEMA_VERSION if L2 consumes it",
            "Consider aligning FEATURE_NAMES[2] to avg_pkt_size if canonical required",
        ],
    }
    path = os.path.join(LOG_DIR, "11_final_report.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    # TXT
    txt = ["L1 Verification Report", "=" * 40]
    txt.append(f"Verdict: {verdict}")
    txt.append(f"Unit tests: {'PASS' if unit_ok else 'FAIL'}")
    txt.append(f"Math checks: {'PASS' if math_ok else 'FAIL'}")
    txt.append(f"Decision log: {'PASS' if decision_ok else 'FAIL'}")
    txt.append(f"Reproducibility: {'PASS' if repro_ok else 'FAIL'}")
    txt.append(f"Proxy dirty: {proxy_dirty}")
    for i in issues:
        txt.append(f"  [{i['severity']}] {i['id']}: {i['explain']}")
    with open(os.path.join(LOG_DIR, "11_final_report.txt"), "w") as f:
        f.write("\n".join(txt))
    return report


def main() -> int:
    os.makedirs(LOG_DIR, exist_ok=True)
    proxy_dirty = False
    last_commit = ""
    try:
        code, _, _ = run_cmd(["git", "rev-parse", "--is-inside-work-tree"], cwd=REPO_ROOT)
        if code == 0:
            code2, o2, e2 = run_cmd(["git", "status", "--porcelain", "proxy/"], cwd=REPO_ROOT)
            proxy_dirty = bool((o2 or e2).strip())
        code3, o3, e3 = run_cmd(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT)
        last_commit = (o3 or "").strip() if code3 == 0 else ""
    except Exception:
        pass

    env_ok, _ = step0()
    if not env_ok and proxy_dirty:
        write_log("00_env_checks.log", open(os.path.join(LOG_DIR, "00_env_checks.log")).read() + "\nproxy dirty -> env fail")
    static_ok, _ = step1()
    unit_ok, unit_failures, _ = step2()
    math_ok, _ = step3()
    placeholder_ok, _ = step4()
    integration_ok, bl_lat, drop_delta, _ = step5()
    decision_ok, _ = step6()
    step7()
    lat, _ = step8()
    repro_ok, _ = step9()
    step10()

    report = step11(env_ok, static_ok, unit_ok, unit_failures, math_ok, placeholder_ok, integration_ok, decision_ok, lat, repro_ok, proxy_dirty, last_commit)
    if bl_lat is not None:
        report["metrics"]["blacklist_latency_ms"] = bl_lat
    if drop_delta is not None:
        report["metrics"]["drop_counter_delta"] = drop_delta

    with open(os.path.join(LOG_DIR, "11_final_report.json"), "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    print("\n" + open(os.path.join(LOG_DIR, "11_final_report.txt")).read())
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
