# L1 Inference Service (Python Bridge)

> **Role:** Bridges the high-speed C++ L1 Native Daemon with the L2 ML Inference Engine.
> **Input:** Binary stream (93 bytes/record) from `l1_native` (stdin).
> **Output:** Blocking decisions to L0 Controller (XDP) or logs.

This component is the "brain" of the real-time pipeline. It consumes aggregated flow data from the C++ daemon, normalizes it, runs it through an ONNX model, and decides whether to block traffic.

## 📂 File Structure & Purpose

| File | Purpose |
| :--- | :--- |
| **`infer_service.py`** | **Entry Point.** Reads binary structs from `stdin`, runs inference loop, sends block commands to `controller.py`. |
| **`feature_extractor.py`** | **Core Logic.** Defines `FlowKey`, `FlowWindow`, and computes the 20 features. Contains the **Canonical Schema** (`FEATURE_NAMES`). |
| **`l2_contract_check.py`** | **Safety.** Enforces the L1-L2 schema lock. verifies `l2_expected_schema.json` matches the code hash on startup. |
| **`af_packet_capture.py`** | *Legacy/Testing.* Python-based capture (not used in production pipeline, kept for standalone testing). |
| **`package_release.py`** | *Utility.* Scripts for zipping up releases. |
| **`artifacts/`** | **Critical Data.** Contains `model.onnx` and `normalizer.json`. Must be present for startup. |
| **`l2_expected_schema.json`** | **Contract.** Used to lock the feature set version between L1 and L2. |

---

## 🚀 How It Works (The Pipeline)

1.  **L0 (XDP):** Filters packets in kernel.
2.  **L1 Native (C++):** Captures packets, aggregates flows, computes raw features (uses Welford's algorithm for packet-length and inter-arrival variance).
3.  **The Bridge (Stdin):** C++ Daemon writes `L1Output` structs (93 bytes) to `stdout`.
4.  **L1 Python (This Service):**
    *   Reads 93 bytes from `stdin`.
    *   Unpacks header (IPs, Ports) and Features (20 floats).
    *   Normalizes features using `artifacts/normalizer.json`.
    *   Infers using `artifacts/model.onnx`.
    *   If `score > threshold`, calls `Controller` to update XDP map.

---

## 🛠️ Usage Instructions

### 1. Production Run (Full Pipeline)
Run from the repository root:

```bash
# Verify permissions first (need sudo for XDP interaction)
sudo ./l1_native/build/l1_daemon -i eth0 --mode af_xdp | \
  python3 -m l1.infer_service --controller-iface eth0
```

### 2. Standalone Test (Smoke Test)
Check if the service loads without crashing:

```bash
python3 -m l1.infer_service --help
```

### 3. Testing with PCAP (Optional)
You can still run the Python side standalone with a PCAP (bypassing C++ daemon):
*Note: This uses the slower Python-based capture logic.*

```bash
python3 -m l1.feature_extractor --test-mode attack.pcap --out-json results.json
```

---

## 🔗 Sync with L0 (XDP)
*   **Controller Interface:** This service imports `proxy.controller` (if available) or uses a mock.
*   **Blocking:** When a decision is made, it calls `controller.block_ip(src_ip)`.
*   **Map Update:** The controller pushes the IP to the XDP BPF map, instantly dropping future packets from that source.
