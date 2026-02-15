# L1 — Production feature extraction and inference

For project overview, L0/L1/L2 pipeline, threat model, and build instructions, see the [root README](../README.md).

This document covers the **Python L1** inference service: it captures traffic (live or pcap), aggregates flows by 5-tuple, computes a **canonical 20-float feature vector** per window, runs **ONNX inference only**, and can update the XDP proxy blacklist on high-confidence malicious verdicts. **Live capture** uses zero-copy **AF_PACKET** with **TPACKET_V3** (PACKET_RX_RING + mmap); no Scapy. Scope: L1 only; L2 is an external C++ engine consuming 20 floats. Do not modify `proxy/`.

---

## 20 feature names (fixed vector order)

Vector index and name must match exactly for L2. Order is defined by `FEATURE_NAMES` in `feature_extractor.py`:

| Index | Name |
|-------|------|
| 0 | pps |
| 1 | bps |
| 2 | avg_pkt_size |
| 3 | flow_duration |
| 4 | tcp_ratio |
| 5 | udp_ratio |
| 6 | icmp_ratio |
| 7 | protocol_entropy |
| 8 | syn_ratio |
| 9 | ack_ratio |
| 10 | rst_ratio |
| 11 | fin_ratio |
| 12 | tcp_flags_entropy |
| 13 | unique_src_ips |
| 14 | src_ip_entropy |
| 15 | src_port_entropy |
| 16 | dst_port_entropy |
| 17 | inter_arrival_mean |
| 18 | inter_arrival_variance |
| 19 | packet_count_variance |

---

## Schema hash and schema lock

- **Schema hash (current):** `992b7f66` (from `FEATURE_SCHEMA_HASH` in `feature_extractor.py`; also in `l1/schema.json` as `"hash"`).
- **Schema lock:** On startup, L1 loads `l1/schema.json` and **`l1/l2_expected_schema.json`**. The file `l2_expected_schema.json` must contain `"schema_hash"` equal to L1’s current hash. If the file is missing or the hash does not match, L1 exits with code 1 and writes **`l1/logs/schema_error.log`** with a clear message. There is no code path that allows execution when the schema does not match.
- Note: L1 serializes the 20-float feature vector as little-endian float32 using struct.pack("<20f", ...). L2 must deserialize with "<20f" to match.

---

## Artifacts required for inference

- **`l1/artifacts/model.onnx`** — Required. If missing, L1 exits with an error (no conversion or surrogate).
- **`l1/artifacts/normalizer.json`** — Required. Expected JSON keys: **`min`**, **`max`**, **`range`** (each arrays of 20 floats). L1 uses `min` and `range` in `normalize_vector`: `out = (X - min) / range_safe`. **Safety behavior:** Any `range[i] == 0` is replaced with `1.0` to avoid division by zero; after normalization, if any value is non-finite (Inf/NaN), L1 raises `ValueError` and does not feed ONNX (hard fail, no silent correction).

Example snippet from `normalizer.json`:

```json
{
  "min": [2289.35, 222288.7, 60.8, ...],
  "max": [10784067, 2849983744, 518.11, ...],
  "range": [10781778, 2849761536, 457.31, ...]
}
```

---

## Install and run

- **Python:** `python>=3.10` (recommended).
- **Install (from repo root):**
  ```bash
  pip install -r l1/requirements.txt
  ```
  Runtime deps: `numpy`, `onnxruntime` (see `l1/requirements.txt`). No Scapy.

- **Kernel (live capture):** Linux **≥ 5.10** recommended for AF_PACKET TPACKET_V3. Live capture is **zero-copy** (mmap ring); expected capability on modern hardware is high PPS (hundreds of thousands to millions depending on CPU and NIC). If AF_PACKET is not supported (e.g. non-Linux), L1 exits at startup; there is no fallback.

- **Inference from pcap file (test mode, no controller):**
  ```bash
  python -m l1.infer_service --test-mode sample.pcap --normalizer l1/artifacts/normalizer.json --threshold 0.8 --uncertainty-threshold 0.70 --no-controller
  ```

- **Inference from live interface (AF_PACKET, XDP controller optional):**
  ```bash
  python -m l1.infer_service --iface eth0 --normalizer l1/artifacts/normalizer.json --threshold 0.8 --window-ms 100
  ```
  Packet capture binds to the given interface using **AF_PACKET** (TPACKET_V3). Omit `--no-controller` to attempt loading the XDP controller. Controller BPF path is **`proxy/xdp_flood_filter.c`**. If the controller fails to load (e.g. no root), L1 logs a warning and continues without controller; it does not crash.

---

## Logging

- **`l1/logs/decisions.log`** — One JSON object per line. Fields: **`ts`**, **`src_ip`**, **`verdict`**, **`confidence`**, **`action`**, **`schema_hash`**. Example:
  ```json
  {"ts": 1234567890.1, "src_ip": "1.2.3.4", "verdict": "benign", "confidence": 0.2, "action": "none", "schema_hash": "992b7f66"}
  ```
- **`l1/logs/schema_error.log`** — Written only when schema lock fails (missing or mismatched `l2_expected_schema.json`).
- **Queue-full:** When the inference queue is full, the aggregator drops the **oldest** flow window and enqueues the newest. A warning is logged at most once every 5 seconds (rate-limited).

---

## Concurrency

- **Single-threaded aggregator:** L1 assumes a single capture thread feeding the aggregator. Multiple capture threads must be externally synchronized. The aggregator has no internal lock.

---

## Backpressure and failure semantics

- **Bounded queue:** Inference queue size is **5000**. When full, `FlowAggregator._emit_flow` does **drop-oldest**: `get_nowait()` then `put_nowait(fw)`.
- **Normalization error:** If `normalize_vector` produces non-finite values or raises, L1 logs the error and records a decision with **`verdict: "uncertain"`**, **`action: "rate_limit"`**. It does **not** classify as benign.
- **Inference error:** If ONNX inference throws, L1 logs the exception and records **`verdict: "uncertain"`**, **`action: "rate_limit"`**. The system **never** silently classifies as benign on internal failures.

---

## Tests

- **Full suite (from repo root):**
  ```bash
  python -m pytest l1/tests -q
  ```
- **Individual tests:**
  ```bash
  python -m pytest l1/tests/test_feature_extraction.py -v
  python -m pytest l1/tests/test_contract_schema.py -v
  python -m pytest l1/tests/test_sustained_throughput.py -v
  ```
- **Sustained throughput test:** Requires **`l1/artifacts/model.onnx`** and **`l1/artifacts/normalizer.json`**. Processes 10,000 flow windows with the real ONNX model and must complete in under 3.0 seconds. In CI (when `CI` or `GITHUB_ACTIONS` is set), the test **fails** if these artifacts are missing.

---

## Release notes

- **Throughput:** The sustained throughput test (10k windows, real ONNX) is validated to complete in under 3.0 seconds. On the release verification run it completed in **0.42s** (Python 3.13, 16 CPU cores). See `l1/release/verification.txt` for the exact environment and commands. Slower environments may approach 3s; the test expectation is < 3.0s for CI.
