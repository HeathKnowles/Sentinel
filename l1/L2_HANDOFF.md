# 🤝 L2 Developer Handoff Guide

**To:** L2 / ML Team
**From:** L1 Team
**Subject:** Integration Points & Workspace

This document outlines where your work (Model Training & Feature Evaluation) fits into the Sentinel pipeline.

---

## 1. Your Workspace
*   **Directory:** `ml_engine/` (Currently empty, reserved for you).
*   **Goal:** Train models to detect DDoS traffic based on our feature set.

## 2. The Contract (Strict)
We have a strict **Schema Lock** in place. The L1 pipeline produces **exactly 20 features** in a specific order.

**Feature List (Fixed):**
1.  `pps`, `bps`, `avg_pkt_size`, `flow_duration`
2.  `tcp_ratio`, `udp_ratio`, `icmp_ratio`, `protocol_entropy`
3.  `syn_ratio`, `ack_ratio`, `rst_ratio`, `fin_ratio`
4.  `tcp_flags_entropy`, `unique_src_ips`
5.  `src_ip_entropy`, `src_port_entropy`, `dst_port_entropy`
6.  `inter_arrival_mean`, `inter_arrival_variance`, `packet_count_variance`

**Contract File:**
*   See `l1/l2_expected_schema.json`.
*   Current Hash: `992b7f66` (v1).
*   **Do not change this** without coordinating with L1.

## 3. Your Deliverables
When you finish training a new model, you must provide TWO files:

1.  **`model.onnx`**: The trained ONNX model.
    *   **Input Shape:** `(1, 20)` (Float32).
    *   **Output:** Probability score (0.0 - 1.0).
2.  **`normalizer.json`**: Normalization parameters for the 20 features.
    *   Format: `{"min": [...], "max": [...], "range": [...]}`.

## 4. How to Deploy Your Model
To update the production pipeline with your new model:

1.  Copy your files to `l1/artifacts/`.
2.  Restart the `infer_service`.

## 5. Data Collection for Training
To gather training data, you can run the L1 extractor in "JSON Mode":

```bash
# Capture live traffic and dump features to JSON
python3 -m l1.feature_extractor --iface eth0 --out-json training_data.json
```

Use `training_data.json` to train your models in `ml_engine/`.
