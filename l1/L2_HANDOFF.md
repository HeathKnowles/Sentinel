# 🤝 L2 Developer Handoff Guide

**To:** L2 / ML Team
**From:** L1 Team
**Subject:** Integration Points & Workspace

This document outlines where your work (Model Training & Feature Evaluation) fits into the Sentinel pipeline.

---

## 1. Your Workspace
*   **Directory:** `ml_engine/` (Contains the C-based ONNX inference engine).
*   **Goal:** Maintain and optimize models trained on the CIC-DDoS2019 dataset.

## 2. The Contract (Strict)
We have a strict **Schema Lock** in place. The L1 pipeline produces **exactly 20 features** in a specific order.

**Feature List (Fixed):**
1.  `flow_packets_per_s`, `flow_bytes_per_s`, `flow_duration`, `avg_packet_size`
2.  `packet_length_variance` *(New!)*, `flow_iat_mean`, `flow_iat_std`
3.  `syn_flag_count`, `ack_flag_count`, `rst_flag_count`, `fin_flag_count` *(Raw counts)*
4.  `active_mean`, `active_std`, `idle_mean`, `idle_std` *(Placeholder: 0.0)*
5.  `total_fwd_packets`, `total_backward_packets` *(0.0)*, `down_up_ratio` *(0.0)*
6.  `fwd_packets_per_s`, `bwd_packets_per_s` *(0.0)*

> **Note:** Backward, Active/Idle, and Ratio features are currently **hardcoded to 0.0** due to the **unidirectional L1 architecture**. The L1 flow table does not track return (backward) traffic in the same flow entry, so `total_backward_packets`, `bwd_packets_per_s`, and `down_up_ratio` are always 0. Active/idle statistics are placeholders. This prevents L2 confusion when interpreting the vector.

**Contract File:**
*   See `l1/l2_expected_schema.json`.
*   Current Hash: `c11072cf` (v1).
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
