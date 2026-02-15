# L1 Integration Context (for teammates implementing L0 / L2)

Purpose
-------
This file explains how L1 (feature extractor + ONNX inference) integrates with L0 (proxy/controller) and L2 (feature consumer). It is purely context — do not modify L0 or L2 here.

Schema & Feature Vector
-----------------------
- **FEATURE_SCHEMA_HASH**: `992b7f66`
- **Feature vector**: 20 float values in this order (index → name):
  0 pps, 1 bps, 2 avg_pkt_size, 3 flow_duration,
  4 tcp_ratio, 5 udp_ratio, 6 icmp_ratio, 7 protocol_entropy,
  8 syn_ratio, 9 ack_ratio, 10 rst_ratio, 11 fin_ratio,
  12 tcp_flags_entropy, 13 unique_src_ips, 14 src_ip_entropy,
  15 src_port_entropy, 16 dst_port_entropy,
  17 inter_arrival_mean, 18 inter_arrival_variance, 19 packet_count_variance

Artifacts required
------------------
- `l1/artifacts/model.onnx` — required for inference. L1 will exit if missing.
- `l1/artifacts/normalizer.json` — required; keys: `min`, `max`, `range` arrays (20 floats). L1 uses `min` and `range` to normalize: `X' = (X - min) / range_safe`. Any `range==0` is treated as 1.0; normalization producing non-finite values causes L1 to mark the flow `uncertain` and continue (no benign).

L1 ↔ L2 Contract (important)
-----------------------------
- L1 enforces a schema lock at startup: L2 must provide `l1/l2_expected_schema.json` with `schema_hash` == `992b7f66`. If missing or mismatched, L1 exits and writes `l1/logs/schema_error.log`.
- **Binary packing**: L1's contract check serializes 20 floats with `struct.pack("<20f", *vec)` (little-endian float32). **L2 must deserialize using `<20f`** (little-endian 32-bit float) to match L1.

L1 ↔ L0 (controller) expectations
----------------------------------
- Controller is optional at L1 start. If present, L1 will attempt to import a `controller` module providing:
  - `XDPFloodController(interface: str, bpf_file: str)` class with `.load()` and `.configure(FilterConfig(...))`.
  - `FilterConfig`, `MODE_BLACKLIST`, `ACTION_DROP`.
  - `XDPFloodController.add_ip_rule(ip, ACTION_DROP)` method returning boolean success.
- BPF path used by L1: `proxy/xdp_flood_filter.c`. L0 must provide this path or L1 will log a warning and continue without the controller.
- L1 will only call controller when verdict is `malicious` and confidence ≥ uncertainty threshold. On controller failure L1 logs an error and continues.

Failure & backpressure semantics (to expect)
-------------------------------------------
- Inference queue size: 5000. When full, L1 drops the **oldest** flow window and enqueues the newest; a rate-limited warning is logged once every 5s.
- Normalization or ONNX errors: L1 logs and writes a decision: `verdict: "uncertain"`, `action: "rate_limit"`. L1 will **not** silently classify as benign on internal failure.
- Logs:
  - `l1/logs/decisions.log` — JSON lines of decisions.
  - `l1/logs/schema_error.log` — written when schema lock fails.

Testing & CI expectations
-------------------------
- Unit tests: `python -m pytest l1/tests`
- Throughput test (10k windows) uses real ONNX artifacts and must complete < 3.0s in verified CI environment. In CI, artifacts are required; test fails if artifacts missing.
- Lint: `flake8` run on production files only; keep style minimal and intentional.

Version control / team workflow guidance
---------------------------------------
- Do NOT change L0 files in this branch. L0 is provided by teammates in a separate path.
- Create feature branch `l1/hardened-release` (locally or in remote repo where L0 is already present). Do not rebase L0's commits; keep L1 changes isolated in `l1/`.
- Avoid force-pushing branches that touch shared files. If a merge conflict touches `l0` files, stop and coordinate with the L0 author.
- Keep commits small and focused: e.g., `chore(l1): add requirements & context` and `prod(l1): harden sliding-window, backpressure`.
- If you prefer not to init git in this workspace, perform the commit step locally in a separate clone that has upstream set — do not let the automation init git here.

Notes for L2 implementers
-------------------------
- When you implement L2, ensure:
  - The schema hash `992b7f66` is added to `l1/l2_expected_schema.json` (already present).
  - Your L2 input parser must deserialize using **`<20f`** (little-endian float32, 20 values). L1 uses this format; L2 must match.
  - Validate L1 vectors using `l1/l2_contract_check.py` or by running a small interoperability test (serialize from Python, read in L2).
  - L2 should not change the contract without coordinating with L1. Any schema change must update `l2_expected_schema.json` and be communicated.

Contact
-------
If anything in L1's interface is unclear to L0/L2 owners, open a PR with questions, attach a small failing test that demonstrates the mismatch, and label `infra:l1-contract`.
