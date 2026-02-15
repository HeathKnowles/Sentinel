# L1 Refinement — Diff of Modified Files

(No git repo; this is a summary of edits.)

---

## 1. `l1/feature_extractor.py`

### Docstring (top)
- **+** Documented strict 5-tuple flow key: `(src_ip, dst_ip, src_port, dst_port, protocol)`.
- **+** Documented fixed feature vector order for L2 (index 0..19 with names).
- **+** Stated that all values are finite (NaN/Inf sanitized to 0.0).

### New helpers
- **+** `_sanitize_feature_value(v)` — returns 0.0 for non-finite v.
- **+** `_sanitize_features(features)` — returns dict with all values sanitized.

### `compute_features()`
- **~** Packet count variance: use `duration = t_max - t_min`, guard `duration > 0` for bucket_size; clamp `idx` with `max(0, idx)`; `num_buckets = min(10, max(1, n))`.
- **~** Return `_sanitize_features(raw)` instead of raw dict so no NaN/Inf is ever returned.

### `FlowWindow.to_feature_vector()`
- **~** Each value wrapped with `_sanitize_feature_value(...)` so L2 never receives NaN/Inf.

---

## 2. `l1/infer_service.py`

### New helper
- **+** `_sanitize_vec(vec, length)` — ensures fixed-length list with no NaN/Inf (for L2).

### `log_decision()`
- **+** Parameter `feature_vector: list` (ordered 20 floats).
- **+** Parameter `blacklist_verified: Optional[bool] = None`.
- **+** Log record now includes `"feature_vector": feature_vector` and optionally `"blacklist_verified"`.

### `run_infer_loop()`
- **~** After `fw.to_feature_vector()` call `vec = _sanitize_vec(vec, len(FEATURE_NAMES))` before normalize/predict.
- **~** After `controller.add_ip_rule(ip, ACTION_DROP)`: if ok, verify via `controller.ip_rules_map[key]` that `val.action == ACTION_DROP`; set `blacklist_verified` and pass to `log_decision()`.
- **~** All `log_decision()` calls now pass `vec` as `feature_vector` and `blacklist_verified` when applicable.

---

## 3. `l1/tests/test_feature_extraction.py`

### Imports
- **+** `FlowWindow`, `_entropy`.

### New tests
- **+** `test_feature_vector_no_nan_inf` — feature vector from compute_features + FlowWindow has no NaN/Inf.
- **+** `test_feature_vector_order_matches_feature_names` — `to_feature_vector()` order equals `[features[n] for n in FEATURE_NAMES]`.
- **+** `test_shannon_entropy` — 50-50 counts give H=1.0; single symbol gives 0.
- **+** `test_inter_arrival_mean_and_variance` — inter-arrival features present, non-negative, finite.

---

## 4. `l1/tests/test_inference_blacklist.py`

### Imports
- **+** `json`.

### `test_infer_service_imports`
- **~** Uses `_sanitize_vec`; asserts `not np.any(np.isnan(X))` for L2.

### New test
- **+** `test_decision_log_has_feature_vector` — after calling `log_decision(..., feature_vector=...)`, last line of decisions.log has `feature_vector` key and length 20.

---

## Files not modified

- `proxy/` — untouched.
- `l1/train_model.py` — unchanged (training logic not modified).
- `l1/README.md`, `l1/requirements.txt`, `l1/scripts/`, etc. — unchanged.

---

## Test results (after refinement)

- **test_feature_extraction.py**: 11 tests, OK.
- **test_inference_blacklist.py**: 4 tests, OK (2 skipped when bcc not available).
