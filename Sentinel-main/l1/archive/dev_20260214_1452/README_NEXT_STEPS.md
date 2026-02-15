# L1 → L2 integration: next steps for L2 engineers

## Schema contract

- L1 exposes feature schema in `l1/schema.json` (version, hash, ordered feature names).
- To enforce schema at L1 startup, L2 must provide **expected schema** so L1 can compare hashes and exit on mismatch.

### How to generate and place `l1/l2_expected_schema.json`

1. Run from repo root:
   ```bash
   python -m l1.l2_contract_check --print-l1-schema
   ```
   This prints current `l1/schema.json`. Note the `hash` value.

2. Create `l1/l2_expected_schema.json` with content:
   ```json
   {"schema_hash": "<hash from step 1>", "schema_version": 1}
   ```
   Example: `{"schema_hash": "992b7f66", "schema_version": 1}`

3. Place the file at **`l1/l2_expected_schema.json`** (same directory as `l1/schema.json`).

4. Start L1 with enforcement:
   ```bash
   python -m l1.infer_service --enforce-schema --test-mode sample.pcap --no-controller
   ```
   Or set env: `L1_ENFORCE_SCHEMA=1`. If the hash in `l2_expected_schema.json` does not match L1’s current schema hash, L1 exits non-zero and writes `l1/logs/18_schema_mismatch.log`.

## Production ONNX from trained sklearn model

L1 prefers `l1/artifacts/model.onnx`. To produce it from a trained sklearn model:

1. Train and save the model (e.g. `model.pkl`) with **exactly 20 features** in the same order as `l1/feature_extractor.FEATURE_NAMES`.

2. Convert to ONNX (from repo root):
   ```bash
   python -c "
   from skl2onnx import convert_sklearn
   from skl2onnx.common.data_types import FloatTensorType
   import pickle
   with open('l1/artifacts/model.pkl', 'rb') as f:
       model = pickle.load(f)
   initial_type = [('float_input', FloatTensorType([None, 20]))]
   onnx_model = convert_sklearn(model, initial_types=initial_type)
   with open('l1/artifacts/model.onnx', 'wb') as f:
       f.write(onnx_model.SerializeToString())
   "
   ```
   Or use the same `FloatTensorType([None, 20])` in your own script. Input name is typically `float_input`; L1’s ONNX path uses the model’s first input name.

3. Put the resulting `model.onnx` in **`l1/artifacts/model.onnx`**. L1 will use it for inference when present (with ONNX Runtime).

4. If you only have a C++ RF or other non-sklearn model, export that to ONNX with input shape `(batch, 20)` and place at `l1/artifacts/model.onnx`.
