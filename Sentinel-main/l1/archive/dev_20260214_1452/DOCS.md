# L1 module – documentation

## Purpose

L1 captures traffic (live or pcap), aggregates flows by 5-tuple, computes 20 features per window, runs ONNX/sklearn inference, and updates the XDP proxy blacklist on high-confidence malicious verdicts. Uncertainty routing: confidence < 0.70 → verdict uncertain, action rate_limit, no DROP.

## Runtime files for release

- feature_extractor.py, infer_service.py, l2_contract_check.py, mock_map_adapter.py
- schema.json, l2_expected_schema.json
- artifacts/model.onnx, artifacts/normalizer.json
- requirements.txt, tests/

## How to run

Production (requires root for XDP):
  python -m l1.infer_service --iface eth0 --threshold 0.8 --window-ms 100

Test mode (no controller):
  python -m l1.infer_service --test-mode sample.pcap --no-controller --uncertainty-threshold 0.70

## Schema hash contract

L2 provides l2_expected_schema.json with {"schema_hash": "<hash>", "schema_version": 1}. Start with --enforce-schema to exit on mismatch. See README_NEXT_STEPS.md (archived content merged here).

## Rebuild ONNX from sklearn

  skl2onnx with FloatTensorType([None, 20]); save to l1/artifacts/model.onnx.

## Release files list

- DOCS.md
- README_NEXT_STEPS.md
- artifacts/model.onnx
- artifacts/normalizer.json
- feature_extractor.py
- infer_service.py
- l2_contract_check.py
- l2_expected_schema.json
- mock_map_adapter.py
- requirements.txt
- schema.json
- tests\__init__.py
- tests\__pycache__\__init__.cpython-313.pyc
- tests\__pycache__\test_feature_extraction.cpython-313-pytest-9.0.2.pyc
- tests\__pycache__\test_feature_extraction.cpython-313.pyc
- tests\__pycache__\test_inference_blacklist.cpython-313-pytest-9.0.2.pyc
- tests\__pycache__\test_integration_mock_map.cpython-313-pytest-9.0.2.pyc
- tests\__pycache__\test_integration_mock_map.cpython-313.pyc
- tests\bench_latency.py
- tests\generate_attack.py
- tests\make_sample_pcap.py
- tests\regression_feature_vector_hash.txt
- tests\sample.pcap
- tests\test_feature_extraction.py
- tests\test_inference_blacklist.py
- tests\test_integration_mock_map.py
- tests\verify_l1.py
