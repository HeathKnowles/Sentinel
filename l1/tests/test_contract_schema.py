#!/usr/bin/env python3
"""Contract and schema tests: schema mismatch fails startup; feature vector strict integrity."""
from __future__ import annotations

import json
import os
import sys
import unittest

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

L1_DIR = os.path.join(_REPO_ROOT, "l1")
L2_EXPECTED = os.path.join(L1_DIR, "l2_expected_schema.json")
SCHEMA_ERROR_LOG = os.path.join(L1_DIR, "logs", "schema_error.log")


class TestContractSchema(unittest.TestCase):
    def test_feature_vector_strict_integrity(self) -> None:
        """Feature vector: length 20, strict Python float, no NaN, no Inf, order fixed."""
        from l1.feature_extractor import FEATURE_NAMES, FlowKey, FlowWindow, compute_features, PacketRecord
        from l1.l2_contract_check import check_feature_vector_l2_contract

        self.assertEqual(len(FEATURE_NAMES), 20)
        self.assertEqual(len(FEATURE_NAMES), len(set(FEATURE_NAMES)), "no duplicates")

        recs = [
            PacketRecord(1000.0 + i * 0.01, 64, 6, "10.0.0.1", "10.0.0.2", 12345, 80, 2)
            for i in range(10)
        ]
        feats = compute_features(recs, 100.0)
        fw = FlowWindow(FlowKey("10.0.0.1", "10.0.0.2", 12345, 80, 6), feats, 10, 640, 1000.0, 1000.09)
        vec = fw.to_feature_vector()

        self.assertEqual(len(vec), 20)
        for i, v in enumerate(vec):
            self.assertIsInstance(v, (int, float), f"index {i} not number")
            self.assertEqual(type(v), float if isinstance(v, float) else type(v))
            self.assertFalse(v != v, f"index {i} NaN")
            self.assertFalse(abs(v) == float("inf"), f"index {i} Inf")
        ok, msg = check_feature_vector_l2_contract(vec)
        self.assertTrue(ok, msg)
        # Order must match FEATURE_NAMES
        for i, name in enumerate(FEATURE_NAMES):
            self.assertIn(name, feats)
            self.assertEqual(vec[i], feats[name], f"to_feature_vector order must match FEATURE_NAMES at {i}")

    def test_schema_mismatch_fails_startup(self) -> None:
        """When L2 expected hash != L1 hash, enforce_schema_lock exits non-zero and writes schema_error.log."""
        from l1.l2_contract_check import enforce_schema_lock

        if not os.path.isfile(L2_EXPECTED):
            self.skipTest("l2_expected_schema.json not present")
        original = None
        with open(L2_EXPECTED) as f:
            original = json.load(f)
        wrong_hash = "00000000" if original.get("schema_hash") != "00000000" else "11111111"
        try:
            with open(L2_EXPECTED, "w") as f:
                json.dump({"schema_hash": wrong_hash, "schema_version": 1}, f)
            os.makedirs(os.path.dirname(SCHEMA_ERROR_LOG), exist_ok=True)
            if os.path.isfile(SCHEMA_ERROR_LOG):
                os.remove(SCHEMA_ERROR_LOG)
            with self.assertRaises(SystemExit) as cm:
                enforce_schema_lock()
            self.assertEqual(cm.exception.code, 1)
            self.assertTrue(os.path.isfile(SCHEMA_ERROR_LOG))
            with open(SCHEMA_ERROR_LOG) as f:
                content = f.read()
            self.assertIn("mismatch", content)
        finally:
            if original is not None:
                with open(L2_EXPECTED, "w") as f:
                    json.dump(original, f, indent=2)
