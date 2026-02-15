"""
L2 contract: 20-float feature vector verification and schema hash lock.
Schema mismatch on startup -> exit non-zero, write l1/logs/schema_error.log.
"""

from __future__ import annotations

import json
import os
import struct
import sys

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

L1_DIR = os.path.join(_REPO_ROOT, "l1")
SCHEMA_JSON = os.path.join(L1_DIR, "schema.json")
L2_EXPECTED_SCHEMA_JSON = os.path.join(L1_DIR, "l2_expected_schema.json")
LOG_DIR = os.path.join(L1_DIR, "logs")
SCHEMA_ERROR_LOG = os.path.join(LOG_DIR, "schema_error.log")


def read_l1_schema(path: str | None = None) -> dict:
    p = path or SCHEMA_JSON
    with open(p) as f:
        return json.load(f)


def read_l2_expected_schema(path: str | None = None) -> dict:
    """Requires l2_expected_schema.json to exist."""
    p = path or L2_EXPECTED_SCHEMA_JSON
    if not os.path.isfile(p):
        return None
    with open(p) as f:
        return json.load(f)


def enforce_schema_lock() -> None:
    """
    Load schema.json and l2_expected_schema.json. Compare hash.
    If missing or mismatch: write l1/logs/schema_error.log and exit non-zero.
    No code path allows execution without schema match.
    """
    from l1.feature_extractor import FEATURE_SCHEMA_HASH

    if not os.path.isfile(L2_EXPECTED_SCHEMA_JSON):
        os.makedirs(LOG_DIR, exist_ok=True)
        msg = (
            f"L1 schema lock failed: l2_expected_schema.json not found at {L2_EXPECTED_SCHEMA_JSON}. "
            "L2 must provide this file with schema_hash and schema_version.\n"
        )
        with open(SCHEMA_ERROR_LOG, "w") as f:
            f.write(msg)
        print(msg, file=sys.stderr)
        sys.exit(1)

    l2_schema = read_l2_expected_schema()
    expected_hash = l2_schema.get("schema_hash") if l2_schema else None
    if not expected_hash:
        os.makedirs(LOG_DIR, exist_ok=True)
        msg = f"L1 schema lock failed: l2_expected_schema.json must contain 'schema_hash'. Got: {l2_schema}\n"
        with open(SCHEMA_ERROR_LOG, "w") as f:
            f.write(msg)
        print(msg, file=sys.stderr)
        sys.exit(1)

    if FEATURE_SCHEMA_HASH != expected_hash:
        os.makedirs(LOG_DIR, exist_ok=True)
        msg = (
            f"L1/L2 schema hash mismatch.\n"
            f"L1 current hash: {FEATURE_SCHEMA_HASH}\n"
            f"L2 expected hash: {expected_hash}\n"
            f"Align feature schema or update l2_expected_schema.json.\n"
        )
        with open(SCHEMA_ERROR_LOG, "w") as f:
            f.write(msg)
        print(msg, file=sys.stderr)
        sys.exit(1)


def check_feature_vector_l2_contract(vec: list) -> tuple[bool, str]:
    """Verify vec: 20 C-compatible floats, no NaN/Inf."""
    if len(vec) != 20:
        return False, f"length {len(vec)} != 20"
    for i, x in enumerate(vec):
        if not isinstance(x, (int, float)):
            return False, f"index {i}: type {type(x).__name__} not float/int"
        try:
            v = float(x)
        except (OverflowError, TypeError):
            return False, f"index {i}: not serializable"
        if not (-1e38 <= v <= 1e38):
            return False, f"index {i}: value out of range"
        import math
        if not math.isfinite(v):
            return False, f"index {i}: NaN/Inf not allowed"
    try:
        buf = struct.pack("<20f", *[float(x) for x in vec])
        if len(buf) != 80:
            return False, "struct.pack buffer length wrong"
    except struct.error as e:
        return False, f"struct.pack failed: {e}"
    return True, "ok"


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--print-l1-schema", action="store_true", help="Dump schema.json")
    args = ap.parse_args()
    if args.print_l1_schema:
        print(json.dumps(read_l1_schema(), indent=2))
        sys.exit(0)
    # Contract check only (schema lock is enforced by infer_service at startup)
    from l1.feature_extractor import FEATURE_NAMES, FlowKey, FlowWindow
    fw = FlowWindow(FlowKey("1.2.2.2", "3.4.4.4", 80, 443, 6), {n: 0.0 for n in FEATURE_NAMES}, 10, 600, 0.0, 0.1)
    ok, msg = check_feature_vector_l2_contract(fw.to_feature_vector())
    sys.exit(0 if ok else 1)
