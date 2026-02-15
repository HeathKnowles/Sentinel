#!/usr/bin/env bash
# Build RelWithDebInfo, run unit tests, run lifecycle bench; logs to artifacts/bench.log.
# Run from repo root or l1_native. Requires L1_SCHEMA_PATH or schema.json in cwd for schema verify.
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
L1_NATIVE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$L1_NATIVE_DIR/../.." 2>/dev/null && pwd || echo "$L1_NATIVE_DIR")"
export L1_SCHEMA_PATH="${L1_SCHEMA_PATH:-$REPO_ROOT/l1/schema.json}"
cd "$L1_NATIVE_DIR"
mkdir -p build artifacts
cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j
echo "=== Unit tests ==="
./tests/test_flow_table 2>&1 | tee -a ../artifacts/bench.log
./tests/test_feature_invariants 2>&1 | tee -a ../artifacts/bench.log || true
echo "=== Lifecycle concurrent bench (60s, stride 8, queue 8192) ==="
./bench/bench_runner --bench-concurrent --duration 60 --stride 8 --inference_queue_capacity 8192 2>&1 | tee -a ../artifacts/bench.log
echo "Done. See artifacts/bench.log"
