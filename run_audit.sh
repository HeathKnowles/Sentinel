#!/usr/bin/env bash
# Reproduce full L1 native audit on Ubuntu 22.04. Run from repo root.
# Requires: build-essential, cmake, gcc, clang, jq. Set L1_SCHEMA_PATH to l1/schema.json.
set -e
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"
export L1_SCHEMA_PATH="${L1_SCHEMA_PATH:-$REPO_ROOT/l1/schema.json}"
mkdir -p artifacts patches

# Release build (from repo root, build dir inside l1_native)
cd l1_native
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j "$(nproc)"
cd "$REPO_ROOT"

# Unit tests
./l1_native/build/tests/test_flow_table 2>&1 | tee artifacts/unit_test_flow_table.log
./l1_native/build/tests/test_feature_invariants 2>&1 | tee artifacts/unit_test_feature_invariants.log
./l1_native/build/tests/test_flow_table --test-gen-wrap 2>&1 | tee artifacts/gen_wrap.log

# TSAN build & run
cd l1_native
mkdir -p build-tsan && cd build-tsan
cmake -DCMAKE_BUILD_TYPE=Debug -DL1_RUN_TSAN=ON -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_C_COMPILER=clang ..
cmake --build . -j "$(nproc)"
./tests/test_flow_table --stress-threaded --duration 30 2>&1 | tee "$REPO_ROOT/artifacts/tsan_run.log"
cd "$REPO_ROOT"

# Lifecycle concurrent bench
./l1_native/build/bench/bench_runner --bench-concurrent --duration 60 --stride 8 --inference_queue_capacity 8192 2>&1 | tee artifacts/bench.log

# Post-bench free list verification
./l1_native/build/tests/test_flow_table --verify-free-count 2>&1 | tee artifacts/free_verify.log

# Schema fail test
cp l1/schema.json l1/schema.json.bak
jq '.hash = "00000000"' l1/schema.json > /tmp/schema_bad.json
export L1_SCHEMA_PATH=/tmp/schema_bad.json
./l1_native/build/bench/bench_runner --bench-concurrent --duration 1 2>&1 | tee artifacts/schema_check.log || true
export L1_SCHEMA_PATH="${REPO_ROOT}/l1/schema.json"
mv l1/schema.json.bak l1/schema.json

# Perf (optional; skip in Docker or without privilege)
if command -v perf >/dev/null 2>&1; then
  perf stat -e cycles,instructions,cache-misses,LLC-loads ./l1_native/build/bench/bench_runner --bench-concurrent --duration 30 --stride 8 --inference_queue_capacity 8192 2>&1 | tee artifacts/perf.stat || true
else
  echo "perf not available, skipping" | tee artifacts/perf.stat
fi

echo "Audit run complete. See artifacts/"
