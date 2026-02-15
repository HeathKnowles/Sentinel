#!/bin/bash
set -e
export L1_SCHEMA_PATH=/repo/l1_native/schema.json

echo "################################################################"
echo "STARTING L1 NATIVE AUDIT"
echo "################################################################"

echo ">>> BUILD: RelWithDebInfo"
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo ..
cmake --build . -j $(nproc)
cd ..

echo ">>> BUILD: TSAN"
mkdir -p build-tsan && cd build-tsan
cmake -DCMAKE_BUILD_TYPE=Debug -DL1_RUN_TSAN=ON -DCMAKE_CXX_COMPILER=clang++ ..
cmake --build . -j $(nproc)
cd ..

echo ">>> TEST: Unit Tests"
./build/test_flow_table
./build/test_flow_table --test-gen-wrap
./build/test_feature_invariants

echo ">>> TEST: ABA / Double Release / Stress"
./build/test_flow_table --stress-threaded --duration 30
./build/test_flow_table --test-double-release

echo ">>> TEST: TSAN Stress"
./build-tsan/test_flow_table --stress-threaded --duration 30

echo ">>> BENCH: Lifecycle Concurrent"
./build/bench_runner --bench-concurrent --duration 60 --stride 8 --inference_queue_capacity 8192

echo ">>> BENCH: Perf (Best Effort)"
# Perf often fails in docker without --privileged, so we allow failure
if command -v perf >/dev/null; then
    perf stat -e L1-dcache-loads,L1-dcache-load-misses,LLC-loads,LLC-load-misses \
        ./build/bench_runner --hot-only --duration 30 || echo "Perf run failed (likely permission denied)"
else
    echo "Perf tool not found"
fi

echo ">>> VERIFY: Schema Hash"
cp schema.json schema_bad.json
sed -i 's/"hash": "992b7f66"/"hash": "DEADBEEF"/' schema_bad.json
export L1_SCHEMA_PATH=$(pwd)/schema_bad.json
echo "Running with BAD schema hash (expecting abort)..."
if ./build/test_flow_table >/dev/null 2>&1; then
    echo "FAIL: Binary did NOT abort with bad schema hash"
else
    echo "PASS: Binary aborted as expected"
fi
export L1_SCHEMA_PATH=/repo/l1_native/schema.json

echo "################################################################"
echo "AUDIT EXECUTION FINISHED"
echo "################################################################"
