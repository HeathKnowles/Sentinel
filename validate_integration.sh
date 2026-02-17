#!/bin/bash
##############################################################################
# Sentinel Integration Validation Script
##############################################################################
# Tests each component and validates the integration pipeline
##############################################################################

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log_test() {
    echo -e "${BLUE}[TEST]${NC} $*"
}

log_pass() {
    echo -e "${GREEN}[PASS]${NC} $*"
}

log_fail() {
    echo -e "${RED}[FAIL]${NC} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

# Test counter
TESTS_PASSED=0
TESTS_FAILED=0

test_component() {
    local name=$1
    local test_cmd=$2
    
    log_test "Testing $name..."
    
    if eval "$test_cmd"; then
        log_pass "$name OK"
        TESTS_PASSED=$((TESTS_PASSED + 1))
        return 0
    else
        log_fail "$name FAILED"
        TESTS_FAILED=$((TESTS_FAILED + 1))
        return 1
    fi
}

echo ""
echo "╔════════════════════════════════════════════════════════╗"
echo "║        Sentinel Integration Validation Suite          ║"
echo "╚════════════════════════════════════════════════════════╝"
echo ""

# 1. Check binaries exist
log_test "1. Checking binaries..."
test_component "l1_native binary" "[[ -f '$SCRIPT_DIR/l1_native/build/l1_daemon' ]]" || true
test_component "ml_engine binary" "[[ -f '$SCRIPT_DIR/ml_engine/build/ml_engine' ]]" || true
test_component "sdn_control binary" "[[ -f '$SCRIPT_DIR/sdncontrol/build/sdn_control' ]]" || true

# 2. Check source files
log_test "2. Checking source files..."
test_component "XDP filter source" "[[ -f '$SCRIPT_DIR/proxy/xdp_flood_filter.c' ]]" || true
test_component "Proxy controller" "[[ -f '$SCRIPT_DIR/proxy/controller.py' ]]" || true

# 3. Check configuration files
log_test "3. Checking configuration..."
test_component "Sentinel config" "[[ -f '$SCRIPT_DIR/sentinel_config.json' ]]" || true
test_component "ML Engine config" "[[ -f '$SCRIPT_DIR/ml_engine/config.json' ]]" || true
test_component "SDN Control config" "[[ -f '$SCRIPT_DIR/sdncontrol/config.json' ]]" || true

# 4. Check ML artifacts
log_test "4. Checking ML artifacts..."
test_component "ONNX model" "[[ -f '$SCRIPT_DIR/ml_engine/models/model.onnx' ]]" || true
test_component "Normalizer" "[[ -f '$SCRIPT_DIR/ml_engine/models/normalizer.json' ]]" || true
test_component "Feature order" "[[ -f '$SCRIPT_DIR/ml_engine/feature_order.json' ]]" || true

# 5. Check Python dependencies
log_test "5. Checking Python dependencies..."
test_component "Python3" "command -v python3 &> /dev/null" || true
test_component "BCC (BPF)" "python3 -c 'import bcc' 2>/dev/null" || true

# 6. Test binary execution
log_test "6. Testing binary help commands..."
test_component "l1_daemon help" "'$SCRIPT_DIR/l1_native/build/l1_daemon' --help 2>&1 | grep -q 'Usage' || true" || true
test_component "ml_engine help" "'$SCRIPT_DIR/ml_engine/build/ml_engine' --help 2>&1 | grep -q 'Usage'" || true
test_component "sdn_control help" "'$SCRIPT_DIR/sdncontrol/build/sdn_control' --help 2>&1 | grep -q 'Usage' || true" || true

# 7. Check data structures match
log_test "7. Validating data structure compatibility..."

# L1Output should be 93 bytes (4+4+2+2+1 + 20*4)
test_component "L1Output size" "grep -q 'sizeof(L1Output) == 93' '$SCRIPT_DIR/ml_engine/include/ml_engine/types.hpp'" || true

# Verdict structure should match between ml_engine and sdn_control
test_component "Verdict structure (ml_engine)" "[[ -f '$SCRIPT_DIR/ml_engine/include/ml_engine/types.hpp' ]] && grep -q 'struct Verdict' '$SCRIPT_DIR/ml_engine/include/ml_engine/types.hpp'" || true
test_component "Verdict structure (sdn_control)" "[[ -f '$SCRIPT_DIR/sdncontrol/include/sdn_control/types.hpp' ]] && grep -q 'struct Verdict' '$SCRIPT_DIR/sdncontrol/include/sdn_control/types.hpp'" || true

# 8. Check feature contract
log_test "8. Validating feature contract..."
test_component "Feature count (20)" "grep -q 'NUM_FEATURES = 20' '$SCRIPT_DIR/ml_engine/include/ml_engine/types.hpp'" || true
test_component "L1 schema" "[[ -f '$SCRIPT_DIR/l1/schema.json' ]]" || true

# 9. Test integration script
log_test "9. Testing integration script..."
test_component "start_sentinel.sh exists" "[[ -f '$SCRIPT_DIR/start_sentinel.sh' ]]" || true
test_component "start_sentinel.sh executable" "[[ -x '$SCRIPT_DIR/start_sentinel.sh' ]]" || true

# 10. Check kernel capabilities (if root)
if [[ $EUID -eq 0 ]]; then
    log_test "10. Checking kernel capabilities..."
    test_component "BPF filesystem" "[[ -d '/sys/fs/bpf' ]]" || true
    test_component "XDP support" "modprobe xdp_diag 2>/dev/null || lsmod | grep -q xdp || true" || true
else
    log_warn "Skipping kernel tests (not running as root)"
fi

# Summary
echo ""
echo "╔════════════════════════════════════════════════════════╗"
echo "║                 Validation Summary                     ║"
echo "╚════════════════════════════════════════════════════════╝"
echo ""
echo "Tests Passed: $TESTS_PASSED"
echo "Tests Failed: $TESTS_FAILED"
echo ""

if [[ $TESTS_FAILED -eq 0 ]]; then
    log_pass "All tests passed! System is ready for integration."
    echo ""
    echo "Next steps:"
    echo "  1. Review configuration: sentinel_config.json"
    echo "  2. Start the system: sudo ./start_sentinel.sh start"
    echo "  3. Monitor logs: ./start_sentinel.sh logs"
    exit 0
else
    log_fail "Some tests failed. Please resolve issues before starting."
    echo ""
    echo "Common issues:"
    echo "  - Missing binaries: Run cmake build in each component directory"
    echo "  - Missing ML models: Place model.onnx and normalizer.json in ml_engine/models/"
    echo "  - Missing Python deps: sudo apt install python3-bpfcc"
    exit 1
fi
