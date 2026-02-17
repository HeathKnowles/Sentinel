#!/bin/bash
##############################################################################
# Sentinel DDoS Detection System - Full Pipeline Integration
##############################################################################
# Architecture:
#   L0: XDP Proxy    - Drops obvious floods at NIC (<1μs latency)
#   L1: l1_native    - Extracts 20 flow features from packets
#   L2: ml_engine    - ML inference (ONNX Random Forest)
#   L3: sdn_control  - Deploys SDN mitigation rules via OpenDaylight
#
# Pipeline Flow:
#   Packets → XDP Filter → l1_native → ml_engine → sdn_control → ODL
#            (drop floods)  (features)  (inference)  (SDN rules)
##############################################################################

set -e  # Exit on error
set -u  # Exit on undefined variable

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/sentinel_config.json"
LOG_DIR="${SCRIPT_DIR}/logs"
PID_DIR="${SCRIPT_DIR}/.sentinel"

# Component paths
PROXY_DIR="${SCRIPT_DIR}/proxy"
L1_NATIVE_BIN="${SCRIPT_DIR}/l1_native/build/l1_daemon"
ML_ENGINE_BIN="${SCRIPT_DIR}/ml_engine/build/ml_engine"
SDN_CONTROL_BIN="${SCRIPT_DIR}/sdncontrol/build/sdn_control"

# PID files
PROXY_PID="${PID_DIR}/proxy.pid"
L1_NATIVE_PID="${PID_DIR}/l1_native.pid"
ML_ENGINE_PID="${PID_DIR}/ml_engine.pid"
SDN_CONTROL_PID="${PID_DIR}/sdn_control.pid"
PIPELINE_PID="${PID_DIR}/pipeline.pid"

# Parse configuration (simple JSON extraction)
parse_config() {
    local key=$1
    grep "\"${key}\"" "$CONFIG_FILE" | head -n1 | sed 's/.*: *"\?\([^,"]*\)"\?.*/\1/' | tr -d ','
}

# Logging functions
log_info() {
    echo -e "${GREEN}[INFO]${NC} $*"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*"
}

log_step() {
    echo -e "${BLUE}[STEP]${NC} $*"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root (sudo) for XDP and packet capture"
        exit 1
    fi
}

# Check if binaries exist
check_binaries() {
    log_step "Checking binaries..."
    
    local missing=0
    
    if [[ ! -f "$L1_NATIVE_BIN" ]]; then
        log_error "l1_native binary not found: $L1_NATIVE_BIN"
        log_info "Build with: cd l1_native && mkdir -p build && cd build && cmake .. && make"
        missing=1
    else
        log_info "✓ l1_native: $L1_NATIVE_BIN"
    fi
    
    if [[ ! -f "$ML_ENGINE_BIN" ]]; then
        log_error "ml_engine binary not found: $ML_ENGINE_BIN"
        log_info "Build with: cd ml_engine && mkdir -p build && cd build && cmake .. && make"
        missing=1
    else
        log_info "✓ ml_engine: $ML_ENGINE_BIN"
    fi
    
    if [[ ! -f "$SDN_CONTROL_BIN" ]]; then
        log_error "sdn_control binary not found: $SDN_CONTROL_BIN"
        log_info "Build with: cd sdncontrol && mkdir -p build && cd build && cmake .. && make"
        missing=1
    else
        log_info "✓ sdn_control: $SDN_CONTROL_BIN"
    fi
    
    if [[ ! -f "${PROXY_DIR}/xdp_flood_filter.c" ]]; then
        log_error "XDP filter source not found: ${PROXY_DIR}/xdp_flood_filter.c"
        missing=1
    else
        log_info "✓ XDP filter: ${PROXY_DIR}/xdp_flood_filter.c"
    fi
    
    if [[ ! -f "${PROXY_DIR}/controller.py" ]]; then
        log_error "Proxy controller not found: ${PROXY_DIR}/controller.py"
        missing=1
    else
        log_info "✓ Proxy controller: ${PROXY_DIR}/controller.py"
    fi
    
    if [[ $missing -eq 1 ]]; then
        log_error "Missing required binaries. Build all components first."
        exit 1
    fi
}

# Check dependencies
check_dependencies() {
    log_step "Checking dependencies..."
    
    # Check Python and BCC
    if ! command -v python3 &> /dev/null; then
        log_error "python3 not found"
        exit 1
    fi
    
    if ! python3 -c "import bcc" 2>/dev/null; then
        log_error "BCC (BPF Compiler Collection) not installed"
        log_info "Install with: sudo apt install python3-bpfcc (Ubuntu/Debian)"
        exit 1
    fi
    
    log_info "✓ Python3 and BCC available"
}

# Create necessary directories
setup_directories() {
    log_step "Setting up directories..."
    mkdir -p "$LOG_DIR"
    mkdir -p "$PID_DIR"
    mkdir -p "${SCRIPT_DIR}/ml_engine/logs"
    mkdir -p "${SCRIPT_DIR}/sdncontrol/logs"
    log_info "✓ Directories created"
}

# Load configuration
load_config() {
    log_step "Loading configuration from: $CONFIG_FILE"
    
    if [[ ! -f "$CONFIG_FILE" ]]; then
        log_error "Configuration file not found: $CONFIG_FILE"
        exit 1
    fi
    
    INTERFACE=$(parse_config "interface")
    PROXY_ENABLED=$(parse_config "proxy.*enabled")
    SDN_ENABLED=$(parse_config "sdn_control.*enabled")
    
    log_info "Interface: $INTERFACE"
    log_info "XDP Proxy: $PROXY_ENABLED"
    log_info "SDN Control: $SDN_ENABLED"
}

# Check if interface exists
check_interface() {
    log_step "Checking network interface: $INTERFACE"
    
    if ! ip link show "$INTERFACE" &> /dev/null; then
        log_error "Network interface $INTERFACE does not exist"
        log_info "Available interfaces:"
        ip link show | grep "^[0-9]" | awk '{print "  - " $2}' | tr -d ':'
        exit 1
    fi
    
    log_info "✓ Interface $INTERFACE is available"
}

# Start XDP proxy
start_proxy() {
    if [[ "$PROXY_ENABLED" != "true" ]]; then
        log_warn "XDP Proxy disabled in configuration, skipping..."
        return 0
    fi
    
    log_step "Starting XDP Proxy (L0)..."
    
    cd "$PROXY_DIR"
    
    # Start proxy controller in background
    python3 controller.py -i "$INTERFACE" -m 2 --monitor > "${LOG_DIR}/proxy.log" 2>&1 &
    echo $! > "$PROXY_PID"
    
    sleep 2
    
    if ! ps -p "$(cat "$PROXY_PID")" > /dev/null 2>&1; then
        log_error "Failed to start XDP proxy"
        cat "${LOG_DIR}/proxy.log"
        exit 1
    fi
    
    log_info "✓ XDP Proxy started (PID: $(cat "$PROXY_PID"))"
    log_info "  Mode: BLACKLIST"
    log_info "  Latency: <1μs at NIC level"
    
    cd "$SCRIPT_DIR"
}

# Start the complete pipeline
start_pipeline() {
    log_step "Starting Sentinel Pipeline..."
    
    # Pipeline: l1_native → ml_engine → sdn_control
    
    if [[ "$SDN_ENABLED" == "true" ]]; then
        log_info "Full pipeline mode: l1_native → ml_engine → sdn_control"
        
        # Start the full pipeline with pipes
        (
            cd "$SCRIPT_DIR"
            "$L1_NATIVE_BIN" -i "$INTERFACE" --mode af_xdp 2>> "${LOG_DIR}/l1_native.log" | \
            "$ML_ENGINE_BIN" --config ml_engine/config.json --output-verdicts 2>> "${LOG_DIR}/ml_engine.log" | \
            "$SDN_CONTROL_BIN" --config sdncontrol/config.json 2>> "${LOG_DIR}/sdn_control.log" &
            
            echo $! > "$PIPELINE_PID"
        )
        
        sleep 3
        
        if ! ps -p "$(cat "$PIPELINE_PID")" > /dev/null 2>&1; then
            log_error "Pipeline failed to start"
            log_info "Check logs:"
            log_info "  L1: ${LOG_DIR}/l1_native.log"
            log_info "  L2: ${LOG_DIR}/ml_engine.log"
            log_info "  L3: ${LOG_DIR}/sdn_control.log"
            exit 1
        fi
        
        log_info "✓ Pipeline started (PID: $(cat "$PIPELINE_PID"))"
        
    else
        log_info "Standalone mode: l1_native → ml_engine (eBPF blocking)"
        
        # Start without SDN control
        (
            cd "$SCRIPT_DIR"
            "$L1_NATIVE_BIN" -i "$INTERFACE" --mode af_xdp 2>> "${LOG_DIR}/l1_native.log" | \
            "$ML_ENGINE_BIN" --config ml_engine/config.json 2>> "${LOG_DIR}/ml_engine.log" &
            
            echo $! > "$PIPELINE_PID"
        )
        
        sleep 3
        
        if ! ps -p "$(cat "$PIPELINE_PID")" > /dev/null 2>&1; then
            log_error "Pipeline failed to start"
            exit 1
        fi
        
        log_info "✓ Pipeline started (PID: $(cat "$PIPELINE_PID"))"
    fi
}

# Stop all components
stop_all() {
    log_step "Stopping Sentinel..."
    
    # Stop pipeline
    if [[ -f "$PIPELINE_PID" ]]; then
        local pid=$(cat "$PIPELINE_PID")
        if ps -p "$pid" > /dev/null 2>&1; then
            log_info "Stopping pipeline (PID: $pid)..."
            kill "$pid" 2>/dev/null || true
            sleep 2
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$PIPELINE_PID"
    fi
    
    # Stop proxy
    if [[ -f "$PROXY_PID" ]]; then
        local pid=$(cat "$PROXY_PID")
        if ps -p "$pid" > /dev/null 2>&1; then
            log_info "Stopping XDP proxy (PID: $pid)..."
            kill "$pid" 2>/dev/null || true
            sleep 1
        fi
        rm -f "$PROXY_PID"
    fi
    
    # Cleanup XDP
    if [[ -n "${INTERFACE:-}" ]]; then
        log_info "Cleaning up XDP from $INTERFACE..."
        ip link set dev "$INTERFACE" xdp off 2>/dev/null || true
    fi
    
    log_info "✓ Sentinel stopped"
}

# Status check
status() {
    log_step "Sentinel Status"
    
    local running=0
    
    if [[ -f "$PROXY_PID" ]] && ps -p "$(cat "$PROXY_PID")" > /dev/null 2>&1; then
        log_info "✓ XDP Proxy: RUNNING (PID: $(cat "$PROXY_PID"))"
        running=$((running + 1))
    else
        log_warn "✗ XDP Proxy: STOPPED"
    fi
    
    if [[ -f "$PIPELINE_PID" ]] && ps -p "$(cat "$PIPELINE_PID")" > /dev/null 2>&1; then
        log_info "✓ Pipeline: RUNNING (PID: $(cat "$PIPELINE_PID"))"
        running=$((running + 1))
    else
        log_warn "✗ Pipeline: STOPPED"
    fi
    
    if [[ $running -eq 0 ]]; then
        log_warn "System is not running"
        return 1
    else
        log_info "System is operational ($running components running)"
        return 0
    fi
}

# Show logs
show_logs() {
    local component=${1:-all}
    
    case $component in
        proxy)
            tail -f "${LOG_DIR}/proxy.log"
            ;;
        l1)
            tail -f "${LOG_DIR}/l1_native.log"
            ;;
        ml)
            tail -f "${LOG_DIR}/ml_engine.log"
            ;;
        sdn)
            tail -f "${LOG_DIR}/sdn_control.log"
            ;;
        all|*)
            tail -f "${LOG_DIR}"/*.log
            ;;
    esac
}

# Cleanup on exit
cleanup() {
    log_info "Cleaning up..."
    stop_all
}

# Main function
main() {
    local command=${1:-start}
    
    case $command in
        start)
            echo ""
            echo "╔════════════════════════════════════════════════════════╗"
            echo "║       Sentinel DDoS Detection System - Startup        ║"
            echo "╚════════════════════════════════════════════════════════╝"
            echo ""
            
            check_root
            load_config
            check_interface
            check_binaries
            check_dependencies
            setup_directories
            
            # Set up cleanup trap
            trap cleanup EXIT INT TERM
            
            start_proxy
            start_pipeline
            
            echo ""
            echo "╔════════════════════════════════════════════════════════╗"
            echo "║           Sentinel is now OPERATIONAL                  ║"
            echo "╚════════════════════════════════════════════════════════╝"
            echo ""
            log_info "Pipeline Architecture:"
            log_info "  L0: XDP Proxy      - Drops floods at NIC (<1μs)"
            log_info "  L1: l1_native      - Extracts 20 flow features"
            log_info "  L2: ml_engine      - ML inference (ONNX)"
            log_info "  L3: sdn_control    - SDN mitigation rules"
            echo ""
            log_info "Logs: ${LOG_DIR}/"
            log_info "View logs: ./start_sentinel.sh logs [proxy|l1|ml|sdn|all]"
            log_info "Status:    ./start_sentinel.sh status"
            log_info "Stop:      ./start_sentinel.sh stop"
            echo ""
            
            # Keep running and show logs
            log_info "Press Ctrl+C to stop..."
            tail -f "${LOG_DIR}"/*.log
            ;;
            
        stop)
            load_config
            stop_all
            ;;
            
        restart)
            load_config
            stop_all
            sleep 2
            "$0" start
            ;;
            
        status)
            load_config
            status
            ;;
            
        logs)
            show_logs "${2:-all}"
            ;;
            
        *)
            echo "Usage: $0 {start|stop|restart|status|logs [component]}"
            echo ""
            echo "Commands:"
            echo "  start    - Start the full Sentinel pipeline"
            echo "  stop     - Stop all components"
            echo "  restart  - Restart the system"
            echo "  status   - Check component status"
            echo "  logs     - View logs (all, proxy, l1, ml, sdn)"
            echo ""
            echo "Example:"
            echo "  sudo ./start_sentinel.sh start"
            echo "  sudo ./start_sentinel.sh status"
            echo "  ./start_sentinel.sh logs ml"
            exit 1
            ;;
    esac
}

main "$@"
