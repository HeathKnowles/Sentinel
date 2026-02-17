#!/bin/bash
##############################################################################
# Sentinel - Build All Components (Arch Linux)
##############################################################################

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() {
    echo -e "${GREEN}[INFO]${NC} $*"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $*"
}

log_step() {
    echo -e "${BLUE}[BUILD]${NC} $*"
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo ""
echo "╔════════════════════════════════════════════════════════╗"
echo "║         Sentinel - Build All Components               ║"
echo "║              Arch Linux Edition                        ║"
echo "╚════════════════════════════════════════════════════════╝"
echo ""

# Check for build dependencies
log_step "Checking build dependencies..."

MISSING_DEPS=()

if ! command -v cmake &> /dev/null; then
    MISSING_DEPS+=("cmake")
fi

if ! command -v g++ &> /dev/null && ! command -v clang++ &> /dev/null; then
    MISSING_DEPS+=("gcc or clang")
fi

if ! pkg-config --exists libcurl; then
    MISSING_DEPS+=("curl (libcurl)")
fi

if [ ${#MISSING_DEPS[@]} -gt 0 ]; then
    log_error "Missing dependencies: ${MISSING_DEPS[*]}"
    echo ""
    echo "Install with:"
    echo "  sudo pacman -S base-devel cmake curl"
    echo ""
    echo "Optional (recommended):"
    echo "  sudo pacman -S libbpf       # For eBPF support"
    echo "  yay -S onnxruntime          # For ML inference (AUR)"
    echo ""
    exit 1
fi

log_info "✓ Build dependencies available"

# Build l1_native
log_step "Building l1_native (C++ feature extraction)..."
cd "$SCRIPT_DIR/l1_native"

if [ -d "build" ]; then
    log_info "Cleaning previous build..."
    rm -rf build
fi

mkdir -p build
cd build

log_info "Running CMake..."
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER=g++ \
      .. || {
    log_error "CMake configuration failed for l1_native"
    exit 1
}

log_info "Compiling..."
cmake --build . -j$(nproc) || {
    log_error "Build failed for l1_native"
    exit 1
}

if [ -f "l1_daemon" ]; then
    log_info "✓ l1_native built successfully: $(pwd)/l1_daemon"
else
    log_error "l1_daemon binary not created"
    exit 1
fi

cd "$SCRIPT_DIR"

# Build ml_engine
log_step "Building ml_engine (C++ ML inference)..."
cd "$SCRIPT_DIR/ml_engine"

# Check for onnxruntime
if ! pkg-config --exists onnxruntime 2>/dev/null && [ ! -d "/usr/local/include/onnxruntime" ]; then
    log_error "onnxruntime not found!"
    echo ""
    echo "ONNX Runtime is required for ml_engine. Install with:"
    echo ""
    echo "Option 1 (AUR - recommended for Arch):"
    echo "  yay -S onnxruntime"
    echo ""
    echo "Option 2 (Manual):"
    echo "  wget https://github.com/microsoft/onnxruntime/releases/download/v1.17.0/onnxruntime-linux-x64-1.17.0.tgz"
    echo "  tar -xzf onnxruntime-linux-x64-1.17.0.tgz"
    echo "  sudo cp -r onnxruntime-linux-x64-1.17.0/include/* /usr/local/include/"
    echo "  sudo cp -r onnxruntime-linux-x64-1.17.0/lib/* /usr/local/lib/"
    echo "  sudo ldconfig"
    echo ""
    read -p "Skip ml_engine build? [y/N] " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
    log_info "Skipping ml_engine build..."
    cd "$SCRIPT_DIR"
else
    if [ -d "build" ]; then
        log_info "Cleaning previous build..."
        rm -rf build
    fi

    mkdir -p build
    cd build

    log_info "Running CMake..."
    cmake -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_CXX_COMPILER=g++ \
          .. || {
        log_error "CMake configuration failed for ml_engine"
        exit 1
    }

    log_info "Compiling..."
    make -j$(nproc) || {
        log_error "Build failed for ml_engine"
        exit 1
    }

    if [ -f "ml_engine" ]; then
        log_info "✓ ml_engine built successfully: $(pwd)/ml_engine"
    else
        log_error "ml_engine binary not created"
        exit 1
    fi

    cd "$SCRIPT_DIR"
fi

# Build sdn_control
log_step "Building sdn_control (C++ SDN integration)..."
cd "$SCRIPT_DIR/sdncontrol"

if [ -d "build" ]; then
    log_info "Cleaning previous build..."
    rm -rf build
fi

mkdir -p build
cd build

log_info "Running CMake..."
cmake -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_COMPILER=g++ \
      .. || {
    log_error "CMake configuration failed for sdn_control"
    exit 1
}

log_info "Compiling..."
make -j$(nproc) || {
    log_error "Build failed for sdn_control"
    exit 1
}

if [ -f "sdn_control" ]; then
    log_info "✓ sdn_control built successfully: $(pwd)/sdn_control"
else
    log_error "sdn_control binary not created"
    exit 1
fi

cd "$SCRIPT_DIR"

# Summary
echo ""
echo "╔════════════════════════════════════════════════════════╗"
echo "║              Build Complete!                           ║"
echo "╚════════════════════════════════════════════════════════╝"
echo ""
log_info "Binaries created:"
echo "  • l1_native/build/l1_daemon"
[ -f "ml_engine/build/ml_engine" ] && echo "  • ml_engine/build/ml_engine"
echo "  • sdncontrol/build/sdn_control"
echo ""
log_info "Next steps:"
echo "  1. Validate:  ./validate_integration.sh"
echo "  2. Configure: vim sentinel_config.json"
echo "  3. Start:     sudo ./start_sentinel.sh start"
echo ""
