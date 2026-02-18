# Sentinel DDoS Detection System - Makefile
# Builds all components for Arch Linux

.PHONY: all l1_native ml_engine sdncontrol clean help validate install-deps

# Colors for output
GREEN := \033[0;32m
BLUE := \033[0;34m
RED := \033[0;31m
NC := \033[0m

# Directories
L1_NATIVE_DIR := l1_native
ML_ENGINE_DIR := ml_engine
SDN_CONTROL_DIR := sdncontrol

# Build directories
L1_NATIVE_BUILD := $(L1_NATIVE_DIR)/build
ML_ENGINE_BUILD := $(ML_ENGINE_DIR)/build
SDN_CONTROL_BUILD := $(SDN_CONTROL_DIR)/build

# Binaries
L1_DAEMON := $(L1_NATIVE_BUILD)/l1_daemon
ML_ENGINE_BIN := $(ML_ENGINE_BUILD)/ml_engine
SDN_CONTROL_BIN := $(SDN_CONTROL_BUILD)/sdn_control

# Default target
all: l1_native ml_engine sdncontrol
	@echo "$(GREEN)════════════════════════════════════════════════════$(NC)"
	@echo "$(GREEN)  All components built successfully!$(NC)"
	@echo "$(GREEN)════════════════════════════════════════════════════$(NC)"
	@echo ""
	@echo "Binaries:"
	@echo "  • $(L1_DAEMON)"
	@test -f "$(ML_ENGINE_BIN)" && echo "  • $(ML_ENGINE_BIN)" || true
	@echo "  • $(SDN_CONTROL_BIN)"
	@echo ""
	@echo "Next steps:"
	@echo "  make validate    - Run integration tests"
	@echo "  make help        - Show all targets"

# Build l1_native
l1_native: $(L1_DAEMON)

$(L1_DAEMON):
	@echo "$(BLUE)Building l1_native (C++ feature extraction)...$(NC)"
	@mkdir -p $(L1_NATIVE_BUILD)
	@cd $(L1_NATIVE_BUILD) && \
		cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo \
		      -DCMAKE_CXX_COMPILER=g++ \
		      .. && \
		cmake --build . -j$$(nproc)
	@echo "$(GREEN)✓ l1_native built$(NC)"

# Build ml_engine
ml_engine: $(ML_ENGINE_BIN)

$(ML_ENGINE_BIN):
	@echo "$(BLUE)Building ml_engine (C++ ML inference)...$(NC)"
	@if ! pkg-config --exists onnxruntime 2>/dev/null && [ ! -d "/usr/local/include/onnxruntime" ]; then \
		echo "$(RED)ERROR: onnxruntime not found!$(NC)"; \
		echo ""; \
		echo "Install with one of:"; \
		echo "  1. yay -S onnxruntime  (AUR - recommended)"; \
		echo "  2. pacman -S onnxruntime  (if in official repos)"; \
		echo "  3. make install-onnxruntime  (manual download)"; \
		echo ""; \
		echo "Or skip ml_engine: make l1_native sdncontrol"; \
		exit 1; \
	fi
	@mkdir -p $(ML_ENGINE_BUILD)
	@cd $(ML_ENGINE_BUILD) && \
		cmake -DCMAKE_BUILD_TYPE=Release \
		      -DCMAKE_CXX_COMPILER=g++ \
		      .. && \
		make -j$$(nproc)
	@echo "$(GREEN)✓ ml_engine built$(NC)"

# Build sdncontrol
sdncontrol: $(SDN_CONTROL_BIN)

$(SDN_CONTROL_BIN):
	@echo "$(BLUE)Building sdn_control (C++ SDN integration)...$(NC)"
	@mkdir -p $(SDN_CONTROL_BUILD)
	@cd $(SDN_CONTROL_BUILD) && \
		cmake -DCMAKE_BUILD_TYPE=Release \
		      -DCMAKE_CXX_COMPILER=g++ \
		      .. && \
		make -j$$(nproc)
	@echo "$(GREEN)✓ sdn_control built$(NC)"

# Manual ONNX Runtime installation
install-onnxruntime:
	@echo "$(BLUE)Installing ONNX Runtime manually...$(NC)"
	@if [ -d "/usr/local/include/onnxruntime" ]; then \
		echo "$(GREEN)ONNX Runtime already installed$(NC)"; \
		exit 0; \
	fi
	wget https://github.com/microsoft/onnxruntime/releases/download/v1.17.0/onnxruntime-linux-x64-1.17.0.tgz
	tar -xzf onnxruntime-linux-x64-1.17.0.tgz
	sudo cp -r onnxruntime-linux-x64-1.17.0/include/* /usr/local/include/
	sudo cp -r onnxruntime-linux-x64-1.17.0/lib/* /usr/local/lib/
	sudo ldconfig
	rm -rf onnxruntime-linux-x64-1.17.0.tgz onnxruntime-linux-x64-1.17.0
	@echo "$(GREEN)✓ ONNX Runtime installed$(NC)"

# Install system dependencies (Arch Linux)
install-deps:
	@echo "$(BLUE)Installing dependencies (Arch Linux)...$(NC)"
	sudo pacman -S --needed --noconfirm \
		base-devel cmake \
		curl libcurl-gnutls \
		python python-pip \
		bpf python-bcc \
		linux-headers
	@echo "$(GREEN)✓ System dependencies installed$(NC)"
	@echo ""
	@echo "For ONNX Runtime, run one of:"
	@echo "  yay -S onnxruntime"
	@echo "  make install-onnxruntime"

# Validate integration
validate:
	@echo "$(BLUE)Running integration validation...$(NC)"
	@./validate_integration.sh

# Clean build artifacts
clean:
	@echo "$(BLUE)Cleaning build artifacts...$(NC)"
	rm -rf $(L1_NATIVE_BUILD)
	rm -rf $(ML_ENGINE_BUILD)
	rm -rf $(SDN_CONTROL_BUILD)
	@echo "$(GREEN)✓ Clean complete$(NC)"

# Clean everything including downloads
distclean: clean
	@echo "$(BLUE)Deep cleaning...$(NC)"
	rm -rf *.tgz onnxruntime-*
	@echo "$(GREEN)✓ Deep clean complete$(NC)"

# Rebuild everything
rebuild: clean all

# Help
help:
	@echo "Sentinel DDoS Detection System - Build Targets"
	@echo ""
	@echo "Build targets:"
	@echo "  make              - Build all components (default)"
	@echo "  make l1_native    - Build only L1 feature extraction"
	@echo "  make ml_engine    - Build only L2 ML inference"
	@echo "  make sdncontrol   - Build only L3 SDN control"
	@echo ""
	@echo "Setup targets:"
	@echo "  make install-deps        - Install Arch Linux system dependencies"
	@echo "  make install-onnxruntime - Manually install ONNX Runtime"
	@echo ""
	@echo "Utility targets:"
	@echo "  make validate   - Run integration validation tests"
	@echo "  make clean      - Remove build artifacts"
	@echo "  make distclean  - Remove builds and downloads"
	@echo "  make rebuild    - Clean and rebuild everything"
	@echo "  make help       - Show this help"
	@echo ""
	@echo "Quick start (Arch Linux):"
	@echo "  1. make install-deps"
	@echo "  2. yay -S onnxruntime  (or: make install-onnxruntime)"
	@echo "  3. make"
	@echo "  4. make validate"
	@echo "  5. sudo ./start_sentinel.sh start"
