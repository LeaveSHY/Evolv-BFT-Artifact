.PHONY: all build build-tools build-all test test-short clean install run run-single run-local run-multi run-sim fmt vet lint proto benchmark help

# Build variables
ifeq ($(OS),Windows_NT)
EXE=.exe
PYTHON ?= python
else
PYTHON ?= python3
endif
BINARY_NAME=evolvbft$(EXE)
SRC_DIR=src
BUILD_DIR=build

all: build

build:
	@echo "Building Evolv-BFT..."
	@mkdir -p $(BUILD_DIR)
	@cd $(SRC_DIR) && go build -o ../$(BUILD_DIR)/$(BINARY_NAME) ./cmd/evolvbft

build-tools:
	@echo "Building prototype tools..."
	@mkdir -p $(BUILD_DIR)
	@cd $(SRC_DIR) && go build -o ../$(BUILD_DIR)/evolvbft-genesis$(EXE) ./cmd/evolvbft-genesis
	@cd $(SRC_DIR) && go build -o ../$(BUILD_DIR)/evolvbft-loadgen$(EXE) ./cmd/loadgen

build-all: build build-tools

test:
	@echo "Running tests..."
	@cd $(SRC_DIR) && go test -v ./...

test-short:
	@echo "Running short prototype tests..."
	@cd $(SRC_DIR) && go test ./... -short -count=1

clean:
	@echo "Cleaning..."
	@rm -rf $(BUILD_DIR)
	@cd $(SRC_DIR) && go clean

install:
	@echo "Installing dependencies..."
	@cd $(SRC_DIR) && go mod download

run: build
	@echo "Pass node arguments with ARGS=... or use 'make run-local'."
	@$(BUILD_DIR)/$(BINARY_NAME) $(ARGS)

run-single:
	@echo "Running Evolv-BFT (single node)..."
	@$(MAKE) run ARGS="--id=0 --port=8080 --http=9000 --total-nodes=1 --initial-validators=1 --instances=1 --experiment-mode --loopback-only"

run-local:
	@$(PYTHON) deploy/run_local_cluster.py $(ARGS)

run-multi:
	@$(MAKE) run-local ARGS="$(ARGS)"

run-sim:
	@cd $(SRC_DIR) && go run ./cmd/evolvbft-sim

fmt:
	@echo "Formatting code..."
	@cd $(SRC_DIR) && go fmt ./...

vet:
	@echo "Running go vet..."
	@cd $(SRC_DIR) && go vet ./...

lint: vet
	@echo "Linting..."

proto:
	@echo "Generating Go message bindings in $(BUILD_DIR)/proto..."
	@mkdir -p "$(BUILD_DIR)/proto"
	@protoc -I $(SRC_DIR) --go_out="$(BUILD_DIR)/proto" --go_opt=paths=source_relative $(SRC_DIR)/evolvbft/adaptive/proto/sfac.proto $(SRC_DIR)/evolvbft/network/proto/consensus.proto

benchmark:
	@echo "Running Go microbenchmarks..."
	@cd $(SRC_DIR) && go test -run "^$$" -bench=. -benchmem ./...

help:
	@echo "Available targets:"
	@echo "  build        - Build the Evolv-BFT binary"
	@echo "  build-tools  - Build genesis and loadgen tools"
	@echo "  build-all    - Build the prototype and tools"
	@echo "  test         - Run tests"
	@echo "  test-short   - Run the short prototype test suite"
	@echo "  clean        - Clean build artifacts"
	@echo "  install      - Install dependencies"
	@echo "  run          - Run Evolv-BFT"
	@echo "  run-single   - Run Evolv-BFT with single node"
	@echo "  run-local    - Run the loopback multi-node prototype"
	@echo "  run-multi    - Alias for run-local"
	@echo "  run-sim      - Run the lightweight simulation entrypoint"
	@echo "  fmt          - Format code"
	@echo "  vet          - Run go vet"
	@echo "  lint         - Lint code"
	@echo "  proto        - Generate message bindings in build/proto (requires protoc and protoc-gen-go)"
	@echo "  benchmark    - Run Go microbenchmarks"
