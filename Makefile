GO        ?= go
GOFLAGS   ?= -mod=vendor
BIN_DIR   := bin
VERSION   ?= 0.1.0
LDFLAGS   := -X main.Version=$(VERSION)
BINS      := bitmask-root tunnel-manager
SBIN_DIR  ?= /usr/sbin
POLICY_DIR ?= /usr/share/polkit-1/actions
export GOFLAGS

.PHONY: all build build-linux build-darwin build-windows test test-race test-integration test-live test-live-container fmt vet vendor clean check install-root

all: build

build: build-linux build-darwin build-windows

build-linux:
	mkdir -p $(BIN_DIR)/linux-amd64
	for bin in $(BINS); do GOOS=linux GOARCH=amd64 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/linux-amd64/$$bin ./cmd/$$bin || exit 1; done

build-darwin:
	mkdir -p $(BIN_DIR)/darwin-amd64 $(BIN_DIR)/darwin-arm64 $(BIN_DIR)/darwin-universal
	for bin in $(BINS); do \
		GOOS=darwin GOARCH=amd64 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/darwin-amd64/$$bin ./cmd/$$bin || exit 1; \
		GOOS=darwin GOARCH=arm64 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/darwin-arm64/$$bin ./cmd/$$bin || exit 1; \
	done
	@if command -v lipo >/dev/null; then \
		for bin in $(BINS); do lipo -create $(BIN_DIR)/darwin-amd64/$$bin $(BIN_DIR)/darwin-arm64/$$bin -output $(BIN_DIR)/darwin-universal/$$bin || exit 1; done; \
	else \
		echo "lipo not found: skipping darwin universal binaries"; \
	fi

build-windows:
	mkdir -p $(BIN_DIR)/windows-amd64
	for bin in $(BINS); do GOOS=windows GOARCH=amd64 $(GO) build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/windows-amd64/$$bin.exe ./cmd/$$bin || exit 1; done

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

test-integration:
	$(GO) test -count=1 ./test/...

test-live:
	$(GO) test -count=1 -v ./test/live/...

test-live-container:
	packaging/linux/live-test-container.sh

# installs the privileged helper and its polkit policy so the
# unprivileged tunnel-manager flow works; run with sudo:
#
#   sudo make install-root
install-root: build-linux
	install -m 755 $(BIN_DIR)/linux-amd64/bitmask-root $(SBIN_DIR)/bitmask-root
	install -m 644 packaging/linux/se.leap.bitmask.policy $(POLICY_DIR)/

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

vendor:
	GOFLAGS=-mod=mod $(GO) mod tidy
	GOFLAGS=-mod=mod $(GO) mod vendor

check: fmt vet test

clean:
	rm -rf $(BIN_DIR)
