VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
OUT_DIR ?= ./bin

LDFLAGS := -s -w \
	-X github.com/obrdx/OProto/internal/app.Version=$(VERSION) \
	-X github.com/obrdx/OProto/internal/app.Commit=$(COMMIT) \
	-X github.com/obrdx/OProto/internal/app.BuildDate=$(DATE)

.PHONY: build build-all test test-race vet clean

build:
	@mkdir -p $(OUT_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT_DIR)/oproto ./cmd/oproto

build-all: build
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT_DIR)/oproto-client ./cmd/oproto-client
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT_DIR)/oproto-server ./cmd/oproto-server
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT_DIR)/oproto-keygen ./cmd/oproto-keygen

vet:
	go vet ./...

test:
	go test ./...

test-race:
	go test -race ./...

clean:
	rm -rf $(OUT_DIR)
