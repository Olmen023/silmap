BIN := silmap

# Stamp the binary with the git version (tag/commit, -dirty if uncommitted), so
# `silmap -version` and the report metadata identify the exact build.
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION)

.PHONY: build test vet fmt cover fuzz live demo clean

# Default build: pure Go, offline analysis only. Works anywhere, no cgo.
build:
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/silmap

test:
	go test ./...

# Per-package coverage summary.
cover:
	go test -cover ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

# Fuzz the parsers (they process untrusted network data) for panics. Bounded by
# default; raise -fuzztime to search harder.
fuzz:
	go test ./internal/sensor/protocols/ -run '^$$' -fuzz FuzzParsers -fuzztime 30s

# Live-capture build. Linux only: requires libpcap and a cgo toolchain. On
# Linux with CGO enabled the live_linux.go backend is compiled in.
live:
	CGO_ENABLED=1 go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/silmap

# Generate a synthetic demo capture and show the full inventory + summary.
# Nothing touches the wire; the capture is reproduced on the fly, never stored.
demo: build
	go run ./cmd/gendemo testdata/demo.pcap
	./$(BIN) -roe configs/roe.example.json -pcap testdata/demo.pcap -iface eth0 -summary

clean:
	rm -f $(BIN) $(BIN).exe testdata/demo.pcap
