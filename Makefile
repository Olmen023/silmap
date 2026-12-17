BIN := silmap

# Stamp the binary with the git version (tag/commit, -dirty if uncommitted), so
# `silmap -version` and the report metadata identify the exact build.
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION)

.PHONY: build test vet fmt fmtcheck cover fuzz bench lint live demo readme-example check clean

# Run the pure-Go verification gates locally (CI runs these and more, see
# .github/workflows/ci.yml): gofmt cleanliness, go vet, the full test suite
# and a build. The race detector is
# not included because it needs cgo/a C toolchain; run `go test -race ./...` on
# a cgo-capable machine for that.
check: fmtcheck vet test build
	@echo "check: ok"

# Fail if any file is not gofmt-clean (unlike fmt, which rewrites in place).
fmtcheck:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "These files are not gofmt-clean:"; echo "$$unformatted"; exit 1; \
	fi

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

# Static analysis beyond vet (staticcheck). Kept out of `check` so the default
# verification works without network-installed tools; if staticcheck is not on
# PATH, print how to install it and fail.
lint:
	@if ! command -v staticcheck >/dev/null 2>&1; then \
		echo "staticcheck not found on PATH. Install it with:"; \
		echo "  go install honnef.co/go/tools/cmd/staticcheck@latest"; \
		exit 1; \
	fi
	staticcheck ./...

# Fuzz the parsers (they process untrusted network data) for panics. Each
# per-protocol Fuzz* target runs in turn, seeded with valid frames, then the
# whole frames-to-report pipeline; raise FUZZTIME to search harder.
FUZZTIME ?= 10s

fuzz:
	@for t in ARP MDNS LLMNR NBTNS DHCP Browser SSDP WSD LLDP CDP HSRP VRRP STP OSPF EIGRP MNDP RIP DTP VTP NDP DHCPv6 RIPng MLD; do \
		echo "=== Fuzz$$t ($(FUZZTIME)) ==="; \
		go test ./internal/sensor/protocols/ -run '^$$' -fuzz "^Fuzz$$t$$" -fuzztime $(FUZZTIME) || exit 1; \
	done
	@echo "=== FuzzCaptureToReport ($(FUZZTIME)) ==="
	go test ./internal/e2e/ -run '^$$' -fuzz '^FuzzCaptureToReport$$' -fuzztime $(FUZZTIME)

# Benchmarks: per-parser cost (BenchmarkParse) and the offline pipeline on a
# 20,000-frame synthetic capture generated at run time (BenchmarkPipeline,
# Memory and SQLite stores; seconds per iteration, skipped with -short). No
# test runs (-run '^$'); pass e.g. -benchtime=1x by hand for a quicker pass.
bench:
	go test -run '^$$' -bench . -benchmem ./internal/sensor/protocols/ ./internal/e2e/

# Live-capture build on Linux: requires libpcap and a cgo toolchain; with CGO
# enabled the live_pcap.go backend is compiled in. On Windows build with
# `go build -tags npcap` instead (pure Go, loading Npcap's wpcap.dll at run time).
live:
	CGO_ENABLED=1 go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/silmap

# Generate a synthetic demo capture and show the full inventory + summary.
# Nothing touches the wire; the capture is reproduced on the fly, never stored.
demo: build
	go run ./cmd/gendemo testdata/demo.pcap
	./$(BIN) -roe configs/roe.example.json -pcap testdata/demo.pcap -iface eth0 -summary

# Print the README "## Example output" block, regenerated from the current code:
# the demo report on stdout, without the timestamped "  Observed:" line, ready to
# paste between that section's fences. TestReadmeExampleOutput (cmd/silmap)
# fails when the README block drifts from this output.
readme-example: build
	@tmp=$$(mktemp -d) && \
	go run ./cmd/gendemo $$tmp/demo.pcap >/dev/null && \
	./$(BIN) -roe configs/roe.example.json -pcap $$tmp/demo.pcap -iface eth0 -out $$tmp -summary >$$tmp/out \
		|| { rc=$$?; rm -rf $$tmp; exit $$rc; }; \
	grep -v '^  Observed: ' $$tmp/out; \
	rm -rf $$tmp

clean:
	rm -f $(BIN) $(BIN).exe testdata/demo.pcap
