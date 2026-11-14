BIN := silmap

.PHONY: build test vet fmt live clean

# Default build: pure Go, offline analysis only. Works anywhere, no cgo.
build:
	go build -o $(BIN) ./cmd/silmap

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

# Live-capture build. Linux only: requires libpcap and a cgo toolchain. On
# Linux with CGO enabled the live_linux.go backend is compiled in.
live:
	CGO_ENABLED=1 go build -o $(BIN) ./cmd/silmap

clean:
	rm -f $(BIN) $(BIN).exe
