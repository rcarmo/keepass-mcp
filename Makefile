.PHONY: all web web-check web-test build test check clean

BINARY := bin/keepass-mcp

all: web check build

web:
	cd web && bun install --frozen-lockfile && bun check && bun run build

web-check:
	cd web && bun check

web-test:
	cd web && bun test

build: web
	@mkdir -p bin
	go build -trimpath -o $(BINARY) ./cmd/keepass-mcp

test: web-check web-test
	CGO_ENABLED=1 go test -race ./...

check: web-check web-test
	go vet ./...
	CGO_ENABLED=1 go test -race ./...

clean:
	rm -rf bin/
