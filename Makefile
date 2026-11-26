GO ?= $(shell command -v go 2>/dev/null || echo /usr/bin/go)
NPM ?= npm
BIN := bin/agw
STATIC_DIR := internal/server/static

.PHONY: all build build-web sync-static vet test-go test-web test-privacy test-browser test-security test clean

all: build

build-web:
	cd web && $(NPM) run typecheck && $(NPM) run build

sync-static: build-web
	find $(STATIC_DIR) -mindepth 1 ! -name '.gitkeep' -delete
	cp -r web/dist/* $(STATIC_DIR)/

build: sync-static
	mkdir -p bin
	$(GO) build -o $(BIN) ./cmd/agw

vet:
	$(GO) vet ./...

test-go:
	$(GO) test -race -v ./...

test-web:
	cd web && $(NPM) run typecheck

test-privacy:
	bash scripts/test-privacy-scan.sh && bash scripts/privacy-scan.sh

test-browser: build
	cd web && $(NPM) run test:browser

test-security: sync-static
	$(GO) test -race -v ./tests/security/...

test: vet test-go test-web test-privacy

clean:
	rm -rf bin web/dist
	find $(STATIC_DIR) -mindepth 1 ! -name '.gitkeep' -delete
