GO ?= $(shell command -v go 2>/dev/null || echo /usr/bin/go)
NPM ?= npm
BIN := bin/agw
STATIC_DIR := internal/server/static
GO_TEST_FLAGS ?= -race

.PHONY: all build build-web sync-static fmt-check vet test-go test-web test-shell test-privacy test-browser test-security test clean

all: build

build-web:
	cd web && $(NPM) run typecheck && $(NPM) run build

sync-static: build-web
	find $(STATIC_DIR) -mindepth 1 ! -name '.gitkeep' -delete
	cp -r web/dist/* $(STATIC_DIR)/

build: sync-static
	mkdir -p bin
	$(GO) build -o $(BIN) ./cmd/agw

fmt-check:
	@unformatted=$$(gofmt -l cmd internal tests); \
	if [ -n "$$unformatted" ]; then \
		printf 'unformatted Go files:\n%s\n' "$$unformatted" >&2; \
		exit 1; \
	fi

vet: fmt-check
	$(GO) vet ./...

test-go:
	$(GO) test $(GO_TEST_FLAGS) ./...

test-web:
	cd web && $(NPM) run typecheck

test-shell:
	bash -n scripts/privacy-scan.sh scripts/test-privacy-scan.sh
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -S warning scripts/privacy-scan.sh scripts/test-privacy-scan.sh; \
	else \
		echo "shellcheck not installed" >&2; \
		exit 1; \
	fi

test-privacy: test-shell
	bash scripts/test-privacy-scan.sh && bash scripts/privacy-scan.sh

test-browser: build
	cd web && $(NPM) run test:browser

test-security: sync-static
	$(GO) test $(GO_TEST_FLAGS) ./tests/security/...

test: vet test-go test-web test-privacy

clean:
	rm -rf bin web/dist
	find $(STATIC_DIR) -mindepth 1 ! -name '.gitkeep' -delete
