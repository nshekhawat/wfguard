.PHONY: build test lint docs scan-self check clean

GO ?= go
BIN := bin/wfguard
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

build:
	$(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/wfguard

test:
	$(GO) test ./... -race -count=1

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	$(GO) vet ./...

# Regenerate the rule reference from rule metadata.
docs:
	$(GO) run ./cmd/wfguard rules --format markdown > docs/rules.md

# Scan this repository's own workflows and action.
scan-self: build
	./$(BIN) scan . --min-severity low

check: lint test docs
	git diff --exit-code docs/rules.md

clean:
	rm -rf bin/ dist/
