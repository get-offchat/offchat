.PHONY: all build test lint vectors e2e check

all: check build

build:
	go build -trimpath -o bin/offchat ./cmd/offchat

test:
	go test -race ./...
	node --test 'web/test/*.test.mjs'

lint:
	golangci-lint run ./...
	golangci-lint fmt --diff ./...

# Regenerate protocol/vectors after a change to the byte-level rules (see protocol/README.md).
vectors:
	go run ./internal/protocol/vectorsgen -out protocol/vectors

e2e:
	cd e2e && npm ci --no-fund --no-audit && npx playwright test

check: lint test
