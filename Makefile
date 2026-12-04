.PHONY: build test lint check

build:
	go build -o bin/gateway ./cmd/gateway

test:
	go test -race ./...

lint:
	golangci-lint run ./...

check: lint test build
