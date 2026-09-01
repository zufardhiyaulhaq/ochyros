.PHONY: build test lint
build:
	go build -o bin/ochyros ./cmd/ochyros
test:
	go test -race ./...
lint:
	golangci-lint run ./...
