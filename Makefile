.PHONY: build test lint proto
build:
	go build -o bin/ochyros ./cmd/ochyros
	go build -o bin/ochctl ./cmd/ochctl
	go build -o bin/och ./cmd/och
test:
	go test -race ./...
lint:
	golangci-lint run ./...
proto:
	go run github.com/bufbuild/buf/cmd/buf@v1.47.2 generate
