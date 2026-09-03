.PHONY: build build-static test lint proto
build:
	CGO_ENABLED=1 go build -o bin/ochyros ./cmd/ochyros
	CGO_ENABLED=0 go build -o bin/ochctl ./cmd/ochctl
	CGO_ENABLED=0 go build -o bin/och ./cmd/och
build-static:
	CGO_ENABLED=0 go build -o bin/ochyros-static ./cmd/ochyros
test:
	go test -race ./...
lint:
	golangci-lint run ./...
proto:
	go run github.com/bufbuild/buf/cmd/buf@v1.47.2 generate
