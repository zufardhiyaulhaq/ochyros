.PHONY: build build-static test lint proto
# `ochyros` builds with cgo; --pam (M3c-2) links system libpam, so the cgo build needs libpam
# headers at compile time: libpam0g-dev (Debian/Ubuntu) or pam-devel (RHEL/Fedora).
# `make build-static` (nocgo) does not need them.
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
