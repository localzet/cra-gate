.PHONY: build test fmt

build:
	go build -o bin/cra ./cmd/cra

test:
	go test ./...

fmt:
	gofmt -w ./cmd ./internal
