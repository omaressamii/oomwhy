.PHONY: build test vet fmt

build:
	go build -o oomwhy ./cmd/oomwhy

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .
