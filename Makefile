.PHONY: build generate test clean

BINARY=auditor

build: generate
	go build -o $(BINARY) ./cmd/auditor

generate:
	-go generate ./internal/bpf/

test:
	go test ./...

clean:
	rm -f $(BINARY)
