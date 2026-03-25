.PHONY: build generate test clean

BINARY=narc

build: generate
	go build -o $(BINARY) ./cmd/narc

generate:
	-go generate ./internal/bpf/

test:
	go test ./...

clean:
	rm -f $(BINARY)
