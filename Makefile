VERSION ?= v0.1.0
BIN_DIR ?= bin

.PHONY: run build test bench demo clean

run:
	go run ./cmd/sigquorum

demo:
	go run ./cmd/sigquorum --headless --scenario byzantine-forgery

build:
	mkdir -p $(BIN_DIR)
	go build -ldflags "-X main.version=$(VERSION)" -o $(BIN_DIR)/sigquorum ./cmd/sigquorum

test:
	go vet ./...
	go test -race -v ./...

bench:
	go test -bench=. -benchmem ./...

clean:
	rm -rf $(BIN_DIR) dist build coverage.txt
