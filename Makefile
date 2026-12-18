BINARY := proxydoc
CMD := ./cmd/proxydoc
VERSION := 0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test test-race vet clean demo-snapshot

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(CMD)

test:
	go test -cover ./...

test-race:
	go test -race -cover ./...

vet:
	go vet ./...

clean:
	rm -rf bin dist coverage.out

demo-snapshot: build
	./bin/$(BINARY) --no-color
