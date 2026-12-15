.PHONY: build test vet clean

BINARY := nodeguard

build:
	go build -o $(BINARY) .

test:
	go test -race -v -count=1 -timeout 120s ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY)
