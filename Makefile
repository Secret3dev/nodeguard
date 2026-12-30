.PHONY: build build-rl-auth test vet clean

BINARY := nodeguard
RL_AUTH_BINARY := rl-auth

build:
	go build -o $(BINARY) .

build-rl-auth:
	go build -o $(RL_AUTH_BINARY) ./cmd/rl-auth

test:
	go test -race -v -count=1 -timeout 120s ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY) $(RL_AUTH_BINARY)
