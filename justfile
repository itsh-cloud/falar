build:
    go build -o dist/falar ./cmd/falar

test:
    go test ./...

vet:
    go vet ./...

lint:
    golangci-lint run
