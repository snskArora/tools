.PHONY: test build

test:
	gofmt -l . | (! grep .)
	go vet ./...
	go test ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o dist/iam-reconciler .
