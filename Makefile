APP=dragon
VERSION?=1.0.1
COMMIT?=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILT_AT?=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS=-s -w -X main.version=$(VERSION) -X github.com/Th3BlackHol3/dragon/internal/dragon.Version=$(VERSION) -X main.commit=$(COMMIT) -X main.builtAt=$(BUILT_AT)

.PHONY: test vet build release clean

test:
	go test -race ./...

vet:
	go vet ./...

build:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(APP) ./cmd/dragon

release:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-linux-amd64 ./cmd/dragon
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-linux-arm64 ./cmd/dragon
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-windows-amd64.exe ./cmd/dragon
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-darwin-amd64 ./cmd/dragon
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-darwin-arm64 ./cmd/dragon
	(cd dist && sha256sum dragon-* > SHA256SUMS.txt)

clean:
	rm -rf dist
