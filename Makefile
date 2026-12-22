APP=dragon
VERSION?=1.1.0
COMMIT?=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILT_AT?=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS=-s -w -X main.version=$(VERSION) -X github.com/Th3BlackHol3/dragon/internal/dragon.Version=$(VERSION) -X main.commit=$(COMMIT) -X main.builtAt=$(BUILT_AT)

.PHONY: deps test vet build release clean

# Resolve the complete dependency graph and verify downloaded module content.
# This also generates any missing go.sum entries required by Interactsh.
deps:
	go mod tidy
	go mod verify

test: deps
	go test -race -count=1 ./...

vet: deps
	go vet ./...

build: deps
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(APP) ./cmd/dragon

release: deps
	mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-linux-amd64 ./cmd/dragon
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-linux-arm64 ./cmd/dragon
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-windows-amd64.exe ./cmd/dragon
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-darwin-amd64 ./cmd/dragon
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/dragon-darwin-arm64 ./cmd/dragon
	(cd dist && sha256sum dragon-* > SHA256SUMS.txt)

clean:
	rm -rf dist
