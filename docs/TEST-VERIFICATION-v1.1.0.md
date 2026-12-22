# Dragon v1.1.0 — Local Test Record

## Automated checks

The following commands completed successfully during development:

```text
gofmt -l ./cmd ./internal
# no files reported

go test -race -count=1 ./...
# ok ./cmd/dragon
# ok ./internal/dragon

go vet ./...
# no diagnostics

CGO_ENABLED=0 go build -trimpath -o dragon-test ./cmd/dragon
# build completed
```

CLI smoke checks:

- `dragon version` prints the embedded v1.1.0 banner.
- `dragon scan --help` exposes `--oast-domain` and optional `--oast-token`.
- The removed `--oast-listen` flag is rejected as unknown.
- The local mock suite validates reflected XSS + SSRF in one scan, Blind XSS callback correlation, Blind SSRF callback correlation, direct SSRF callback correlation, and unique per-input callback token mapping.

## Important environment limitation

The development runner has Go 1.23.2 and cannot reach the Go module proxy. The local compilation and automated tests therefore used a temporary API-compatible Interactsh test double. That temporary replacement and its source were removed from the deliverable; `go.mod` points to the official ProjectDiscovery Interactsh v1.4.1 module and requires Go 1.26.11.

The official SDK types and methods used by the adapter were checked against the published package documentation, but this environment could not download, compile against, or run a live test against the official SDK/server. The GitHub Actions workflows use the Go version declared in `go.mod` and should perform the real dependency build and test after the source is pushed. Do not interpret the local mock callback tests as a live Interactsh service test.
