# Go dependency resolution

## Why the Action failed

The initial `go.sum` contained only checksums for the top-level Interactsh module. The Interactsh client imports additional ProjectDiscovery packages and an extensive set of transitive modules. GitHub Actions downloaded the top-level module, but `go test` then rejected the incomplete checksum file.

## Fix

Run this with the Go version specified by `go.mod` (Go 1.26.11 or later):

```bash
go mod tidy
go mod verify
git add go.mod go.sum
git commit -m "Resolve and record Go module checksums"
git push
```

`go mod tidy` resolves package imports, adds the required indirect module requirements where needed, and writes checksums to `go.sum`. `go mod verify` verifies downloaded module contents against the recorded hashes.

The CI and tagged-release workflows perform these two commands before testing and building. The workflows are a safety net; committing the generated `go.mod` and `go.sum` is still recommended for repeatable builds and dependency review.

## Local validation

```bash
go mod tidy
go mod verify
go test -race -count=1 ./...
go test -cover ./...
go vet ./...
```

Do not manually invent or copy checksum values. Let the Go module tooling retrieve and verify the exact versions from the module proxy or the configured trusted module source.
