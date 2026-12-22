# Fixing the Interactsh `go.sum` failure

The reported error means the committed `go.sum` does not contain checksums for
Interactsh v1.4.1's transitive dependency graph. Resolve the graph before tests
and commit the resulting `go.mod` and `go.sum`.

## Required local steps

Use the Go toolchain version declared in `go.mod`, with network access to the
configured Go module proxy and checksum database:

```bash
bash scripts/resolve-go-deps.sh
go test -mod=readonly -race -count=1 ./...
go vet -mod=readonly ./...
git status --short
git add go.mod go.sum
git commit -m "Resolve Interactsh transitive module checksums"
git push origin main
```

Do not hand-write checksum values. The Go command obtains and verifies them
against the module proxy and checksum database.

Both CI and release workflows run the resolver before readonly test/build
commands. If the resolver step fails, inspect its output for proxy/DNS,
authentication, TLS, or toolchain errors.
