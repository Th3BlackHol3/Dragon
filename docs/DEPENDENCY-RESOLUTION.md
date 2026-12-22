# Go dependency resolution (Dragon v1.1.0)

Dragon imports both `github.com/projectdiscovery/interactsh/pkg/client` and
`github.com/projectdiscovery/interactsh/pkg/server` at Interactsh `v1.4.1`.
The SDK package graph has transitive modules beyond the two top-level checksum
lines that may be present in an initial checkout. Running `go test` immediately
with an incomplete `go.sum` can therefore fail with `missing go.sum entry`.

## One-time setup after checkout

Use the Go version declared in `go.mod`, then run:

```bash
bash scripts/resolve-go-deps.sh
# or: make deps

go test -mod=readonly -race -count=1 ./...
go vet -mod=readonly ./...
```

The resolver intentionally runs `go get` for the exact Interactsh package
paths and version used by Dragon, then `go mod tidy` and `go mod verify`.
This populates `go.sum` with the checksums required by the actual imported
packages. Commit both `go.mod` and `go.sum` after running it locally:

```bash
git add go.mod go.sum
git commit -m "Resolve Interactsh transitive dependencies"
```

## GitHub Actions

Both CI and tagged-release workflows run the same resolver script before tests
and builds. Tests and vet then use `-mod=readonly`, so they cannot silently
change the dependency graph. If the resolver adds or upgrades module entries,
review and commit the resulting `go.mod` and `go.sum` changes to the repository.

## Network/proxy requirements

The initial resolution requires access to the configured Go module proxy and
checksum database (by default `proxy.golang.org` and `sum.golang.org`). For a
corporate environment, configure `GOPROXY` and `GOSUMDB` according to your
organization's approved Go module mirror. Do not fabricate checksum lines or
copy checksum values from untrusted sources.
