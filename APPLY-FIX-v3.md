# Apply Dragon GitHub Actions Fix v3

Replace these files in your GitHub repository with the versions in this package:

- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `scripts/resolve-go-deps.sh`

Then, from the repository root with the required Go toolchain and network access:

```bash
bash scripts/resolve-go-deps.sh
go test -mod=readonly -race -count=1 ./...
go vet -mod=readonly ./...
git add go.mod go.sum .github/workflows/ci.yml .github/workflows/release.yml scripts/resolve-go-deps.sh docs/GITHUB-ACTIONS-GO-SUM-FIX.md
git commit -m "Fix Interactsh module checksums in CI"
git push origin main
```

The resolver step must appear before `go test` in the Actions log. If absent,
the changed workflow has not been pushed to the branch/ref that triggered the run.
