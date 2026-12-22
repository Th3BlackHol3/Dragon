#!/usr/bin/env bash
set -euo pipefail

# Dragon uses both Interactsh packages directly. Resolve each package at the
# pinned release first so Go records the complete transitive module graph and
# checksums in go.mod/go.sum before tests/builds run.
INTERACTSH_VERSION="v1.4.1"

echo "[Dragon] Resolving Interactsh client dependencies (${INTERACTSH_VERSION})..."
go get "github.com/projectdiscovery/interactsh/pkg/client@${INTERACTSH_VERSION}"

echo "[Dragon] Resolving Interactsh interaction model dependencies (${INTERACTSH_VERSION})..."
go get "github.com/projectdiscovery/interactsh/pkg/server@${INTERACTSH_VERSION}"

echo "[Dragon] Tidying and verifying module graph..."
go mod tidy
go mod verify

echo "[Dragon] Go dependencies are ready."
