#!/usr/bin/env bash
set -euo pipefail

# Resolve every package imported by Dragon (including Interactsh's transitive
# client/server dependencies), then download and verify the complete module
# build list before any readonly test or build command is executed.

export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
export GOSUMDB="${GOSUMDB:-sum.golang.org}"

printf '[Dragon] Go toolchain: '
go version
printf '[Dragon] Resolving module graph and generating go.sum...\n'
go mod tidy
printf '[Dragon] Downloading all modules in the build list...\n'
go mod download all
printf '[Dragon] Verifying downloaded module contents...\n'
go mod verify

for module in \
  github.com/google/uuid \
  github.com/projectdiscovery/asnmap \
  github.com/projectdiscovery/gologger \
  github.com/projectdiscovery/goflags \
  github.com/miekg/dns \
  github.com/emersion/go-smtp; do
  if ! grep -q "^${module} " go.sum; then
    echo "::error::go.sum is still missing ${module}; check GOPROXY/network access and the Interactsh dependency graph."
    exit 1
  fi
done

printf '[Dragon] Dependency graph resolved and verified.\n'
