# Contributing to Dragon

Thank you for considering a contribution.

## Before opening an issue

- Check existing issues and discussions for duplicates.
- Do not include real customer domains, IP addresses, credentials, session cookies, private payload files, or scan reports.
- For a suspected security vulnerability in Dragon, follow `SECURITY.md` instead of opening a public issue.

## Development setup

- Install Go 1.23 or later.
- Fork and clone the repository.
- Create a focused branch for your change.

Run the checks before submitting:

```bash
gofmt -w ./cmd ./internal
go test -race ./...
go test -cover ./...
go vet ./...
```

## Pull request expectations

- Explain the problem and the behavior change.
- Keep changes focused and update relevant documentation.
- Add unit tests for parsing, validation, and request construction.
- Add integration tests using local `httptest` servers for scanner behavior.
- Never add tests that send traffic to external systems.
- Preserve authorization, target scope, DNS/IP checks, redirect checks, rate limits, timeouts, and request budgets.
- Do not add automatic WAF evasion, stealth features, or destructive test behavior.
- Do not add real-world client payloads, credentials, or target data.

## Code style

Follow standard Go formatting and idioms. Prefer the standard library unless a dependency provides a clear benefit and has been reviewed for maintenance, license, and security posture.

## License

By submitting a contribution, you agree that it may be distributed under the repository's MIT License.
