# Dragon by Th3BlackHol3

<p align="center">
  <img src="https://github.com/Th3BlackHol3/Dragon/blob/main/Dragon%20by%20Th3BlackHol3.png">
</p>

### Go-based Web Input Security Testing Framework

[![Release](https://img.shields.io/github/v/release/Th3BlackHol3/dragon?display_name=tag)](https://github.com/Th3BlackHol3/dragon/releases)
[![CI](https://github.com/Th3BlackHol3/dragon/actions/workflows/ci.yml/badge.svg)](https://github.com/Th3BlackHol3/dragon/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](#downloads)

<div align="center">

```text
▄▄▄▄  ▄▄▄▄   ▄▄▄   ▄▄▄▄  ▄▄▄  ▄▄  ▄▄
██▀██ ██▀██ ▄█▀█▄ ▄█▀▀▀ ▄█▀██ ███▄██
▓▓ ▓▓ ▓▓▀█▄ ▓▓▀▒▒ ▓▓ ▀▒ ▓▓ ▓▓ ▓▓ ▀▓▓
▀▀▀▀  ▀▀ ▀▀ ▀▀ ▀▀ ▀▀▀▀▀  ▀▀▀  ▀▀  ▀▀
Dragon v1.0.1 | Developed by Th3BlackHol3
```

**Dragon** is a modular command-line tool for authorized web input security assessments. It helps security testers identify potentially interesting input points and assess reflected XSS indicators, SSRF behavior, blind HTTP callbacks, and user-defined command-injection test cases.

Dragon is written in Go and is distributed as a **single self-contained executable per supported OS/architecture**. The project emphasizes strict target scope, explicit authorization, conservative request controls, evidence capture, and clear reporting.

[Downloads](#downloads) · [Quick start](#quick-start) · [GitHub upload guide](GITHUB_UPLOAD.md) · [Features](#features) · [Documentation](#documentation) · [Security](#security-and-responsible-use)

</div>

---

## Important: authorized testing only

Dragon is intended for systems that you own or are explicitly authorized to assess. You are responsible for obtaining permission and complying with applicable laws, contracts, and engagement rules.

Every scan requires both:

- `--authorized` — an explicit command-line acknowledgement that you have permission.
- `--allow-domain` — one or more hostnames that define the permitted target scope.

Dragon validates seed URLs, discovered URLs, and redirect destinations against the allowlist. Private, loopback, link-local, and other non-public IP destinations are blocked by default. Internal targets require the deliberate `--allow-private-targets` option.

**Do not use Dragon against third-party systems without permission.** Stop a test immediately if it causes instability or unexpected impact.

## Features

| Area | Capability | Notes |
|---|---|---|
| Target input | Single URL, URL list, or domain | Domain input can trigger discovery tools. |
| URL discovery | ProjectDiscovery Katana and URLFinder | Optional external executables; not bundled into Dragon. |
| XSS | Reflected input checks | Reflection is an indicator, not proof of JavaScript execution. |
| Blind XSS | Out-of-band HTTP callback correlation | Requires an approved user-supplied callback template. |
| SSRF | Input reflection and callback observation | Reflection alone does not prove server-side request forgery. |
| Blind SSRF | Out-of-band HTTP callback correlation | Requires a callback endpoint reachable by the target. |
| Command injection | User-supplied, callback-oriented test templates | Dragon never executes shell commands locally and does not generate command payloads. |
| Input surfaces | Query values, common static HTML form fields, selected header values, body templates | JSON/XML/text bodies use a user-provided `{{FUZZ}}` template. |
| WAF observation | Filter/block response recording | Compatibility observation only; no automated WAF bypass or evasion. |
| Traffic controls | Worker limit, per-host pacing, timeout, retries, request budget | Conservative bounded defaults and maximums. |
| Network safety | Scope-aware redirects and DNS/IP checks | Private target access is opt-in. |
| Evidence | Structured audit log and bounded response excerpts | Avoid placing secrets in test data or reports. |
| Reports | JSON, HTML, SARIF, JSONL audit | Reports include scan metadata and evidence. |
| Configuration | JSON config file and CLI flags | Explicit CLI flags override config values. |
| Packaging | Static Go builds | One Dragon executable per OS/architecture. |

## Capability boundaries

Dragon v1.0.1 is a conservative web input testing utility. It is **not** a browser-driven DAST platform and its observations should be manually validated.

- **XSS:** A reflected marker or payload string does not prove that script executes. This release does not perform browser execution verification, DOM XSS analysis, or sink tracing.
- **Blind testing / OAST:** The built-in receiver correlates HTTP/HTTPS callbacks to unique test tokens. It is not the ProjectDiscovery Interactsh protocol and does not currently capture DNS-only or SMTP interactions.
- **SSRF:** A reflected URL or string is not proof of an outbound server-side request. A callback is stronger evidence of interaction, but the application behavior and impact still require validation.
- **Command injection:** Dragon accepts user-authored templates containing `{{CALLBACK}}`; it does not construct shell syntax, execute commands on the scanning host, or prove command execution merely because a string is reflected. Use only non-destructive, engagement-approved checks.
- **Forms:** Extraction supports common static HTML forms. It does not run JavaScript, emulate a browser, upload multipart files, or handle complex authenticated workflows.
- **Input mutation:** Dragon tests input values. It does not currently mutate parameter names or header names. Header values are tested only when selected with `--test-headers`.
- **API schemas:** JSON, XML, and text bodies use an explicitly supplied body template. Dragon does not infer arbitrary schemas or import OpenAPI definitions in this release.
- **WAF:** `--waf-check` records responses that may indicate filtering or rate limiting. It does not attempt to defeat, evade, or bypass security controls.
- **Discovery:** Katana performs active crawling and URLFinder performs passive URL enumeration. They are optional programs installed separately; their own network activity and rate controls apply.

## Downloads

Prebuilt binaries are published on the [GitHub Releases page](https://github.com/Th3BlackHol3/dragon/releases).

| Platform | Architecture | Release asset |
|---|---|---|
| Linux | x86-64 | `dragon-linux-amd64` |
| Linux | ARM64 | `dragon-linux-arm64` |
| Windows | x86-64 | `dragon-windows-amd64.exe` |
| macOS | Intel x86-64 | `dragon-darwin-amd64` |
| macOS | Apple Silicon ARM64 | `dragon-darwin-arm64` |

Each release includes `SHA256SUMS.txt`. Verify the downloaded binary before running it.

### Verify a download

Linux / macOS:

```bash
sha256sum -c SHA256SUMS.txt
```

On macOS, if `sha256sum` is unavailable:

```bash
shasum -a 256 -c SHA256SUMS.txt
```

Windows PowerShell:

```powershell
Get-FileHash .\dragon-windows-amd64.exe -Algorithm SHA256
```

Compare the displayed hash with the corresponding entry in `SHA256SUMS.txt`.

### Run

Linux / macOS:

```bash
chmod +x ./dragon-linux-amd64
./dragon-linux-amd64 version
./dragon-linux-amd64 --help
```

Windows PowerShell:

```powershell
.\dragon-windows-amd64.exe version
.\dragon-windows-amd64.exe --help
```

The Dragon ASCII banner, version, and creator links are embedded in the executable; a separate banner file is not required at runtime.

## Quick start

### 1. Build a local executable

Requirements: Go 1.23 or later.

```bash
git clone https://github.com/Th3BlackHol3/dragon.git
cd dragon
make test
make vet
make build
./dist/dragon version
```

Dragon's Go implementation currently uses the Go standard library and does not require third-party Go modules. Katana and URLFinder are optional external discovery tools.

### 2. Run a scoped reflected-input check

Use only a target that is within your authorized engagement scope:

```bash
./dist/dragon scan \
  --target 'https://app.example.com/search?q=1' \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --output results.json \
  --html results.html
```

If no XSS payload file is supplied, Dragon uses a harmless unique reflection marker. A reflection result is not a confirmed XSS vulnerability.

### 3. Use an approved payload file

Create a local file with one engagement-approved test value per line, then provide it:

```bash
./dist/dragon scan \
  --target 'https://app.example.com/search?q=1' \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --payload-xss ./engagement-xss-tests.txt
```

Do not commit client-specific target lists, credentials, session cookies, or payload files to the public repository.

### 4. Scan a URL list

Create `targets.txt` with one in-scope URL per line:

```text
https://app.example.com/
https://app.example.com/search?q=dragon
https://api.example.com/status
```

Run:

```bash
./dist/dragon scan \
  --urls targets.txt \
  --allow-domain example.com \
  --authorized \
  --mode xss
```

### 5. Discover URLs from a domain

Install Katana and URLFinder separately from their official projects:

- [ProjectDiscovery Katana](https://github.com/projectdiscovery/katana)
- [ProjectDiscovery URLFinder](https://github.com/projectdiscovery/urlfinder)

Then run:

```bash
./dist/dragon scan \
  --domain example.com \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --depth 3 \
  --max-requests 500
```

If either external executable is not available, Dragon records a discovery warning and continues with the supplied seed target(s). Dragon itself does not bundle Katana or URLFinder. Check the installed tool's help output when upgrading because external CLI flags can change between upstream releases.

## Blind checks and callback setup

Blind XSS, blind SSRF, SSRF callback checks, and command-injection callback checks require a user-supplied template containing `{{CALLBACK}}`. Dragon substitutes a unique callback URL for each test. The target application must generate an HTTP/HTTPS request to that URL for Dragon to observe an interaction.

Example template file for an SSRF-style callback test:

```text
{{CALLBACK}}
```

Example command (replace the target and callback host with infrastructure you control):

```bash
./dist/dragon scan \
  --target 'https://app.example.com/fetch?url=https://example.invalid' \
  --allow-domain example.com \
  --authorized \
  --mode blind-ssrf \
  --payload-blind-ssrf ./approved-callback-template.txt \
  --oast-url https://callback.yourdomain.example \
  --oast-listen 127.0.0.1:8089 \
  --oast-wait 10s
```

The public callback base URL must route token paths to Dragon's local HTTP listener. In a typical setup, a controlled reverse proxy terminates TLS and forwards requests to the listener. Restrict access to the listener and callback host, and do not expose them without an operational reason.

For blind XSS, the user-authored template must cause the browser to request the callback. For blind SSRF, the application must make an outbound HTTP request. For command-injection testing, the user is responsible for supplying a safe, non-destructive, approved test template; Dragon does not generate shell commands.

## Headers and request body templates

### Test selected header values

```bash
./dist/dragon scan \
  --target https://app.example.com/ \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --test-headers 'User-Agent,Referer,X-Correlation-ID'
```

### Test an API body template

Create a template containing `{{FUZZ}}`, for example `request.json`:

```json
{
  "search": "{{FUZZ}}",
  "page": 1
}
```

Run:

```bash
./dist/dragon scan \
  --target https://app.example.com/api/search \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --body-template ./request.json \
  --body-content-type application/json
```

Dragon uses the supplied template as the request body and replaces the fuzz marker for each test.

## CLI reference

Show all options:

```bash
./dist/dragon scan --help
```

| Flag | Purpose |
|---|---|
| `--target` | One target URL |
| `--urls` | Newline-delimited URL list |
| `--domain` | Domain seed for Katana / URLFinder discovery |
| `--mode` | `xss`, `blind-xss`, `ssrf`, `blind-ssrf`, `cmdi`, or comma-separated modes; `all` selects all modes |
| `--allow-domain` | Required comma-separated allowlist; exact host and subdomains are included |
| `--authorized` | Required authorization acknowledgement |
| `--payload-xss` | XSS payload/test-value file |
| `--payload-blind-xss` | Blind XSS template file containing `{{CALLBACK}}` |
| `--payload-ssrf` | SSRF payload/test-value file |
| `--payload-blind-ssrf` | Blind SSRF template file containing `{{CALLBACK}}` |
| `--payload-cmdi` | User-supplied command-injection callback template file |
| `--payload-file` | Fallback payload file for selected modes |
| `--test-headers` | Header names whose values should be tested |
| `--headers` | Additional request headers (`Name:Value`, separated by semicolons) |
| `--body-template` | JSON/XML/text body template containing `{{FUZZ}}` |
| `--body-content-type` | Content-Type for body-template requests |
| `--concurrency` | Worker count (1–50) |
| `--rate-limit` | Requests per second (maximum 25) |
| `--timeout` | Per-request timeout |
| `--retries` | Network retries (0–3) |
| `--max-requests` | Total Dragon HTTP request budget (maximum 10,000) |
| `--depth` | Katana crawl depth (1–5) |
| `--discovery-timeout` | Timeout for each discovery subprocess |
| `--no-discovery` | Do not invoke Katana or URLFinder |
| `--proxy` | HTTP(S) proxy; requires private-target acknowledgement because remote DNS can affect destination checks |
| `--allow-private-targets` | Opt in to private/loopback destinations for authorized internal testing |
| `--no-redirect` | Disable redirect following |
| `--insecure-tls` | Disable TLS verification (not recommended) |
| `--oast-url` | Public callback base URL routed to Dragon's listener |
| `--oast-listen` | Local HTTP callback listener address |
| `--oast-wait` | Callback collection window |
| `--waf-check` | Record possible filtering responses; does not bypass WAFs |
| `--output` | JSON report path |
| `--html` | HTML report path |
| `--sarif` | Optional SARIF report path |
| `--audit-log` | Optional JSONL audit log path |
| `--config` | Optional JSON configuration file |

## Configuration

A starter configuration is available at [`examples/config.json`](examples/config.json). Example:

```json
{
  "target": "https://app.example.com/search?q=1",
  "allowed_domains": ["example.com"],
  "modes": ["xss"],
  "authorized": false,
  "forms": true,
  "concurrency": 5,
  "rate_limit": 2,
  "timeout_seconds": 10,
  "retries": 1,
  "max_requests": 500,
  "max_depth": 3,
  "output": "dragon-report.json",
  "html": "dragon-report.html",
  "waf_check": false
}
```

`authorized` must remain false in the config: the explicit `--authorized` command-line acknowledgement is still required. CLI flags explicitly provided override the corresponding config settings.

Run with a config file:

```bash
./dist/dragon scan --config ./examples/config.json --authorized
```

## Reports and evidence

Dragon can generate:

- **JSON:** full scan metadata, configuration summary, findings, and bounded evidence.
- **HTML:** a human-readable report for review and sharing within the engagement.
- **SARIF:** a machine-readable report for compatible code/security analysis workflows.
- **JSONL audit log:** structured per-request summaries and response excerpts.

Reports include the tool version, Go version, timestamps, target and seed URL information, authorized scope, request counts, and finding evidence. Treat reports and audit logs as sensitive security artifacts: they may contain URLs, input values, server response snippets, and callback metadata.

## Architecture

```mermaid
flowchart TD
    A[CLI and JSON config] --> B[Authorization and allowlist]
    B --> C[Target intake]
    C --> D[Katana - optional active crawl]
    C --> E[URLFinder - optional passive discovery]
    C --> F[Single URL or URL list]
    D --> G[Normalize, deduplicate, re-check scope]
    E --> G
    F --> G
    G --> H[Fetch pages and extract input points]
    H --> I[Payload and request job queue]
    I --> J[Bounded workers and per-host rate gate]
    J --> K[Guarded HTTP transport]
    K --> L[Reflection and response analysis]
    K --> M[HTTP OAST callback correlation]
    L --> N[Findings and audit evidence]
    M --> N
    N --> O[JSON / HTML / SARIF / JSONL]
```

Core packages and responsibilities:

| Path | Responsibility |
|---|---|
| `cmd/dragon` | CLI, interactive mode, embedded banner, config/flag handling |
| `internal/dragon/model.go` | Configuration, scan reports, finding and audit models |
| `internal/dragon/scope.go` | Allowlist validation and hostname boundary checks |
| `internal/dragon/discovery.go` | URL intake and optional Katana / URLFinder adapters |
| `internal/dragon/inputs.go` | Static HTML form extraction |
| `internal/dragon/http.go` | HTTP transport, DNS/IP checks, redirects, timeouts and rate controls |
| `internal/dragon/oast.go` | Built-in HTTP callback listener and token correlation |
| `internal/dragon/scanner.go` | Input jobs, worker pool, request execution and evidence analysis |
| `internal/dragon/report.go` | JSON, HTML and SARIF report writers |
| `internal/dragon/config.go` | JSON configuration loading |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for more detail and [`CHANGELOG.md`](CHANGELOG.md) for release history.

## Development and testing

Requirements:

- Go 1.23+
- Git
- `make` is optional; build commands can be run directly.

Run quality checks:

```bash
gofmt -w ./cmd ./internal
go test -race ./...
go test -cover ./...
go vet ./...
```

Build one local executable:

```bash
make build
```

Build all currently supported release binaries:

```bash
make release
```

The release binaries are written to `dist/`. They are statically built with `CGO_ENABLED=0` and include the banner, version, commit identifier, and build timestamp. The CI workflow runs tests, vetting, formatting checks, and cross-platform compilation. Tagging a release as `v1.0.1` triggers the release workflow and attaches binaries and checksums to a GitHub Release.

### Test safety

The automated test suite uses local `httptest` mock servers. Tests must not send probes or payloads to public third-party systems. When adding features, include unit tests for parsing/scope/request construction and local integration tests for scanner behavior.

## Repository layout

```text
.
├── .github/
│   ├── ISSUE_TEMPLATE/
│   ├── workflows/
│   ├── PULL_REQUEST_TEMPLATE.md
├── cmd/dragon/
│   ├── banner.txt
│   ├── main.go
│   └── main_test.go
├── docs/ARCHITECTURE.md
├── examples/
├── internal/dragon/
├── .editorconfig
├── .gitattributes
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── Makefile
├── README.md
├── SECURITY.md
└── go.mod
```

## Security and responsible use

Read [`SECURITY.md`](SECURITY.md) before using or contributing. Key safeguards include:

1. Authorization acknowledgement and a required hostname allowlist.
2. Scope checks on target URLs, discovered URLs, and redirect destinations.
3. Public-IP destination checks by default; private destinations require explicit opt-in.
4. Bounded concurrency, request rate, timeouts, retries, response sizes, and request budgets.
5. No local shell execution and no automatic generation of command-injection payloads.
6. WAF response observation only; no automated bypass or evasion.

## Roadmap

Potential future work (not claimed as implemented in v1.0.1):

- ProjectDiscovery Interactsh adapter for DNS and additional interaction protocols.
- Browser-backed XSS execution verification and DOM sink analysis.
- More complete HTML5 parsing and authenticated session workflows.
- OpenAPI import and richer JSON/XML request mutation.
- Additional report evidence management and scan resumption.
- A documented check registration interface for third-party modules.

## Contributing

Bug reports, documentation improvements, and carefully scoped feature proposals are welcome. Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) and follow the security policy before opening an issue or pull request.

## License

Dragon is distributed under the MIT License. See [`LICENSE`](LICENSE). Katana and URLFinder are separate optional tools; their source code, binaries, licenses, and terms remain governed by their respective upstream projects.

## Maintainer

**Th3BlackHol3**

- GitHub: <https://github.com/Th3BlackHol3>
- X/Twitter: <https://twitter.com/Th3BlackHol3_>
- LinkedIn: <https://www.linkedin.com/in/th3blackhol3/>
- Facebook: <https://www.facebook.com/Th3BlackHol3>

<div align="center">

**Dragon — Authorized Testing. Clear Evidence. Responsible Security.**

</div>
