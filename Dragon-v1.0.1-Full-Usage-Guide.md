# Dragon v1.0.1 — Full Usage Guide

**Developed by Th3BlackHol3**  
**Project:** https://github.com/Th3BlackHol3/dragon  
**Purpose:** Authorized web input security testing

> Dragon is a conservative web input testing utility. Use it only on systems you own or are explicitly authorized to assess. A reflection or callback is an indicator that must be validated; it is not automatically proof of an exploitable vulnerability.

## 1. What Dragon does

Dragon accepts a URL, a newline-delimited URL file, and/or a domain seed. For domain seeds it can invoke the optional ProjectDiscovery tools Katana and URLFinder. It then fetches in-scope pages and tests discovered query values, supported static HTML form fields, selected request-header values, and an optional templated POST body.

Supported modes:

| Mode | What Dragon observes | Required input |
|---|---|---|
| `xss` | Whether a supplied value appears verbatim in the response. It does not run a browser or prove JavaScript execution. | Optional `--payload-xss`; otherwise Dragon uses a harmless reflection marker. |
| `blind-xss` | Whether a unique HTTP callback is received for a test token. | `--payload-blind-xss` with `{{CALLBACK}}`, plus `--oast-url`. |
| `ssrf` | Whether a supplied test value is reflected. If the payload contains `{{CALLBACK}}`, Dragon can also correlate an HTTP callback. | `--payload-ssrf`; callback use is optional but requires `--oast-url`. |
| `blind-ssrf` | Whether a unique HTTP callback is received. | `--payload-blind-ssrf` with `{{CALLBACK}}`, plus `--oast-url`. |
| `cmdi` | Whether a unique HTTP callback is received for a user-authored test template. Dragon does not construct or execute shell commands. | `--payload-cmdi` with `{{CALLBACK}}`, plus `--oast-url`. |

`--mode all` selects all five modes. It does **not** mean Dragon has built-in payloads for every mode: separate user-supplied payload files are still required for blind XSS, SSRF, blind SSRF and command-injection checks. XSS alone has a built-in harmless reflection marker.

## 2. Download and install

Download the correct single executable from the GitHub Releases page:

https://github.com/Th3BlackHol3/dragon/releases

| OS | Architecture | Release asset |
|---|---|---|
| Linux | x86-64 | `dragon-linux-amd64` |
| Linux | ARM64 | `dragon-linux-arm64` |
| Windows | x86-64 | `dragon-windows-amd64.exe` |
| macOS | Intel x86-64 | `dragon-darwin-amd64` |
| macOS | Apple Silicon ARM64 | `dragon-darwin-arm64` |

The banner and version are embedded in each executable. No separate banner file or Go installation is required to run a release binary.

### Linux

```bash
chmod +x ./dragon-linux-amd64
./dragon-linux-amd64 version
./dragon-linux-amd64 --help
```

### macOS

```bash
chmod +x ./dragon-darwin-arm64   # Apple Silicon; use darwin-amd64 on Intel
./dragon-darwin-arm64 version
```

If macOS blocks a binary downloaded from the internet, verify its checksum and follow your organization's approved software execution policy. Do not disable system protections without a reason.

### Windows PowerShell

```powershell
.\dragon-windows-amd64.exe version
.\dragon-windows-amd64.exe --help
```

### Verify SHA-256

Linux:

```bash
sha256sum -c SHA256SUMS.txt
```

macOS:

```bash
shasum -a 256 -c SHA256SUMS.txt
```

Windows PowerShell:

```powershell
Get-FileHash .\dragon-windows-amd64.exe -Algorithm SHA256
```

Compare the result with the hash for that exact release asset in `SHA256SUMS.txt`.

## 3. First commands

```bash
# Print help
./dragon-linux-amd64 --help

# Print scan flags
./dragon-linux-amd64 scan --help

# Print version, commit, build time and Go version
./dragon-linux-amd64 version

# Start the interactive prompt
./dragon-linux-amd64 interactive
```

Dragon prints its ASCII banner on startup.

## 4. Mandatory authorization and scope

Every scan requires both:

- `--authorized`: explicit confirmation that the operator is authorized.
- `--allow-domain`: a comma-separated hostname allowlist.

Example:

```bash
--authorized --allow-domain example.com
```

`example.com` allows the exact hostname and its subdomains, such as `app.example.com` and `api.example.com`. You can specify multiple domains:

```bash
--allow-domain example.com,example.net
```

A wildcard prefix such as `*.example.com` is accepted, but the matching behavior is equivalent to allowing `example.com` and its subdomains. Do not enter a URL, path, port, or regular expression as an allowlist item.

Dragon applies scope checks to seed URLs, discovered URLs and redirect destinations. Redirects outside the allowed hostname set are rejected. Only `http` and `https` URLs are accepted.

Private, loopback, link-local and other non-public IP destinations are blocked by default. For an authorized internal assessment, explicitly add:

```bash
--allow-private-targets
```

This flag changes the IP-address restriction; it does **not** remove the hostname allowlist requirement. Keep scope narrow and use the option only for systems covered by the engagement authorization.

## 5. Target input methods

You can use one or combine multiple input sources.

### A. One URL

```bash
./dragon-linux-amd64 scan \
  --target 'https://app.example.com/search?q=sample' \
  --allow-domain example.com \
  --authorized \
  --mode xss
```

A bare hostname is normalized to HTTPS. Prefer supplying the exact URL when testing a specific route or parameter.

### B. URL list

Create `targets.txt`, one URL per line. Blank lines and lines starting with `#` are ignored.

```text
https://app.example.com/
https://app.example.com/search?q=sample
https://api.example.com/health
```

Run:

```bash
./dragon-linux-amd64 scan \
  --urls ./targets.txt \
  --allow-domain example.com \
  --authorized \
  --mode xss
```

The target list file is limited to 10 MiB.

### C. Domain discovery

Install Katana and URLFinder separately and make sure their executables are on `PATH`, or supply their paths with `--katana-bin` and `--urlfinder-bin`.

```bash
./dragon-linux-amd64 scan \
  --domain app.example.com \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --depth 3 \
  --max-requests 500
```

When `--domain` is supplied and discovery is enabled, Dragon invokes Katana and URLFinder. Discovered URLs are normalized, deduplicated and scope-filtered before Dragon's scanner uses them. The domain itself is also retained as a seed URL.

If a discovery executable is missing or fails, Dragon records a warning and continues with the supplied seed URL. This means a scan can complete without having discovered all endpoints.

Disable both discovery tools:

```bash
--no-discovery
```

Set custom executable paths:

```bash
--katana-bin /opt/tools/katana \
--urlfinder-bin /opt/tools/urlfinder
```

Discovery-specific controls:

- `--depth`: Katana crawl depth, 1–5; default 3.
- `--discovery-timeout`: timeout for each discovery subprocess; default 45 seconds.
- `--concurrency` and `--rate-limit`: also passed to the discovery commands as crawl concurrency / rate arguments.

Katana and URLFinder perform their own network activity. Dragon's HTTP request budget controls Dragon's own scanner requests; do not assume it caps every request made internally by those external tools. Configure their rate/depth conservatively as well.

## 6. Choose the testing mode

Use a single mode:

```bash
--mode xss
--mode blind-xss
--mode ssrf
--mode blind-ssrf
--mode cmdi
```

Or combine modes with commas:

```bash
--mode xss,ssrf
```

Or select all:

```bash
--mode all
```

The mode names are lowercase and must match exactly.

## 7. Payload file format and rules

A payload file is plain text, one test value per line. Blank lines and lines beginning with `#` are ignored. Dragon trims whitespace around each line.

Limits:

- Maximum 500 non-empty payload entries per mode.
- Maximum 16 KiB per payload line.
- Maximum 256 KiB for a request body template.

Use only payloads approved for the current engagement. Avoid destructive inputs, state-changing operations, data exfiltration, or tests that can degrade availability.

### XSS reflection checks

If `--payload-xss` is omitted, Dragon sends a harmless marker:

```text
DRAGON-XSS-REFLECTION-CHECK
```

This only checks whether the marker is reflected verbatim. It is not an executable XSS proof.

A sample custom marker file `xss-markers.txt` could contain:

```text
# Benign unique markers for this authorized assessment
DRAGON-XSS-CHECK-2026-01
DRAGON-SECOND-REFLECTION-MARKER
```

Use it with:

```bash
--mode xss --payload-xss ./xss-markers.txt
```

### SSRF test values

SSRF mode requires `--payload-ssrf`. The file contains user-provided test values. If a value includes `{{CALLBACK}}`, Dragon substitutes a unique callback URL and requires `--oast-url` to be configured. A reflected value alone is not evidence that the server made an outbound request.

```bash
--mode ssrf --payload-ssrf ./approved-ssrf-inputs.txt
```

### Blind XSS, blind SSRF and command-injection callback templates

For these modes, every active payload line must contain the exact placeholder:

```text
{{CALLBACK}}
```

Dragon replaces it with a unique per-test HTTP callback URL. `blind-xss`, `blind-ssrf` and `cmdi` all require a payload file and `--oast-url`.

For blind XSS, the engagement-approved template must cause the relevant browser context to request the callback. For blind SSRF, the application must make an outbound HTTP request to the callback. For command-injection testing, the operator must supply an approved, non-destructive test template; Dragon does not create shell syntax or run commands locally. This guide intentionally does not provide command-execution payloads.

Example file structure (placeholder illustration only; replace with a payload approved for your environment):

```text
# Each active line must contain {{CALLBACK}}
YOUR_APPROVED_TEST_TEMPLATE={{CALLBACK}}
```

Run the appropriate mode with the matching file:

```bash
--mode blind-xss --payload-blind-xss ./approved-blind-xss.txt
--mode blind-ssrf --payload-blind-ssrf ./approved-blind-ssrf.txt
--mode cmdi --payload-cmdi ./approved-cmdi-callback-tests.txt
```

### Common payload file

`--payload-file` is a fallback payload file for selected modes that do not have a mode-specific file. A mode-specific `--payload-*` file takes precedence. Use a common file only when the same values are appropriate for every selected mode. Blind modes still enforce the `{{CALLBACK}}` requirement.

## 8. Configure the OAST callback receiver

Dragon includes a lightweight HTTP callback receiver. It is not the ProjectDiscovery Interactsh protocol and it does not collect DNS-only or SMTP interactions. It accepts HTTP `GET`, `HEAD` and `POST` callbacks for registered per-test tokens.

Options:

- `--oast-url`: public HTTP(S) base URL that the target application can reach.
- `--oast-listen`: local address for Dragon's HTTP listener; default `127.0.0.1:8089`.
- `--oast-wait`: callback collection window after scanner requests; default 5 seconds, maximum 60 seconds.

The public callback base URL must route requests to Dragon's listener while preserving the token path. A common deployment is a controlled HTTPS reverse proxy in front of a private listener:

```text
Target application
       |
       | HTTPS request to https://callback.yourdomain.example/<unique-token>
       v
Your controlled reverse proxy / ingress
       |
       | forwards HTTP to 127.0.0.1:8089
       v
Dragon OAST listener
```

Example command using a reverse proxy you already operate:

```bash
./dragon-linux-amd64 scan \
  --target 'https://app.example.com/approved-fetch-endpoint?url=placeholder' \
  --allow-domain example.com \
  --authorized \
  --mode blind-ssrf \
  --payload-blind-ssrf ./approved-blind-ssrf.txt \
  --oast-url https://callback.yourdomain.example \
  --oast-listen 127.0.0.1:8089 \
  --oast-wait 15s
```

Important deployment notes:

1. `--oast-url` is the externally reachable base URL advertised in injected templates; it does not create public DNS, TLS, firewall rules, or a reverse proxy for you.
2. The callback domain must resolve publicly and route to the machine running Dragon.
3. Keep the listener private behind your reverse proxy where possible. Do not expose the listener broadly unless your network design requires it.
4. The callback receiver is ephemeral for the current scan. Tokens are generated at runtime and are not a persistent callback service.
5. A lack of callback does not prove the tested behavior is safe. The tested code path may not execute, egress may be blocked, or the application may use a non-HTTP protocol.

## 9. Test query parameters, HTML forms, headers and request bodies

### Query parameters

Dragon automatically tests values of query parameters present on each fetched URL. It changes the value while preserving the other query parameters. It does not currently fuzz parameter names.

### HTML forms

Form discovery is enabled by default. Dragon fetches each page and parses common static HTML forms. It supports GET and POST forms and common text-like fields, textareas and select controls.

Disable form extraction:

```bash
--forms=false
```

Limitations: the form parser does not execute JavaScript, emulate browser behavior, perform authenticated browser workflows, upload files, or test password, file, submit, button, reset, image, checkbox or radio inputs. It is intended for simple static forms.

### Request headers

There are two distinct options:

- `--headers`: add fixed headers to requests. Separate header entries with semicolons.
- `--test-headers`: select header **names** whose values Dragon should replace with the test value.

Example:

```bash
./dragon-linux-amd64 scan \
  --target https://app.example.com/ \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --headers 'X-Engagement: dragon-test;Accept: application/json' \
  --test-headers 'User-Agent,Referer,X-Correlation-ID'
```

Header values must not contain newline characters. Do not put credentials or session secrets into shared examples, public config files or reports. Use the narrowest necessary test headers.

### JSON, XML or text request body template

Create a body template containing `{{FUZZ}}`. Dragon sends it as a POST body for each selected mode/payload and replaces that placeholder with the current test value.

Example `request-template.json`:

```json
{
  "query": "{{FUZZ}}",
  "page": 1
}
```

Run:

```bash
./dragon-linux-amd64 scan \
  --target https://app.example.com/api/search \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --body-template ./request-template.json \
  --body-content-type application/json
```

For XML or plain text, supply an appropriate template and set the content type, for example:

```bash
--body-content-type application/xml
```

The template must contain `{{FUZZ}}`. Dragon does not currently import OpenAPI files, infer arbitrary JSON schemas, or support a configurable request method for body templates; the body-template request is POST.

## 10. Rate, concurrency and network options

Recommended conservative starting point:

```bash
--concurrency 5 \
--rate-limit 2 \
--timeout 10s \
--retries 1 \
--max-requests 500
```

| Option | Default | Accepted range / behavior |
|---|---:|---|
| `--concurrency` | 5 | 1–50 workers |
| `--rate-limit` | 2 | Requests/second; maximum 25 |
| `--timeout` | 10s | Per request; maximum 2m |
| `--retries` | 1 | 0–3 retries for network failures |
| `--max-requests` | 500 | Total Dragon HTTP request budget; maximum 10,000 |
| `--depth` | 3 | Katana depth; 1–5 |
| `--discovery-timeout` | 45s | Timeout for each discovery executable |
| `--oast-wait` | 5s | Callback wait; maximum 60s |

The request budget includes Dragon's initial page fetches and test requests/retries. Discovery utilities make their own network requests and have their own behavior; configure them separately and do not treat Dragon's budget as a hard cap on their internal crawling.

Additional network options:

- `--proxy http://127.0.0.1:8080`: use an HTTP(S) proxy. Dragon requires `--allow-private-targets` when a proxy is configured because the proxy resolves the target hostname.
- `--no-redirect`: do not follow redirects.
- `--insecure-tls`: disable TLS certificate verification. Avoid this except when a specific authorized test requires it; it weakens transport security.
- `--allow-private-targets`: allow private/loopback target IPs for authorized internal assessments.

Do not increase concurrency or rate merely to make a scan finish faster. Start conservatively and coordinate with the system owner.

## 11. WAF observation mode

Enable:

```bash
--waf-check
```

This records responses with HTTP status `403`, `406` or `429` as possible filtering/rate-limit observations. It does not generate bypass payloads, perform automated evasion, or promise WAF bypass. A 403/406/429 response can have causes other than a WAF, so interpret it cautiously.

## 12. Reports and audit logs

Dragon writes JSON and HTML reports by default:

- `dragon-report.json` — structured scan metadata and findings.
- `dragon-report.html` — human-readable findings report.

Optional outputs:

```bash
--sarif dragon-results.sarif
--audit-log dragon-audit.jsonl
```

Output example:

```bash
./dragon-linux-amd64 scan \
  --target https://app.example.com/search?q=sample \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --output ./reports/dragon.json \
  --html ./reports/dragon.html \
  --sarif ./reports/dragon.sarif \
  --audit-log ./reports/dragon-audit.jsonl
```

Report formats:

- **JSON:** scan metadata, scope, settings, findings, evidence and timestamps.
- **HTML:** readable summary, evidence excerpts, finding confidence and callback events.
- **SARIF:** SARIF 2.1.0-style results for compatible tooling.
- **JSONL audit:** one structured request/audit record per line.

Treat reports and audit logs as sensitive. They can contain tested URLs, parameter names, test values, response excerpts, callback URLs, IP information and other engagement details. Store them securely and remove sensitive data before sharing.

No findings does not mean the application is secure. A finding's severity/confidence is an automated triage aid, not a final risk rating.

## 13. JSON configuration file

A sample is included at `examples/config.json`. A fuller template:

```json
{
  "target": "https://app.example.com/search?q=sample",
  "targets_file": "",
  "domain": "",
  "allowed_domains": ["example.com"],
  "authorized": false,
  "allow_private_targets": false,
  "modes": ["xss"],
  "payload_files": {
    "xss": "./payloads/xss-markers.txt"
  },
  "payload_file": "",
  "test_headers": ["User-Agent", "Referer"],
  "headers": ["X-Engagement: dragon-test"],
  "body_template": "",
  "body_content_type": "application/json",
  "forms": true,
  "concurrency": 5,
  "rate_limit": 2,
  "timeout_seconds": 10,
  "retries": 1,
  "max_requests": 500,
  "max_depth": 3,
  "proxy": "",
  "insecure_tls": false,
  "no_redirect": false,
  "katana_bin": "katana",
  "urlfinder_bin": "urlfinder",
  "no_discovery": false,
  "discovery_timeout_seconds": 45,
  "oast_url": "",
  "oast_listen": "127.0.0.1:8089",
  "oast_wait_seconds": 5,
  "waf_check": false,
  "output": "dragon-report.json",
  "html": "dragon-report.html",
  "sarif": "",
  "audit_log": ""
}
```

Run it:

```bash
./dragon-linux-amd64 scan --config ./dragon.json --authorized
```

**Important config behavior:**

1. `authorized` in the JSON file does not authorize a scan. You must still supply `--authorized` on the command line.
2. CLI flags explicitly supplied override corresponding config settings.
3. `--allow-domain` values supplied on the command line are appended to configured `allowed_domains`. To change or narrow a config allowlist, edit the config file itself.
4. JSON durations use integer seconds fields such as `timeout_seconds`, `discovery_timeout_seconds` and `oast_wait_seconds`; CLI durations accept values such as `15s` or `1m`.
5. Protect config files containing internal hostnames or custom headers. Do not commit secrets to a public repository.

## 14. Interactive mode

Run:

```bash
./dragon-linux-amd64 interactive
```

The interactive prompt asks for:

1. Target URL or domain.
2. Authorized domain allowlist.
3. One or more mode names.
4. User payload files for non-XSS modes.
5. Public callback base URL for blind checks, command injection, or SSRF-related selections.
6. Final authorization confirmation — type `YES` to continue.

Interactive mode is a simplified setup path. For URL lists, body templates, custom headers, proxies, output paths and other advanced options, use `scan` flags or a JSON configuration file.

## 15. Complete example workflows

All hostnames below are placeholders. Replace them only with assets in your written authorization scope.

### Workflow A — Quick reflected-input / XSS indicator check

```bash
./dragon-linux-amd64 scan \
  --target 'https://app.example.com/search?q=hello' \
  --allow-domain example.com \
  --authorized \
  --mode xss
```

### Workflow B — Test a URL list with custom markers

```bash
./dragon-linux-amd64 scan \
  --urls ./targets.txt \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --payload-xss ./xss-markers.txt \
  --concurrency 3 \
  --rate-limit 1 \
  --max-requests 300 \
  --output ./reports/xss.json \
  --html ./reports/xss.html
```

### Workflow C — Discover a domain and run multiple non-blind checks

```bash
./dragon-linux-amd64 scan \
  --domain app.example.com \
  --allow-domain example.com \
  --authorized \
  --mode xss,ssrf \
  --payload-xss ./xss-markers.txt \
  --payload-ssrf ./approved-ssrf-inputs.txt \
  --depth 2 \
  --concurrency 3 \
  --rate-limit 1 \
  --max-requests 500
```

### Workflow D — Blind SSRF callback observation

Ensure you have an operational public callback endpoint/reverse proxy that routes to the Dragon listener, and a user-approved payload template containing `{{CALLBACK}}`.

```bash
./dragon-linux-amd64 scan \
  --target 'https://app.example.com/approved-fetch-route?url=placeholder' \
  --allow-domain example.com \
  --authorized \
  --mode blind-ssrf \
  --payload-blind-ssrf ./approved-blind-ssrf.txt \
  --oast-url https://callback.yourdomain.example \
  --oast-listen 127.0.0.1:8089 \
  --oast-wait 20s \
  --output ./reports/blind-ssrf.json
```

### Workflow E — Test selected request headers

```bash
./dragon-linux-amd64 scan \
  --target https://app.example.com/ \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --test-headers 'User-Agent,Referer,X-Correlation-ID' \
  --headers 'X-Engagement: dragon-test'
```

### Workflow F — Test a JSON POST body template

```bash
./dragon-linux-amd64 scan \
  --target https://app.example.com/api/search \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --body-template ./request-template.json \
  --body-content-type application/json
```

### Workflow G — Authorized internal application

Only for internal systems explicitly included in the engagement scope:

```bash
./dragon-linux-amd64 scan \
  --target https://intranet.example.test/search?q=hello \
  --allow-domain intranet.example.test \
  --authorized \
  --allow-private-targets \
  --mode xss \
  --rate-limit 1 \
  --concurrency 2
```

### Workflow H — WAF response observation

```bash
./dragon-linux-amd64 scan \
  --target https://app.example.com/search?q=hello \
  --allow-domain example.com \
  --authorized \
  --mode xss \
  --waf-check
```

## 16. Troubleshooting

| Message / symptom | Likely cause | What to check |
|---|---|---|
| `--authorized is required` | Authorization acknowledgement missing | Add `--authorized` only after confirming written permission. |
| `--allow-domain is required` | No allowlist supplied | Add the narrowest applicable `--allow-domain`. |
| Target is outside the supplied allowlist | Seed host does not match scope | Check the target hostname and allowlist spelling. |
| Unsupported mode | Mode spelling or case is wrong | Use `xss`, `blind-xss`, `ssrf`, `blind-ssrf`, `cmdi`, or `all`. |
| No payloads supplied for mode | Required file missing | Supply the matching `--payload-*` file or an appropriate `--payload-file`. |
| Blind payload must contain `{{CALLBACK}}` | Callback placeholder missing | Add the exact placeholder to every active blind-test payload line. |
| `--oast-url` is not configured | Callback placeholder/mode is used without OAST base URL | Configure a reachable callback base URL and listener. |
| OAST listener address already in use | Another process is using the local port | Select another local port and update the reverse proxy route. |
| No callback observed | Callback route blocked, target path not executed, or protocol unsupported | Check public DNS/TLS/proxy routing and the application code path; a negative callback is inconclusive. |
| Discovery unavailable or failed | Katana/URLFinder missing, wrong path or incompatible CLI version | Install the tools, check their own `--help`, or use `--katana-bin` / `--urlfinder-bin`. |
| Private address refused | Target resolves to a non-public IP | For an authorized internal target only, add `--allow-private-targets`. |
| Proxy requires private acknowledgement | A proxy is configured | Add `--allow-private-targets` only if the proxy/target use is authorized. |
| 403 / 406 / 429 recorded | Filtering, access policy or rate limiting may be active | Coordinate with the owner; Dragon does not attempt to bypass it. |
| Request budget exhausted | Too many URLs, fields or payload combinations | Reduce target scope/payload count or deliberately adjust `--max-requests` within the 10,000 cap. |
| TLS verification error | Certificate chain, hostname or trust issue | Fix trust configuration; use `--insecure-tls` only for a justified authorized test. |

## 17. What Dragon does not currently do

Dragon v1.0.1 is not a full browser-driven DAST platform. Specifically, it does not currently provide:

- Browser execution verification for XSS or DOM XSS sink analysis.
- The ProjectDiscovery Interactsh protocol, DNS callbacks or SMTP callbacks; the built-in OAST receiver is HTTP-only.
- JavaScript execution, SPA crawling or browser session emulation.
- Automatic login/session acquisition or authenticated browser workflows.
- Multipart file upload testing.
- OpenAPI/Swagger import or automatic API schema discovery.
- Arbitrary request-method selection for body templates; body templates are POST requests.
- Parameter-name or header-name fuzzing; it tests values.
- Automatic command-injection payload generation or local command execution.
- Automated WAF bypass/evasion.

A report finding must be reviewed in context. Reflection does not prove XSS execution; a reflected URL does not prove SSRF; a callback is evidence of an HTTP interaction but still needs manual attribution and impact validation.

## 18. Stop conditions and responsible operation

Stop the scan and notify the system owner if you observe instability, unexpected state changes, unexpected outbound traffic, or any effect outside the agreed test plan. Keep request rates low, use a narrow allowlist, and keep a written record of authorization. Never scan third-party assets without permission.

## 19. Build Dragon from source

Requirements: Go 1.23 or later. From a local clone:

```bash
git clone https://github.com/Th3BlackHol3/dragon.git
cd dragon

# Tests and static analysis
go test -race ./...
go vet ./...

# Local executable
make build
./dist/dragon version

# Cross-platform release executables
make release
```

The release build creates one standalone executable per supported OS/architecture in `dist/` and writes `SHA256SUMS.txt`.

---

**Dragon — Authorized Testing. Clear Evidence. Responsible Security.**
