# Dragon Architecture (v1.1.0)

```text
CLI / JSON Config
       |
       v
Authorization + target allowlist validation
       |
       v
Target intake (single URL / URL list / domain)
       |
       +--------------------------+
       |                          |
       v                          v
Katana (active scoped crawl)   URLFinder (passive URL discovery)
       |                          |
       +------------+-------------+
                    v
       URL normalization + deduplication
                    |
                    v
       Independent scope re-validation
                    |
                    v
       Page fetch / static HTML form extraction
                    |
                    v
       Input-point and payload job queue
                    |
                    v
       Bounded workers + per-host request pacing
                    |
                    v
       Scope-aware net/http transport
       - URL allowlist + redirect checks
       - public-IP DNS dial guard by default
       - timeouts / retries / request budget
                    |
         +----------+-----------+
         |                      |
         v                      v
 Response reflection     Interactsh client adapter
 and context heuristics  - client registration/session
         |                - unique URL per test point
         |                - DNS/HTTP(S)/SMTP(S)/LDAP polling
         |                - token-to-input correlation
         +----------+-----------+
                    v
       Findings + JSONL audit entries
                    |
           +--------+--------+
           |        |        |
           v        v        v
         JSON     HTML     SARIF
```

## Main packages

- `cmd/dragon`: CLI flags, interactive prompts, JSON config loading, and process exit handling.
- `internal/dragon/model.go`: configuration, scan reports, findings, OAST events, and audit schema.
- `internal/dragon/scope.go`: strict host allowlist and suffix-spoofing protection.
- `internal/dragon/discovery.go`: URL intake, Katana/URLFinder subprocess adapters, JSONL parsing, and discovery scope filters.
- `internal/dragon/inputs.go`: extraction of common static HTML form controls.
- `internal/dragon/http.go`: HTTP transport, per-host rate gate, request helper, DNS/IP safety guard, and redirect enforcement.
- `internal/dragon/oast.go`: ProjectDiscovery Interactsh SDK adapter, callback URL allocation, interaction polling, and per-token event storage.
- `internal/dragon/scanner.go`: payload loading, input job creation, worker pool, response/context analysis, audit writer, and finding correlation.
- `internal/dragon/report.go`: atomic JSON, HTML, and SARIF report generation.
- `internal/dragon/config.go`: JSON config loader.

## Request and callback flow

1. CLI scans require `--authorized` and at least one `--allow-domain`. The scanner repeats authorization and scope validation for package callers.
2. Targets are normalized to HTTP(S), stripped of fragments, and rejected if userinfo is present or their hostname is outside scope.
3. Domain scans invoke Katana and URLFinder if available. Dragon independently filters all discovered URLs after the subprocesses return.
4. Dragon makes a bounded GET to each accepted page, extracts query parameters and common static HTML form fields, and optionally schedules selected header values and a user-provided body template.
5. Payload tasks run in a bounded worker pool. Dragon applies per-host request pacing, timeout, retry, response-size limits, and a total Dragon request budget.
6. For callback templates, Dragon calls the Interactsh client `URL()` method for a fresh unique callback hostname per input point. It substitutes `{{CALLBACK}}` with a complete callback URL or `{{CALLBACK_HOST}}` with the generated hostname.
7. A single Interactsh client session polls for returned interactions. Each interaction is mapped back to its unique callback token and the original URL, method, input surface, parameter, and mode.
8. Dragon continues polling for a built-in 20-second collection window after injection requests finish, then adds correlated callback findings to the report.
9. Reflected XSS is classified by a conservative response-context heuristic. Reflection or an executable-looking context is not browser execution proof; Dragon does not currently claim Confirmed XSS.
10. SSRF reflection is not proof of server-side fetching. A correlated callback is stronger evidence of server-side interaction but still requires impact validation.

## Interactsh boundary

Dragon embeds the official ProjectDiscovery Interactsh client SDK. The operator supplies only the server hostname using `--oast-domain` (for example, `oast.pro` or a self-hosted hostname). An optional `--oast-token` supports protected self-hosted servers. Dragon handles session creation, per-test callback generation, polling, correlation, and shutdown. There is no Dragon-hosted callback listener, public callback URL flag, or user-controlled polling/wait flag.

The SDK supports DNS, HTTP(S), SMTP(S), and LDAP interaction reporting, depending on server configuration and supported protocol listeners. Callback observation is not automatically proof of a particular application vulnerability: the input path and resulting behavior must be validated.

## Discovery boundary

Katana is an active crawler and makes its own requests during discovery. URLFinder performs passive URL enumeration. They are optional external programs installed separately. Dragon passes scope filters and discovery settings and revalidates every returned URL. Dragon's `--max-requests` budget covers Dragon's own HTTP requests; it does not account for all requests made internally by Katana or URLFinder. Their own rate controls and the discovery subprocess timeout still apply.
