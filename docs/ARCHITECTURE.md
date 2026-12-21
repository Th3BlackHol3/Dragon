# Dragon Architecture (v1.0.1)

```text
CLI / JSON Config
       |
       v
Authorization + allowlist validation
       |
       v
Target intake ---------------------+
  | single URL / URL file          |
  | domain                          |
  v                                 |
Katana (active, scoped crawler)    URLFinder (passive, scoped URL sources)
  |                                 |
  +---------------+-----------------+
                  v
       URL normalization + deduplication
                  |
                  v
       Dragon scope re-validation
                  |
                  v
       Page fetch / static form extraction
                  |
                  v
       Input-point and payload job queue
                  |
                  v
       Bounded worker pool + per-host rate gate
                  |
                  v
       Guarded net/http transport
       - URL allowlist + redirect checks
       - public-IP DNS dial guard by default
       - timeouts / retries / request budget
                  |
        +---------+---------+
        |                   |
        v                   v
 Response reflection   OAST callback correlation
        |                   |
        +---------+---------+
                  v
       Findings + JSONL audit entries
                  |
       +----------+----------+
       |          |          |
       v          v          v
      JSON       HTML       SARIF
```

## Main packages

- `cmd/dragon`: CLI flags, interactive prompts, JSON config loading, and process exit handling.
- `internal/dragon/model.go`: configuration, scan reports, findings, OAST events, audit schema.
- `internal/dragon/scope.go`: strict host allowlist and suffix-spoofing protection.
- `internal/dragon/discovery.go`: URL intake, Katana/URLFinder subprocess adapters, JSONL parsing, discovery scope regex.
- `internal/dragon/inputs.go`: extraction of common static HTML form controls.
- `internal/dragon/http.go`: HTTP transport, per-host rate gate, request helper, DNS/IP safety guard, redirect enforcement.
- `internal/dragon/oast.go`: built-in HTTP callback listener and unique token registration.
- `internal/dragon/scanner.go`: payload loading, input job creation, worker pool, evidence analysis, audit writer, finding correlation.
- `internal/dragon/report.go`: atomic JSON, HTML, and SARIF report generation.
- `internal/dragon/config.go`: JSON config loader.

## Request flow

1. The CLI requires `--authorized` and at least one `--allow-domain` entry. `RunScan` repeats the authorization and scope validation for callers that use the package API directly.
2. Target URLs are normalized to HTTP(S), stripped of fragments, and rejected if userinfo is present or the host is outside scope.
3. For a domain scan, Dragon invokes Katana and URLFinder if present. Each receives a regex scope filter. Dragon parses JSONL output and independently checks every resulting URL before accepting it.
4. Dragon performs a read-only GET on each accepted URL, extracts query parameters and static HTML form fields, and optionally schedules selected header values and a supplied body template.
5. Payloads are sent through a bounded worker pool. A per-host rate gate and request budget apply to Dragon's HTTP requests. Retries are limited to 0–3.
6. A test value that appears raw in the response is recorded as reflection evidence, never as proof of execution. A callback event is a separate OAST finding.
7. The report includes the exact seed URLs, discovered target URLs, authorized scope, configuration summary, payload digests, findings, and warnings.

## OAST boundary

The built-in callback listener is an HTTP receiver with per-test random tokens. It is a useful minimal OAST provider for environments where the tester can route a public callback hostname to Dragon. It is not the Interactsh protocol and does not capture DNS or SMTP. The provider is intentionally isolated in `oast.go` so an Interactsh adapter can replace or complement it later.

## Discovery boundary

Katana is an active crawler and can make requests during discovery. Dragon passes it an explicit crawl-scope regex, depth, concurrency, and rate limit. URLFinder is a passive URL discovery tool; Dragon passes it a URL-scope regex, JSONL output, and rate limit. Neither tool is embedded in the Dragon executable. A discovery timeout is applied to each subprocess. Dragon's `--max-requests` budget covers Dragon's own HTTP fetches and injection requests; Katana/URLFinder apply their own crawler/enumerator rate controls and are bounded by subprocess timeouts.
