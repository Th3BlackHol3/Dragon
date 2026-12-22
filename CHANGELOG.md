# Changelog

## [1.1.0] - 2026-12-21

### Added
- Embedded ProjectDiscovery Interactsh client for DNS/HTTP(S)/SMTP(S)/LDAP out-of-band callback monitoring.
- Per-injection-point unique Interactsh callback URLs and event correlation for Blind XSS, Blind SSRF, and callback-based SSRF.
- Combined reflected XSS and SSRF scans using `--mode xss,ssrf`.
- `--oast-domain` and optional `--oast-token` replace the local callback URL/listener/wait configuration.
- Automatic unique callback registration, polling, and per-injection interaction correlation.
- Support for both `{{CALLBACK}}` and `{{CALLBACK_HOST}}` placeholders.
- Callback-capable SSRF mode in addition to blind SSRF.
- Conservative reflected-XSS context classification and explicit verification status in reports.
- Report evidence for OAST protocol, remote address, and bounded request excerpt.

### Changed
- OAST collection now uses a built-in 2-second poll interval and 20-second post-scan collection window.
- XSS reflection is never described as confirmed browser execution.
- Version bumped to 1.1.0.

### Removed
- `--oast-url`, `--oast-listen`, and `--oast-wait`; Dragon no longer hosts its own callback receiver.

## [1.0.1] - 2026-12-21

### Added
- Embedded Dragon ASCII banner at startup.
- GitHub-ready repository metadata, contribution guide, code of conduct, CI, and release workflow.
- Version injection into CLI and report metadata.
- Cross-platform release builds for Linux, Windows, and macOS.

### Changed
- Expanded GitHub README and upload documentation.
- Tightened test coverage for scope, request budgets, headers, redirects, and form handling.
