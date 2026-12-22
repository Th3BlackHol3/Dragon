# Security Policy

Dragon is intended for authorized security testing only.

## Supported versions

Security fixes are applied to the latest published release. Users should upgrade to the latest release where practical.

## Reporting a vulnerability

Please do not publish an unpatched vulnerability or working exploit details in a public issue. Use GitHub's **Security** tab and the repository's private vulnerability reporting feature when it is enabled. Include:

- A concise description and impact assessment.
- Affected Dragon version, OS, and architecture.
- Minimal reproduction steps using a local test environment where possible.
- Logs or proof-of-concept material after removing credentials, tokens, customer data, and private target information.

The maintainer will review the report and coordinate a fix and disclosure. Do not test the project against infrastructure you do not own or have permission to assess.

## Safe operation

- Obtain explicit written authorization before scanning a target.
- Keep `--allow-domain` as narrow as possible.
- Use conservative rate and request-budget settings.
- Stop testing if an application becomes unstable or unexpected impact occurs.
- Treat payload files, reports, audit logs, callback tokens, and response excerpts as sensitive.
- Never commit client credentials, session cookies, private payload collections, or target lists.
- Dragon's WAF mode observes possible filtering responses; it is not a bypass feature.
