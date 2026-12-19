# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-19

### Security

- A rejected target no longer repeats any of its password. One containing `@`, a space or
  `/`, or a URL with three slashes, could leave some or all of it in error messages and in
  the JSON `inputs`. The whole target is hidden when it can't be redacted safely.
- A URL with one slash or backslashes after the scheme (`https:/user:pass@example.com`) is
  rejected. It was read as a host named `https`, with the rest, credentials included, as
  the path to request.

### Fixed

- `--sni` must be a valid DNS name, and neither it nor `--input` takes the next flag as its
  value. `--sni --no-http example.com` used `--no-http` as the name and left HTTP on.
- An HSTS `max-age` of more than 308 digits passed with `max_age: null` in the JSON. The
  number is now capped at 9007199254740991.
- An HSTS request that can't be built is reported as "not determined" for that endpoint
  instead of ending the run. No target is known to trigger this.

## [1.0.0] - 2026-12-03

### Added

- Command-line options and `WEB_KEYCERT_AUDIT_*` environment variables, with every
  problem reported at once.
- Targets as `https://` / `http://` URLs, `host`, `host:port` or IPv6 literals, on the
  command line or from a list with `--input <file|->`.
- Start-up check that the local Node / OpenSSL can offer `X25519MLKEM768`.
- Key exchange checks: a browser-like offer with two key shares, each ML-KEM hybrid group
  alone, X25519 and P-256 alone, and finite-field DH in TLS 1.3 and 1.2.
- Protocol checks for TLS 1.3, 1.2, 1.1 and 1.0, and the negotiated cipher.
- Certificate checks: key, signature, issuer, expiry, name match, chain, and a
  post-quantum signature placeholder.
- HSTS check with one HEAD request (GET when HEAD is refused), sent only over a verified
  connection and without the URL's query string; the header is parsed strictly.
- Text report in the style of ssh-audit, with the post-quantum verdict first in each
  summary line, and a run summary when more than one endpoint is audited.
- `--json` (one document) and `--ndjson` (one line per endpoint as it finishes), versioned
  by `schema_version` 1, with a run-level summary.
- Exit codes: 0 pass, 1 warn, 2 fail, 3 not audited, 4 usage, 130 interrupted.
- Inputs that share an endpoint are audited once; `--concurrency` endpoints run at a time.
- SIGINT / SIGTERM stops new work and keeps finished results.
- URL credentials are redacted, and control characters from targets or servers are
  escaped in terminal output.
- Documentation in `docs/`: getting started, command line, findings, JSON output, and a
  guide for agents auditing many URLs.

[Unreleased]: https://github.com/headwalluk/web-keycert-audit/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/headwalluk/web-keycert-audit/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/headwalluk/web-keycert-audit/releases/tag/v1.0.0
