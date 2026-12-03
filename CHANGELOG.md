# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
- HSTS check with one HEAD request (GET when HEAD is refused).
