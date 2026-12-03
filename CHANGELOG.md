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
