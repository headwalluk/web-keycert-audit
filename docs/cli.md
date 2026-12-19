# Command-line reference

```
web-keycert-audit [options] <target> [<target> ...]
web-keycert-audit [options] --input <file|->
```

## Targets

| Form | Example | Notes |
|---|---|---|
| Host | `example.com` | Port 443, path `/` |
| Host and port | `example.com:8443` | |
| HTTPS URL | `https://example.com:8443/shop/` | The path is used only for the HSTS request; any query string is dropped |
| HTTP URL | `http://example.com/` | Audited over HTTPS on port 443, or on the given port if it isn't 80. A finding (`input.http_url`) notes it |
| IPv4 | `192.0.2.10` | No SNI is sent unless `--sni` is given |
| IPv6 | `2001:db8::1`, `[2001:db8::1]:8443` | Brackets are needed to give a port |

URLs with credentials (`https://user:pass@…`) and other schemes are rejected. Credentials
are never repeated in messages or output: they are replaced with `[credentials removed]`, or
the whole target with `[target hidden: may contain credentials]` when they can't be told
apart from the rest. The line number still identifies an `--input` line.

Targets on the command line come first, then those from `--input`. Targets that resolve
to the same **endpoint** (host, port, SNI and connect address) are audited once, and the
result lists every input that mapped to it. The HSTS request uses the path from the first.

A malformed target on the command line is a usage error (exit 4). A malformed line in an
`--input` list is reported as an endpoint with error code `invalid_target`, so one bad
line doesn't stop a long run.

## Options

| Option | Meaning | Default |
|---|---|---|
| `--input <file\|->` | Read targets from a file, or from stdin with `-`, one per line. Blank lines and lines starting with `#` are skipped | none |
| `--json` | Write one JSON document when the run finishes ([JSON output](json-output.md)) | off |
| `--ndjson` | Write one JSON line per endpoint as it finishes, then a summary line | off |
| `--sni <name>` | SNI and certificate name to use for every target. For an IP target it is also the HSTS request's `Host` header; otherwise that stays the target's name | the target's host name |
| `--connect <ip>` | Connect to this IPv4 or IPv6 address for every target instead of resolving it, keeping the target's name for SNI and the name check | DNS |
| `--timeout <seconds>` | Per-connection timeout, 1 to 300; decimals allowed | 10 |
| `--concurrency <n>` | Endpoints audited at once, 1 to 64. Handshakes to one endpoint are always made one at a time | 4 |
| `--no-http` | Skip the HSTS request | off |
| `--pq-fail-after <YYYY-MM-DD>` | From this date (UTC), a missing `X25519MLKEM768` is graded `fail` instead of `warn` | none |
| `--no-color` | Plain text. Colour is also off when stdout isn't a terminal, when `NO_COLOR` is set, and for JSON output | auto |
| `-h`, `--help` | Show usage | |
| `-v`, `--version` | Show the version | |

`--json` and `--ndjson` can't be combined. Every problem with the options is reported at
once, before anything is audited.

## Environment variables

A command-line option always wins over its variable. The tool never reads a `.env` file;
`.env.sample` in the repository lists the variables with their defaults.

| Variable | Same as | Values |
|---|---|---|
| `WEB_KEYCERT_AUDIT_TIMEOUT` | `--timeout` | seconds, 1 to 300 |
| `WEB_KEYCERT_AUDIT_CONCURRENCY` | `--concurrency` | 1 to 64 |
| `WEB_KEYCERT_AUDIT_HTTP` | `--no-http` when `false` | `true` or `false` |
| `WEB_KEYCERT_AUDIT_PQ_FAIL_AFTER` | `--pq-fail-after` | `YYYY-MM-DD` |
| `WEB_KEYCERT_AUDIT_LOG_LEVEL` | | `warn` (default), `info` or `debug`: diagnostics on stderr |

An unknown `WEB_KEYCERT_AUDIT_*` variable is reported as a likely typo (exit 4).

Two variables belong to the wider environment:

- `NO_COLOR`: any non-empty value turns colour off.
- `NODE_EXTRA_CA_CERTS`: read by Node itself. A PEM file of extra trusted roots, for
  servers using a private CA.

## Output streams

The report (text, JSON or NDJSON) goes to stdout. Usage errors, diagnostics and the
interruption notice go to stderr. Text reports appear in input order even though
endpoints are audited in parallel.

In text output and on stderr, control characters and bidirectional-text overrides from
targets or from servers are shown escaped (`\x1b`, `\u202e`), so a hostile list or
header can't rewrite the terminal. JSON output is unchanged: JSON escaping already covers it.

## Exit codes

| Code | Name | Meaning |
|---|---|---|
| 0 | pass | Every endpoint passed; `info` findings allowed |
| 1 | warn | At least one `warn`, no `fail` |
| 2 | fail | At least one `fail` |
| 3 | unauditable | At least one endpoint couldn't be audited, including `invalid_target` lines |
| 4 | usage | Bad options or targets, an unreadable `--input`, or a Node / OpenSSL too old to test post-quantum key exchange |
| 130 | interrupted | Stopped by SIGINT or SIGTERM before every endpoint finished |
| 141 | broken pipe | stdout was closed early (for example by `head`) |

With several endpoints, the highest of 0 to 3 wins. For large runs that's a coarse
signal; the JSON `summary` holds the counts.

## Interrupting a run

The first SIGINT (Ctrl-C) or SIGTERM stops new endpoints from starting and drops those in
flight. Finished results are kept: text output prints them with a run summary marked
`INTERRUPTED`, `--json` writes the document with `"interrupted": true`, and `--ndjson`
leaves out its final summary line. The exit code is 130. A second signal ends the
process at once.
