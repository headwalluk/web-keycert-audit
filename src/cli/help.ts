/** The --help text. Options and exit codes are described in full in docs/cli.md. */
export const HELP_TEXT = `web-keycert-audit: audit HTTPS key exchange, protocols and certificates,
with post-quantum readiness (X25519MLKEM768) as the headline check.

Usage:
  web-keycert-audit [options] <target> [<target> ...]
  web-keycert-audit [options] --input <file|->

Targets:
  https://host[:port][/path], host, host:port, [IPv6]:port
  http:// URLs are audited over HTTPS on port 443 (or the port given, if not 80).

Options:
  --input <file|->         Read targets from a file, or stdin with "-", one per line
  --json                   Write one JSON document instead of the text report
  --ndjson                 Write one JSON line per endpoint as it finishes, then a summary
  --sni <name>             SNI and certificate name to use, for auditing by IP
  --connect <ip>           Connect to this address instead of resolving each target
  --timeout <seconds>      Per-connection timeout (default 10)
  --concurrency <n>        Endpoints audited at once (default 4)
  --no-http                Skip the HSTS request
  --pq-fail-after <date>   From YYYY-MM-DD, missing post-quantum key exchange is a fail
  --no-color               Plain text output (also when NO_COLOR is set or not a TTY)
  -h, --help               Show this help
  -v, --version            Show the version

Exit codes:
  0 pass   1 warn   2 fail   3 an endpoint couldn't be audited
  4 usage or environment error   130 interrupted
`;
