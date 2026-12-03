# Auditing many URLs

For agents and scripts auditing a large collection of URLs. Read
[JSON output](json-output.md) for the full contract.

## The short version

```sh
web-keycert-audit --ndjson --input urls.txt > results.ndjson
echo "exit $?"
```

- Put one URL per line in `urls.txt`. Full page URLs are fine: the tool reduces them to
  endpoints (host and port) and audits each endpoint once, listing every URL that mapped
  to it in `inputs`.
- `--ndjson` writes each endpoint's result as it finishes, so a long run can be watched,
  and a killed run still leaves usable lines.
- The last line has `"type": "summary"`. If it's missing, the run didn't finish.

## Answering "which sites aren't post-quantum ready?"

Use `verdict.pq_kex`. It is `true`, `false`, or `null` for "couldn't tell" (including
endpoints that couldn't be audited at all):

```sh
jq -r 'select(.type == "endpoint" and .verdict.pq_kex == false) | .inputs[]' results.ndjson
```

Endpoints that couldn't be audited, grouped by reason:

```sh
jq -r 'select(.type == "endpoint" and .status == "error") | "\(.error.code)\t\(.inputs[0])"' results.ndjson | sort
```

Every `warn` and `fail`, with its fix:

```sh
jq -r 'select(.type == "endpoint") | .host as $host | .findings[] | select(.grade == "warn" or .grade == "fail") | "\($host)\t\(.id)\t\(.grade)\t\(.remediation)"' results.ndjson
```

## Things worth knowing

- **Match on ids and codes, not messages.** `id`, `grade`, `status`, `error.code` and
  `verdict` are stable within a `schema_version`. Messages may be reworded.
- **`info` isn't a problem.** It's either a fact (key type, issuer) or a probe that
  couldn't be decided. `worst_grade` already treats it as `pass`.
- **Exit codes are coarse.** With many endpoints, one unreachable host makes the exit code
  3 whatever else happened. Read the `summary` line instead.
- **Bad lines don't stop the run.** An unparseable line becomes an endpoint with
  `error.code: "invalid_target"` and the line number in `error.message`.
- **One address per name.** When a name resolves to several addresses, the first is
  audited and recorded in `address`. IPv4 and IPv6 front ends can differ; audit each with
  `--connect` if that matters.
- **Pacing.** Handshakes to one endpoint are made one at a time; `--concurrency` (default
  4, up to 64) sets how many endpoints are audited at once. Each endpoint takes about
  twelve handshakes and one HTTP request, usually a second or two in total.
- **Interrupting.** SIGINT or SIGTERM stops new work and keeps finished lines; exit code
  130.
- **Deadlines.** `--pq-fail-after 2027-06-30` turns a missing `X25519MLKEM768` from `warn`
  into `fail` from that date, so the same job starts failing when a migration deadline
  passes.

## Running in parallel

The tool already runs endpoints in parallel. If you split a very large list across
several processes anyway, give each its own output file: NDJSON lines from separate
processes interleave badly when appended to one file.
