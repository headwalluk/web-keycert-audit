# JSON output

`--json` and `--ndjson` are the tool's contract with scripts and agents. This page
describes both. The meaning of each finding is in [findings](findings.md).

## Versioning

Every document and NDJSON run line carries `schema_version`, currently **1**. It is
versioned separately from the package:

- **Adding** a field, a finding id, an error code or a `detail` key is a minor change.
  `schema_version` stays the same. Ignore what you don't recognise.
- **Renaming or removing** anything, or changing a value's type or meaning, bumps
  `schema_version`.

Field names are snake_case. Match on `id`, `grade`, `status` and `error.code`; the
`message` strings are for people and may change.

## The document (`--json`)

Written once, when the run finishes. Endpoints appear in input order.

```json
{
  "schema_version": 1,
  "tool": { "name": "web-keycert-audit", "version": "1.0.0", "node": "24.22.1", "openssl": "3.5.9" },
  "started_at": "2026-12-03T10:00:00.000Z",
  "options": { "timeout_s": 10, "concurrency": 4, "http": true, "pq_fail_after": null, "sni": null, "connect": null },
  "finished_at": "2026-12-03T10:00:04.000Z",
  "interrupted": false,
  "endpoints": [ { "…": "see Endpoint" } ],
  "summary": { "…": "see Summary" },
  "exit_code": 1
}
```

| Field | Type | Notes |
|---|---|---|
| `schema_version` | number | 1 |
| `tool` | object | `name`, `version`, and the `node` and `openssl` versions that ran the audit |
| `started_at`, `finished_at` | string | ISO 8601, UTC |
| `options` | object | The settings that affect results: `timeout_s`, `concurrency`, `http`, `pq_fail_after` (`YYYY-MM-DD` or null), `sni`, `connect` |
| `interrupted` | boolean | True when SIGINT or SIGTERM stopped the run; `endpoints` then holds only those that finished |
| `endpoints` | array | One entry per endpoint, in input order |
| `summary` | object | Counts across the run |
| `exit_code` | number | The process exit code ([command line](cli.md#exit-codes)) |

## Endpoint

```json
{
  "index": 0,
  "inputs": ["https://example.com/", "https://example.com/about"],
  "host": "example.com",
  "port": 443,
  "address": "203.0.113.10",
  "sni": "example.com",
  "status": "audited",
  "error": null,
  "duration_ms": 1840,
  "verdict": { "pq_kex": true, "worst_grade": "warn" },
  "negotiated": { "protocol": "TLSv1.3", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384" },
  "certificate": {
    "subject_cn": "example.com",
    "san": ["example.com", "www.example.com"],
    "issuer": "E7",
    "key_type": "EC",
    "key_size": 256,
    "curve": "P-256",
    "signature_algorithm": "ecdsa-with-SHA384",
    "signature_algorithm_oid": "1.2.840.10045.4.3.3",
    "not_before": "2026-11-23T00:00:00.000Z",
    "not_after": "2027-02-21T23:59:59.000Z",
    "days_remaining": 80,
    "chain_valid": true,
    "chain_error": null,
    "fingerprint_sha256": "AB:CD:…"
  },
  "findings": [
    { "id": "kex.pq.x25519mlkem768", "grade": "pass", "message": "post-quantum hybrid accepted", "detail": { "state": "accepted", "group": "X25519MLKEM768" }, "remediation": null },
    { "id": "proto.tls10", "grade": "warn", "message": "accepted", "detail": { "state": "accepted", "group": "X25519" }, "remediation": "Disable TLS 1.0 and 1.1 in the server configuration." }
  ]
}
```

| Field | Type | Notes |
|---|---|---|
| `index` | number | Position among all results, from 0, in order of each endpoint's first input |
| `inputs` | string[] | Every input that mapped to this endpoint, as given |
| `host`, `port` | string, number | Null only for `invalid_target` |
| `address` | string or null | The IP address audited: the first DNS answer, or `--connect` |
| `sni` | string or null | The SNI sent; null for an IP target with no `--sni` |
| `status` | string | `audited` or `error` |
| `error` | object or null | `{ code, message }` for an error endpoint |
| `duration_ms` | number | Wall time for this endpoint |
| `verdict.pq_kex` | boolean or null | True if `X25519MLKEM768` was accepted, false if refused, null if not determined or not audited |
| `verdict.worst_grade` | string or null | `pass`, `warn` or `fail` (`info` counts as `pass`); null when not audited |
| `negotiated` | object or null | What the browser-like baseline negotiated. `group` is null for RSA key transport; finite-field groups appear as `ffdhe2048` (TLS 1.3) or `DHE-2048` (TLS 1.2) |
| `certificate` | object or null | Leaf certificate facts. `issuer` is the issuer's CN, or its O. `chain_error` is OpenSSL's verification code |
| `findings` | array | In report order; see [findings](findings.md). Empty for an error endpoint |

Each finding is `{ id, grade, message, detail, remediation }`. `remediation` is a string
for `warn` and `fail`, null otherwise.

## Errors

An endpoint that couldn't be audited has `status: "error"`, an `error` object, null
`verdict` values, null `negotiated` and `certificate`, and no findings.

| `error.code` | Meaning |
|---|---|
| `invalid_target` | A line in an `--input` list couldn't be parsed. The message gives the line number |
| `dns` | The name didn't resolve |
| `refused` | Connection refused |
| `unreachable` | Network or host unreachable |
| `timeout` | No answer within `--timeout` |
| `not_tls` | Something answered, but not with TLS (a plain HTTP server, an SSH banner) |
| `handshake` | TLS was spoken, but the baseline handshake failed, even with legacy settings, or the connection was reset during it |

## Summary

```json
{
  "endpoints": 3,
  "audited": 2,
  "errors": 1,
  "pq_kex_ready": 1,
  "pq_kex_not_ready": 1,
  "pq_kex_unknown": 0,
  "by_worst_grade": { "pass": 1, "warn": 1, "fail": 0 },
  "by_error_code": { "refused": 1 }
}
```

`pq_kex_unknown` counts audited endpoints where the post-quantum probe couldn't be
decided. `by_error_code` lists only codes that occurred.

## The stream (`--ndjson`)

One JSON object per line, each with a `type`, written as soon as it's known:

1. `{"type": "run", "schema_version": 1, "tool": …, "started_at": …, "options": …}`
2. `{"type": "endpoint", …}` for each endpoint, in the order they finish. The fields are
   the same as an `endpoints[]` entry; sort on `index` for input order. Invalid input
   lines come first.
3. `{"type": "summary", "finished_at": …, "interrupted": false, "summary": …, "exit_code": …}`

A stream without the summary line was interrupted, or the process died. Every endpoint
line before it is complete and can be used.
