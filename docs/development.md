# Development

For people changing the code. House style is set out in `CLAUDE.md` and the lint rules
enforce most of it.

## Setup

```sh
npm install
npm run check        # typecheck, lint, build, every test
npm run web-keycert-audit -- example.com   # run from source
```

`npm test` builds first, because the CLI tests spawn the built `bin/web-keycert-audit`.

## Layout

| Path | What's there |
|---|---|
| `src/config.ts` | The only reader of `process.env` and argv: options into a typed `Config`, every problem reported at once |
| `src/targets.ts`, `src/cli/input.ts` | Target parsing and `--input` lists |
| `src/net/` | The only network code (lint-enforced). `probe.ts` makes one TLS handshake; `classify.ts` maps errors to failure kinds; `resolve.ts`; `http-head.ts` |
| `src/audit/plan.ts` | De-duplicates inputs into endpoints |
| `src/audit/endpoint.ts` | One endpoint: resolve, baseline, probes, HSTS, grade |
| `src/audit/probes.ts` | The offers each probe makes, and how a result becomes an outcome |
| `src/audit/grade*.ts` | Pure grading functions: outcomes in, findings out |
| `src/audit/catalogue.ts` | Every finding id, in report order |
| `src/audit/run.ts`, `summary.ts` | The concurrency pool, run summary and exit code |
| `src/output/` | Text, JSON and NDJSON rendering |
| `tests/` | `node:test` suites; `tests/helpers/servers.ts` starts local test servers |
| `tests-live/` | Opt-in tests against public sites |

## Design notes

### Why the baseline sends two key shares

With `ecdhCurve: 'X25519MLKEM768:X25519'`, OpenSSL sends a key share for the first group
only. An OpenSSL 3.5 server then picks the hybrid group even when it prefers X25519,
because choosing a group the client already sent a share for avoids a HelloRetryRequest.
Browsers send shares for both, so a server that prefers X25519 hands them a classical key
exchange. Prefixing each group with `*` makes OpenSSL send its share too, and the
baseline then sees what browsers see. `tests/probe.test.ts` shows the difference.

### Why a refused probe means "not supported"

A server that doesn't support an offered group fails with a generic handshake-failure
alert, the same as many other faults. That only means "not supported" once the same
endpoint has completed a handshake, which is why every endpoint starts with the baseline
and stops if it fails.

### Legacy protocols and small DH groups

OpenSSL 3.5 won't offer TLS 1.0 or 1.1, or accept DH groups under 2048 bits, at its default
security level. The legacy protocol probes and the TLS 1.2 DHE probe use
`DEFAULT@SECLEVEL=0` so the server's real answer can be graded. If the local OpenSSL
still refuses, the finding says "not tested" (`untested`) rather than "refused".

### What Node can't see

The handshake signature scheme (what `openssl s_client` calls "Peer signature type") isn't
exposed on a client socket, so it isn't reported.

## Test servers and fixtures

Tests never touch the public internet. `tests/helpers/servers.ts` starts `node:https`
servers on loopback with a chosen group list, protocol range, ciphers, certificate and
HSTS header, plus plain TCP servers that reply in plain text, stay silent or close at once.

The certificates in `tests/fixtures/certs/` are made by `tests/fixtures/generate.sh` (needs
OpenSSL 3.4 or later): a root and intermediate CA, EC and RSA leaves for `localhost`,
`example.test`, `127.0.0.1` and `::1`, plus wrong-name, expired (2020 to 2021) and
self-signed leaves. They're valid for 100 years. The private keys are test-only and
protect nothing.

In-process tests trust the fixture root through `TEST_TRUST`; spawned CLI tests set
`NODE_EXTRA_CA_CERTS`.

## The JSON contract

`tests/contract.test.ts` compares `--json` output against
`tests/fixtures/golden/modern-and-classical.json`, with times, versions, ports and day
counts normalised. If you change the contract on purpose, delete the golden file, run the
tests (the first run writes it and fails), review the diff, and run them again. Follow
the versioning rules in [JSON output](json-output.md).

`tests/docs.test.ts` checks that every finding id, error code, exit code, option and
environment variable is documented.

## Live tests

```sh
npm run test:live
```

Audits a few public sites known to support post-quantum key exchange. Results depend on
those sites, so this isn't part of `npm run check`.
