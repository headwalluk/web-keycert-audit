# CLAUDE.md

Repository: public

House style: the headwall-node-ts skill. This file holds only what is specific to
web-keycert-audit.

Tracked in HISP (Headwall ISP Projects), project #20: requirements (`01-requirements`),
design decisions (`02-design-decisions`), milestones and checklist. Planning lives there,
not in this repo.

## What this is

A public npm CLI (`npm install -g web-keycert-audit`) that connects to HTTPS endpoints
and reports how their key exchange, protocols and certificate hold up, with post-quantum
readiness (`X25519MLKEM768`) as the headline check. Text output in the style of
`ssh-audit` for people; a versioned JSON / NDJSON contract for agents auditing large URL
lists.

No configuration file and no `.env` loading: options are flags, plus `WEB_KEYCERT_AUDIT_*`
environment variables (documented in `.env.sample`), read only in `src/config.ts`.
**Zero runtime dependencies**: `node:tls`, `node:https`, `node:dns` and `node:util`
`parseArgs` do everything. Keep it that way.

## Commands

- `npm run check`: typecheck, lint, build and every test. Must pass before work is done
- `npm test`: builds first (`pretest`), then `node:test` through `tsx`. CLI tests spawn
  the built `bin/web-keycert-audit`
- `npm run test:live`: opt-in, hits a few public sites. Never part of `check`
- `npm run web-keycert-audit -- <args>`: run from source

## Runtime requirement

Node 24+ with OpenSSL 3.5+. `src/environment.ts` refuses to run (exit 4) if the local
TLS stack can't offer `X25519MLKEM768`, because every site would wrongly look not PQ-ready.

## Rules specific to this project

- **Network access only in `src/net/`** (and the capability check in `src/environment.ts`).
  Lint enforces it with `no-restricted-imports`
- **The JSON contract is public.** Field names, finding ids and error codes are documented in
  `docs/` and versioned by `schema_version`. Adding is minor; renaming or removing is major
- **Tests never touch the public internet.** Local `node:tls` / `node:https` servers with
  committed fixture certificates (`tests/fixtures/`) stand in for real sites
- **Public repo:** fixtures and docs use `example.com` / `192.0.2.0/24` / `2001:db8::/32`. No
  client names or Headwall infrastructure anywhere
