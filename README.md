# web-keycert-audit

[![Node](https://img.shields.io/badge/node-%3E%3D24-brightgreen)](docs/getting-started.md#requirements)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

A command-line tool that connects to HTTPS endpoints and reports how their key exchange,
protocols and certificate hold up. The headline check is post-quantum readiness: does
the server accept the `X25519MLKEM768` hybrid key exchange that current browsers offer?

Traffic recorded today under classical key exchange could be decrypted once a large
enough quantum computer exists, so the key exchange is the part worth fixing now. Most
servers can, by moving to OpenSSL 3.5. Certificates are reported too, but no
browser-trusted CA issues post-quantum certificates yet.

The text report reads like `ssh-audit`: one graded line per finding, with a fix for
anything that needs one. For scripts and agents auditing large lists of URLs, `--json`
and `--ndjson` give a stable, versioned contract. There are no runtime dependencies.

```sh
npm install -g web-keycert-audit
web-keycert-audit example.com
web-keycert-audit --ndjson --input urls.txt > results.ndjson
```

Needs Node.js 24 or later (OpenSSL 3.5 or later).

## Documentation

Using the tool:

- [Getting started](docs/getting-started.md): requirements, a first run, reading the verdict
- [Command-line reference](docs/cli.md): targets, options, environment variables, exit codes
- [Findings](docs/findings.md): every check and what its grades mean

Scripts and agents:

- [Auditing many URLs](docs/agents.md): `--input`, `--ndjson` and common queries
- [JSON output](docs/json-output.md): the contract and its versioning policy

Developers:

- [Development](docs/development.md): layout, design notes and tests
- [Changelog](CHANGELOG.md)

## Licence

MIT. See [LICENSE](LICENSE).
