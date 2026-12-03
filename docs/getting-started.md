# Getting started

For people running the tool by hand. If you're scripting it or driving it from an agent,
read [auditing many URLs](agents.md) next.

## Requirements

- Node.js 24 or later, built with OpenSSL 3.5 or later. The official Node 24 builds
  bundle OpenSSL 3.5, so `node --version` is usually all you need to check.
- Linux or macOS. Windows isn't tested.

The tool refuses to start (exit 4) if the local TLS stack can't offer `X25519MLKEM768`.
Without it, every site would wrongly appear not to support post-quantum key exchange.
Some distribution builds of Node link against the system OpenSSL; Debian Bookworm's 3.0,
for example, has no ML-KEM.

## Install

```sh
npm install -g web-keycert-audit
```

## First run

```sh
web-keycert-audit example.com
```

```
# web-keycert-audit 1.0.0: example.com:443 (203.0.113.10)

# key exchange
(kex) browser offer            [pass] negotiated X25519MLKEM768
(kex) X25519MLKEM768           [pass] post-quantum hybrid accepted
(kex) SecP256r1MLKEM768        [info] not supported
...

# protocol
(proto) TLSv1.3                [pass] offered
(proto) TLSv1.0                [warn] accepted
        `- Disable TLS 1.0 and 1.1 in the server configuration.
...

# summary: post-quantum key exchange READY · 0 fail · 1 warn
```

Each line is one finding: a section tag, a label, a grade and a short message. Lines graded
`warn` or `fail` are followed by a remediation hint. The full list of findings and what
each grade means is in [findings](findings.md).

## Reading the verdict

The summary line starts with the answer most people want:

- **READY**: the server accepted the `X25519MLKEM768` hybrid key exchange. Browsers that
  offer it (current Chrome, Firefox, Edge and Safari) get post-quantum protection for
  their traffic.
- **NOT READY**: the server refused it. Traffic is protected by classical key exchange
  only, and traffic recorded today could be decrypted by a future quantum computer.
- **UNKNOWN**: the probe timed out or was reset, so the tool couldn't tell.

On the server side, post-quantum key exchange usually needs OpenSSL 3.5 or later (Debian
Trixie ships it; Bookworm's 3.0 doesn't have it), with `X25519MLKEM768` in the key
exchange group list. OpenSSL 3.5's default list includes it, so nginx and Apache built
against it offer it unless their configuration sets its own list (`ssl_ecdh_curve`,
`SSLOpenSSLConfCmd Curves`).

Certificates are reported but not graded on post-quantum grounds: no browser-trusted CA
issues ML-DSA certificates yet, and a quantum attack on a certificate signature only
works live, so recorded traffic stays safe.

## Common variations

```sh
# Several targets; the worst result decides the exit code.
web-keycert-audit example.com https://www.example.org:8443/ 192.0.2.10

# Audit a server by IP before DNS points at it, checking the right certificate name.
web-keycert-audit --connect 192.0.2.10 www.example.com

# Skip the HSTS request.
web-keycert-audit --no-http example.com

# A private CA: Node reads extra trusted roots from this variable.
NODE_EXTRA_CA_CERTS=/path/to/internal-ca.pem web-keycert-audit intranet.example.com
```

Every option is described in the [command-line reference](cli.md).

## What the tool sends

For each endpoint: one DNS lookup, twelve TLS handshakes made one at a time (a thirteenth
for servers that only speak TLS 1.0 or 1.1; no data is sent over them), and one HTTP
`HEAD` request to the path you gave (without its query string), with a
`User-Agent: web-keycert-audit/<version>` header. That request is only sent if the
certificate is trusted for the name. Redirects aren't followed. Nothing else leaves the
machine, and nothing is stored.
