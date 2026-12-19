# Findings

Every finding the tool can report, in report order. Finding ids are part of the
[JSON contract](json-output.md): agents and scripts should match on `id` and `grade`,
never on `message`, which is for people and may be reworded.

## Grades

| Grade | Meaning |
|---|---|
| `pass` | Meets the recommendation |
| `info` | A fact worth knowing, not graded. Also used when a probe couldn't decide (timeout, reset) or the local OpenSSL couldn't make the offer |
| `warn` | Should be fixed. Has a `remediation` |
| `fail` | Broken, or a policy you set has been missed. Has a `remediation` |

An endpoint's `worst_grade` is the most severe of its findings, with `info` counting as
`pass`.

## How probes are interpreted

Each endpoint is first audited with a **baseline** handshake that offers what a current
browser offers: `X25519MLKEM768`, `X25519`, `P-256` and `P-384`, with key shares for the
first two (as browsers send). If the baseline fails, the endpoint is reported as an error
and nothing else is tried. If it's refused outright, it is retried once with TLS 1.0
allowed and OpenSSL's security level lowered, so legacy-only servers can still be graded.

After a successful baseline, each further probe offers one thing alone (one group, or one
protocol version). A handshake failure then means "not supported". A timeout or reset
means "not determined", graded `info`, rather than a guess. Each probe's result appears
in `detail.state`:

| `state` | Meaning |
|---|---|
| `accepted` | The server completed the handshake |
| `refused` | The server failed the handshake (an alert) |
| `undetermined` | Timeout, reset or similar; `reason` says which |
| `untested` | The local OpenSSL wouldn't make the offer; `reason` says why |

## input

### `input.http_url`

Present only when an input for the endpoint was an `http://` URL. Always `info`: the
endpoint was audited over HTTPS on port 443 (or the port given, if not 80).

- `detail`: `{ port }`

## Key exchange

### `kex.browser`

What the browser-like baseline negotiated.

| Grade | When |
|---|---|
| `pass` | A post-quantum (ML-KEM) group was chosen |
| `warn` | A classical group was chosen although the server supports `X25519MLKEM768`: browsers will connect without post-quantum protection. Or there was no ephemeral key exchange at all (RSA key transport, no forward secrecy) |
| `info` | A classical group was chosen and the server has no post-quantum support (see `kex.pq.x25519mlkem768`) |

- `detail`: `{ group, protocol }`

### `kex.pq.x25519mlkem768`

**The headline check.** Offers only the `X25519MLKEM768` hybrid group, the one current
browsers use.

| Grade | When |
|---|---|
| `pass` | Accepted (or chosen by the baseline). `verdict.pq_kex` is `true` |
| `warn` | Refused. `verdict.pq_kex` is `false` |
| `fail` | Refused, and the date set by `--pq-fail-after` has passed |
| `info` | Not determined. `verdict.pq_kex` is `null` |

- `detail`: `{ state, group }` when accepted, `{ state, reason }` otherwise

### `kex.pq.secp256r1mlkem768`, `kex.pq.secp384r1mlkem1024`

The other two standard hybrid groups. Always `info`: browsers don't offer them, so they
don't affect readiness.

- `detail`: as for `kex.pq.x25519mlkem768`

### `kex.classical`

Offers `X25519` alone, then `P-256` alone.

| Grade | When |
|---|---|
| `info` | At least one accepted, or not determined |
| `warn` | Both refused: clients without post-quantum support may fail to connect |

- `detail`: `{ x25519, p256 }`, each a probe `state`

### `kex.ffdhe`

Finite-field Diffie-Hellman: the `ffdhe*` groups in TLS 1.3, and `DHE` suites in TLS 1.2.
The TLS 1.2 probe lowers the local security level so that small DH groups are seen
rather than refused locally.

| Grade | When |
|---|---|
| `info` | Not supported, or supported with groups of 2048 bits or more |
| `warn` | TLS 1.2 DHE with a group under 2048 bits |

- `detail`: `{ tls13: { state, group }, tls12: { state, bits, cipher } }`

## Protocol

### `proto.tls13`

| Grade | When |
|---|---|
| `pass` | Offered |
| `warn` | Not offered. Post-quantum key exchange needs TLS 1.3 |
| `info` | Not determined |

- `detail`: probe `{ state, group }` or `{ state, reason }`

### `proto.tls12`

Always `info`: offered or not offered. TLS 1.2 is normal for compatibility.

- `detail`: as for `proto.tls13`

### `proto.tls11`, `proto.tls10`

Offered with OpenSSL's security level lowered, since OpenSSL 3.5 otherwise refuses to
send them at all.

| Grade | When |
|---|---|
| `pass` | Refused |
| `warn` | Accepted |
| `info` | Not determined, or not tested because the local OpenSSL couldn't offer it |

- `detail`: as for `proto.tls13`

### `cipher.negotiated`

The cipher suite (IANA name) chosen in the baseline.

| Grade | When |
|---|---|
| `info` | An AEAD suite (AES-GCM, ChaCha20-Poly1305, AES-CCM), or any TLS 1.3 suite |
| `warn` | A non-AEAD suite (CBC) |

- `detail`: `{ cipher, protocol, aead }`

## Certificate

All certificate findings describe the leaf certificate from the baseline handshake. The
handshake doesn't reject a bad certificate, so a broken chain is reported rather than
ending the audit. The same facts appear in the endpoint's `certificate` object.

### `cert.key`

Key type and size: `EC P-256`, `RSA 2048`, `Ed25519`.

| Grade | When |
|---|---|
| `info` | Anything else |
| `warn` | RSA under 2048 bits |

- `detail`: `{ key_type, key_size, curve }`

### `cert.signature`

The certificate's signature algorithm.

| Grade | When |
|---|---|
| `info` | Anything else. The message notes there's no post-quantum option in the WebPKI yet |
| `warn` | Signed with SHA-1 or MD5 |

- `detail`: `{ algorithm, oid }`

### `cert.issuer`

Always `info`: the issuer's common name and organisation.

- `detail`: `{ cn, o }`

### `cert.expiry`

| Grade | When |
|---|---|
| `pass` | More than 14 days left |
| `warn` | 14 days or fewer left |
| `fail` | Expired, or not valid yet |

- `detail`: `{ not_before, not_after, days_remaining }`

### `cert.name`

Whether the certificate covers the name: the SNI (the target's host name, or `--sni`),
or the IP address for an IP target with no `--sni`. Only `subjectAltName` is checked,
as browsers do; the subject common name is ignored.

| Grade | When |
|---|---|
| `pass` | Matches |
| `fail` | Doesn't match |

- `detail`: `{ name, san }`

### `cert.chain`

Whether the chain the server sent verifies against Node's bundled roots (plus any in
`NODE_EXTRA_CA_CERTS`). A name mismatch alone doesn't fail this check; `cert.name`
reports it.

| Grade | When |
|---|---|
| `pass` | Valid |
| `fail` | Doesn't verify. The message names the reason: incomplete chain (missing intermediate), unknown CA, self-signed, expired, and so on |

- `detail`: `{ valid, error }`, where `error` is OpenSSL's verification code, such as
  `UNABLE_TO_VERIFY_LEAF_SIGNATURE`

### `cert.pq`

Always `info` for now: whether the leaf is signed with a post-quantum algorithm (ML-DSA
or SLH-DSA). Until browsers accept such certificates, the message reads "not yet possible
in the WebPKI". This will be graded once they do.

- `detail`: `{ post_quantum_signature }`

## HTTP

### `http.hsts`

One `HEAD` request to the first input's path, without its query string (`GET` if `HEAD`
gets 405), redirects not followed. Left out with `--no-http`. If the server sends several
`Strict-Transport-Security` headers, only the first counts, as in browsers.

The request is only made over a verified connection. If the certificate isn't trusted for
the name, no request is sent: browsers ignore HSTS on such connections (RFC 6797 section
8.1), so there is nothing meaningful to grade.

| Grade | When |
|---|---|
| `pass` | `Strict-Transport-Security` with `max-age` of at least one year |
| `warn` | The header is missing, `max-age` is under a year, or the header is invalid: a repeated or malformed directive, or no numeric `max-age` (browsers ignore an invalid header, RFC 6797 section 6.1) |
| `info` | Not checked because the certificate isn't trusted (`error: "untrusted"`), or the request failed |

- `detail`: `{ status, method, header, location, max_age, include_subdomains, preload, error }`.
  Every key is always present; `error` is the failure kind when the request failed,
  otherwise `null`. `max_age` is capped at 9007199254740991 (the largest integer JSON
  consumers can rely on); `header` has the value as sent
