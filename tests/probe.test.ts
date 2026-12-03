import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { classifyError, errorMessage } from '../src/net/classify.js';
import { probe, type Handshake, type ProbeRequest, type ProbeResult } from '../src/net/probe.js';
import { resolveHost } from '../src/net/resolve.js';
import { closedPort, startPlainServer, startTlsServer, TEST_TRUST, type RunningServer } from './helpers/servers.js';

const QUICK_TIMEOUT_MS = 1500;
const BROWSER_GROUPS = '*X25519MLKEM768:*X25519:P-256:P-384';

/** Builds a loopback probe request. */
function request(port: number, overrides: Partial<ProbeRequest> = {}): ProbeRequest {
  return { address: '127.0.0.1', port, servername: 'localhost', timeoutMs: QUICK_TIMEOUT_MS, ca: TEST_TRUST, ...overrides };
}

/** Returns the handshake, failing the test if the probe failed. */
function handshakeOf(result: ProbeResult): Handshake {
  assert.ok(result.ok, `expected a handshake, got ${JSON.stringify(result)}`);
  return result.handshake;
}

describe('probe against local servers', () => {
  const servers: RunningServer[] = [];
  let modern: RunningServer;
  let classicalOnly: RunningServer;
  let prefersClassical: RunningServer;
  let legacy: RunningServer;
  let rsa: RunningServer;

  before(async () => {
    modern = await startTlsServer();
    classicalOnly = await startTlsServer({ groups: 'X25519:P-256:P-384' });
    prefersClassical = await startTlsServer({ groups: 'X25519:X25519MLKEM768', honorCipherOrder: true });
    legacy = await startTlsServer({ minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' });
    rsa = await startTlsServer({ leaf: 'leaf-rsa', groups: 'X25519:P-256:ffdhe2048' });
    servers.push(modern, classicalOnly, prefersClassical, legacy, rsa);
  });

  after(async () => {
    await Promise.all(servers.map((server) => server.close()));
  });

  test('a PQ-capable server negotiates X25519MLKEM768 and its chain verifies', async () => {
    const handshake = handshakeOf(await probe(request(modern.port, { groups: 'X25519MLKEM768' })));
    assert.equal(handshake.protocol, 'TLSv1.3');
    assert.deepEqual(handshake.group, { name: 'X25519MLKEM768', kind: 'pq', bits: null });
    assert.equal(handshake.authorized, true);
    assert.equal(handshake.authorizationError, null);
    assert.equal(handshake.chain.length, 3);
    assert.match(handshake.leaf?.subject ?? '', /CN=localhost/);
  });

  test('offering only a group the server lacks is a handshake failure', async () => {
    const result = await probe(request(classicalOnly.port, { groups: 'X25519MLKEM768' }));
    assert.equal(result.ok, false);
    assert.equal(result.ok ? null : result.kind, 'handshake');
  });

  test('two key shares reveal a server preferring a classical group', async () => {
    const oneShare = handshakeOf(await probe(request(prefersClassical.port, { groups: 'X25519MLKEM768:X25519' })));
    assert.equal(oneShare.group?.name, 'X25519MLKEM768');
    const twoShares = handshakeOf(await probe(request(prefersClassical.port, { groups: BROWSER_GROUPS })));
    assert.equal(twoShares.group?.name, 'X25519');
    assert.equal(twoShares.group?.kind, 'ecdh');
  });

  test('legacy TLS 1.0 needs SECLEVEL=0 locally, and is then accepted by a legacy server', async () => {
    const local = await probe(request(legacy.port, { minVersion: 'TLSv1', maxVersion: 'TLSv1' }));
    assert.equal(local.ok ? null : local.kind, 'local');
    const accepted = handshakeOf(await probe(request(legacy.port, { minVersion: 'TLSv1', maxVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' })));
    assert.equal(accepted.protocol, 'TLSv1');
    const refused = await probe(request(modern.port, { minVersion: 'TLSv1', maxVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' }));
    assert.equal(refused.ok ? null : refused.kind, 'handshake');
  });

  test('finite-field DH is reported by size for TLS 1.3 and TLS 1.2', async () => {
    const tls13 = handshakeOf(await probe(request(rsa.port, { groups: 'ffdhe2048:ffdhe3072', minVersion: 'TLSv1.3' })));
    assert.deepEqual(tls13.group, { name: 'ffdhe2048', kind: 'dh', bits: 2048 });
    const tls12 = handshakeOf(await probe(request(rsa.port, { maxVersion: 'TLSv1.2', ciphers: 'kDHE' })));
    assert.deepEqual(tls12.group, { name: 'DHE-2048', kind: 'dh', bits: 2048 });
    assert.equal(tls12.cipher, 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256');
  });

  test('an unknown group name is a local failure, not a server one', async () => {
    const result = await probe(request(modern.port, { groups: 'NoSuchGroup' }));
    assert.equal(result.ok ? null : result.kind, 'local');
  });

  test('an IP address as SNI is not sent, and the handshake still works', async () => {
    const handshake = handshakeOf(await probe(request(modern.port, { servername: '127.0.0.1' })));
    assert.equal(handshake.authorized, true);
  });
});

describe('probe failure kinds', () => {
  test('a closed port is refused', async () => {
    const result = await probe(request(await closedPort()));
    assert.equal(result.ok ? null : result.kind, 'refused');
  });

  for (const behaviour of ['http-reply', 'banner'] as const) {
    test(`a plain-text service (${behaviour}) is not TLS`, async () => {
      const server = await startPlainServer(behaviour);
      const result = await probe(request(server.port));
      await server.close();
      assert.equal(result.ok ? null : result.kind, 'not_tls');
    });
  }

  test('a silent service times out', async () => {
    const server = await startPlainServer('silent');
    const result = await probe(request(server.port, { timeoutMs: 300 }));
    await server.close();
    assert.equal(result.ok ? null : result.kind, 'timeout');
  });

  test('a service that closes at once is a reset', async () => {
    const server = await startPlainServer('close');
    const result = await probe(request(server.port));
    await server.close();
    assert.equal(result.ok ? null : result.kind, 'reset');
  });

  test('an abort signal stops a probe', async () => {
    const server = await startPlainServer('silent');
    const controller = new AbortController();
    const pending = probe(request(server.port, { timeoutMs: 5000, signal: controller.signal }));
    controller.abort();
    const result = await pending;
    await server.close();
    assert.equal(result.ok ? null : result.kind, 'aborted');
  });
});

describe('classifyError and errorMessage', () => {
  test('network codes map to the documented kinds', () => {
    const cases: [string, string][] = [
      ['ENOTFOUND', 'dns'], ['ECONNREFUSED', 'refused'], ['EHOSTUNREACH', 'unreachable'], ['ENETUNREACH', 'unreachable'],
      ['ETIMEDOUT', 'timeout'], ['ECONNRESET', 'reset'], ['ERR_SSL_WRONG_VERSION_NUMBER', 'not_tls'],
      ['ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE', 'handshake'], ['ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'local'],
    ];
    for (const [code, kind] of cases) {
      assert.equal(classifyError(Object.assign(new Error(code), { code })), kind, code);
    }
  });

  test('OpenSSL location detail is trimmed from messages', () => {
    const message = 'C0C24C0D5E7F0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:../deps/openssl/openssl/ssl/record/rec_layer_s3.c:918:SSL alert number 40\n';
    assert.equal(errorMessage(new Error(message)), 'ssl/tls alert handshake failure');
  });
});

describe('resolveHost', () => {
  test('an IP address resolves to itself without a lookup', async () => {
    assert.deepEqual(await resolveHost('192.0.2.10', 1000), { ok: true, address: '192.0.2.10', addresses: ['192.0.2.10'] });
  });

  test('localhost resolves through the system resolver', async () => {
    const resolution = await resolveHost('localhost', 2000);
    assert.ok(resolution.ok);
  });

  test('a name under .invalid fails as dns', async () => {
    const resolution = await resolveHost('no-such-host.invalid', 5000);
    assert.equal(resolution.ok ? null : resolution.kind, 'dns');
  });
});
