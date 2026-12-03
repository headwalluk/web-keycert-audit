import assert from 'node:assert/strict';
import { after, describe, test } from 'node:test';
import type { FindingId, Grade } from '../src/audit/catalogue.js';
import { auditEndpoint, type AuditOptions } from '../src/audit/endpoint.js';
import type { EndpointPlan, EndpointResult } from '../src/audit/result.js';
import { createLogger } from '../src/logger.js';
import { closedPort, startPlainServer, startTlsServer, TEST_TRUST, type RunningServer, type TestServerOptions } from './helpers/servers.js';

const ONE_YEAR_HSTS = 'max-age=31536000; includeSubDomains';
const FIXED_NOW = new Date('2027-01-15T12:00:00Z');

const servers: RunningServer[] = [];
after(async () => {
  await Promise.all(servers.map((server) => server.close()));
});

/** Starts a TLS test server that is closed after the suite. */
async function server(options: TestServerOptions = {}): Promise<RunningServer> {
  const running = await startTlsServer({ hsts: ONE_YEAR_HSTS, ...options });
  servers.push(running);
  return running;
}

/** A plan for localhost on the given port, connecting to 127.0.0.1. */
function plan(port: number, overrides: Partial<EndpointPlan> = {}): EndpointPlan {
  return {
    index: 0,
    inputs: [`https://localhost:${port}/`],
    host: 'localhost',
    port,
    path: '/',
    sni: 'localhost',
    connectAddress: '127.0.0.1',
    hasHttpInput: false,
    ...overrides,
  };
}

/** Audit options for loopback tests: short timeout, fixture trust, fixed clock. */
function options(overrides: Partial<AuditOptions> = {}): AuditOptions {
  return {
    timeoutMs: 1500,
    http: true,
    pqFailAfter: null,
    userAgent: 'web-keycert-audit/test',
    now: () => FIXED_NOW,
    logger: createLogger({ level: 'warn', tag: 'test' }),
    ca: TEST_TRUST,
    ...overrides,
  };
}

/** Audits and fails the test if the result was aborted. */
async function audit(endpointPlan: EndpointPlan, auditOptions: AuditOptions = options()): Promise<EndpointResult> {
  const result = await auditEndpoint(endpointPlan, auditOptions);
  assert.ok(result !== null, 'expected a result');
  return result;
}

/** Returns a finding's grade and message, failing if it's missing. */
function finding(result: EndpointResult, id: FindingId): { grade: Grade; message: string; remediation: string | null } {
  const found = result.findings.find((candidate) => candidate.id === id);
  assert.ok(found !== undefined, `expected finding ${id} in ${result.findings.map((item) => item.id).join(', ')}`);
  return found;
}

describe('auditEndpoint: key exchange', () => {
  test('a modern server is PQ-ready and passes overall', async () => {
    const running = await server();
    const result = await audit(plan(running.port));
    assert.equal(result.status, 'audited');
    assert.deepEqual(result.verdict, { pq_kex: true, worst_grade: 'pass' });
    assert.deepEqual(result.negotiated, { protocol: 'TLSv1.3', group: 'X25519MLKEM768', cipher: 'TLS_AES_256_GCM_SHA384' });
    assert.equal(finding(result, 'kex.browser').grade, 'pass');
    assert.equal(finding(result, 'kex.pq.x25519mlkem768').grade, 'pass');
    assert.equal(finding(result, 'proto.tls13').grade, 'pass');
    assert.equal(finding(result, 'proto.tls10').grade, 'pass');
    assert.equal(finding(result, 'cert.chain').grade, 'pass');
    assert.equal(finding(result, 'http.hsts').grade, 'pass');
    assert.ok(result.findings.every((item) => item.grade === 'pass' || item.grade === 'info'));
  });

  test('a classical-only server warns, and fails once --pq-fail-after has passed', async () => {
    const running = await server({ groups: 'X25519:P-256:P-384' });
    const result = await audit(plan(running.port));
    assert.deepEqual(result.verdict, { pq_kex: false, worst_grade: 'warn' });
    assert.equal(finding(result, 'kex.pq.x25519mlkem768').grade, 'warn');
    assert.equal(finding(result, 'kex.browser').grade, 'info');
    assert.match(finding(result, 'kex.classical').message, /X25519 supported; P-256 supported/);

    const strict = await audit(plan(running.port), options({ pqFailAfter: new Date('2027-01-01T00:00:00Z') }));
    assert.equal(finding(strict, 'kex.pq.x25519mlkem768').grade, 'fail');
    assert.equal(strict.verdict.worst_grade, 'fail');
  });

  test('a server preferring a classical group over a supported PQ one warns', async () => {
    const running = await server({ groups: 'X25519:X25519MLKEM768', honorCipherOrder: true });
    const result = await audit(plan(running.port));
    assert.equal(result.verdict.pq_kex, true);
    const browser = finding(result, 'kex.browser');
    assert.equal(browser.grade, 'warn');
    assert.match(browser.message, /negotiated X25519, although X25519MLKEM768 is supported/);
  });

  test('a TLS 1.2 RSA server is not PQ-ready just because a PQ-only offer completed over DHE', async () => {
    const running = await server({ leaf: 'leaf-rsa', maxVersion: 'TLSv1.2' });
    const result = await audit(plan(running.port));
    assert.deepEqual(result.verdict, { pq_kex: false, worst_grade: 'warn' });
    assert.equal(finding(result, 'kex.pq.x25519mlkem768').grade, 'warn');
    assert.equal(finding(result, 'kex.pq.secp256r1mlkem768').message, 'not supported');
  });

  test('a single-group classical offer only counts when that group is negotiated', async () => {
    const running = await server({ leaf: 'leaf-rsa', maxVersion: 'TLSv1.2', groups: 'P-384' });
    const result = await audit(plan(running.port));
    const classical = finding(result, 'kex.classical');
    assert.equal(classical.grade, 'warn');
    assert.equal(classical.message, 'neither X25519 nor P-256 accepted');
  });

  test('finite-field DH is reported for an RSA server with DHE suites', async () => {
    const running = await server({ leaf: 'leaf-rsa', groups: 'X25519:P-256:ffdhe2048' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'kex.ffdhe').message, 'TLS 1.3 ffdhe2048; TLS 1.2 DHE 2048-bit');
    assert.equal(finding(result, 'cert.key').message, 'RSA 2048');
  });
});

describe('auditEndpoint: protocols', () => {
  test('a server accepting TLS 1.0 and 1.1 gets a warn for each', async () => {
    const running = await server({ minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'proto.tls10').grade, 'warn');
    assert.equal(finding(result, 'proto.tls11').grade, 'warn');
    assert.ok(finding(result, 'proto.tls10').remediation !== null);
  });

  test('a TLS 1.2-only server warns on TLS 1.3 and on PQ', async () => {
    const running = await server({ maxVersion: 'TLSv1.2' });
    const result = await audit(plan(running.port));
    assert.equal(result.negotiated?.protocol, 'TLSv1.2');
    assert.equal(finding(result, 'proto.tls13').grade, 'warn');
    assert.equal(finding(result, 'kex.pq.x25519mlkem768').grade, 'warn');
    assert.equal(finding(result, 'cipher.negotiated').grade, 'info');
  });

  test('a TLS 1.3-only server reports TLS 1.2 as not offered', async () => {
    const running = await server({ minVersion: 'TLSv1.3' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'proto.tls12').message, 'not offered');
  });

  test('a non-AEAD TLS 1.2 cipher warns', async () => {
    const running = await server({ leaf: 'leaf-rsa', maxVersion: 'TLSv1.2', ciphers: 'ECDHE-RSA-AES128-SHA' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'cipher.negotiated').grade, 'warn');
  });
});

describe('auditEndpoint: certificates', () => {
  test('an expired certificate fails expiry and chain', async () => {
    const running = await server({ leaf: 'leaf-expired' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'cert.expiry').grade, 'fail');
    assert.match(finding(result, 'cert.expiry').message, /^expired 2021-01-01/);
    assert.equal(finding(result, 'cert.chain').grade, 'fail');
  });

  test('a name mismatch fails cert.name while the chain stays valid', async () => {
    const running = await server({ leaf: 'leaf-wrong-name' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'cert.name').grade, 'fail');
    assert.match(finding(result, 'cert.name').message, /wrong\.example\.net/);
    assert.equal(finding(result, 'cert.chain').grade, 'pass');
    assert.equal(result.certificate?.chain_valid, true);
  });

  test('a missing intermediate is reported as an incomplete chain', async () => {
    const running = await server({ sendIntermediate: false });
    const result = await audit(plan(running.port));
    const chain = finding(result, 'cert.chain');
    assert.equal(chain.grade, 'fail');
    assert.match(chain.message, /incomplete chain/);
    assert.equal(result.certificate?.chain_error, 'UNABLE_TO_VERIFY_LEAF_SIGNATURE');
  });

  test('a self-signed certificate is named as such', async () => {
    const running = await server({ leaf: 'leaf-self-signed' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'cert.chain').message, 'self-signed certificate');
  });

  test('certificate facts are reported for the JSON', async () => {
    const running = await server();
    const result = await audit(plan(running.port));
    const certificate = result.certificate;
    assert.ok(certificate !== null);
    assert.equal(certificate.subject_cn, 'localhost');
    assert.deepEqual(certificate.san, ['localhost', 'example.test', '127.0.0.1', '0:0:0:0:0:0:0:1']);
    assert.equal(certificate.issuer, 'Test Intermediate CA');
    assert.equal(certificate.key_type, 'EC');
    assert.equal(certificate.curve, 'P-256');
    assert.equal(certificate.key_size, 256);
    assert.equal(certificate.signature_algorithm, 'ecdsa-with-SHA256');
    assert.match(certificate.fingerprint_sha256, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  });

  test('an IP target with no SNI checks the certificate against the IP', async () => {
    const running = await server();
    const result = await audit(plan(running.port, { host: '127.0.0.1', sni: null, connectAddress: null }));
    assert.equal(result.address, '127.0.0.1');
    assert.equal(finding(result, 'cert.name').message, 'matches 127.0.0.1');
  });
});

describe('auditEndpoint: HSTS', () => {
  test('a missing header warns', async () => {
    const running = await server({ hsts: null });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'http.hsts').grade, 'warn');
    assert.match(finding(result, 'http.hsts').message, /^not set/);
  });

  test('a max-age under a year warns', async () => {
    const running = await server({ hsts: 'max-age=86400' });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'http.hsts').grade, 'warn');
  });

  test('a duplicated max-age invalidates the header', async () => {
    const running = await server({ hsts: 'max-age=60; max-age=31536000' });
    const hsts = finding(await audit(plan(running.port)), 'http.hsts');
    assert.equal(hsts.grade, 'warn');
    assert.match(hsts.message, /invalid: max-age appears more than once/);
  });

  test('only the first of several headers counts', async () => {
    const running = await server({ hsts: ['max-age=60', 'max-age=31536000'] });
    const hsts = finding(await audit(plan(running.port)), 'http.hsts');
    assert.equal(hsts.grade, 'warn');
    assert.match(hsts.message, /^max-age=60 \(max-age under one year\)/);
  });

  test('HEAD answered with 405 falls back to GET', async () => {
    const running = await server({ rejectHead: true });
    const result = await audit(plan(running.port));
    assert.equal(finding(result, 'http.hsts').grade, 'pass');
    assert.deepEqual(running.requests.filter((method) => !method.startsWith('tls-error')), ['HEAD', 'GET']);
  });

  test('--no-http leaves the finding out', async () => {
    const running = await server();
    const result = await audit(plan(running.port), options({ http: false }));
    assert.equal(result.findings.some((item) => item.id === 'http.hsts'), false);
    assert.equal(running.requests.filter((method) => !method.startsWith('tls-error')).length, 0);
  });

  test('no HTTP request is sent when the certificate is not trusted for the name', async () => {
    for (const leaf of ['leaf-wrong-name', 'leaf-self-signed'] as const) {
      const running = await server({ leaf });
      const result = await audit(plan(running.port));
      const hsts = finding(result, 'http.hsts');
      assert.equal(hsts.grade, 'info', leaf);
      assert.match(hsts.message, /^not checked: the certificate isn't trusted/, leaf);
      assert.deepEqual(running.urls, [], leaf);
    }
  });

  test('the Host header is the target name; --sni stands in only for an IP target', async () => {
    const running = await server();
    await audit(plan(running.port, { sni: 'example.test' }));
    await audit(plan(running.port, { host: '127.0.0.1', sni: 'example.test', connectAddress: null }));
    await audit(plan(running.port, { host: '127.0.0.1', sni: null, connectAddress: null }));
    assert.deepEqual(running.hosts, [`localhost:${running.port}`, `example.test:${running.port}`, `127.0.0.1:${running.port}`]);
  });

  test('the HSTS request uses the path without the query string', async () => {
    const running = await server();
    await audit(plan(running.port, { path: '/account/' }));
    assert.deepEqual(running.urls, ['/account/']);
  });

  test('an http:// input adds an informational note', async () => {
    const running = await server();
    const result = await audit(plan(running.port, { hasHttpInput: true }));
    assert.equal(result.findings[0]?.id, 'input.http_url');
  });
});

describe('auditEndpoint: errors', () => {
  test('a closed port is a refused error with no findings', async () => {
    const result = await audit(plan(await closedPort()));
    assert.equal(result.status, 'error');
    assert.equal(result.error?.code, 'refused');
    assert.deepEqual(result.findings, []);
    assert.deepEqual(result.verdict, { pq_kex: null, worst_grade: null });
  });

  test('a plain-text service is not_tls', async () => {
    const plain = await startPlainServer('http-reply');
    servers.push(plain);
    const result = await audit(plan(plain.port));
    assert.equal(result.error?.code, 'not_tls');
  });

  test('a silent service is a timeout', async () => {
    const silent = await startPlainServer('silent');
    servers.push(silent);
    const result = await audit(plan(silent.port), options({ timeoutMs: 300 }));
    assert.equal(result.error?.code, 'timeout');
  });

  test('an unresolvable name is a dns error', async () => {
    const result = await audit(plan(443, { host: 'no-such-host.invalid', sni: 'no-such-host.invalid', connectAddress: null }), options({ timeoutMs: 5000 }));
    assert.equal(result.error?.code, 'dns');
    assert.equal(result.address, null);
  });

  test('an abort part-way resolves to null', async () => {
    const silent = await startPlainServer('silent');
    servers.push(silent);
    const controller = new AbortController();
    const pending = auditEndpoint(plan(silent.port), options({ timeoutMs: 5000, signal: controller.signal }));
    controller.abort();
    assert.equal(await pending, null);
  });
});
