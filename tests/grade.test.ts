import assert from 'node:assert/strict';
import { after, describe, test } from 'node:test';
import { FINDING_IDS, type Finding } from '../src/audit/catalogue.js';
import { auditEndpoint } from '../src/audit/endpoint.js';
import { isPostQuantumSignature } from '../src/audit/grade-certificate.js';
import { outcomeOf } from '../src/audit/probes.js';
import type { Handshake } from '../src/net/probe.js';
import { parseHsts } from '../src/audit/grade-http.js';
import { worstGradeOf } from '../src/audit/grade.js';
import { createLogger } from '../src/logger.js';
import { startTlsServer, TEST_TRUST, type RunningServer } from './helpers/servers.js';

/** A minimal finding with the given grade. */
function gradeOnly(grade: Finding['grade']): Finding {
  return { id: 'kex.browser', grade, message: '', detail: {}, remediation: null };
}

describe('parseHsts', () => {
  test('reads max-age, includeSubDomains and preload in any case and order', () => {
    assert.deepEqual(parseHsts('max-age=63072000; includeSubDomains; preload'), { maxAge: 63_072_000, includeSubDomains: true, preload: true, problem: null });
    assert.deepEqual(parseHsts('Preload;MAX-AGE="31536000"'), { maxAge: 31_536_000, includeSubDomains: false, preload: true, problem: null });
    assert.equal(parseHsts('max-age=31536000; ; unknown="a;b"').problem, null);
  });

  test('a max-age beyond the safe integer range is capped, so JSON keeps a number', () => {
    assert.equal(parseHsts(`max-age=${Number.MAX_SAFE_INTEGER}`).maxAge, Number.MAX_SAFE_INTEGER);
    for (const digits of [17, 310]) {
      const policy = parseHsts(`max-age=${'9'.repeat(digits)}`);
      assert.equal(policy.problem, null);
      assert.equal(JSON.stringify(policy.maxAge), '9007199254740991');
    }
  });

  test('any problem makes the whole header invalid', () => {
    const cases: [string, RegExp][] = [
      ['max-age=one-year', /not a number/],
      ['includeSubDomains', /no max-age/],
      ['max-age=60; max-age=31536000', /max-age appears more than once/],
      ['max-age=31536000; includeSubDomains; includesubdomains', /appears more than once/],
      ['max-age=31536000=1', /malformed value/],
      ['max-age=31536000, max-age=60', /malformed value/],
      ['max-age=31536000; includeSubDomains=yes', /takes no value/],
      ['max-age="315"36000"', /malformed value/],
    ];
    for (const [header, expected] of cases) {
      const policy = parseHsts(header);
      assert.match(policy.problem ?? '', expected, header);
      assert.deepEqual([policy.maxAge, policy.includeSubDomains], [null, false], header);
    }
  });
});

describe('worstGradeOf', () => {
  test('info counts as pass, and the most severe grade wins', () => {
    assert.equal(worstGradeOf([]), 'pass');
    assert.equal(worstGradeOf([gradeOnly('info'), gradeOnly('pass')]), 'pass');
    assert.equal(worstGradeOf([gradeOnly('info'), gradeOnly('warn')]), 'warn');
    assert.equal(worstGradeOf([gradeOnly('fail'), gradeOnly('warn'), gradeOnly('info')]), 'fail');
  });
});

describe('isPostQuantumSignature', () => {
  test('recognises the ML-DSA and SLH-DSA OIDs only', () => {
    assert.equal(isPostQuantumSignature('2.16.840.1.101.3.4.3.18'), true);
    assert.equal(isPostQuantumSignature('2.16.840.1.101.3.4.3.31'), true);
    assert.equal(isPostQuantumSignature('2.16.840.1.101.3.4.3.2'), false);
    assert.equal(isPostQuantumSignature('1.2.840.10045.4.3.2'), false);
    assert.equal(isPostQuantumSignature(null), false);
  });
});

describe('outcomeOf', () => {
  const tls12Dhe: Handshake = {
    protocol: 'TLSv1.2', group: { name: 'DHE-2048', kind: 'dh', bits: 2048 }, cipher: 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',
    leaf: null, chain: [], authorized: true, authorizationError: null,
  };

  test('a handshake on a different group than the one offered counts as refused', () => {
    const outcome = outcomeOf({ ok: true, handshake: tls12Dhe }, 'X25519MLKEM768');
    assert.equal(outcome.state, 'refused');
    assert.match(outcome.state === 'refused' ? outcome.reason : '', /negotiated DHE-2048 \(TLSv1\.2\) instead of X25519MLKEM768/);
  });

  test('without an expected group any completed handshake is accepted', () => {
    assert.equal(outcomeOf({ ok: true, handshake: tls12Dhe }).state, 'accepted');
  });
});

describe('catalogue', () => {
  test('finding ids are unique and grouped by section in report order', () => {
    assert.equal(new Set(FINDING_IDS).size, FINDING_IDS.length);
    assert.equal(FINDING_IDS[0], 'input.http_url');
    assert.equal(FINDING_IDS.at(-1), 'http.hsts');
  });
});

describe('grading against a fixed clock and unusual servers', () => {
  const servers: RunningServer[] = [];
  after(async () => {
    await Promise.all(servers.map((server) => server.close()));
  });

  /** Audits a loopback server with the given clock. */
  async function auditAt(server: RunningServer, now: Date): Promise<Finding[]> {
    const result = await auditEndpoint(
      { index: 0, inputs: ['localhost'], host: 'localhost', port: server.port, path: '/', sni: 'localhost', connectAddress: '127.0.0.1', hasHttpInput: false },
      { timeoutMs: 1500, http: false, pqFailAfter: null, userAgent: 'test', now: () => now, logger: createLogger({ level: 'warn', tag: 'test' }), ca: TEST_TRUST },
    );
    assert.ok(result !== null && result.status === 'audited', JSON.stringify(result?.error));
    return result.findings;
  }

  test('a certificate within 14 days of expiry warns, and one not yet valid fails', async () => {
    const server = await startTlsServer();
    servers.push(server);
    const leafExpiry = new Date('2126-11-09T00:00:00Z');
    const nearExpiry = await auditAt(server, new Date(leafExpiry.getTime() - 10 * 86_400_000));
    assert.equal(nearExpiry.find((item) => item.id === 'cert.expiry')?.grade, 'warn');
    const beforeValid = await auditAt(server, new Date('2020-01-01T00:00:00Z'));
    assert.match(beforeValid.find((item) => item.id === 'cert.expiry')?.message ?? '', /^not valid until/);
  });

  test('a server speaking only TLS 1.0 is still audited, through the legacy baseline', async () => {
    const server = await startTlsServer({ minVersion: 'TLSv1', maxVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' });
    servers.push(server);
    const findings = await auditAt(server, new Date('2027-01-15T00:00:00Z'));
    assert.equal(findings.find((item) => item.id === 'proto.tls13')?.grade, 'warn');
    assert.equal(findings.find((item) => item.id === 'proto.tls10')?.grade, 'warn');
    assert.equal(findings.find((item) => item.id === 'cipher.negotiated')?.grade, 'warn');
  });
});
