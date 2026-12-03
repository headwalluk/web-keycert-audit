import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { planEndpoints } from '../src/audit/plan.js';
import type { EndpointResult } from '../src/audit/result.js';
import { exitCodeFor, summarise } from '../src/audit/summary.js';
import type { InputEntry } from '../src/cli/input.js';
import { createOrderedEmitter } from '../src/output/ordered.js';
import { parseTarget } from '../src/targets.js';

/** Parses targets into input entries; anything unparseable becomes an invalid entry. */
function entries(...inputs: string[]): InputEntry[] {
  return inputs.map((input) => {
    const parsed = parseTarget(input);
    return parsed.ok ? { kind: 'target', target: parsed.target } : { kind: 'invalid', input, problem: parsed.problem };
  });
}

/** A minimal result with the given status, PQ verdict and worst grade. */
function result(index: number, overrides: Partial<EndpointResult>): EndpointResult {
  return {
    index, inputs: [], host: null, port: null, address: null, sni: null, status: 'audited', error: null,
    duration_ms: 0, verdict: { pq_kex: true, worst_grade: 'pass' }, negotiated: null, certificate: null, findings: [],
    ...overrides,
  };
}

describe('planEndpoints', () => {
  const noOverrides = { sni: null, connectAddress: null };

  test('inputs for the same host and port share one endpoint, path from the first', () => {
    const plan = planEndpoints(entries('https://example.com/a', 'example.com', 'https://EXAMPLE.com/b', 'example.com:8443'), noOverrides);
    assert.equal(plan.endpoints.length, 2);
    assert.deepEqual(plan.endpoints[0]?.inputs, ['https://example.com/a', 'example.com', 'https://EXAMPLE.com/b']);
    assert.equal(plan.endpoints[0]?.path, '/a');
    assert.equal(plan.endpoints[1]?.port, 8443);
    assert.equal(plan.resultCount, 2);
  });

  test('invalid entries take their place in the index order', () => {
    const plan = planEndpoints(entries('example.com', 'ftp://example.org', 'example.net'), noOverrides);
    assert.deepEqual(plan.endpoints.map((endpoint) => endpoint.index), [0, 2]);
    assert.deepEqual(plan.invalid.map((entry) => entry.index), [1]);
    assert.equal(plan.resultCount, 3);
  });

  test('IP targets send no SNI unless --sni is given, and --connect applies to all', () => {
    const plain = planEndpoints(entries('192.0.2.10'), noOverrides);
    assert.equal(plain.endpoints[0]?.sni, null);
    const overridden = planEndpoints(entries('192.0.2.10', 'example.com'), { sni: 'www.example.com', connectAddress: '192.0.2.20' });
    assert.deepEqual(overridden.endpoints.map((endpoint) => [endpoint.sni, endpoint.connectAddress]), [['www.example.com', '192.0.2.20'], ['www.example.com', '192.0.2.20']]);
  });

  test('an http:// input marks its endpoint', () => {
    const plan = planEndpoints(entries('https://example.com/', 'http://example.com/'), noOverrides);
    assert.equal(plan.endpoints.length, 1);
    assert.equal(plan.endpoints[0]?.hasHttpInput, true);
  });
});

describe('summarise and exitCodeFor', () => {
  test('counts by status, PQ verdict, worst grade and error code', () => {
    const summary = summarise([
      result(0, {}),
      result(1, { verdict: { pq_kex: false, worst_grade: 'warn' } }),
      result(2, { verdict: { pq_kex: null, worst_grade: 'fail' } }),
      result(3, { status: 'error', error: { code: 'dns', message: '' }, verdict: { pq_kex: null, worst_grade: null } }),
      result(4, { status: 'error', error: { code: 'dns', message: '' }, verdict: { pq_kex: null, worst_grade: null } }),
    ]);
    assert.deepEqual(summary, {
      endpoints: 5, audited: 3, errors: 2, pq_kex_ready: 1, pq_kex_not_ready: 1, pq_kex_unknown: 1,
      by_worst_grade: { pass: 1, warn: 1, fail: 1 }, by_error_code: { dns: 2 },
    });
    assert.equal(exitCodeFor(summary), 3);
  });

  test('without errors, the worst grade decides', () => {
    assert.equal(exitCodeFor(summarise([result(0, {})])), 0);
    assert.equal(exitCodeFor(summarise([result(0, {}), result(1, { verdict: { pq_kex: false, worst_grade: 'warn' } })])), 1);
    assert.equal(exitCodeFor(summarise([result(0, { verdict: { pq_kex: true, worst_grade: 'fail' } })])), 2);
  });
});

describe('createOrderedEmitter', () => {
  test('releases items in index order without gaps, and flush releases the rest', () => {
    const emitted: string[] = [];
    const emitter = createOrderedEmitter<string>((item) => emitted.push(item));
    emitter.push(2, 'c');
    emitter.push(0, 'a');
    assert.deepEqual(emitted, ['a']);
    emitter.push(4, 'e');
    emitter.push(1, 'b');
    assert.deepEqual(emitted, ['a', 'b', 'c']);
    emitter.flush();
    assert.deepEqual(emitted, ['a', 'b', 'c', 'e']);
  });
});
