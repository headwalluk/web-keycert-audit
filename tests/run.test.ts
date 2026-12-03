import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { AuditOptions } from '../src/audit/endpoint.js';
import type { AuditPlan } from '../src/audit/plan.js';
import type { EndpointPlan } from '../src/audit/result.js';
import { runAudit } from '../src/audit/run.js';
import { createLogger } from '../src/logger.js';
import { closedPort } from './helpers/servers.js';

const SETTLE_MS = 300;

const AUDIT_OPTIONS: AuditOptions = {
  timeoutMs: 1500,
  http: false,
  pqFailAfter: null,
  userAgent: 'web-keycert-audit/test',
  now: () => new Date(),
  logger: createLogger({ level: 'warn', tag: 'test' }),
};

/** A plan of endpoints on closed loopback ports, each refused at once. */
async function refusedPlan(count: number): Promise<AuditPlan> {
  const endpoints: EndpointPlan[] = [];
  for (let index = 0; index < count; index += 1) {
    const port = await closedPort();
    endpoints.push({ index, inputs: [`localhost:${port}`], host: 'localhost', port, path: '/', sni: 'localhost', connectAddress: '127.0.0.1', hasHttpInput: false });
  }
  return { endpoints, invalid: [], resultCount: count };
}

/** Resolves after the given time. */
function pause(durationMs: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, durationMs));
}

describe('runAudit', () => {
  test('a worker starts no new endpoint until onResult has resolved', async () => {
    const plan = await refusedPlan(3);
    let releaseFirst: () => void = () => undefined;
    const firstHeld = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    const delivered: number[] = [];
    const running = runAudit(plan, AUDIT_OPTIONS, {
      concurrency: 1,
      retainResults: true,
      onResult: async (result) => {
        delivered.push(result.index);
        if (delivered.length === 1) {
          await firstHeld;
        }
      },
    });
    await pause(SETTLE_MS);
    assert.deepEqual(delivered, [0]);
    releaseFirst();
    const outcome = await running;
    assert.deepEqual(delivered, [0, 1, 2]);
    assert.equal(outcome.results.length, 3);
  });

  test('without retained results the summary still counts every endpoint', async () => {
    const plan = await refusedPlan(3);
    const outcome = await runAudit(plan, AUDIT_OPTIONS, { concurrency: 2, retainResults: false, onResult: () => undefined });
    assert.deepEqual(outcome.results, []);
    assert.equal(outcome.summary.endpoints, 3);
    assert.deepEqual(outcome.summary.by_error_code, { refused: 3 });
    assert.equal(outcome.interrupted, false);
  });
});
