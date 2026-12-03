import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { runCli } from './helpers/run-cli.js';
import { ROOT_CA_PATH, startTlsServer, type RunningServer } from './helpers/servers.js';

const SERVER_COUNT = 40;
const PATHS_PER_SERVER = 6;
const INVALID_EVERY = 10;

interface EndpointLine {
  type: 'endpoint';
  index: number;
  inputs: string[];
  status: string;
  port: number | null;
  error: { code: string } | null;
  verdict: { pq_kex: boolean | null };
}

describe('batch runs', () => {
  const servers: RunningServer[] = [];

  before(async () => {
    for (let serverNumber = 0; serverNumber < SERVER_COUNT; serverNumber += 1) {
      // Every fourth server is classical-only, so the summary has both verdicts.
      const groups = serverNumber % 4 === 0 ? 'X25519:P-256' : undefined;
      servers.push(await startTlsServer({ hsts: 'max-age=31536000', ...(groups === undefined ? {} : { groups }) }));
    }
  });

  after(async () => {
    await Promise.all(servers.map((server) => server.close()));
  });

  test('a few hundred inputs are de-duplicated, numbered in input order and counted', async () => {
    const lines: string[] = ['# batch test'];
    let inputCount = 0;
    let invalidCount = 0;
    // Interleave servers so duplicates of one endpoint are spread through the list.
    for (let pathNumber = 0; pathNumber < PATHS_PER_SERVER; pathNumber += 1) {
      for (const server of servers) {
        lines.push(`https://localhost:${server.port}/page-${pathNumber}`);
        inputCount += 1;
        if (inputCount % INVALID_EVERY === 0) {
          lines.push(`ftp://invalid-${inputCount}.example.com/`);
          invalidCount += 1;
        }
      }
    }
    assert.ok(inputCount + invalidCount >= 250);

    const run = await runCli(['--ndjson', '--connect', '127.0.0.1', '--concurrency', '8', '--input', '-'], {
      variables: { NODE_EXTRA_CA_CERTS: ROOT_CA_PATH },
      stdin: `${lines.join('\n')}\n`,
    });
    const output = run.stdout.trim().split('\n').map((line) => JSON.parse(line) as { type: string });
    const endpoints = output.filter((line): line is EndpointLine => line.type === 'endpoint');
    const summary = output.at(-1) as { type: string; summary: Record<string, number> };

    assert.equal(run.exitCode, 3, run.stderr);
    assert.equal(endpoints.length, SERVER_COUNT + invalidCount);
    assert.deepEqual(endpoints.map((line) => line.index).sort((first, second) => first - second), [...Array(SERVER_COUNT + invalidCount).keys()]);

    const audited = endpoints.filter((line) => line.status === 'audited');
    assert.equal(audited.length, SERVER_COUNT);
    for (const endpoint of audited) {
      assert.equal(endpoint.inputs.length, PATHS_PER_SERVER, `endpoint ${endpoint.port}`);
    }
    // The first SERVER_COUNT inputs are one per server, so the first-appearance order follows the servers.
    const auditedByIndex = [...audited].sort((first, second) => first.index - second.index);
    assert.deepEqual(auditedByIndex.map((line) => line.port), servers.map((server) => server.port));

    assert.equal(summary.type, 'summary');
    assert.equal(summary.summary.endpoints, SERVER_COUNT + invalidCount);
    assert.equal(summary.summary.errors, invalidCount);
    assert.equal(summary.summary.pq_kex_ready, SERVER_COUNT - SERVER_COUNT / 4);
    assert.equal(summary.summary.pq_kex_not_ready, SERVER_COUNT / 4);
  });
});
