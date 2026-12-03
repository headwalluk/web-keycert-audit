import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { after, before, describe, test } from 'node:test';
import { runCli } from './helpers/run-cli.js';
import { ROOT_CA_PATH, startTlsServer, type RunningServer } from './helpers/servers.js';

const GOLDEN_URL = new URL('./fixtures/golden/modern-and-classical.json', import.meta.url);
const VOLATILE = '<volatile>';
const VOLATILE_KEYS = new Set(['started_at', 'finished_at', 'duration_ms', 'days_remaining', 'version', 'node', 'openssl']);

/** Replaces values that change between runs: times, durations, versions, ports and day counts. */
function normalise(value: unknown, ports: number[]): unknown {
  let normalised: unknown;
  if (Array.isArray(value)) {
    normalised = value.map((item) => normalise(item, ports));
  } else if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value).map(([key, item]) => [key, VOLATILE_KEYS.has(key) ? VOLATILE : normalise(item, ports)]);
    normalised = Object.fromEntries(entries);
  } else if (typeof value === 'number' && ports.includes(value)) {
    normalised = `<port${ports.indexOf(value)}>`;
  } else if (typeof value === 'string') {
    let text = value;
    for (const [position, port] of ports.entries()) {
      text = text.replaceAll(`:${port}`, `:<port${position}>`);
    }
    normalised = text.replace(/^\d+ days \((\d{4}-\d{2}-\d{2})\)$/, '<days> days ($1)');
  } else {
    normalised = value;
  }
  return normalised;
}

describe('JSON contract', () => {
  let modern: RunningServer;
  let classical: RunningServer;

  before(async () => {
    modern = await startTlsServer({ hsts: 'max-age=31536000; includeSubDomains' });
    classical = await startTlsServer({ groups: 'X25519:P-256', hsts: null });
  });

  after(async () => {
    await Promise.all([modern.close(), classical.close()]);
  });

  test('the --json document matches the golden file (delete the file to regenerate it)', async () => {
    const run = await runCli(
      ['--json', '--connect', '127.0.0.1', `https://localhost:${modern.port}/`, `localhost:${classical.port}`],
      { variables: { NODE_EXTRA_CA_CERTS: ROOT_CA_PATH } },
    );
    const actual = normalise(JSON.parse(run.stdout), [modern.port, classical.port]);
    if (!existsSync(GOLDEN_URL)) {
      writeFileSync(GOLDEN_URL, `${JSON.stringify(actual, null, 2)}\n`);
      assert.fail('Golden file written; check it, then run the tests again.');
    }
    const expected = JSON.parse(readFileSync(GOLDEN_URL, 'utf8')) as unknown;
    assert.deepEqual(actual, expected);
  });
});
