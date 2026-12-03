import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { runCli, type CliRun } from './helpers/run-cli.js';
import { closedPort, ROOT_CA_PATH, startPlainServer, startTlsServer, type RunningServer } from './helpers/servers.js';

const ONE_YEAR_HSTS = 'max-age=31536000; includeSubDomains';
const TRUST_FIXTURE_CA = { NODE_EXTRA_CA_CERTS: ROOT_CA_PATH };
const ANSI_ESCAPE = '\u001b[';

interface JsonLine {
  type: string;
  [field: string]: unknown;
}

/** Runs the CLI against loopback, trusting the fixture CA. */
function audit(args: string[], stdin?: string): Promise<CliRun> {
  return runCli(['--connect', '127.0.0.1', '--timeout', '2', ...args], { variables: TRUST_FIXTURE_CA, ...(stdin === undefined ? {} : { stdin }) });
}

/** Parses NDJSON output into objects. */
function ndjsonLines(stdout: string): JsonLine[] {
  return stdout.trim().split('\n').map((line) => JSON.parse(line) as JsonLine);
}

describe('CLI audit runs', () => {
  const servers: RunningServer[] = [];
  let modern: RunningServer;
  let classical: RunningServer;
  let expired: RunningServer;

  before(async () => {
    modern = await startTlsServer({ hsts: ONE_YEAR_HSTS });
    classical = await startTlsServer({ hsts: ONE_YEAR_HSTS, groups: 'X25519:P-256' });
    expired = await startTlsServer({ hsts: ONE_YEAR_HSTS, leaf: 'leaf-expired' });
    servers.push(modern, classical, expired);
  });

  after(async () => {
    await Promise.all(servers.map((server) => server.close()));
  });

  test('a PQ-ready endpoint gives a text report and exit 0', async () => {
    const run = await audit([`https://localhost:${modern.port}/`]);
    assert.equal(run.exitCode, 0, run.stderr);
    assert.match(run.stdout, new RegExp(`^# web-keycert-audit \\S+: localhost:${modern.port} \\(127\\.0\\.0\\.1\\)`));
    assert.match(run.stdout, /\(kex\) X25519MLKEM768 +\[pass\] post-quantum hybrid accepted/);
    assert.match(run.stdout, /# summary: post-quantum key exchange READY · 0 fail · 0 warn\n/);
    assert.equal(run.stdout.includes(ANSI_ESCAPE), false);
    assert.equal(run.stderr, '');
  });

  test('exit codes follow the worst endpoint: warn 1, fail 2, unauditable 3', async () => {
    assert.equal((await audit([`localhost:${classical.port}`])).exitCode, 1);
    assert.equal((await audit([`localhost:${expired.port}`])).exitCode, 2);
    assert.equal((await audit([`localhost:${await closedPort()}`])).exitCode, 3);
    assert.equal((await audit([`localhost:${classical.port}`, `localhost:${expired.port}`])).exitCode, 2);
  });

  test('--json writes one document with endpoints in input order and a summary', async () => {
    const refusedPort = await closedPort();
    const run = await audit(['--json', `localhost:${classical.port}`, `localhost:${modern.port}`, `localhost:${refusedPort}`]);
    assert.equal(run.exitCode, 3);
    const document = JSON.parse(run.stdout) as Record<string, unknown> & { endpoints: { index: number; status: string; port: number }[] };
    assert.equal(document.schema_version, 1);
    assert.equal(document.interrupted, false);
    assert.equal(document.exit_code, 3);
    assert.deepEqual(document.endpoints.map((endpoint) => endpoint.port), [classical.port, modern.port, refusedPort]);
    assert.deepEqual(document.summary, {
      endpoints: 3, audited: 2, errors: 1, pq_kex_ready: 1, pq_kex_not_ready: 1, pq_kex_unknown: 0,
      by_worst_grade: { pass: 1, warn: 1, fail: 0 }, by_error_code: { refused: 1 },
    });
  });

  test('--ndjson writes a run line, one line per endpoint, then a summary line', async () => {
    const run = await audit(['--ndjson', `localhost:${modern.port}`, `localhost:${classical.port}`]);
    const lines = ndjsonLines(run.stdout);
    assert.deepEqual(lines.map((line) => line.type), ['run', 'endpoint', 'endpoint', 'summary']);
    assert.equal(lines[0]?.schema_version, 1);
    assert.deepEqual(lines.filter((line) => line.type === 'endpoint').map((line) => line.index).sort(), [0, 1]);
    assert.equal(lines[3]?.exit_code, run.exitCode);
  });

  test('--input - de-duplicates endpoints and reports bad lines as invalid_target', async () => {
    const list = [
      '# targets',
      `https://localhost:${modern.port}/`,
      `https://localhost:${modern.port}/about`,
      'ftp://example.com',
      'https://admin:s3cret@example.org/',
      `http://localhost:${modern.port}/`,
      '',
    ].join('\n');
    const run = await audit(['--json', '--input', '-'], list);
    assert.equal(run.exitCode, 3);
    const document = JSON.parse(run.stdout) as { endpoints: { index: number; inputs: string[]; status: string; error: { code: string } | null; findings: { id: string }[] }[] };
    assert.equal(document.endpoints.length, 3);
    assert.equal(run.stdout.includes('s3cret'), false);
    const [audited, invalid] = document.endpoints;
    assert.deepEqual(audited?.inputs, [`https://localhost:${modern.port}/`, `https://localhost:${modern.port}/about`, `http://localhost:${modern.port}/`]);
    assert.equal(audited?.findings[0]?.id, 'input.http_url');
    assert.equal(invalid?.index, 1);
    assert.equal(invalid?.error?.code, 'invalid_target');
  });

  test('a query string in a target URL is never sent', async () => {
    const run = await audit([`https://localhost:${modern.port}/login?token=s3cret`]);
    assert.equal(run.exitCode, 0, run.stderr);
    assert.equal(modern.urls.some((url) => url.includes('s3cret')), false);
    assert.ok(modern.urls.includes('/login'));
  });

  test('several endpoints in text end with a run summary line', async () => {
    const run = await audit([`localhost:${modern.port}`, `localhost:${classical.port}`]);
    assert.match(run.stdout, /# run: 2 endpoints · 1 post-quantum ready · 1 not ready · 0 not audited · 0 fail · 1 warn\n$/);
  });

  test('control characters in targets never reach the terminal raw', async () => {
    const hostile = 'https://\u001b[2Jexample.com/';
    const listed = await audit(['--input', '-'], `${hostile}\n`);
    assert.equal(listed.exitCode, 3);
    assert.equal(listed.stdout.includes('\u001b'), false);
    assert.match(listed.stdout, /\\x1b\[2Jexample\.com/);
    const argued = await audit([hostile]);
    assert.equal(argued.exitCode, 4);
    assert.equal(argued.stderr.includes('\u001b'), false);
  });

  test('an empty --input list is a usage error', async () => {
    const run = await audit(['--input', '-'], '# nothing here\n');
    assert.equal(run.exitCode, 4);
    assert.match(run.stderr, /no targets/);
  });
});

describe('CLI interruption', () => {
  test('SIGINT keeps finished NDJSON lines, omits the summary line and exits 130', async () => {
    const modern = await startTlsServer();
    const silent = await startPlainServer('silent');
    let isSignalSent = false;
    const run = await runCli(
      ['--ndjson', '--connect', '127.0.0.1', '--timeout', '30', '--concurrency', '2', `localhost:${modern.port}`, `localhost:${silent.port}`],
      {
        variables: TRUST_FIXTURE_CA,
        onStdout: (chunk, child) => {
          if (!isSignalSent && chunk.includes('"type":"endpoint"')) {
            isSignalSent = true;
            child.kill('SIGINT');
          }
        },
      },
    );
    await Promise.all([modern.close(), silent.close()]);
    assert.equal(run.exitCode, 130);
    const types = ndjsonLines(run.stdout).map((line) => line.type);
    assert.deepEqual(types, ['run', 'endpoint']);
    assert.match(run.stderr, /interrupted; 1 of 2 endpoints finished/);
  });
});
