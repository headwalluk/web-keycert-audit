import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { runCli } from './helpers/run-cli.js';

const PACKAGE_VERSION = (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;

describe('CLI basics', () => {
  test('--help prints usage to stdout and exits 0', async () => {
    const run = await runCli(['--help']);
    assert.equal(run.exitCode, 0);
    assert.match(run.stdout, /^web-keycert-audit: audit HTTPS/);
    assert.equal(run.stderr, '');
  });

  test('--version prints the package version', async () => {
    const run = await runCli(['--version']);
    assert.equal(run.exitCode, 0);
    assert.equal(run.stdout, `${PACKAGE_VERSION}\n`);
  });

  test('usage problems are listed together on stderr with exit 4', async () => {
    const run = await runCli(['--bogus', '--timeout', '0', 'example.com']);
    assert.equal(run.exitCode, 4);
    assert.equal(run.stdout, '');
    assert.match(run.stderr, /Unknown option --bogus/);
    assert.match(run.stderr, /--timeout must be a number/);
  });

  test('an unparseable command-line target is a usage error', async () => {
    const run = await runCli(['ftp://example.com']);
    assert.equal(run.exitCode, 4);
    assert.match(run.stderr, /only https:\/\/ and http:\/\/ are audited/);
  });

  test('a missing --input file is a usage error', async () => {
    const run = await runCli(['--input', '/nonexistent/targets.txt']);
    assert.equal(run.exitCode, 4);
    assert.match(run.stderr, /Can't read --input \/nonexistent\/targets.txt/);
  });
});
