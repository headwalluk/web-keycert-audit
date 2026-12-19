import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { parseEnv } from 'node:util';
import { ConfigError, KNOWN_VARIABLES, loadConfig, type ConfigInputs } from '../src/config.js';

/** Builds loader inputs with no environment and a non-TTY stdout. */
function inputs(argv: string[], variables: Record<string, string> = {}, isStdoutTty = false): ConfigInputs {
  return { argv, variables, isStdoutTty };
}

/** Returns the problems a ConfigError carries, failing the test if none is thrown. */
function problemsFor(configInputs: ConfigInputs): string[] {
  let problems: string[] = [];
  assert.throws(() => loadConfig(configInputs), (error: unknown) => {
    assert.ok(error instanceof ConfigError);
    problems = error.problems;
    return true;
  });
  return problems;
}

describe('loadConfig', () => {
  test('a single target with no options gives the documented defaults', () => {
    const config = loadConfig(inputs(['example.com']));
    assert.deepEqual(config.targets, ['example.com']);
    assert.equal(config.output, 'text');
    assert.equal(config.timeoutMs, 10_000);
    assert.equal(config.concurrency, 4);
    assert.equal(config.http, true);
    assert.equal(config.pqFailAfter, null);
    assert.equal(config.logLevel, 'warn');
    assert.equal(config.colour, false);
  });

  test('every problem is reported at once', () => {
    const problems = problemsFor(inputs(['--json', '--ndjson', '--timeout', 'abc', '--concurrency', '0', '--bogus', 'example.com']));
    assert.equal(problems.length, 4);
    assert.ok(problems.some((problem) => problem.includes('--bogus')));
    assert.ok(problems.some((problem) => problem.includes('--timeout')));
    assert.ok(problems.some((problem) => problem.includes('--concurrency')));
    assert.ok(problems.some((problem) => problem.includes('--json and --ndjson')));
  });

  test('a target or --input is required', () => {
    assert.deepEqual(problemsFor(inputs([])), ['No targets given. Name at least one target, or use --input.']);
    assert.equal(loadConfig(inputs(['--input', 'list.txt'])).inputPath, 'list.txt');
  });

  test('--help and --version answer even with other problems', () => {
    assert.equal(loadConfig(inputs(['--help', '--bogus'])).help, true);
    assert.equal(loadConfig(inputs(['-v'])).version, true);
  });

  test('command-line options win over environment variables', () => {
    const variables = { WEB_KEYCERT_AUDIT_TIMEOUT: '30', WEB_KEYCERT_AUDIT_CONCURRENCY: '8' };
    const fromEnvironment = loadConfig(inputs(['example.com'], variables));
    assert.equal(fromEnvironment.timeoutMs, 30_000);
    assert.equal(fromEnvironment.concurrency, 8);
    const fromFlags = loadConfig(inputs(['--timeout', '2.5', '--concurrency', '2', 'example.com'], variables));
    assert.equal(fromFlags.timeoutMs, 2500);
    assert.equal(fromFlags.concurrency, 2);
  });

  test('bad environment values are problems, not silent fallbacks', () => {
    const problems = problemsFor(inputs(['example.com'], {
      WEB_KEYCERT_AUDIT_HTTP: 'maybe',
      WEB_KEYCERT_AUDIT_LOG_LEVEL: 'loud',
      WEB_KEYCERT_AUDIT_PQ_FAIL_AFTER: '2027-02-30',
      WEB_KEYCERT_AUDIT_TIMEOUTS: '5',
    }));
    assert.equal(problems.length, 4);
    assert.ok(problems.some((problem) => problem.includes('Unknown environment variable WEB_KEYCERT_AUDIT_TIMEOUTS')));
  });

  test('--no-http and WEB_KEYCERT_AUDIT_HTTP=false both turn the HSTS request off', () => {
    assert.equal(loadConfig(inputs(['--no-http', 'example.com'])).http, false);
    assert.equal(loadConfig(inputs(['example.com'], { WEB_KEYCERT_AUDIT_HTTP: 'false' })).http, false);
  });

  test('--pq-fail-after is read as UTC midnight', () => {
    const config = loadConfig(inputs(['--pq-fail-after', '2027-06-30', 'example.com']));
    assert.equal(config.pqFailAfter?.toISOString(), '2027-06-30T00:00:00.000Z');
  });

  test('--connect needs an IP address and --sni a DNS name', () => {
    const problems = problemsFor(inputs(['--connect', 'example.com', '--sni', '192.0.2.1', 'example.com']));
    assert.equal(problems.length, 2);
    const config = loadConfig(inputs(['--connect', '2001:db8::1', '--sni', 'www.example.com', 'example.com']));
    assert.equal(config.connectAddress, '2001:db8::1');
    assert.equal(config.sni, 'www.example.com');
  });

  test('--sni and --input do not take the next flag as their value', () => {
    assert.match(problemsFor(inputs(['--sni', '--no-http', 'example.com'])).join(), /--sni must be a DNS name; got "--no-http"/);
    assert.match(problemsFor(inputs(['--input', '--no-http'])).join(), /--input needs a file name/);
    assert.equal(loadConfig(inputs(['--input', '-'])).inputPath, '-');
    assert.equal(loadConfig(inputs(['--input', './-list.txt'])).inputPath, './-list.txt');
  });

  test('--sni labels follow DNS name rules', () => {
    for (const name of ['-bad.example', 'bad-.example', 'a..b', '.example.com', '.', 'under_score.example', `${'a'.repeat(64)}.example`, `${'a.'.repeat(127)}`]) {
      assert.equal(problemsFor(inputs([`--sni=${name}`, 'example.com'])).length, 1, name);
    }
    for (const name of ['localhost', 'a.example', 'xn--bcher-kva.example', '1.example', 'www.example.com.']) {
      assert.equal(loadConfig(inputs(['--sni', name, 'example.com'])).sni, name);
    }
  });

  test('a string option without a value and a boolean option with one are both problems', () => {
    const problems = problemsFor(inputs(['example.com', '--json=yes', '--timeout']));
    assert.equal(problems.length, 2);
  });

  test('colour is on only for text output to a TTY without NO_COLOR or --no-color', () => {
    assert.equal(loadConfig(inputs(['example.com'], {}, true)).colour, true);
    assert.equal(loadConfig(inputs(['example.com'], { NO_COLOR: '1' }, true)).colour, false);
    assert.equal(loadConfig(inputs(['--no-color', 'example.com'], {}, true)).colour, false);
    assert.equal(loadConfig(inputs(['--json', 'example.com'], {}, true)).colour, false);
  });

  test('.env.sample documents exactly the variables the loader accepts', () => {
    const sample = parseEnv(readFileSync(new URL('../.env.sample', import.meta.url), 'utf8'));
    assert.deepEqual(Object.keys(sample).sort(), [...KNOWN_VARIABLES].sort());
    assert.doesNotThrow(() => loadConfig(inputs(['example.com'], sample as Record<string, string>)));
  });
});
