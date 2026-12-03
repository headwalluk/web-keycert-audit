import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { FINDING_IDS } from '../src/audit/catalogue.js';
import { ENDPOINT_ERROR_CODES } from '../src/audit/result.js';
import { HELP_TEXT } from '../src/cli/help.js';
import { EXIT_CODES } from '../src/cli/exit-codes.js';
import { KNOWN_VARIABLES } from '../src/config.js';

/** Reads a file under docs/. */
function doc(name: string): string {
  return readFileSync(new URL(`../docs/${name}`, import.meta.url), 'utf8');
}

describe('docs agree with the code', () => {
  test('every finding id has a heading in docs/findings.md', () => {
    const findings = doc('findings.md');
    for (const id of FINDING_IDS) {
      assert.match(findings, new RegExp(`^###.*\`${id.replaceAll('.', '\\.')}\``, 'm'), id);
    }
  });

  test('every endpoint error code is in docs/json-output.md', () => {
    const jsonOutput = doc('json-output.md');
    for (const code of ENDPOINT_ERROR_CODES) {
      assert.ok(jsonOutput.includes(`| \`${code}\` |`), code);
    }
  });

  test('every exit code is in docs/cli.md', () => {
    const cli = doc('cli.md');
    for (const [name, code] of Object.entries(EXIT_CODES)) {
      assert.match(cli, new RegExp(`^\\| ${code} \\|`, 'm'), name);
    }
  });

  test('every option in --help is in docs/cli.md', () => {
    const cli = doc('cli.md');
    const options = [...HELP_TEXT.matchAll(/^\s+(?:-\w, )?(--[a-z-]+)/gm)].map((match) => match[1] ?? '');
    assert.ok(options.length >= 10);
    for (const option of options) {
      assert.ok(cli.includes(`\`${option}`), option);
    }
  });

  test('every environment variable is in docs/cli.md', () => {
    const cli = doc('cli.md');
    for (const name of KNOWN_VARIABLES) {
      assert.ok(cli.includes(`\`${name}\``), name);
    }
  });
});
