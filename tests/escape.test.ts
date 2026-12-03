import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { escapeForTerminal } from '../src/escape.js';

describe('escapeForTerminal', () => {
  test('control characters, DEL and C1 are escaped', () => {
    assert.equal(escapeForTerminal('a\u001b[2Jb\r\n\u007f\u009b'), 'a\\x1b[2Jb\\x0d\\x0a\\x7f\\x9b');
  });

  test('bidirectional overrides and line separators are escaped', () => {
    assert.equal(escapeForTerminal('x\u202Ey\u2066z\u2028'), 'x\\u202ey\\u2066z\\u2028');
  });

  test('ordinary text, including non-ASCII names, is unchanged', () => {
    const text = 'max-age=31536000; includeSubDomains · münchen.example · 例え.jp';
    assert.equal(escapeForTerminal(text), text);
  });
});
