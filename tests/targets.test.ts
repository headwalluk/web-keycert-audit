import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { formatHostPort, parseTarget, readTargetLines, redactCredentials, type Target } from '../src/targets.js';

/** Parses a target, failing the test when it doesn't parse. */
function parsed(input: string): Target {
  const result = parseTarget(input);
  assert.ok(result.ok, `expected ${input} to parse`);
  return result.target;
}

describe('parseTarget', () => {
  test('a bare host defaults to port 443 and path /', () => {
    assert.deepEqual(parsed('Example.COM'), { input: 'Example.COM', host: 'example.com', port: 443, path: '/', wasHttpUrl: false });
  });

  test('host:port and https URLs keep their port and path', () => {
    assert.equal(parsed('example.com:8443').port, 8443);
    const target = parsed('https://www.example.com:4443/shop/?page=2');
    assert.equal(target.host, 'www.example.com');
    assert.equal(target.port, 4443);
    assert.equal(target.path, '/shop/?page=2');
  });

  test('IPv6 literals work bare, bracketed and in URLs', () => {
    assert.equal(parsed('2001:db8::1').host, '2001:db8::1');
    assert.equal(parsed('[2001:db8::1]:8443').port, 8443);
    assert.equal(parsed('https://[2001:db8::1]/').host, '2001:db8::1');
  });

  test('http:// URLs are audited over HTTPS on 443 unless another port is given', () => {
    const plain = parsed('http://example.com/about');
    assert.equal(plain.port, 443);
    assert.equal(plain.wasHttpUrl, true);
    assert.equal(parsed('http://example.com:80/').port, 443);
    assert.equal(parsed('http://example.com:8080/').port, 8080);
  });

  test('other schemes, credentials and junk are rejected with a reason', () => {
    for (const input of ['ftp://example.com', 'https://user:secret@example.com/', 'https://', 'exa mple.com', '']) {
      const result = parseTarget(input);
      assert.equal(result.ok, false, `expected ${input} to be rejected`);
    }
  });
});

describe('redactCredentials', () => {
  test('user names and passwords are removed, with or without a scheme', () => {
    assert.equal(redactCredentials('https://admin:s3cret@example.com/path'), 'https://[credentials removed]@example.com/path');
    assert.equal(redactCredentials('admin:s3cret@example.com'), '[credentials removed]@example.com');
    assert.equal(redactCredentials('ftp://user@example.com/'), 'ftp://[credentials removed]@example.com/');
  });

  test('an @ in the path or query is left alone', () => {
    assert.equal(redactCredentials('https://example.com/@team?mail=a@example.org'), 'https://example.com/@team?mail=a@example.org');
  });

  test('a rejected target never repeats its password', () => {
    const result = parseTarget('https://admin:s3cret@example.com/');
    assert.equal(result.ok, false);
    assert.equal(result.ok ? '' : result.problem.includes('s3cret'), false);
  });
});

describe('readTargetLines', () => {
  test('blank lines and # comments are skipped and line numbers kept', () => {
    const lines = readTargetLines('# list\nexample.com\n\n  https://example.org/  \r\n#example.net\n');
    assert.deepEqual(lines, [
      { lineNumber: 2, text: 'example.com' },
      { lineNumber: 4, text: 'https://example.org/' },
    ]);
  });
});

describe('formatHostPort', () => {
  test('IPv6 addresses are bracketed', () => {
    assert.equal(formatHostPort('example.com', 443), 'example.com:443');
    assert.equal(formatHostPort('2001:db8::1', 443), '[2001:db8::1]:443');
  });
});
