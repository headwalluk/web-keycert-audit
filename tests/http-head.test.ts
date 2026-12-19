import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { requestHeaders, type HeadRequest } from '../src/net/http-head.js';

const REQUEST: HeadRequest = {
  address: '127.0.0.1',
  port: 9,
  host: 'example.com',
  servername: 'example.com',
  path: '/',
  userAgent: 'test',
  timeoutMs: 1000,
};

describe('requestHeaders', () => {
  test('a request Node refuses to build is a local failure, not a rejection', async () => {
    for (const change of [{ path: '/a b' }, { userAgent: 'line\nbreak' }]) {
      const result = await requestHeaders({ ...REQUEST, ...change });
      assert.equal(result.ok, false);
      assert.equal(result.ok ? null : result.kind, 'local');
    }
  });
});
