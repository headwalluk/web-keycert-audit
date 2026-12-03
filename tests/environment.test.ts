import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { environmentProblem, readEnvironment } from '../src/environment.js';

describe('environment check', () => {
  test('this runtime can offer X25519MLKEM768', () => {
    const facts = readEnvironment();
    assert.equal(facts.canOfferPq, true);
    assert.equal(environmentProblem(facts), null);
  });

  test('OpenSSL older than 3.5 is refused with the reason', () => {
    const problem = environmentProblem({ nodeVersion: '22.12.0', opensslVersion: '3.0.15+quic', canOfferPq: false });
    assert.match(problem ?? '', /OpenSSL 3\.0\.15\+quic; OpenSSL 3\.5 or later is needed/);
  });

  test('a recent OpenSSL without the PQ group is refused too', () => {
    const problem = environmentProblem({ nodeVersion: '24.0.0', opensslVersion: '3.6.0', canOfferPq: false });
    assert.match(problem ?? '', /doesn't offer X25519MLKEM768/);
  });

  test('OpenSSL 4 counts as recent enough', () => {
    assert.equal(environmentProblem({ nodeVersion: '26.0.0', opensslVersion: '4.0.1', canOfferPq: true }), null);
  });
});
